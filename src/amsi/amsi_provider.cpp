// Bastion Endpoint Security - AMSI provider (BastionAmsi.dll).
//
// Loaded by amsi.dll into every process that scans content through AMSI:
// PowerShell script blocks, Windows Script Host, Office VBA macros and .NET
// assemblies loaded from memory. Each scan is forwarded to the Bastion agent,
// which applies its YARA rules. The provider must never break or stall its
// host: it has no dependencies beyond Win32, every pipe operation has a short
// timeout, and any failure reports "not detected" (fail open).
#include <windows.h>

#include <new>

#include "../common/bastion_amsi.h"

#if defined(__has_include)
#if __has_include(<amsi.h>) && defined(_MSC_VER)
#define BST_HAVE_AMSI_H 1
#endif
#endif

#ifdef BST_HAVE_AMSI_H
#include <amsi.h>
#else
// Declarations from the Windows SDK's amsi.h (for toolchains without it).
typedef enum AMSI_RESULT {
    AMSI_RESULT_CLEAN = 0,
    AMSI_RESULT_NOT_DETECTED = 1,
    AMSI_RESULT_DETECTED = 32768
} AMSI_RESULT;
typedef enum AMSI_ATTRIBUTE {
    AMSI_ATTRIBUTE_APP_NAME = 0,
    AMSI_ATTRIBUTE_CONTENT_NAME = 1,
    AMSI_ATTRIBUTE_CONTENT_SIZE = 2,
    AMSI_ATTRIBUTE_CONTENT_ADDRESS = 3,
    AMSI_ATTRIBUTE_SESSION = 4
} AMSI_ATTRIBUTE;
MIDL_INTERFACE("3e47f2e5-81d4-4d3b-897f-545096770373")
IAmsiStream : public IUnknown {
public:
    virtual HRESULT STDMETHODCALLTYPE GetAttribute(AMSI_ATTRIBUTE attribute, ULONG dataSize, unsigned char* data,
                                                   ULONG* retData) = 0;
    virtual HRESULT STDMETHODCALLTYPE Read(ULONGLONG position, ULONG size, unsigned char* buffer, ULONG* readSize) = 0;
};
MIDL_INTERFACE("b2cabfe3-fe04-42b1-a5df-08d483d4d125")
IAntimalwareProvider : public IUnknown {
public:
    virtual HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) = 0;
    virtual void STDMETHODCALLTYPE CloseSession(ULONGLONG session) = 0;
    virtual HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) = 0;
};
#endif

namespace {

// {5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27}
const CLSID kClsid = {0x5b3e2a9c, 0x7d41, 0x4f2e, {0x9c, 0x3a, 0x6e, 0x8b, 0x1d, 0x0f, 0x4a, 0x27}};
const IID kIidAntimalwareProvider = {0xb2cabfe3, 0xfe04, 0x42b1, {0xa5, 0xdf, 0x08, 0xd4, 0x83, 0xd4, 0xd1, 0x25}};

constexpr DWORD kConnectTimeoutMs = 300;
constexpr DWORD kWriteTimeoutMs = 1000;
constexpr DWORD kReplyTimeoutMs = 3000;

LONG g_objects = 0;
LONG g_locks = 0;

// Waits for an overlapped operation; cancels it on timeout.
bool Complete(HANDLE pipe, OVERLAPPED& ov, BOOL started, DWORD timeoutMs, DWORD& bytes) {
    if (!started && GetLastError() != ERROR_IO_PENDING) return false;
    if (WaitForSingleObject(ov.hEvent, timeoutMs) != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &bytes, TRUE);
        return false;
    }
    return GetOverlappedResult(pipe, &ov, &bytes, FALSE) != FALSE;
}

// Sends the request and returns the agent's verdict; false if the agent
// could not be asked in time.
bool AskAgent(const BYTE* message, DWORD size, uint32_t& verdict) {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 2 && pipe == INVALID_HANDLE_VALUE; ++attempt) {
        pipe = CreateFileW(BST_AMSI_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (GetLastError() != ERROR_PIPE_BUSY || !WaitNamedPipeW(BST_AMSI_PIPE_NAME, kConnectTimeoutMs)) return false;
        }
    }
    if (pipe == INVALID_HANDLE_VALUE) return false;
    bool ok = false;
    DWORD mode = PIPE_READMODE_MESSAGE;
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (event && SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr)) {
        OVERLAPPED ov{};
        ov.hEvent = event;
        DWORD bytes = 0;
        BOOL started = WriteFile(pipe, message, size, nullptr, &ov);
        if (Complete(pipe, ov, started, kWriteTimeoutMs, bytes) && bytes == size) {
            BST_AMSI_REPLY reply{};
            OVERLAPPED rov{};
            rov.hEvent = event;
            ResetEvent(event);
            started = ReadFile(pipe, &reply, sizeof(reply), nullptr, &rov);
            if (Complete(pipe, rov, started, kReplyTimeoutMs, bytes) && bytes == sizeof(reply) &&
                reply.Magic == BST_AMSI_MAGIC) {
                verdict = reply.Verdict;
                ok = true;
            }
        }
    }
    if (event) CloseHandle(event);
    CloseHandle(pipe);
    return ok;
}

// Reads a string attribute (app or content name) into `out` (bytes).
ULONG StringAttribute(IAmsiStream* stream, AMSI_ATTRIBUTE attribute, BYTE* out, ULONG capacity) {
    ULONG size = 0;
    if (FAILED(stream->GetAttribute(attribute, capacity, out, &size)) || size > capacity) return 0;
    while (size >= 2 && out[size - 1] == 0 && out[size - 2] == 0) size -= 2;  // drop the terminator
    return size & ~1UL;
}

class Provider final : public IAntimalwareProvider {
public:
    Provider() { InterlockedIncrement(&g_objects); }
    ~Provider() { InterlockedDecrement(&g_objects); }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, kIidAntimalwareProvider)) {
            *ppv = static_cast<IAntimalwareProvider*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return InterlockedIncrement(&refs_); }
    ULONG STDMETHODCALLTYPE Release() override {
        LONG r = InterlockedDecrement(&refs_);
        if (r == 0) delete this;
        return r;
    }

    HRESULT STDMETHODCALLTYPE Scan(IAmsiStream* stream, AMSI_RESULT* result) override {
        if (!stream || !result) return E_INVALIDARG;
        *result = AMSI_RESULT_NOT_DETECTED;

        ULONGLONG total = 0;
        ULONG got = 0;
        if (FAILED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_SIZE, sizeof(total), reinterpret_cast<BYTE*>(&total), &got)))
            return S_OK;
        ULONG contentBytes = total > BST_AMSI_MAX_CONTENT ? BST_AMSI_MAX_CONTENT : static_cast<ULONG>(total);
        if (contentBytes == 0) return S_OK;

        DWORD capacity = sizeof(BST_AMSI_REQUEST) + 2 * BST_AMSI_MAX_NAME_BYTES + contentBytes;
        BYTE* message = static_cast<BYTE*>(HeapAlloc(GetProcessHeap(), 0, capacity));
        if (!message) return S_OK;
        auto* req = reinterpret_cast<BST_AMSI_REQUEST*>(message);
        BYTE* cursor = message + sizeof(BST_AMSI_REQUEST);
        req->Magic = BST_AMSI_MAGIC;
        req->Version = BST_AMSI_VERSION;
        req->AppNameBytes = StringAttribute(stream, AMSI_ATTRIBUTE_APP_NAME, cursor, BST_AMSI_MAX_NAME_BYTES);
        cursor += req->AppNameBytes;
        req->ContentNameBytes = StringAttribute(stream, AMSI_ATTRIBUTE_CONTENT_NAME, cursor, BST_AMSI_MAX_NAME_BYTES);
        cursor += req->ContentNameBytes;
        req->Session = 0;
        stream->GetAttribute(AMSI_ATTRIBUTE_SESSION, sizeof(req->Session), reinterpret_cast<BYTE*>(&req->Session), &got);
        req->ContentTotal = total > 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(total);

        // Content is either directly addressable or must be read.
        BYTE* address = nullptr;
        ULONG copied = 0;
        if (SUCCEEDED(stream->GetAttribute(AMSI_ATTRIBUTE_CONTENT_ADDRESS, sizeof(address),
                                           reinterpret_cast<BYTE*>(&address), &got)) && address) {
#ifdef _MSC_VER
            __try {
                CopyMemory(cursor, address, contentBytes);
                copied = contentBytes;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                copied = 0;
            }
#else
            CopyMemory(cursor, address, contentBytes);
            copied = contentBytes;
#endif
        } else {
            ULONG read = 0;
            if (SUCCEEDED(stream->Read(0, contentBytes, cursor, &read))) copied = read;
        }
        req->ContentBytes = copied;
        uint32_t verdict = BST_AMSI_VERDICT_CLEAN;
        if (copied && AskAgent(message, static_cast<DWORD>(cursor + copied - message), verdict) &&
            verdict == BST_AMSI_VERDICT_DETECTED) {
            *result = AMSI_RESULT_DETECTED;
        }
        HeapFree(GetProcessHeap(), 0, message);
        return S_OK;
    }

    void STDMETHODCALLTYPE CloseSession(ULONGLONG) override {}

    HRESULT STDMETHODCALLTYPE DisplayName(LPWSTR* displayName) override {
        if (!displayName) return E_POINTER;
        static const wchar_t kName[] = L"Bastion Endpoint Security";
        *displayName = static_cast<LPWSTR>(CoTaskMemAlloc(sizeof(kName)));
        if (!*displayName) return E_OUTOFMEMORY;
        CopyMemory(*displayName, kName, sizeof(kName));
        return S_OK;
    }

private:
    LONG refs_ = 1;
};

class Factory final : public IClassFactory {
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, IID_IUnknown) || IsEqualIID(riid, IID_IClassFactory)) {
            *ppv = static_cast<IClassFactory*>(this);
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return 2; }   // static instance
    ULONG STDMETHODCALLTYPE Release() override { return 1; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        Provider* p = new (std::nothrow) Provider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override {
        if (lock) InterlockedIncrement(&g_locks);
        else InterlockedDecrement(&g_locks);
        return S_OK;
    }
};

Factory g_factory;

}  // namespace

extern "C" HRESULT STDAPICALLTYPE DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(rclsid, kClsid)) return CLASS_E_CLASSNOTAVAILABLE;
    return g_factory.QueryInterface(riid, ppv);
}

extern "C" HRESULT STDAPICALLTYPE DllCanUnloadNow() { return (g_objects == 0 && g_locks == 0) ? S_OK : S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(instance);
    return TRUE;
}
