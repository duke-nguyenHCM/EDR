// Bastion Endpoint Security - agent service entry point.
//
//   BastionAgent.exe            run as a Windows service (started by the SCM)
//   BastionAgent.exe --console  run in the foreground for development / troubleshooting
#include "../common/winutil.h"

#include <cstdio>
#include <memory>
#include <mutex>
#include <string>

#include "../common/text.h"
#include "agent.h"
#include "log.h"

using namespace bastion;

namespace {

constexpr wchar_t kServiceName[] = L"BastionAgent";

SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status{};
std::mutex g_statusMu;
std::unique_ptr<agent::Agent> g_agent;
win::Handle g_stopEvent;

void ReportStatus(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    std::lock_guard<std::mutex> lock(g_statusMu);
    if (!g_statusHandle) return;
    static DWORD checkpoint = 1;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exitCode;
    g_status.dwWaitHint = waitHint;
    DWORD accepted = SERVICE_ACCEPT_SHUTDOWN;
    // While tamper protection is active the service refuses to be stopped.
    if (state == SERVICE_RUNNING && g_agent && g_agent->AcceptsStop()) accepted |= SERVICE_ACCEPT_STOP;
    g_status.dwControlsAccepted = state == SERVICE_START_PENDING ? 0 : accepted;
    g_status.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    SetServiceStatus(g_statusHandle, &g_status);
}

DWORD WINAPI ControlHandler(DWORD control, DWORD, LPVOID, LPVOID) {
    switch (control) {
        case SERVICE_CONTROL_STOP:
            if (g_agent && !g_agent->AcceptsStop()) {
                LOGW("service stop refused: tamper protection is active");
                return ERROR_CALL_NOT_IMPLEMENTED;
            }
            [[fallthrough]];
        case SERVICE_CONTROL_SHUTDOWN:
            ReportStatus(SERVICE_STOP_PENDING, NO_ERROR, 30000);
            SetEvent(g_stopEvent.Get());
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

int RunAgent(bool console) {
    g_stopEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    g_agent = std::make_unique<agent::Agent>();
    // Re-evaluate the accepted controls (stop allowed or not) whenever protection changes.
    g_agent->SetControlsChangedCallback([] { ReportStatus(SERVICE_RUNNING); });
    std::string error;
    if (!g_agent->Start(&error)) {
        LOGE("agent failed to start: %s", error.c_str());
        if (console) fprintf(stderr, "agent failed to start: %s\n", error.c_str());
        g_agent->Stop();
        g_agent.reset();
        return 1;
    }
    ReportStatus(SERVICE_RUNNING);
    if (console) printf("Bastion agent running. Press Ctrl+C to stop.\n");
    WaitForSingleObject(g_stopEvent.Get(), INFINITE);
    g_agent->Stop();
    g_agent.reset();
    return 0;
}

void WINAPI ServiceMain(DWORD, LPWSTR*) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, ControlHandler, nullptr);
    if (!g_statusHandle) return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR, 30000);
    int rc = RunAgent(false);
    ReportStatus(SERVICE_STOPPED, rc == 0 ? NO_ERROR : ERROR_SERVICE_SPECIFIC_ERROR);
    log::Shutdown();
}

BOOL WINAPI ConsoleCtrlHandler(DWORD type) {
    if (type == CTRL_C_EVENT || type == CTRL_BREAK_EVENT || type == CTRL_CLOSE_EVENT) {
        if (g_stopEvent) SetEvent(g_stopEvent.Get());
        return TRUE;
    }
    return FALSE;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    bool console = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--console" || arg == L"-c") console = true;
        if (arg == L"--help" || arg == L"-h") {
            printf("Bastion Endpoint Security agent\n  BastionAgent.exe --console   run in foreground\n");
            return 0;
        }
    }
    log::Init(win::Paths().logDir, console);
    DWORD debugLog = 0;
    if (win::RegReadDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Bastion", L"DebugLogging", debugLog) && debugLog)
        log::SetLevel(log::Level::Debug);

    if (console) {
        SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);
        int rc = RunAgent(true);
        log::Shutdown();
        return rc;
    }
    SERVICE_TABLE_ENTRYW table[] = {{const_cast<LPWSTR>(kServiceName), ServiceMain}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            fprintf(stderr, "BastionAgent is a Windows service. Use --console to run it interactively.\n");
            return 1;
        }
        LOGE("StartServiceCtrlDispatcher failed (%lu)", err);
        return 1;
    }
    return 0;
}
