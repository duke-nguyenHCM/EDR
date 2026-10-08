// Bastion Endpoint Security - live process table.
#include "process_table.h"

#include "../common/winutil.h"

#include <tlhelp32.h>

#include <algorithm>
#include <mutex>

#include "../common/text.h"
#include "enrich.h"
#include "etw_monitor.h"
#include "log.h"

namespace bastion::agent {

namespace {
constexpr int64_t kExitedRetentionMs = 5 * 60 * 1000;  // keep exited processes for parent lookups
}

void ProcessTable::Snapshot(PathConverter& paths, SidResolver& sids) {
    (void)paths;
    win::Handle snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) {
        LOGW("process table: snapshot failed (%lu)", GetLastError());
        return;
    }
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    std::vector<ProcessPtr> all;
    for (BOOL ok = Process32FirstW(snap.Get(), &pe); ok; ok = Process32NextW(snap.Get(), &pe)) {
        auto p = std::make_shared<ProcessInfo>();
        p->pid = pe.th32ProcessID;
        p->ppid = pe.th32ParentProcessID;
        p->image = pe.szExeFile;
        win::Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p->pid));
        if (h) {
            wchar_t path[MAX_PATH * 4];
            DWORD len = static_cast<DWORD>(std::size(path));
            if (QueryFullProcessImageNameW(h.Get(), 0, path, &len)) p->image.assign(path, len);
            FILETIME c, e, k, u;
            if (GetProcessTimes(h.Get(), &c, &e, &k, &u))
                p->createTime = (static_cast<int64_t>(c.dwHighDateTime) << 32) | c.dwLowDateTime;
            p->commandLine = EtwProcessMonitor::QueryCommandLine(h.Get());
            HANDLE token = nullptr;
            if (OpenProcessToken(h.Get(), TOKEN_QUERY, &token)) {
                alignas(8) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
                DWORD got = 0;
                if (GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &got)) {
                    PSID sid = reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid;
                    std::vector<uint8_t> raw(static_cast<BYTE*>(sid), static_cast<BYTE*>(sid) + GetLengthSid(sid));
                    p->user = sids.Resolve(raw, &p->sid);
                }
                if (GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &got)) {
                    PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer)->Label.Sid;
                    UCHAR count = *GetSidSubAuthorityCount(sid);
                    if (count) p->integrityRid = *GetSidSubAuthority(sid, count - 1);
                }
                CloseHandle(token);
            }
        }
        DWORD session = 0;
        if (ProcessIdToSessionId(p->pid, &session)) p->sessionId = session;
        all.push_back(std::move(p));
    }
    std::unique_lock<std::shared_mutex> lock(mu_);
    for (auto& p : all) byPid_[p->pid] = p;
    for (auto& [pid, p] : byPid_) {
        auto parent = byPid_.find(p->ppid);
        if (parent != byPid_.end() && parent->second.get() != p.get()) {
            p->parentImage = parent->second->image;
            p->parentCommandLine = parent->second->commandLine;
            p->parentUser = parent->second->user;
        }
    }
    LOGI("process table: %zu running processes", byPid_.size());
}

bool ProcessTable::Insert(const ProcessPtr& p) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    auto it = byPid_.find(p->pid);
    if (it != byPid_.end() && it->second->createTime == p->createTime && p->createTime != 0) return false;
    for (auto e = earlyExits_.begin(); e != earlyExits_.end(); ++e) {
        if (e->first == p->pid && e->second == p->createTime) {
            p->exited = true;
            p->exitTimeMs = win::NowUnixMs();
            earlyExits_.erase(e);
            break;
        }
    }
    byPid_[p->pid] = p;
    return true;
}

void ProcessTable::MarkExited(uint32_t pid, int64_t createTime, int64_t whenMs) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    auto it = byPid_.find(pid);
    if (it != byPid_.end() && (createTime == 0 || it->second->createTime == 0 || it->second->createTime == createTime)) {
        it->second->exited = true;
        it->second->exitTimeMs = whenMs;
        return;
    }
    earlyExits_.emplace_back(pid, createTime);
    if (earlyExits_.size() > 256) earlyExits_.pop_front();
}

ProcessPtr ProcessTable::Find(uint32_t pid) const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    auto it = byPid_.find(pid);
    return it == byPid_.end() ? nullptr : it->second;
}

std::vector<ProcessPtr> ProcessTable::Running() const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    std::vector<ProcessPtr> out;
    out.reserve(byPid_.size());
    for (const auto& [pid, p] : byPid_)
        if (!p->exited) out.push_back(p);
    return out;
}

std::vector<uint32_t> ProcessTable::Descendants(uint32_t root) const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    std::vector<uint32_t> out;
    std::vector<std::pair<uint32_t, int64_t>> frontier;
    auto rootIt = byPid_.find(root);
    if (rootIt == byPid_.end()) return out;
    frontier.emplace_back(root, rootIt->second->createTime);
    while (!frontier.empty() && out.size() < 1024) {
        auto [pid, created] = frontier.back();
        frontier.pop_back();
        for (const auto& [cpid, c] : byPid_) {
            // A child is younger than its parent; this also defeats PID reuse loops.
            if (c->ppid == pid && !c->exited && cpid != pid && c->createTime >= created &&
                std::find(out.begin(), out.end(), cpid) == out.end()) {
                out.push_back(cpid);
                frontier.emplace_back(cpid, c->createTime);
            }
        }
    }
    return out;
}

std::vector<uint32_t> ProcessTable::FindByImage(const std::wstring& image) const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    std::vector<uint32_t> out;
    for (const auto& [pid, p] : byPid_)
        if (!p->exited && text::IEquals(p->image, image)) out.push_back(pid);
    return out;
}

void ProcessTable::Prune(int64_t nowMs) {
    std::unique_lock<std::shared_mutex> lock(mu_);
    for (auto it = byPid_.begin(); it != byPid_.end();) {
        if (it->second->exited && nowMs - it->second->exitTimeMs > kExitedRetentionMs)
            it = byPid_.erase(it);
        else
            ++it;
    }
}

size_t ProcessTable::Count() const {
    std::shared_lock<std::shared_mutex> lock(mu_);
    return byPid_.size();
}

// ---------------------------------------------------------------- Sigma adapter

const std::wstring* ProcessSigmaEvent::Get(sigma::Field field) const {
    using sigma::Field;
    switch (field) {
        case Field::Image: return Str(p_.image);
        case Field::CommandLine: return Str(p_.commandLine);
        case Field::ParentImage: return Str(p_.parentImage);
        case Field::ParentCommandLine: return Str(p_.parentCommandLine);
        case Field::User: return Str(p_.user);
        case Field::ParentUser: return Str(p_.parentUser);
        case Field::CurrentDirectory: return nullptr;
        case Field::Imphash: return nullptr;
        default: break;
    }
    const size_t i = static_cast<size_t>(field);
    if (!computed_[i]) {
        computed_[i] = true;
        std::wstring& v = values_[i];
        switch (field) {
            case Field::IntegrityLevel:
                v = IntegrityName(p_.integrityRid);
                break;
            case Field::LogonId: {
                wchar_t buf[32];
                swprintf(buf, 32, L"0x%llx", static_cast<unsigned long long>(p_.logonId));
                v = buf;
                break;
            }
            case Field::TerminalSessionId: v = std::to_wstring(p_.sessionId); break;
            case Field::ProcessId: v = std::to_wstring(p_.pid); break;
            case Field::ParentProcessId: v = std::to_wstring(p_.ppid); break;
            case Field::Hashes:
            case Field::Md5:
            case Field::Sha1:
            case Field::Sha256: {
                auto h = files_.Hashes(p_.image);
                if (h) {
                    if (field == Field::Hashes)
                        v = text::Widen("MD5=" + h->md5 + ",SHA1=" + h->sha1 + ",SHA256=" + h->sha256);
                    else if (field == Field::Md5)
                        v = text::Widen(h->md5);
                    else if (field == Field::Sha1)
                        v = text::Widen(h->sha1);
                    else
                        v = text::Widen(h->sha256);
                }
                break;
            }
            case Field::OriginalFileName:
            case Field::Description:
            case Field::Product:
            case Field::Company:
            case Field::FileVersion: {
                auto info = files_.Version(p_.image);
                if (info) {
                    if (field == Field::OriginalFileName) v = info->originalFileName;
                    else if (field == Field::Description) v = info->description;
                    else if (field == Field::Product) v = info->product;
                    else if (field == Field::Company) v = info->company;
                    else v = info->fileVersion;
                }
                break;
            }
            default: break;
        }
        present_[i] = !v.empty();
    }
    return present_[i] ? &values_[i] : nullptr;
}

}  // namespace bastion::agent
