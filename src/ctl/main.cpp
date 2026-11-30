// Bastion Endpoint Security - command line management tool.
#include "../common/winutil.h"

#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "../common/bastion_version.h"
#include "../common/ipc.h"
#include "../common/text.h"
#include "../common/exploit_protection.h"
#include "driver_setup.h"

using namespace bastion;
using json = nlohmann::json;

namespace {

struct Args {
    std::vector<std::string> positional;
    std::map<std::string, std::string> options;  // --key value / --flag

    bool Has(const std::string& k) const { return options.count(k) > 0; }
    std::string Get(const std::string& k, const std::string& def = "") const {
        auto it = options.find(k);
        return it == options.end() ? def : it->second;
    }
};

Args Parse(int argc, wchar_t** argv) {
    static const char* kValueOptions[] = {"passphrase", "current", "limit", "search", "minutes", "install-dir",
                                          "data-dir",   "kind",    "name",  "status", "type",
                                          "category"};
    Args a;
    for (int i = 1; i < argc; ++i) {
        std::string s = text::Narrow(argv[i]);
        if (s.rfind("--", 0) == 0) {
            std::string key = s.substr(2);
            std::string value = "1";
            size_t eq = key.find('=');
            if (eq != std::string::npos) {
                value = key.substr(eq + 1);
                key = key.substr(0, eq);
            } else {
                for (const char* v : kValueOptions) {
                    if (key == v && i + 1 < argc) {
                        value = text::Narrow(argv[++i]);
                        break;
                    }
                }
            }
            a.options[key] = value;
        } else {
            a.positional.push_back(s);
        }
    }
    return a;
}

void Usage() {
    printf(
        "Bastion Endpoint Security %s - command line management\n\n"
        "Usage: bastionctl <command> [options]\n\n"
        "Status & telemetry\n"
        "  status                              agent, sensor and protection status\n"
        "  threats [--status active|mitigated|resolved|all] [--limit N] [--search TEXT]\n"
        "  resolve <threat-id>|--all           mark threats as resolved\n"
        "  events [--limit N] [--search TEXT]   recent process events\n"
        "  telemetry [--category C] [--search TEXT] [--limit N] [--json]\n"
        "                                      file, registry, network, DNS, image, thread, access events\n"
        "  processes                           running processes known to the agent\n"
        "  kill <pid> [--tree]                 terminate a process (and its children)\n\n"
        "Scanning (EPP)\n"
        "  scan quick|full [--wait]            start an on-demand scan\n"
        "  scan <path> [<path>...] [--wait]    scan files or folders\n"
        "  scan status | scan cancel | scan history\n"
        "  scan memory [<pid>]                 scan process memory (one process now, or all in the background)\n\n"
        "Rules\n"
        "  rules list                          loaded YARA and Sigma rules\n"
        "  rules import <file>                 add a .yar/.yara or .yml/.yaml rule file\n"
        "  rules delete yara|sigma <name>      remove a custom rule file\n"
        "  rules reload                        recompile all rules\n\n"
        "Policy & protection\n"
        "  policy get | policy set key=value [...]\n"
        "  tamper on | tamper off --passphrase P\n"
        "  passphrase set <new> [--current P]  protect tamper/uninstall operations\n"
        "  maintenance [--passphrase P] [--minutes N]\n"
        "                                      suspend self-protection (upgrade/uninstall)\n"
        "  maintenance end                     end maintenance mode, restore protection\n\n"
        "Exploit protection\n"
        "  mitigations status | mitigations reset   applied Windows mitigations / revert them\n\n"
        "Kernel sensor\n"
        "  driver status | driver reconnect\n"
        "  driver install --install-dir DIR [--data-dir DIR] [--dev] | driver uninstall\n\n"
        "Self tests\n"
        "  test edr                            run a harmless command that triggers the EDR test rule\n"
        "  test epp                            write an EICAR test file and scan it\n",
        BST_VERSION_STRING);
}

ipc::Client g_client;

bool Connect(bool quiet = false) {
    std::string err;
    if (g_client.Connect(5000, &err)) return true;
    if (!quiet) fprintf(stderr, "error: %s\n", err.c_str());
    return false;
}

bool Call(const std::string& cmd, const json& args, json& out, DWORD timeoutMs = 60000) {
    std::string err;
    if (g_client.Call(cmd, args, out, &err, timeoutMs)) return true;
    fprintf(stderr, "error: %s\n", err.c_str());
    return false;
}

std::string Fit(const std::string& s, size_t width) {
    if (s.size() <= width) return s + std::string(width - s.size(), ' ');
    if (width < 4) return s.substr(0, width);
    return s.substr(0, width - 3) + "...";
}

std::string TimeStr(int64_t ms) { return ms > 0 ? win::FormatLocalTime(ms) : "-"; }

std::string Str(const json& j, const char* key) {
    if (!j.contains(key) || j[key].is_null()) return "";
    if (j[key].is_string()) return j[key].get<std::string>();
    return j[key].dump();
}

int CmdStatus() {
    json s;
    if (!Connect() || !Call("status", json::object(), s)) {
        ctl::DriverStatus();
        return 1;
    }
    const json& d = s["driver"];
    const json& p = s["policy"];
    printf("%s %s on %s\n", Str(s, "product").c_str(), Str(s, "version").c_str(), Str(s, "computer").c_str());
    printf("  OS                 : %s\n", Str(s, "os").c_str());
    printf("  Sensor             : %s\n", Str(s, "sensor").c_str());
    printf("  Kernel driver      : %s%s\n", d.value("connected", false) ? "connected" : "NOT CONNECTED",
           d.value("connected", false) ? "" : (" (" + Str(d, "error") + ")").c_str());
    if (d.value("connected", false) && d.contains("eventsSent"))
        printf("  Kernel events      : %lld delivered, %lld dropped, %lld verdict timeouts, %lld tamper attempts blocked\n",
               d.value("eventsSent", 0LL), d.value("eventsDropped", 0LL), d.value("verdictTimeouts", 0LL),
               d.value("tamperBlocked", 0LL));
    printf("  Protection         : %s\n", s.value("protected", false) ? "ACTIVE" : "inactive");
    printf("  EDR mode           : %s (respond at level >= %s, prevention %s)\n",
           p.value("protectMode", true) ? "Protect" : "Detect", Str(p, "responseLevel").c_str(),
           p.value("preventionVerdicts", true) ? "on" : "off");
    printf("  On-execute scanning: %s\n", p.value("onExecuteScan", true) ? "on" : "off");
    printf("  Real-time scanning : on-access %s, on-write %s (scope %s)\n", p.value("onAccessScan", true) ? "on" : "off",
           p.value("onWriteScan", true) ? "on" : "off", Str(p, "onAccessScope").c_str());
    if (d.value("connected", false) && d.contains("fileScansRequested"))
        printf("  File scans         : %lld on access, %lld cache hits, %lld queued, %lld blocked, %lld timeouts\n",
               d.value("fileScansRequested", 0LL), d.value("fileScanCacheHits", 0LL), d.value("fileScansQueued", 0LL),
               d.value("filesBlocked", 0LL), d.value("fileScanTimeouts", 0LL));
    printf("  Tamper protection  : %s%s\n", p.value("tamperProtection", true) ? "on" : "OFF",
           s.value("hasPassphrase", false) ? " (passphrase set)" : "");
    if (s["maintenance"].value("active", false))
        printf("  Maintenance        : active until %s\n", TimeStr(s["maintenance"].value("until", int64_t(0))).c_str());
    const json& r = s["rules"];
    printf("  Rules              : %lld Sigma (of %lld), %lld YARA\n", r.value("sigma", 0LL), r.value("sigmaTotal", 0LL),
           r.value("yara", 0LL));
    const json& c = s["counters"];
    printf("  Active threats     : %lld (24h: %lld)\n", c.value("threatsActive", 0LL), c.value("threats24h", 0LL));
    printf("  Processes blocked  : %lld, events (24h): %lld\n", c.value("processesBlocked", 0LL),
           c.value("eventsToday", 0LL));
    if (s.contains("lastScan") && s["lastScan"].is_object())
        printf("  Last scan          : %s %s, %lld files, %lld detections (%s)\n",
               Str(s["lastScan"], "type").c_str(), TimeStr(s["lastScan"].value("started", int64_t(0))).c_str(),
               s["lastScan"].value("files", 0LL), s["lastScan"].value("detections", 0LL),
               Str(s["lastScan"], "status").c_str());
    return 0;
}

// Threat target: the file, plus the member for detections inside archives.
std::string ThreatTarget(const json& t) {
    std::string target = Str(t, "path");
    if (t.contains("details") && t["details"].is_object()) {
        std::string member = Str(t["details"], "archiveMember");
        if (!member.empty()) target += " > " + member;
    }
    return target;
}

int CmdThreats(const Args& a) {
    json out;
    json args = {{"limit", std::stoll(a.Get("limit", "50"))}, {"status", a.Get("status", "all")}, {"search", a.Get("search")}};
    if (!Connect() || !Call("threats.list", args, out)) return 1;
    printf("%-6s %-19s %-8s %-6s %-40s %-10s %-12s %s\n", "ID", "TIME", "SEVERITY", "ENGINE", "THREAT", "STATUS", "ACTION",
           "TARGET");
    for (const auto& t : out["items"]) {
        printf("%-6lld %-19s %-8s %-6s %s %-10s %-12s %s\n", t.value("id", 0LL), TimeStr(t.value("ts", int64_t(0))).c_str(),
               Str(t, "severity").c_str(), Str(t, "engine").c_str(), Fit(Str(t, "ruleName"), 40).c_str(),
               Str(t, "status").c_str(), Fit(Str(t, "action"), 12).c_str(), ThreatTarget(t).c_str());
    }
    printf("(%lld total)\n", out.value("total", 0LL));
    return 0;
}

int CmdEvents(const Args& a) {
    json out;
    if (!Connect() || !Call("events.list", {{"limit", std::stoll(a.Get("limit", "50"))}, {"search", a.Get("search")}}, out))
        return 1;
    printf("%-19s %-7s %-7s %-9s %-28s %s\n", "TIME", "PID", "PPID", "VERDICT", "USER", "COMMAND LINE");
    for (const auto& e : out["items"]) {
        std::string cmd = Str(e, "commandLine");
        if (cmd.empty()) cmd = Str(e, "image");
        printf("%-19s %-7lld %-7lld %-9s %-28s %s\n", TimeStr(e.value("ts", int64_t(0))).c_str(), e.value("pid", 0LL),
               e.value("ppid", 0LL), Str(e, "verdict").c_str(), Fit(Str(e, "user"), 28).c_str(), Fit(cmd, 120).c_str());
    }
    return 0;
}

int CmdTelemetry(const Args& a) {
    json out;
    json args = {{"limit", std::stoll(a.Get("limit", "50"))}, {"search", a.Get("search")}, {"category", a.Get("category")}};
    if (!Connect() || !Call("telemetry.list", args, out)) return 1;
    if (a.Has("json")) {
        printf("%s\n", out["items"].dump(2, ' ', false, json::error_handler_t::replace).c_str());
        return 0;
    }
    printf("%-19s %-22s %-7s %-8s %-30s %s\n", "TIME", "CATEGORY", "PID", "VERDICT", "PROCESS", "TARGET");
    for (const auto& t : out["items"]) {
        std::string image = Str(t, "image");
        size_t slash = image.find_last_of("\\/");
        if (slash != std::string::npos) image = image.substr(slash + 1);
        printf("%-19s %-22s %-7lld %-8s %-30s %s\n", TimeStr(t.value("ts", int64_t(0))).c_str(),
               Str(t, "category").c_str(), t.value("pid", 0LL), Str(t, "verdict").c_str(), Fit(image, 30).c_str(),
               Fit(Str(t, "target"), 140).c_str());
    }
    return 0;
}

int CmdProcesses() {
    json out;
    if (!Connect() || !Call("processes.list", json::object(), out)) return 1;
    printf("%-7s %-7s %-8s %-28s %s\n", "PID", "PPID", "LEVEL", "USER", "IMAGE");
    for (const auto& p : out["items"])
        printf("%-7lld %-7lld %-8s %-28s %s\n", p.value("pid", 0LL), p.value("ppid", 0LL), Str(p, "integrity").c_str(),
               Fit(Str(p, "user"), 28).c_str(), Str(p, "image").c_str());
    return 0;
}

int CmdKill(const Args& a) {
    if (a.positional.size() < 2) {
        fprintf(stderr, "usage: bastionctl kill <pid> [--tree]\n");
        return 2;
    }
    json out;
    if (!Connect() || !Call("process.kill", {{"pid", std::stoll(a.positional[1])}, {"tree", a.Has("tree")}}, out)) return 1;
    printf("Terminated %zu process(es).\n", out["killed"].size());
    return 0;
}

int WaitForScan() {
    for (;;) {
        Sleep(1000);
        json s;
        if (!Call("scan.status", json::object(), s)) return 1;
        printf("\r  %llu files scanned, %llu detections, %llu skipped    ", s.value("files", 0ULL),
               s.value("detections", 0ULL), s.value("skipped", 0ULL));
        fflush(stdout);
        if (!s.value("running", false)) {
            printf("\nScan %s.\n", Str(s, "status").c_str());
            return s.value("detections", 0ULL) > 0 ? 3 : 0;
        }
    }
}

int CmdScan(const Args& a) {
    if (a.positional.size() < 2) {
        fprintf(stderr, "usage: bastionctl scan quick|full|status|cancel|history|<path>...\n");
        return 2;
    }
    if (!Connect()) return 1;
    const std::string& sub = a.positional[1];
    json out;
    if (sub == "status") {
        if (!Call("scan.status", json::object(), out)) return 1;
        printf("%s\n", out.dump(2).c_str());
        return 0;
    }
    if (sub == "cancel") return Call("scan.cancel", json::object(), out) ? 0 : 1;
    if (sub == "memory") {
        json args = json::object();
        if (a.positional.size() > 2) args["pid"] = std::stoll(a.positional[2]);
        if (!Call("scan.memory", args, out, 120000)) return 1;
        if (out.contains("queued")) {
            printf("Memory scan of %lld processes queued; detections appear under threats.\n", out.value("queued", 0LL));
            return 0;
        }
        printf("Scanned %lld regions (%.1f MB) of pid %lld.\n", out.value("regions", 0LL),
               static_cast<double>(out.value("bytes", 0ULL)) / (1024.0 * 1024.0), out.value("pid", 0LL));
        for (const auto& m : out["matches"]) printf("  DETECTED %s (%s)\n", Str(m, "rule").c_str(), Str(m, "severity").c_str());
        if (!Str(out, "action").empty()) printf("Action: %s\n", Str(out, "action").c_str());
        return out["matches"].empty() ? 0 : 3;
    }
    if (sub == "history") {
        if (!Call("scan.history", {{"limit", 20}}, out)) return 1;
        printf("%-5s %-8s %-19s %-10s %-9s %-10s %s\n", "ID", "TYPE", "STARTED", "STATUS", "FILES", "DETECTED", "TARGET");
        for (const auto& s : out["items"])
            printf("%-5lld %-8s %-19s %-10s %-9llu %-10llu %s\n", s.value("id", 0LL), Str(s, "type").c_str(),
                   TimeStr(s.value("started", int64_t(0))).c_str(), Str(s, "status").c_str(), s.value("files", 0ULL),
                   s.value("detections", 0ULL), Fit(Str(s, "target"), 60).c_str());
        return 0;
    }
    json args;
    if (sub == "quick" || sub == "full") {
        args = {{"type", sub}};
    } else {
        json paths = json::array();
        for (size_t i = 1; i < a.positional.size(); ++i) {
            wchar_t full[MAX_PATH * 2];
            std::wstring w = text::Widen(a.positional[i]);
            DWORD n = GetFullPathNameW(w.c_str(), MAX_PATH * 2, full, nullptr);
            paths.push_back(text::Narrow(n ? std::wstring(full, n) : w));
        }
        args = {{"type", "custom"}, {"paths", paths}};
    }
    if (!Call("scan.start", args, out)) return 1;
    printf("Scan %lld started.\n", out.value("id", 0LL));
    return a.Has("wait") ? WaitForScan() : 0;
}

int CmdRules(const Args& a) {
    std::string sub = a.positional.size() > 1 ? a.positional[1] : "list";
    if (!Connect()) return 1;
    json out;
    if (sub == "list") {
        if (!Call("rules.list", json::object(), out)) return 1;
        printf("YARA (%lld active rules)\n", out["yara"].value("ruleCount", 0LL));
        for (const auto& f : out["yara"]["files"])
            printf("  [%s] %-32s %s %s\n", f.value("builtin", false) ? "builtin" : "custom ", Str(f, "name").c_str(),
                   f.value("ok", false) ? (std::to_string(f["rules"].size()) + " rules").c_str() : "ERROR:",
                   Str(f, "error").c_str());
        printf("\nSigma\n");
        for (const auto& r : out["sigma"])
            printf("  [%s] %-8s %-9s %s%s\n", r.value("builtin", false) ? "builtin" : "custom ", Str(r, "level").c_str(),
                   r.value("supported", false) ? (r.value("enabled", true) ? "active" : "disabled") : "unsupported",
                   Str(r, "title").c_str(), r.value("supported", false) ? "" : ("  (" + Str(r, "error") + ")").c_str());
        printf("\nCustom rule folders:\n  %s\n  %s\n", Str(out["paths"], "customYara").c_str(),
               Str(out["paths"], "customSigma").c_str());
        return 0;
    }
    if (sub == "reload") {
        if (!Call("rules.reload", json::object(), out)) return 1;
        printf("Rules reloaded: %lld YARA, %zu Sigma.\n", out["yara"].value("ruleCount", 0LL), out["sigma"].size());
        return 0;
    }
    if (sub == "import") {
        if (a.positional.size() < 3) {
            fprintf(stderr, "usage: bastionctl rules import <file>\n");
            return 2;
        }
        std::wstring path = text::Widen(a.positional[2]);
        std::string content;
        if (!win::ReadFileBytes(path, content, 2u << 20)) {
            fprintf(stderr, "error: cannot read %s\n", a.positional[2].c_str());
            return 1;
        }
        std::string name = text::Narrow(path.substr(path.find_last_of(L"\\/") + 1));
        std::string lower = text::LowerAscii(name);
        std::string kind = a.Get("kind");
        if (kind.empty()) kind = (lower.size() > 4 && (lower.rfind(".yar") == lower.size() - 4 || lower.rfind(".yara") == lower.size() - 5)) ? "yara" : "sigma";
        if (!Call("rules.import", {{"kind", kind}, {"name", name}, {"content", content}}, out)) return 1;
        printf("Imported %s rule file %s.\n", kind.c_str(), name.c_str());
        if (out.contains("warnings"))
            for (const auto& w : out["warnings"]) printf("  warning: %s\n", w.get<std::string>().c_str());
        return 0;
    }
    if (sub == "delete") {
        if (a.positional.size() < 4) {
            fprintf(stderr, "usage: bastionctl rules delete yara|sigma <name>\n");
            return 2;
        }
        if (!Call("rules.delete", {{"kind", a.positional[2]}, {"name", a.positional[3]}}, out)) return 1;
        printf("Deleted.\n");
        return 0;
    }
    fprintf(stderr, "unknown rules command '%s'\n", sub.c_str());
    return 2;
}

int CmdPolicy(const Args& a) {
    std::string sub = a.positional.size() > 1 ? a.positional[1] : "get";
    if (!Connect()) return 1;
    json out;
    if (sub == "get") {
        if (!Call("config.get", json::object(), out)) return 1;
        printf("%s\n", out["policy"].dump(2).c_str());
        return 0;
    }
    if (sub == "set") {
        json policy = json::object();
        for (size_t i = 2; i < a.positional.size(); ++i) {
            const std::string& kv = a.positional[i];
            size_t eq = kv.find('=');
            if (eq == std::string::npos) continue;
            std::string key = kv.substr(0, eq), value = kv.substr(eq + 1);
            json parsed = json::parse(value, nullptr, false);
            policy[key] = parsed.is_discarded() ? json(value) : parsed;
        }
        if (!Call("config.set", {{"policy", policy}, {"passphrase", a.Get("passphrase")}}, out)) return 1;
        printf("%s\n", out["policy"].dump(2).c_str());
        return 0;
    }
    fprintf(stderr, "usage: bastionctl policy get | policy set key=value ...\n");
    return 2;
}

int CmdTamper(const Args& a) {
    if (a.positional.size() < 2 || (a.positional[1] != "on" && a.positional[1] != "off")) {
        fprintf(stderr, "usage: bastionctl tamper on | off --passphrase P\n");
        return 2;
    }
    json out;
    if (!Connect() || !Call("tamper.set", {{"enabled", a.positional[1] == "on"}, {"passphrase", a.Get("passphrase")}}, out))
        return 1;
    printf("Tamper protection %s.\n", a.positional[1] == "on" ? "enabled" : "disabled");
    return 0;
}

int CmdPassphrase(const Args& a) {
    if (a.positional.size() < 3 || a.positional[1] != "set") {
        fprintf(stderr, "usage: bastionctl passphrase set <new> [--current P]   (use \"\" to clear)\n");
        return 2;
    }
    json out;
    if (!Connect() || !Call("passphrase.set", {{"new", a.positional[2]}, {"current", a.Get("current")}}, out)) return 1;
    printf("Passphrase updated.\n");
    return 0;
}

bool StartAgentService() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool started = false;
    if (SC_HANDLE svc = OpenServiceW(scm, L"BastionAgent", SERVICE_START | SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS st{};
        if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) {
            started = true;
        } else if (StartServiceW(svc, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
            for (int i = 0; i < 60 && QueryServiceStatus(svc, &st) && st.dwCurrentState != SERVICE_RUNNING; ++i)
                Sleep(500);
            started = st.dwCurrentState == SERVICE_RUNNING;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return started;
}

// Used by the MSI for uninstall/upgrade: suspends self-protection so files,
// services and the driver can be removed. Exit code 0 means "safe to proceed".
int CmdMaintenance(const Args& a) {
    if (a.positional.size() > 1 && a.positional[1] == "end") {
        json out;
        if (!Connect() || !Call("maintenance.end", json::object(), out)) return 1;
        printf("Maintenance mode ended: self-protection restored.\n");
        return 0;
    }
    int minutes = std::stoi(a.Get("minutes", "30"));
    if (!Connect(true)) {
        if (!ctl::IsDriverRunning()) {
            printf("Agent not running and kernel protection not loaded: nothing to suspend.\n");
            return 0;
        }
        printf("Starting the agent service to request maintenance mode...\n");
        if (!StartAgentService() || !Connect()) {
            fprintf(stderr, "error: the agent is not reachable while kernel protection is active.\n"
                            "Reboot into Safe Mode to remove the product manually.\n");
            return 4;
        }
    }
    json out;
    if (!Call("maintenance", {{"passphrase", a.Get("passphrase")}, {"minutes", minutes}}, out)) return 5;
    printf("Maintenance mode active for %d minutes: self-protection suspended.\n", minutes);
    return 0;
}

int CmdMitigations(const Args& a) {
    std::string sub = a.positional.size() > 1 ? a.positional[1] : "status";
    if (sub == "reset") {
        std::string err;
        if (!bastion::exploit::Remove(&err)) {
            fprintf(stderr, "error: %s\n", err.c_str());
            return 1;
        }
        printf("Exploit protection settings applied by Bastion were reverted.\n");
        return 0;
    }
    if (sub == "status") {
        auto apps = bastion::exploit::Status();
        if (apps.empty()) printf("No exploit protection settings applied by Bastion.\n");
        for (const auto& s : apps)
            printf("  %-22s applied 0x%016llx  MitigationOptions 0x%016llx\n", text::Narrow(s.image).c_str(),
                   static_cast<unsigned long long>(s.applied), static_cast<unsigned long long>(s.effective));
        return 0;
    }
    fprintf(stderr, "usage: bastionctl mitigations status | reset\n");
    return 2;
}

int CmdDriver(const Args& a) {
    std::string sub = a.positional.size() > 1 ? a.positional[1] : "status";
    if (sub == "status") return ctl::DriverStatus();
    if (sub == "reconnect") {
        json out;
        if (!Connect() || !Call("driver.reconnect", json::object(), out)) return 1;
        if (out.value("connected", false)) {
            printf("Kernel sensor connected.\n");
            return 0;
        }
        printf("Kernel sensor not connected: %s\n", Str(out, "error").c_str());
        return 3;
    }
    if (sub == "install") {
        ctl::DriverInstallOptions o;
        o.installDir = text::Widen(a.Get("install-dir"));
        o.dataDir = text::Widen(a.Get("data-dir"));
        o.devMode = a.Has("dev");
        o.strict = a.Has("strict");
        return ctl::DriverInstall(o);
    }
    if (sub == "uninstall") return ctl::DriverUninstall();
    fprintf(stderr, "usage: bastionctl driver status | reconnect | install --install-dir DIR | uninstall\n");
    return 2;
}

int CmdTest(const Args& a) {
    std::string what = a.positional.size() > 1 ? a.positional[1] : "";
    if (what == "edr") {
        // The test process stays alive for ~5 s so that it can also be detected
        // and killed by the ETW sensor (degraded mode), which reads the command
        // line from the running process.
        printf("Launching: cmd.exe /c echo BASTION-EDR-TEST-7c1f & ping -n 6 127.0.0.1\n"
               "In Protect mode the process is blocked or killed; check the Threats view.\n");
        wchar_t cmd[] = L"cmd.exe /c echo BASTION-EDR-TEST-7c1f & ping -n 6 127.0.0.1 >nul";
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            DWORD err = GetLastError();
            printf("Process creation was refused (%s) - prevention works.\n", win::ErrorMessageA(err).c_str());
            return 0;
        }
        WaitForSingleObject(pi.hProcess, 15000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        printf("Test process exited with code 0x%08lX%s\n", code,
               code == 0xB5710001 ? " (terminated by Bastion)" : "");
        return 0;
    }
    if (what == "epp") {
        // EICAR test string, stored XOR-encoded so this binary itself never
        // contains the signature; decoded only into the test file.
        static const unsigned char kEicarXor[] = {
            0x02, 0x6F, 0x15, 0x7B, 0x0A, 0x7F, 0x1A, 0x1B, 0x0A, 0x01, 0x6E, 0x06, 0x0A, 0x00, 0x02, 0x6F,
            0x6E, 0x72, 0x0A, 0x04, 0x73, 0x6D, 0x19, 0x19, 0x73, 0x6D, 0x27, 0x7E, 0x1F, 0x13, 0x19, 0x1B,
            0x08, 0x77, 0x09, 0x0E, 0x1B, 0x14, 0x1E, 0x1B, 0x08, 0x1E, 0x77, 0x1B, 0x14, 0x0E, 0x13, 0x0C,
            0x13, 0x08, 0x0F, 0x09, 0x77, 0x0E, 0x1F, 0x09, 0x0E, 0x77, 0x1C, 0x13, 0x16, 0x1F, 0x7B, 0x7E,
            0x12, 0x71, 0x12, 0x70,
        };
        std::string data(sizeof(kEicarXor), '\0');
        for (size_t i = 0; i < sizeof(kEicarXor); ++i) data[i] = static_cast<char>(kEicarXor[i] ^ 0x5A);
        wchar_t tempDir[MAX_PATH];
        GetTempPathW(MAX_PATH, tempDir);
        std::wstring file = win::JoinPath(tempDir, L"bastion-eicar-test.com");
        if (!win::WriteFileAtomic(file, data)) {
            fprintf(stderr, "error: cannot write %s\n", text::Narrow(file).c_str());
            return 1;
        }
        printf("Wrote EICAR test file %s\n", text::Narrow(file).c_str());
        if (!Connect()) return 1;
        json out;
        if (!Call("scan.start", {{"type", "custom"}, {"paths", {text::Narrow(file)}}}, out)) return 1;
        int rc = WaitForScan();
        printf(win::FileExists(file) ? "File still present - check the Threats view.\n"
                                     : "Test file was detected and deleted.\n");
        return rc == 3 ? 0 : rc;
    }
    fprintf(stderr, "usage: bastionctl test edr | test epp\n");
    return 2;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    SetConsoleOutputCP(CP_UTF8);
    Args a = Parse(argc, argv);
    if (a.positional.empty() || a.Has("help") || a.positional[0] == "help") {
        Usage();
        return a.positional.empty() && !a.Has("help") ? 2 : 0;
    }
    const std::string& cmd = a.positional[0];
    try {
        if (cmd == "status") return CmdStatus();
        if (cmd == "threats") return CmdThreats(a);
        if (cmd == "resolve") {
            json out;
            json args = a.Has("all") ? json{{"all", true}}
                                     : json{{"id", a.positional.size() > 1 ? std::stoll(a.positional[1]) : 0}};
            if (!Connect() || !Call("threats.resolve", args, out)) return 1;
            printf("Resolved %lld threat(s).\n", out.value("resolved", 0LL));
            return 0;
        }
        if (cmd == "events") return CmdEvents(a);
        if (cmd == "telemetry") return CmdTelemetry(a);
        if (cmd == "processes") return CmdProcesses();
        if (cmd == "kill") return CmdKill(a);
        if (cmd == "scan") return CmdScan(a);
        if (cmd == "rules") return CmdRules(a);
        if (cmd == "mitigations") return CmdMitigations(a);
        if (cmd == "policy") return CmdPolicy(a);
        if (cmd == "tamper") return CmdTamper(a);
        if (cmd == "passphrase") return CmdPassphrase(a);
        if (cmd == "maintenance") return CmdMaintenance(a);
        if (cmd == "driver") return CmdDriver(a);
        if (cmd == "test") return CmdTest(a);
        if (cmd == "version") {
            printf("%s\n", BST_VERSION_STRING);
            return 0;
        }
    } catch (const std::exception& e) {
        fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
    fprintf(stderr, "unknown command '%s' (try 'bastionctl help')\n", cmd.c_str());
    return 2;
}
