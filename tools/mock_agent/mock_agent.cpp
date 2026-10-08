// Bastion Endpoint Security - mock agent for console development and demos.
//
// Serves the real control-channel protocol (it reuses the agent's IpcServer)
// with synthetic data from fixtures.json (see gen_fixtures.py), and streams
// live process events. No driver, YARA or database required.
//
//   mock_agent.exe [fixtures.json] [--scan-running]
#include "../../src/common/winutil.h"

#include <atomic>
#include <cstdio>
#include <string>
#include <thread>

#include "../../src/agent/ipc_server.h"
#include "../../src/agent/log.h"
#include "../../src/common/text.h"

using namespace bastion;
using json = nlohmann::json;

namespace {

json g_fx;
std::atomic<bool> g_stop{false};
bool g_scanRunning = false;

json Filtered(const json& items, const std::string& status, const std::string& search) {
    json out = json::array();
    std::string needle = text::LowerAscii(search);
    for (const auto& t : items) {
        if (!status.empty() && status != "all" && t.value("status", "") != status) continue;
        if (!needle.empty()) {
            std::string hay = text::LowerAscii(t.value("ruleName", "") + " " + t.value("path", "") + " " +
                                               t.value("commandLine", "") + " " + t.value("image", "") + " " +
                                               t.value("user", ""));
            if (hay.find(needle) == std::string::npos) continue;
        }
        out.push_back(t);
    }
    return out;
}

json Handle(const std::string& cmd, const json& args) {
    auto str = [&](const char* k) { return args.contains(k) && args[k].is_string() ? args[k].get<std::string>() : ""; };
    if (cmd == "ping") return {{"pong", true}};
    if (cmd == "status") {
        json s = g_fx["status"];
        s["policy"] = g_fx["policy"];
        if (g_scanRunning) {
            s["scan"]["running"] = true;
            s["scan"]["status"] = "running";
        }
        return s;
    }
    if (cmd == "dashboard") return g_fx["dashboard"];
    if (cmd == "threats.list") {
        json items = Filtered(g_fx["threats"], str("status"), str("search"));
        return {{"items", items}, {"total", items.size()}};
    }
    if (cmd == "threats.get" || cmd == "threats.resolve" || cmd == "threats.mitigate") {
        int64_t id = args.value("id", int64_t(0));
        for (auto& t : g_fx["threats"]) {
            if (t["id"] == id) {
                if (cmd == "threats.resolve") t["status"] = "resolved";
                if (cmd == "threats.mitigate") t["status"] = "mitigated";
                return t;
            }
        }
        if (cmd == "threats.resolve" && args.value("all", false)) {
            for (auto& t : g_fx["threats"]) t["status"] = "resolved";
            return {{"resolved", g_fx["threats"].size()}};
        }
        throw agent::IpcError("threat not found");
    }
    if (cmd == "events.list") return {{"items", Filtered(g_fx["events"], "", str("search"))}};
    if (cmd == "processes.list") return {{"items", g_fx["processes"]}};
    if (cmd == "process.details") {
        int64_t pid = args.value("pid", int64_t(0));
        for (const auto& p : g_fx["processes"]) {
            if (p["pid"] == pid) {
                json d = p;
                d["description"] = "Windows Explorer";
                d["company"] = "Microsoft Corporation";
                d["originalFileName"] = "EXPLORER.EXE";
                d["fileVersion"] = "10.0.22621.3880";
                d["sha256"] = "4E5B1A3C9D0F2A7B6C8E1D3F5A7B9C0E2D4F6A8B0C1E3F5A7B9D0E2F4A6B8C0D";
                d["sha1"] = "7C1A9E3B5D0F2A4C6E8B0D2F4A6C8E0B2D4F6A8C";
                d["md5"] = "1A3C5E7B9D0F2A4C6E8B0D2F4A6C8E0B";
                return d;
            }
        }
        throw agent::IpcError("process not found");
    }
    if (cmd == "process.kill") return {{"killed", json::array({args.value("pid", 0)})}};
    if (cmd == "scan.status") {
        json s = g_fx["status"]["scan"];
        if (g_scanRunning) {
            s.update({{"running", true}, {"status", "running"}, {"type", "full"}, {"files", 48211},
                      {"detections", 1}, {"skipped", 312}, {"errors", 2}, {"bytes", 9876543210LL},
                      {"started", win::NowUnixMs() - 754000},
                      {"currentPath", "C:\\Users\\a.nguyen\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Cache\\f_00a3c1"}});
        }
        return s;
    }
    if (cmd == "scan.history") return {{"items", g_fx["scans"]}};
    if (cmd == "scan.start") {
        g_scanRunning = true;
        return Handle("scan.status", json::object());
    }
    if (cmd == "scan.cancel") {
        g_scanRunning = false;
        return json::object();
    }
    if (cmd == "rules.list" || cmd == "rules.reload") return g_fx["rules"];
    if (cmd == "rules.setEnabled") {
        for (auto& r : g_fx["rules"]["sigma"])
            if (r["id"] == args.value("id", "")) r["enabled"] = args.value("enabled", true);
        return json::object();
    }
    if (cmd == "rules.import") throw agent::IpcError("YARA compilation failed: line 12: syntax error, unexpected identifier");
    if (cmd == "config.get") return {{"policy", g_fx["policy"]}, {"hasPassphrase", true}};
    if (cmd == "config.set") {
        if (args.contains("policy")) g_fx["policy"].update(args["policy"]);
        return {{"policy", g_fx["policy"]}};
    }
    if (cmd == "tamper.set" || cmd == "passphrase.set" || cmd == "maintenance" || cmd == "maintenance.end")
        return json::object();
    throw agent::IpcError("unknown command '" + cmd + "'");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring path = win::JoinPath(win::ModuleDir(), L"fixtures.json");
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--scan-running") g_scanRunning = true;
        else path = a;
    }
    std::string raw;
    if (!win::ReadFileBytes(path, raw)) {
        fprintf(stderr, "cannot read %ls\n", path.c_str());
        return 1;
    }
    g_fx = json::parse(raw);
    log::Init(win::ExpandEnv(L"%TEMP%"), true);

    agent::IpcServer server;
    std::string err;
    if (!server.Start([](const std::string& cmd, const json& args, bool) { return Handle(cmd, args); }, false, &err)) {
        fprintf(stderr, "ipc: %s\n", err.c_str());
        return 1;
    }
    printf("mock agent listening on the Bastion control pipe (Ctrl+C to stop)\n");
    size_t i = 0;
    while (!g_stop) {
        Sleep(1500);
        json e = g_fx["events"][i++ % g_fx["events"].size()];
        e["ts"] = win::NowUnixMs();
        e["eventId"] = e["id"];
        server.Broadcast("process", e);
    }
    server.Stop();
    return 0;
}
