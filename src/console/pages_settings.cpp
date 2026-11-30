// Bastion console - Settings page (policy, exclusions, tamper protection, agent info).
#include <algorithm>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

const char* kLevels[] = {"low", "medium", "high", "critical"};

class SettingsPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Settings"; }
    const wchar_t* Subtitle() const override { return L"Endpoint policy, exclusions and anti-tamper protection"; }

    void OnShow() override { app_.RefreshStatus(); }

    void Paint(UI& ui, Rect area) override {
        const json& st = app_.Status();
        json policy = st.value("policy", json::object());
        ui.BeginScroll(MakeId("settings-scroll"), scroll_, area);
        float top = area.y - scroll_.offset;
        float colW = (area.w - 12 - theme::kGap) / 2;
        float lx = area.x, rx = area.x + colW + theme::kGap;

        float ly = top;
        ly += EdrCard(ui, Rect{lx, ly, colW, 0}, policy) + theme::kGap;
        ly += EppCard(ui, Rect{lx, ly, colW, 0}, policy) + theme::kGap;
        ly += ToggleListCard(ui, Rect{lx, ly, colW, 0}, policy, icon::kShield, L"Advanced protection",
                             L"Memory, archive and script inspection, exploit mitigations", kAdvancedRows) + theme::kGap;
        ly += ExclusionsCard(ui, Rect{lx, ly, colW, 0}, policy) + theme::kGap;

        float ry = top;
        ry += TamperCard(ui, Rect{rx, ry, colW, 0}, st, policy) + theme::kGap;
        ry += ToggleListCard(ui, Rect{rx, ry, colW, 0}, policy, icon::kActivity, L"Telemetry",
                             L"Activity recorded for Sigma rules and investigation", kTelemetryRows) + theme::kGap;
        ry += AgentCard(ui, Rect{rx, ry, colW, 0}, st, policy) + theme::kGap;

        ui.EndScroll(scroll_, std::max(ly, ry) - top);
    }

private:
    struct ToggleRow {
        const char* key;
        const wchar_t* label;
        const wchar_t* desc;
    };
    static constexpr ToggleRow kAdvancedRows[] = {
        {"memoryScanning", L"Memory scanning",
         L"Scans the memory of processes that were injected into or look packed, after they unpack, for code that "
         L"never exists on disk."},
        {"archiveScanning", L"Archive scanning",
         L"Looks inside zip, 7z, rar, tar, gz, cab and iso files and Office documents, with limits against archive bombs."},
        {"amsiScanning", L"Script inspection (AMSI)",
         L"PowerShell, Windows Script Host, Office macros and .NET submit script content before it runs; malicious "
         L"scripts are blocked even when they never touch the disk."},
        {"exploitProtection", L"Exploit protection",
         L"Applies Windows mitigations (no DLLs from network shares or low-integrity code, heap protection, ASLR) "
         L"to Office, PDF readers and WordPad."},
    };
    static constexpr ToggleRow kTelemetryRows[] = {
        {"telemetryFile", L"File activity", L"Files created, overwritten, renamed and deleted."},
        {"telemetryRegistry", L"Registry", L"Changes to persistence and defense-evasion locations."},
        {"telemetryNetwork", L"Network connections", L"Outbound and inbound TCP connections, with host names."},
        {"telemetryDns", L"DNS queries", L"Names looked up by each process."},
        {"telemetryImageLoad", L"DLL loads", L"Evaluated against rules; stored only when a rule matches."},
        {"telemetryDriverLoad", L"Driver loads", L"Kernel drivers loaded on the machine."},
        {"telemetryThreads", L"Thread injection", L"Threads created by one process inside another."},
        {"telemetryProcessAccess", L"Credential access", L"Handles opened to LSASS with memory access."},
    };

    template <size_t N>
    float ToggleListCard(UI& ui, Rect r, const json& policy, wchar_t glyph, const std::wstring& title,
                         const std::wstring& subtitle, const ToggleRow (&rows)[N]) {
        float x = r.x + 20, w = r.w - 40, descW = w - 60;
        float h = 76 + 10;
        for (const auto& row : rows) h += 24 + ui.g.MeasureWrapped(row.desc, descW, 12.0f) + 4 + 10;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, glyph, title, subtitle);
        for (const auto& row : rows) {
            float rh = RowLabel(ui, x, y, descW, row.label, row.desc);
            bool on = policy.value(row.key, true);
            if (ui.Toggle(MakeId(row.key), x + w - 40, y, on)) Apply(json{{row.key, on}});
            y += rh;
        }
        return h;
    }

    void Apply(const json& patch, const std::wstring& message = L"Policy updated", const std::string& passphrase = "") {
        json args = {{"policy", patch}};
        if (!passphrase.empty()) args["passphrase"] = passphrase;
        app_.Request("config.set", args, [this, message](bool ok, const json&, const std::string& e) {
            app_.Toast(ok ? message : text::Widen(e), ok ? ToastKind::Success : ToastKind::Error);
            app_.RefreshStatus();
        });
    }

    float CardHeader(UI& ui, const Rect& r, wchar_t glyph, const std::wstring& title, const std::wstring& subtitle) {
        Rect ic{r.x + 20, r.y + 20, 36, 36};
        ui.g.FillRound(ic, 9, theme::kAccentSoft);
        ui.g.Icon(glyph, ic, theme::kAccentHover, 15);
        ui.g.Text(title, Rect{ic.Right() + 14, r.y + 18, r.w - 90, 22}, theme::kText, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        ui.g.Text(subtitle, Rect{ic.Right() + 14, r.y + 39, r.w - 90, 18}, theme::kTextSecondary, 12.0f);
        return 76;
    }

    // A setting row: label + description on the left, control area on the right (returns height).
    float RowLabel(UI& ui, float x, float y, float w, const std::wstring& label, const std::wstring& desc) {
        ui.g.Text(label, Rect{x, y, w, 20}, theme::kText, 13.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        if (desc.empty()) return 28;
        TextStyle ts;
        ts.size = 12.0f;
        ts.wrap = true;
        ts.valign = Align::Leading;
        float h = ui.g.MeasureWrapped(desc, w, 12.0f) + 4;
        ui.g.Text(desc, Rect{x, y + 21, w, h}, theme::kTextSecondary, ts);
        return 24 + h + 10;
    }

    float EdrCard(UI& ui, Rect r, const json& policy) {
        float x = r.x + 20, w = r.w - 40;
        float h = 76 + 300;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, icon::kActivity, L"EDR policy", L"How the agent responds to Sigma detections");

        y += RowLabel(ui, x, y, w, L"Response mode",
                      L"Protect blocks or terminates processes that match rules at or above the response level. Detect only reports.");
        bool protect = policy.value("protectMode", true);
        int m = ui.Segmented(MakeId("set-mode"), Rect{x, y, 260, 34}, {L"Protect", L"Detect"}, protect ? 0 : 1);
        if (m >= 0 && (m == 0) != protect) Apply(json{{"protectMode", m == 0}}, m == 0 ? L"Protect mode enabled" : L"Detect mode enabled");
        y += 50;

        y += RowLabel(ui, x, y, w, L"Response level", L"Minimum Sigma rule level that triggers prevention.");
        std::string lvl = S(policy, "responseLevel");
        int cur = 2;
        for (int i = 0; i < 4; ++i)
            if (lvl == kLevels[i]) cur = i;
        int l = ui.Segmented(MakeId("set-level"), Rect{x, y, std::min(w, 420.0f), 34}, {L"Low", L"Medium", L"High", L"Critical"}, cur);
        if (l >= 0 && l != cur) Apply(json{{"responseLevel", kLevels[l]}});
        y += 50;

        float descW = w - 60;
        float rh = RowLabel(ui, x, y, descW, L"Pre-execution prevention",
                            L"The kernel sensor asks the agent for a verdict before a new process runs, so malicious "
                            L"commands never execute (falls back to termination if the agent is slow).");
        bool verdicts = policy.value("preventionVerdicts", true);
        if (ui.Toggle(MakeId("set-verdicts"), x + w - 40, y, verdicts)) Apply(json{{"preventionVerdicts", verdicts}});
        y += rh;
        return h;
    }

    float EppCard(UI& ui, Rect r, const json& policy) {
        float x = r.x + 20, w = r.w - 40;
        float h = 76 + 580;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, icon::kScan, L"File protection (EPP)", L"YARA scanning of files and executables");

        float descW0 = w - 60;
        float rh0 = RowLabel(ui, x, y, descW0, L"Scan files when opened or loaded",
                             L"Real-time protection: unknown files are scanned before a program can read or run "
                             L"them. Unchanged files are not scanned again.");
        bool onAccess = policy.value("onAccessScan", true);
        if (ui.Toggle(MakeId("set-onaccess"), x + w - 40, y, onAccess)) Apply(json{{"onAccessScan", onAccess}});
        y += rh0;

        rh0 = RowLabel(ui, x, y, descW0, L"Scan files after they are written",
                       L"New and changed files are scanned in the background as soon as they are saved.");
        bool onWrite = policy.value("onWriteScan", true);
        if (ui.Toggle(MakeId("set-onwrite"), x + w - 40, y, onWrite)) Apply(json{{"onWriteScan", onWrite}});
        y += rh0;

        y += RowLabel(ui, x, y, w, L"Real-time scan scope",
                      L"Risky types: programs, scripts, documents and archives. All files costs more.");
        bool allTypes = S(policy, "onAccessScope") == "all";
        int sc = ui.Segmented(MakeId("set-scope"), Rect{x, y, std::min(w, 300.0f), 34}, {L"Risky types", L"All files"},
                              allTypes ? 1 : 0);
        if (sc >= 0 && (sc == 1) != allTypes) Apply(json{{"onAccessScope", sc == 1 ? "all" : "risky"}});
        y += 50;

        float descW = w - 60;
        float rh = RowLabel(ui, x, y, descW, L"On-execute scanning",
                            L"Scan every program when it starts. Small binaries are scanned before they run.");
        bool onExec = policy.value("onExecuteScan", true);
        if (ui.Toggle(MakeId("set-onexec"), x + w - 40, y, onExec)) Apply(json{{"onExecuteScan", onExec}});
        y += rh;

        y += RowLabel(ui, x, y, w, L"Maximum file size for scans", L"Larger files are skipped by on-demand and scheduled scans.");
        static const int kSizes[] = {32, 64, 128, 256};
        int64_t size = I(policy, "maxScanFileMB");
        int cur = 1;
        for (int i = 0; i < 4; ++i)
            if (size == kSizes[i]) cur = i;
        int s = ui.Segmented(MakeId("set-maxsize"), Rect{x, y, std::min(w, 360.0f), 34}, {L"32 MB", L"64 MB", L"128 MB", L"256 MB"}, cur);
        if (s >= 0 && s != cur) Apply(json{{"maxScanFileMB", kSizes[s]}});
        y += 50;

        rh = RowLabel(ui, x, y, descW, L"Scheduled scan", L"Runs once a day at the selected time at low priority.");
        bool sched = policy.value("scheduledScan", true);
        if (ui.Toggle(MakeId("set-sched"), x + w - 40, y, sched)) Apply(json{{"scheduledScan", sched}});
        y += rh;
        int64_t hour = I(policy, "scheduledScanHour"), minute = I(policy, "scheduledScanMinute");
        bool full = S(policy, "scheduledScanType") == "full";
        int t = ui.Segmented(MakeId("set-schedtype"), Rect{x, y, 200, 34}, {L"Quick", L"Full"}, full ? 1 : 0);
        if (t >= 0 && (t == 1) != full) Apply(json{{"scheduledScanType", t == 1 ? "full" : "quick"}});
        float tx = x + 220;
        if (ui.IconButton(MakeId("set-hour-dn"), Rect{tx, y + 2, 30, 30}, 0xE738 /* Remove */))
            Apply(json{{"scheduledScanHour", (hour + 23) % 24}}, L"Schedule updated");
        wchar_t buf[16];
        swprintf(buf, 16, L"%02lld:%02lld", static_cast<long long>(hour), static_cast<long long>(minute));
        ui.g.FillRound(Rect{tx + 34, y, 70, 34}, 7, theme::kInputBg);
        ui.g.Text(buf, Rect{tx + 34, y, 70, 34}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
        if (ui.IconButton(MakeId("set-hour-up"), Rect{tx + 108, y + 2, 30, 30}, icon::kAdd))
            Apply(json{{"scheduledScanHour", (hour + 1) % 24}}, L"Schedule updated");
        if (ui.Button(MakeId("set-min"), Rect{tx + 150, y, 92, 34}, L"+15 min", ButtonStyle::Secondary))
            Apply(json{{"scheduledScanMinute", (minute + 15) % 60}}, L"Schedule updated");
        y += 50;
        return h;
    }

    float ExclusionsCard(UI& ui, Rect r, const json& policy) {
        json ex = policy.value("exclusions", json::array());
        float x = r.x + 20, w = r.w - 40;
        float h = 76 + 60 + static_cast<float>(std::max<size_t>(ex.size(), 1)) * 42 + 64;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, icon::kFilter, L"Exclusions",
                                   L"Paths that are never scanned, detected on or remediated");
        TextStyle ts;
        ts.size = 12.0f;
        ts.wrap = true;
        ts.valign = Align::Leading;
        ui.g.Text(L"Use with care: excluded folders are blind spots. Environment variables such as %ProgramFiles% are expanded.",
                  Rect{x, y, w, 40}, theme::kTextSecondary, ts);
        y += 44;
        if (ex.empty()) {
            ui.g.Text(L"No exclusions configured.", Rect{x, y, w, 34}, theme::kTextMuted, 12.5f);
            y += 42;
        }
        for (size_t i = 0; i < ex.size(); ++i) {
            Rect row{x, y, w, 36};
            ui.g.FillRound(row, 7, theme::kCardRaised);
            ui.g.Icon(icon::kFolder, Rect{row.x + 8, row.y, 22, row.h}, theme::kTextSecondary, 13);
            TextStyle mono;
            mono.size = 12.5f;
            mono.mono = true;
            ui.g.Text(text::Widen(ex[i].get<std::string>()), Rect{row.x + 36, row.y, row.w - 80, row.h}, theme::kText, mono);
            if (ui.IconButton(MakeId("set-ex-del", i), Rect{row.Right() - 36, row.y + 3, 30, 30}, icon::kDelete,
                              theme::kDanger)) {
                json next = ex;
                next.erase(i);
                Apply(json{{"exclusions", next}}, L"Exclusion removed");
            }
            y += 42;
        }
        y += 6;
        Id eid = MakeId("set-ex-input");
        float bw = 90;
        ui.TextBox(eid, Rect{x, y, w - 2 * bw - 20, 36}, newExclusion_, L"C:\\Path\\To\\Exclude", false, icon::kFolder);
        bool add = ui.TextBoxEnter(eid);
        if (ui.Button(MakeId("set-ex-browse"), Rect{x + w - 2 * bw - 10, y, bw, 36}, L"Browse", ButtonStyle::Secondary)) {
            std::wstring folder = app_.PickFolder(L"Choose a folder to exclude");
            if (!folder.empty()) newExclusion_ = folder;
        }
        if (ui.Button(MakeId("set-ex-add"), Rect{x + w - bw, y, bw, 36}, L"Add", ButtonStyle::Primary, icon::kAdd,
                      !newExclusion_.empty()))
            add = true;
        if (add && !newExclusion_.empty()) {
            json next = ex;
            next.push_back(text::Narrow(newExclusion_));
            newExclusion_.clear();
            Apply(json{{"exclusions", next}}, L"Exclusion added");
        }
        return h;
    }

    float TamperCard(UI& ui, Rect r, const json& st, const json& policy) {
        float x = r.x + 20, w = r.w - 40;
        float h = 76 + 290;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, icon::kLock, L"Anti-tamper protection",
                                   L"Protects the agent, driver, files and registry from being disabled");
        bool enabled = policy.value("tamperProtection", true);
        bool hasPass = st.value("hasPassphrase", false);
        bool enforced = st.value("protected", false);
        json maint = st.value("maintenance", json::object());
        bool maintenance = maint.value("active", false);

        float descW = w - 60;
        std::wstring state = !enabled ? L"Disabled \x2014 the agent can be stopped and uninstalled freely."
                             : maintenance ? L"Suspended for maintenance until " + FormatTime(I(maint, "until")) + L"."
                             : enforced    ? L"Enforced by the kernel sensor."
                                           : L"Enabled, but not enforced: the kernel sensor is not loaded.";
        float rh = RowLabel(ui, x, y, descW, L"Tamper protection", state);
        bool toggle = enabled;
        if (ui.Toggle(MakeId("set-tamper"), x + w - 40, y, toggle)) {
            if (toggle) {
                app_.Request("tamper.set", json{{"enabled", true}}, [this](bool ok, const json&, const std::string& e) {
                    app_.Toast(ok ? L"Tamper protection enabled" : text::Widen(e), ok ? ToastKind::Success : ToastKind::Error);
                    app_.RefreshStatus();
                });
            } else {
                ModalSpec spec;
                spec.title = L"Disable tamper protection?";
                spec.message = L"Malware running as administrator could then stop or uninstall Bastion. Re-enable it as soon "
                               L"as possible.";
                if (hasPass) spec.fields.push_back(ModalField{L"Agent passphrase", L"", true});
                spec.confirmLabel = L"Disable";
                spec.danger = true;
                spec.onConfirm = [this](const std::vector<std::wstring>& v) {
                    std::string pass = v.empty() ? "" : text::Narrow(v[0]);
                    app_.Request("tamper.set", json{{"enabled", false}, {"passphrase", pass}},
                                 [this](bool ok, const json&, const std::string& e) {
                                     app_.Toast(ok ? L"Tamper protection disabled" : text::Widen(e),
                                                ok ? ToastKind::Warning : ToastKind::Error);
                                     app_.RefreshStatus();
                                 });
                    return std::wstring();
                };
                app_.ShowModal(std::move(spec));
            }
        }
        y += rh;

        rh = RowLabel(ui, x, y, w, L"Agent passphrase",
                      hasPass ? L"Required to disable protection, enter maintenance mode and uninstall."
                              : L"Not set: any administrator can disable protection or uninstall the agent.");
        y += rh;
        float bw = (w - 10) / 2;
        if (ui.Button(MakeId("set-pass"), Rect{x, y, bw, 36}, hasPass ? L"Change passphrase" : L"Set passphrase",
                      ButtonStyle::Secondary, icon::kLock)) {
            ModalSpec spec;
            spec.title = hasPass ? L"Change passphrase" : L"Set passphrase";
            spec.message = L"Store the passphrase safely: it is required to uninstall the product (UNINSTALL_PASSPHRASE).";
            if (hasPass) spec.fields.push_back(ModalField{L"Current passphrase", L"", true});
            spec.fields.push_back(ModalField{L"New passphrase (8+ characters, empty to remove)", L"", true});
            spec.fields.push_back(ModalField{L"Confirm new passphrase", L"", true});
            spec.confirmLabel = L"Save";
            spec.onConfirm = [this, hasPass](const std::vector<std::wstring>& v) -> std::wstring {
                std::wstring current = hasPass ? v[0] : L"";
                const std::wstring& next = v[hasPass ? 1 : 0];
                const std::wstring& confirm = v[hasPass ? 2 : 1];
                if (next != confirm) return L"The new passphrases do not match.";
                if (!next.empty() && next.size() < 8) return L"Use at least 8 characters.";
                app_.Request("passphrase.set", json{{"current", text::Narrow(current)}, {"new", text::Narrow(next)}},
                             [this](bool ok, const json&, const std::string& e) {
                                 app_.Toast(ok ? L"Passphrase saved" : text::Widen(e), ok ? ToastKind::Success : ToastKind::Error);
                                 app_.RefreshStatus();
                             });
                return L"";
            };
            app_.ShowModal(std::move(spec));
        }
        if (maintenance) {
            if (ui.Button(MakeId("set-maint-end"), Rect{x + bw + 10, y, bw, 36}, L"End maintenance", ButtonStyle::Primary,
                          icon::kLock)) {
                app_.Request("maintenance.end", json::object(), [this](bool ok, const json&, const std::string& e) {
                    app_.Toast(ok ? L"Protection restored" : text::Widen(e), ok ? ToastKind::Success : ToastKind::Error);
                    app_.RefreshStatus();
                });
            }
        } else if (ui.Button(MakeId("set-maint"), Rect{x + bw + 10, y, bw, 36}, L"Maintenance mode", ButtonStyle::Secondary,
                             icon::kUnlock, enabled)) {
            ModalSpec spec;
            spec.title = L"Enter maintenance mode";
            spec.message = L"Self-protection is suspended for 30 minutes so the product can be upgraded, repaired or "
                           L"removed. It is restored automatically.";
            if (hasPass) spec.fields.push_back(ModalField{L"Agent passphrase", L"", true});
            spec.confirmLabel = L"Suspend protection";
            spec.danger = true;
            spec.onConfirm = [this](const std::vector<std::wstring>& v) {
                std::string pass = v.empty() ? "" : text::Narrow(v[0]);
                app_.Request("maintenance", json{{"passphrase", pass}, {"minutes", 30}},
                             [this](bool ok, const json&, const std::string& e) {
                                 app_.Toast(ok ? L"Maintenance mode active for 30 minutes" : text::Widen(e),
                                            ok ? ToastKind::Warning : ToastKind::Error);
                                 app_.RefreshStatus();
                             });
                return std::wstring();
            };
            app_.ShowModal(std::move(spec));
        }
        return h;
    }

    float AgentCard(UI& ui, Rect r, const json& st, const json& policy) {
        float x = r.x + 20, w = r.w - 40;
        float h = 76 + 436;
        r.h = h;
        ui.Card(r);
        float y = r.y + CardHeader(ui, r, icon::kChip, L"Agent", L"Sensor health and data retention");
        json d = st.value("driver", json::object());
        auto kv = [&](const std::wstring& k, const std::wstring& v, const D2D1_COLOR_F& color = theme::kText) {
            ui.g.Text(k, Rect{x, y, w * 0.42f, 26}, theme::kTextSecondary, 12.5f);
            ui.g.Text(v, Rect{x + w * 0.42f, y, w * 0.58f, 26}, color, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
            y += 28;
        };
        kv(L"Computer", W(st, "computer"));
        kv(L"Operating system", W(st, "os"));
        kv(L"Agent version", W(st, "version"));
        kv(L"Agent uptime", FormatDuration(I(st, "uptimeMs")));
        bool connected = d.value("connected", false);
        kv(L"Kernel sensor", connected ? L"Connected" : L"Not loaded", connected ? theme::kSuccess : theme::kWarning);
        if (connected) {
            int64_t caps = I(d, "capabilities");
            std::wstring c;
            if (caps & 1) c += L"Process ";
            if (caps & 2) c += L"Handles ";
            if (caps & 4) c += L"Registry ";
            if (caps & 8) c += L"Files";
            kv(L"Sensor capabilities", c);
            kv(L"Events delivered / dropped", std::to_wstring(I(d, "eventsSent")) + L" / " + std::to_wstring(I(d, "eventsDropped")));
            kv(L"Tamper attempts blocked", std::to_wstring(I(d, "tamperBlocked")));
            kv(L"Verdict timeouts", std::to_wstring(I(d, "verdictTimeouts")));
            kv(L"Real-time file scans / cached", std::to_wstring(I(d, "fileScansRequested")) + L" / " +
                                                     std::to_wstring(I(d, "fileScanCacheHits")));
            kv(L"Files blocked on access", std::to_wstring(I(d, "filesBlocked")));
        } else {
            TextStyle ts;
            ts.size = 12.0f;
            ts.wrap = true;
            ts.valign = Align::Leading;
            ui.g.Text(W(d, "error").empty() ? L"" : L"Reason: " + W(d, "error"), Rect{x, y, w, 40}, theme::kWarning, ts);
            y += 44;
            if (ui.Button(MakeId("set-reconnect"), Rect{x, y, 180, 34}, L"Reconnect sensor", ButtonStyle::Secondary, icon::kRefresh)) {
                app_.Request("driver.reconnect", json::object(), [this](bool ok, const json& data, const std::string& e) {
                    bool c = ok && data.value("connected", false);
                    app_.Toast(c ? L"Kernel sensor connected" : (ok ? text::Widen(S(data, "error")) : text::Widen(e)),
                               c ? ToastKind::Success : ToastKind::Error);
                    app_.RefreshStatus();
                });
            }
            y += 50;
        }
        y += 8;
        ui.g.Text(L"Event retention", Rect{x, y, w, 20}, theme::kText, 13.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        y += 26;
        static const int kDays[] = {7, 14, 30, 90};
        int64_t days = I(policy, "eventRetentionDays");
        int cur = 1;
        for (int i = 0; i < 4; ++i)
            if (days == kDays[i]) cur = i;
        int sel = ui.Segmented(MakeId("set-retention"), Rect{x, y, std::min(w, 360.0f), 34},
                               {L"7 days", L"14 days", L"30 days", L"90 days"}, cur);
        if (sel >= 0 && sel != cur) Apply(json{{"eventRetentionDays", kDays[sel]}});
        return h;
    }

    ScrollState scroll_;
    std::wstring newExclusion_;
};

}  // namespace

std::unique_ptr<Page> CreateSettingsPage(App& app) { return std::make_unique<SettingsPage>(app); }

}  // namespace bastion::console
