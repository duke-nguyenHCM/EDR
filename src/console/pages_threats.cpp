// Bastion console - Threats page.
#include <algorithm>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

const char* kFilters[] = {"all", "active", "mitigated", "resolved"};

class ThreatsPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Threats"; }
    const wchar_t* Subtitle() const override { return L"Detections and the response taken by the agent"; }

    void OnShow() override {
        int64_t pending = app_.TakePendingThreat();
        if (pending) {
            filter_ = 0;
            search_.clear();
            Select(pending);
        }
        Load();
    }

    void OnTick() override {
        if (searchDirty_ && --searchDelay_ <= 0) {
            searchDirty_ = false;
            Load();
        }
    }

    void OnEvent(const std::string& topic, const json&) override {
        if (topic == "threat") Load();
    }

    void Paint(UI& ui, Rect area) override {
        Rect toolbar = area.TakeTop(40);
        area.TakeTop(14);
        int f = ui.Segmented(MakeId("thr-filter"), Rect{toolbar.x, toolbar.y + 2, 380, 36},
                             {L"All", L"Active", L"Mitigated", L"Resolved"}, filter_);
        if (f >= 0 && f != filter_) {
            filter_ = f;
            Load();
        }
        Id sid = MakeId("thr-search");
        if (ui.TextBox(sid, Rect{toolbar.x + 396, toolbar.y + 2, 300, 36}, search_, L"Search threats, paths, hashes...",
                       false, icon::kScan)) {
            searchDirty_ = true;
            searchDelay_ = 1;
        }
        if (ui.TextBoxEnter(sid)) Load();
        float bw = ui.ButtonWidth(L"Resolve all", icon::kCheck);
        if (ui.Button(MakeId("thr-resolve-all"), Rect{toolbar.Right() - bw, toolbar.y + 2, bw, 36}, L"Resolve all",
                      ButtonStyle::Secondary, icon::kCheck, total_ > 0)) {
            app_.Confirm(L"Resolve all threats?",
                         L"All threats will be marked as resolved. This does not undo any response action.",
                         L"Resolve all", false, [this] {
                             app_.Request("threats.resolve", json{{"all", true}}, [this](bool ok, const json&, const std::string& e) {
                                 if (ok) app_.Toast(L"All threats marked as resolved", ToastKind::Success);
                                 else app_.Toast(text::Widen(e), ToastKind::Error);
                                 Load();
                                 app_.RefreshStatus();
                             });
                         });
        }
        ui.g.Text(std::to_wstring(total_) + L" threats", Rect{toolbar.Right() - bw - 140, toolbar.y, 126, 40},
                  theme::kTextMuted, 12.5f, DWRITE_FONT_WEIGHT_NORMAL, Align::Trailing);

        Rect tableRect = area;
        if (!detail_.empty()) {
            Rect drawer = tableRect.TakeRight(440);
            tableRect.TakeRight(theme::kGap);
            PaintDetail(ui, drawer);
        }

        static const std::vector<Column> cols = {
            {L"SEVERITY", 104}, {L"THREAT", -2}, {L"ENGINE", 110}, {L"TARGET", -1.6f},
            {L"ACTION", 150},   {L"STATUS", 110}, {L"DETECTED", 150}};
        int rows = static_cast<int>(items_.size());
        int clicked = ui.Table(MakeId("thr-table"), table_, tableRect, cols, rows, [&](int row, int col, const Rect& c, bool) {
            const json& t = items_[static_cast<size_t>(row)];
            switch (col) {
                case 0: {
                    std::string sev = S(t, "severity");
                    ui.Badge(c.x, c.CenterY(), SeverityLabel(sev), SeverityColor(sev));
                    break;
                }
                case 1:
                    ui.g.Text(W(t, "ruleName"), c, theme::kText, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
                    break;
                case 2:
                    ui.g.Text(EngineLabel(S(t, "engine")), c, theme::kTextSecondary, 12.5f);
                    break;
                case 3:
                    ui.g.Text(W(t, "path"), c, theme::kTextSecondary, 12.5f);
                    break;
                case 4:
                    ui.Badge(c.x, c.CenterY(), ActionLabel(S(t, "action")), ActionColor(S(t, "action")));
                    break;
                case 5: {
                    std::string s = S(t, "status");
                    ui.g.Circle(c.x + 4, c.CenterY(), 4, StatusColor(s));
                    ui.g.Text(Capitalize(s), Rect{c.x + 14, c.y, c.w - 14, c.h}, theme::kText, 12.5f);
                    break;
                }
                case 6:
                    ui.g.Text(FormatTime(I(t, "ts")), c, theme::kTextSecondary, 12.5f);
                    break;
            }
        });
        if (clicked >= 0) Select(I(items_[static_cast<size_t>(clicked)], "id"));
        if (ui.KeyPressed() == VK_ESCAPE && !detail_.empty()) {
            detail_ = json::object();
            ui.ConsumeKey();
        }
        if (rows == 0 && !loading_)
            EmptyState(ui, Rect{tableRect.x, tableRect.y + 40, tableRect.w, tableRect.h - 40}, icon::kShield,
                       filter_ == 1 ? L"No active threats" : L"No threats found",
                       L"Bastion reports every detection and response here.");
    }

private:
    void Load() {
        loading_ = true;
        json args = {{"limit", 1000}, {"status", kFilters[filter_]}, {"search", text::Narrow(search_)}};
        app_.Request("threats.list", args, [this](bool ok, const json& data, const std::string&) {
            loading_ = false;
            if (!ok) return;
            items_ = data.value("items", json::array());
            total_ = I(data, "total");
            // keep selection on the same threat
            table_.selected = -1;
            int64_t sel = detail_.empty() ? 0 : I(detail_, "id");
            for (size_t i = 0; i < items_.size(); ++i)
                if (I(items_[i], "id") == sel) table_.selected = static_cast<int>(i);
        });
    }

    void Select(int64_t id) {
        app_.Request("threats.get", json{{"id", id}}, [this](bool ok, const json& data, const std::string&) {
            if (ok) {
                detail_ = data;
                drawerScroll_.offset = 0;
            }
        });
    }

    void PaintDetail(UI& ui, Rect r) {
        ui.Card(r, theme::kCard);
        const json& t = detail_;
        std::string sev = S(t, "severity");
        std::string engine = S(t, "engine");
        std::string status = S(t, "status");

        // header
        Rect head = r.TakeTop(64);
        float bx = head.x + 20;
        bx += ui.Badge(bx, head.y + 30, SeverityLabel(sev), SeverityColor(sev), true) + 8;
        bx += ui.Badge(bx, head.y + 30, Capitalize(status), StatusColor(status)) + 8;
        ui.Badge(bx, head.y + 30, EngineLabel(engine), theme::kAccentHover);
        if (ui.IconButton(MakeId("thr-close"), Rect{head.Right() - 44, head.y + 14, 32, 32}, icon::kCancel))
            detail_ = json::object();
        if (ui.IconButton(MakeId("thr-copy"), Rect{head.Right() - 80, head.y + 14, 32, 32}, icon::kCopy))
            app_.CopyText(text::Widen(t.dump(2)));
        if (detail_.empty()) return;

        // actions
        Rect actions = r.TakeBottom(68);
        ui.g.Line(actions.x, actions.y, actions.Right(), actions.y, theme::kBorder);
        float aw = (actions.w - 40 - 10) / 2;
        int64_t id = I(t, "id");
        std::wstring mitigateLabel = engine == "yara" ? L"Delete file" : L"Kill process tree";
        bool canMitigate = engine != "tamper" && status != "resolved";
        if (ui.Button(MakeId("thr-mitigate"), Rect{actions.x + 20, actions.y + 16, aw, 38}, mitigateLabel,
                      ButtonStyle::Danger, engine == "yara" ? icon::kDelete : icon::kKill, canMitigate)) {
            app_.Confirm(mitigateLabel + L"?",
                         engine == "yara" ? L"The detected file will be deleted from disk."
                                          : L"The process and all of its child processes will be terminated.",
                         mitigateLabel, true, [this, id] {
                             app_.Request("threats.mitigate", json{{"id", id}, {"tree", true}},
                                          [this, id](bool ok, const json&, const std::string& e) {
                                              app_.Toast(ok ? L"Mitigation completed" : text::Widen(e),
                                                         ok ? ToastKind::Success : ToastKind::Error);
                                              Select(id);
                                              Load();
                                          });
                         });
        }
        if (ui.Button(MakeId("thr-resolve"), Rect{actions.x + 30 + aw, actions.y + 16, aw, 38}, L"Mark resolved",
                      ButtonStyle::Secondary, icon::kCheck, status != "resolved")) {
            app_.Request("threats.resolve", json{{"id", id}}, [this, id](bool ok, const json&, const std::string& e) {
                if (!ok) app_.Toast(text::Widen(e), ToastKind::Error);
                Select(id);
                Load();
                app_.RefreshStatus();
            });
        }

        // scrollable body
        ui.BeginScroll(MakeId("thr-drawer"), drawerScroll_, r);
        float x = r.x + 20, w = r.w - 44;
        float y = r.y - drawerScroll_.offset + 4;
        float th = std::max(26.0f, ui.g.MeasureWrapped(W(t, "ruleName"), w, 17.0f));
        TextStyle title;
        title.size = 17.0f;
        title.weight = DWRITE_FONT_WEIGHT_SEMI_BOLD;
        title.wrap = true;
        title.valign = Align::Leading;
        ui.g.Text(W(t, "ruleName"), Rect{x, y, w, th + 4}, theme::kText, title);
        y += th + 8;
        ui.g.Text(L"Detected " + FormatTime(I(t, "ts")) + L" (" + FormatAgo(I(t, "ts")) + L")", Rect{x, y, w, 18},
                  theme::kTextSecondary, 12.0f);
        y += 30;

        json details = t.value("details", json::object());
        y += SectionTitle(ui, x, y, w, L"DETECTION");
        if (!W(t, "description").empty()) y += DetailField(ui, x, y, w, L"Description", W(t, "description"));
        y += DetailField(ui, x, y, w, L"Rule", W(t, "ruleId"), true);
        std::wstring mitre = W(t, "mitre");
        if (!mitre.empty()) {
            ui.g.Text(L"MITRE ATT&CK", Rect{x, y, w, 18}, theme::kTextMuted, 11.5f);
            float mx = x, my = y + 30;
            size_t start = 0;
            while (start < mitre.size()) {
                size_t comma = mitre.find(L',', start);
                std::wstring tech = mitre.substr(start, comma == std::wstring::npos ? std::wstring::npos : comma - start);
                float bw = ui.BadgeWidth(tech);
                if (mx + bw > x + w) {
                    mx = x;
                    my += 28;
                }
                ui.Badge(mx, my, tech, theme::kInfo);
                mx += bw + 6;
                if (comma == std::wstring::npos) break;
                start = comma + 1;
            }
            y = my + 26;
        }
        if (details.contains("tactics") && details["tactics"].is_array() && !details["tactics"].empty()) {
            std::wstring tactics;
            for (const auto& tac : details["tactics"]) {
                if (!tactics.empty()) tactics += L", ";
                tactics += Capitalize(tac.get<std::string>());
            }
            y += DetailField(ui, x, y, w, L"Tactics", tactics);
        }
        if (engine == "yara" && details.contains("matches")) {
            std::wstring m;
            for (const auto& match : details["matches"]) {
                if (!m.empty()) m += L"\n";
                m += W(match, "rule") + L"  (" + W(match, "severity") + L")";
            }
            y += DetailField(ui, x, y, w, L"Matching YARA rules", m, true);
        }

        y += 6;
        y += SectionTitle(ui, x, y, w, engine == "tamper" ? L"SOURCE PROCESS" : L"TARGET");
        y += DetailField(ui, x, y, w, engine == "yara" ? L"File" : L"Process image", W(t, "path"), true);
        if (I(t, "pid")) y += DetailField(ui, x, y, w, L"Process ID", std::to_wstring(I(t, "pid")));
        if (!W(t, "commandLine").empty()) y += DetailField(ui, x, y, w, L"Command line", W(t, "commandLine"), true);
        if (!W(t, "parentImage").empty()) y += DetailField(ui, x, y, w, L"Parent process", W(t, "parentImage"), true);
        if (details.contains("parentCommandLine") && !W(details, "parentCommandLine").empty())
            y += DetailField(ui, x, y, w, L"Parent command line", W(details, "parentCommandLine"), true);
        if (!W(t, "user").empty()) y += DetailField(ui, x, y, w, L"User", W(t, "user"));
        if (!W(t, "sha256").empty()) y += DetailField(ui, x, y, w, L"SHA-256", W(t, "sha256"), true);
        if (details.contains("target") && !W(details, "target").empty())
            y += DetailField(ui, x, y, w, L"Protected object", W(details, "target"), true);

        y += 6;
        y += SectionTitle(ui, x, y, w, L"RESPONSE");
        y += DetailField(ui, x, y, w, L"Action", ActionLabel(S(t, "action")));
        if (I(t, "resolvedTs")) y += DetailField(ui, x, y, w, L"Resolved", FormatTime(I(t, "resolvedTs")));
        if (details.contains("killError")) y += DetailField(ui, x, y, w, L"Kill error", W(details, "killError"));
        if (details.contains("deleteError")) y += DetailField(ui, x, y, w, L"Delete error", W(details, "deleteError"));
        if (details.contains("source")) y += DetailField(ui, x, y, w, L"Detected by", Capitalize(S(details, "source")));
        if (details.contains("sensor")) y += DetailField(ui, x, y, w, L"Sensor", Capitalize(S(details, "sensor")));
        if (details.contains("falsepositives") && details["falsepositives"].is_array() &&
            !details["falsepositives"].empty()) {
            std::wstring fp;
            for (const auto& item : details["falsepositives"]) {
                if (!fp.empty()) fp += L"\n";
                fp += L"\x2022 " + text::Widen(item.get<std::string>());
            }
            y += DetailField(ui, x, y, w, L"Known false positives", fp);
        }
        ui.EndScroll(drawerScroll_, y + drawerScroll_.offset - r.y + 12);
    }

    json items_ = json::array();
    json detail_ = json::object();
    int64_t total_ = 0;
    int filter_ = 0;
    std::wstring search_;
    bool searchDirty_ = false;
    int searchDelay_ = 0;
    bool loading_ = false;
    TableState table_;
    ScrollState drawerScroll_;
};

}  // namespace

std::unique_ptr<Page> CreateThreatsPage(App& app) { return std::make_unique<ThreatsPage>(app); }

}  // namespace bastion::console
