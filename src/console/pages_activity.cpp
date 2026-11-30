// Bastion console - Activity page (process telemetry, running processes, kill).
#include <algorithm>
#include <cmath>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

constexpr size_t kMaxLiveRows = 2000;

D2D1_COLOR_F VerdictColor(const std::string& v) {
    if (v == "blocked" || v == "killed") return theme::kDanger;
    if (v == "alert") return theme::kWarning;
    if (v == "kill_failed") return theme::kDanger;
    return theme::kSuccess;
}

// Telemetry filter groups (prefixes of Sigma logsource categories).
struct TelemetryGroup {
    const wchar_t* label;
    std::vector<std::string> prefixes;
};
const std::vector<TelemetryGroup>& TelemetryGroups() {
    static const std::vector<TelemetryGroup> g = {
        {L"All", {}},
        {L"File", {"file_"}},
        {L"Registry", {"registry_"}},
        {L"Network", {"network_", "dns_"}},
        {L"Modules", {"image_load", "driver_load"}},
        {L"Injection", {"create_remote_thread", "process_access"}},
    };
    return g;
}

std::wstring CategoryLabel(const std::string& c) {
    static const std::pair<const char*, const wchar_t*> kNames[] = {
        {"file_event", L"File created"},     {"file_rename", L"File renamed"},
        {"file_delete", L"File deleted"},    {"registry_add", L"Key created"},
        {"registry_set", L"Value set"},      {"registry_delete", L"Registry delete"},
        {"network_connection", L"Connection"}, {"dns_query", L"DNS query"},
        {"image_load", L"DLL load"},         {"driver_load", L"Driver load"},
        {"create_remote_thread", L"Remote thread"}, {"process_access", L"Process access"},
    };
    for (const auto& [k, v] : kNames)
        if (c == k) return v;
    return text::Widen(c);
}

class ActivityPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Activity"; }
    const wchar_t* Subtitle() const override {
        return L"Process, file, registry, network and injection telemetry from the sensors";
    }

    void OnShow() override { Load(); }

    void OnTick() override {
        if (searchDirty_ && --searchDelay_ <= 0) {
            searchDirty_ = false;
            Load();
        }
        if (mode_ >= 1 && ++ticks_ % 5 == 0 && !(mode_ == 2 && !live_)) Load();
    }

    void OnEvent(const std::string& topic, const json& data) override {
        if (topic != "process" || mode_ != 0 || !live_) return;
        if (!search_.empty()) {
            std::wstring hay = text::Lower(W(data, "image") + L" " + W(data, "commandLine") + L" " + W(data, "user"));
            if (hay.find(text::Lower(search_)) == std::wstring::npos) return;
        }
        json e = data;
        e["id"] = I(data, "eventId");
        events_.insert(events_.begin(), e);
        if (events_.size() > kMaxLiveRows) events_.erase(events_.size() - 1);
        if (table_.selected >= 0) ++table_.selected;
        ++newRows_;
    }

    void Paint(UI& ui, Rect area) override {
        Rect toolbar = area.TakeTop(40);
        area.TakeTop(14);
        int m = ui.Segmented(MakeId("act-mode"), Rect{toolbar.x, toolbar.y + 2, 420, 36},
                             {L"Process events", L"Running processes", L"Telemetry"}, mode_);
        if (m >= 0 && m != mode_) {
            mode_ = m;
            detail_ = json::object();
            table_.selected = -1;
            table_.scroll.offset = 0;
            Load();
        }
        Id sid = MakeId("act-search");
        if (ui.TextBox(sid, Rect{toolbar.x + 436, toolbar.y + 2, 300, 36}, search_,
                       mode_ == 2 ? L"Filter by process, file, key, address or name" : L"Filter by image, command line, user or PID",
                       false, icon::kFilter)) {
            searchDirty_ = true;
            searchDelay_ = 1;
        }
        if (ui.TextBoxEnter(sid)) Load();

        if (mode_ == 2) {
            Rect bar = area.TakeTop(36);
            area.TakeTop(12);
            std::vector<std::wstring> labels;
            for (const auto& g : TelemetryGroups()) labels.push_back(g.label);
            int g = ui.Segmented(MakeId("act-telgroup"), Rect{bar.x, bar.y, std::min(bar.w, 560.0f), 34}, labels, group_);
            if (g >= 0 && g != group_) {
                group_ = g;
                table_.selected = -1;
                table_.scroll.offset = 0;
                FilterTelemetry();
            }
        }
        if (mode_ == 0 || mode_ == 2) {
            Rect liveR{toolbar.Right() - 150, toolbar.y + 2, 150, 36};
            if (ui.Button(MakeId("act-live"), liveR, live_ ? L"Live" : L"Paused", live_ ? ButtonStyle::Secondary : ButtonStyle::Primary,
                          live_ ? icon::kPause : icon::kPlay)) {
                live_ = !live_;
                if (live_) Load();
            }
            if (live_) {
                float pulse = 0.5f + 0.5f * static_cast<float>(std::sin(ui.time * 3.0));
                D2D1_COLOR_F c = theme::kSuccess;
                c.a = 0.4f + 0.6f * pulse;
                ui.g.Circle(liveR.x - 14, liveR.CenterY(), 4, c);
                ui.RequestAnimation();
            }
        }

        Rect tableRect = area;
        if (!detail_.empty()) {
            Rect drawer = tableRect.TakeRight(420);
            tableRect.TakeRight(theme::kGap);
            PaintDetail(ui, drawer);
        }

        json& rows = mode_ == 0 ? events_ : mode_ == 1 ? processes_ : telemetryShown_;
        int count = static_cast<int>(rows.size());
        int clicked = -1;
        if (mode_ == 0) {
            static const std::vector<Column> cols = {{L"TIME", 150},      {L"PROCESS", -1.1f}, {L"PID", 70},
                                                     {L"PARENT", -0.9f},  {L"USER", 170},      {L"VERDICT", 104},
                                                     {L"COMMAND LINE", -2.6f}};
            clicked = ui.Table(MakeId("act-events"), table_, tableRect, cols, count, [&](int row, int col, const Rect& c, bool) {
                const json& e = rows[static_cast<size_t>(row)];
                switch (col) {
                    case 0: ui.g.Text(FormatTime(I(e, "ts")), c, theme::kTextSecondary, 12.5f); break;
                    case 1: ui.g.Text(FileNameOf(W(e, "image")), c, theme::kText, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD); break;
                    case 2: ui.g.Text(std::to_wstring(I(e, "pid")), c, theme::kTextSecondary, 12.5f); break;
                    case 3: ui.g.Text(FileNameOf(W(e, "parentImage")), c, theme::kTextSecondary, 12.5f); break;
                    case 4: ui.g.Text(W(e, "user"), c, theme::kTextSecondary, 12.5f); break;
                    case 5: {
                        std::string v = S(e, "verdict");
                        ui.Badge(c.x, c.CenterY(), Capitalize(v.empty() ? "allowed" : v), VerdictColor(v));
                        break;
                    }
                    case 6: {
                        TextStyle ts;
                        ts.size = 12.0f;
                        ts.mono = true;
                        ui.g.Text(W(e, "commandLine"), c, theme::kTextSecondary, ts);
                        break;
                    }
                }
            });
        } else if (mode_ == 2) {
            static const std::vector<Column> cols = {{L"TIME", 150},  {L"EVENT", 140},   {L"PROCESS", -1.0f},
                                                     {L"PID", 70},    {L"VERDICT", 104}, {L"TARGET", -2.8f}};
            clicked = ui.Table(MakeId("act-tel"), table_, tableRect, cols, count, [&](int row, int col, const Rect& c, bool) {
                const json& t = rows[static_cast<size_t>(row)];
                switch (col) {
                    case 0: ui.g.Text(FormatTime(I(t, "ts")), c, theme::kTextSecondary, 12.5f); break;
                    case 1: ui.g.Text(CategoryLabel(S(t, "category")), c, theme::kText, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD); break;
                    case 2: ui.g.Text(FileNameOf(W(t, "image")), c, theme::kText, 13.0f); break;
                    case 3: ui.g.Text(std::to_wstring(I(t, "pid")), c, theme::kTextSecondary, 12.5f); break;
                    case 4: {
                        std::string v = S(t, "verdict");
                        if (!v.empty()) ui.Badge(c.x, c.CenterY(), Capitalize(v), VerdictColor(v));
                        break;
                    }
                    case 5: {
                        TextStyle ts;
                        ts.size = 12.0f;
                        ts.mono = true;
                        ui.g.Text(W(t, "target"), c, theme::kTextSecondary, ts);
                        break;
                    }
                }
            });
        } else {
            static const std::vector<Column> cols = {{L"PROCESS", -1.1f}, {L"PID", 70},    {L"PPID", 70},
                                                     {L"USER", 190},      {L"LEVEL", 90},  {L"STARTED", 150},
                                                     {L"COMMAND LINE", -2.4f}};
            clicked = ui.Table(MakeId("act-procs"), table_, tableRect, cols, count, [&](int row, int col, const Rect& c, bool) {
                const json& p = rows[static_cast<size_t>(row)];
                switch (col) {
                    case 0: ui.g.Text(FileNameOf(W(p, "image")), c, theme::kText, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD); break;
                    case 1: ui.g.Text(std::to_wstring(I(p, "pid")), c, theme::kTextSecondary, 12.5f); break;
                    case 2: ui.g.Text(std::to_wstring(I(p, "ppid")), c, theme::kTextSecondary, 12.5f); break;
                    case 3: ui.g.Text(W(p, "user"), c, theme::kTextSecondary, 12.5f); break;
                    case 4: ui.g.Text(W(p, "integrity"), c, theme::kTextSecondary, 12.5f); break;
                    case 5: ui.g.Text(FormatTime(I(p, "ts")), c, theme::kTextSecondary, 12.5f); break;
                    case 6: {
                        TextStyle ts;
                        ts.size = 12.0f;
                        ts.mono = true;
                        ui.g.Text(W(p, "commandLine"), c, theme::kTextSecondary, ts);
                        break;
                    }
                }
            });
        }
        if (clicked >= 0) Select(rows[static_cast<size_t>(clicked)]);
        if (ui.KeyPressed() == VK_ESCAPE && !detail_.empty()) {
            detail_ = json::object();
            ui.ConsumeKey();
        }
    }

private:
    void Load() {
        std::string search = text::Narrow(search_);
        if (mode_ == 2) {
            app_.Request("telemetry.list", json{{"limit", 1000}, {"search", search}},
                         [this](bool ok, const json& data, const std::string&) {
                             if (!ok || mode_ != 2) return;
                             telemetry_ = data.value("items", json::array());
                             FilterTelemetry();
                         });
        } else if (mode_ == 0) {
            app_.Request("events.list", json{{"limit", 1000}, {"search", search}}, [this](bool ok, const json& data, const std::string&) {
                if (ok && mode_ == 0) {
                    events_ = data.value("items", json::array());
                    table_.selected = -1;
                }
            });
        } else {
            app_.Request("processes.list", json::object(), [this, search](bool ok, const json& data, const std::string&) {
                if (!ok || mode_ != 1) return;
                json all = data.value("items", json::array());
                if (search.empty()) {
                    processes_ = all;
                } else {
                    processes_ = json::array();
                    std::wstring needle = text::Lower(text::Widen(search));
                    for (const auto& p : all) {
                        std::wstring hay = text::Lower(W(p, "image") + L" " + W(p, "commandLine") + L" " + W(p, "user") +
                                                       L" " + std::to_wstring(I(p, "pid")));
                        if (hay.find(needle) != std::wstring::npos) processes_.push_back(p);
                    }
                }
                if (table_.selected >= static_cast<int>(processes_.size())) table_.selected = -1;
            });
        }
    }

    void FilterTelemetry() {
        const auto& prefixes = TelemetryGroups()[static_cast<size_t>(group_)].prefixes;
        // Keep the selected row selected across refreshes.
        int64_t selectedId = table_.selected >= 0 && table_.selected < static_cast<int>(telemetryShown_.size())
                                 ? I(telemetryShown_[static_cast<size_t>(table_.selected)], "id")
                                 : -1;
        telemetryShown_ = json::array();
        for (const auto& t : telemetry_) {
            std::string c = S(t, "category");
            bool keep = prefixes.empty();
            for (const auto& p : prefixes)
                if (c.rfind(p, 0) == 0) keep = true;
            if (keep) telemetryShown_.push_back(t);
        }
        table_.selected = -1;
        for (size_t i = 0; i < telemetryShown_.size(); ++i)
            if (I(telemetryShown_[i], "id") == selectedId) table_.selected = static_cast<int>(i);
    }

    void Select(const json& row) {
        detail_ = row;
        if (mode_ == 2) return;  // telemetry rows carry their own details
        detailExtra_ = json::object();
        drawerScroll_.offset = 0;
        int64_t pid = I(row, "pid");
        app_.Request("process.details", json{{"pid", pid}}, [this, pid](bool ok, const json& data, const std::string&) {
            if (ok && I(detail_, "pid") == pid) detailExtra_ = data;
        });
    }

    void Kill(int64_t pid, bool tree) {
        std::wstring name = FileNameOf(W(detail_, "image"));
        app_.Confirm(tree ? L"Kill process tree?" : L"Kill process?",
                     L"Terminate " + name + L" (PID " + std::to_wstring(pid) + L")" +
                         (tree ? L" and all of its child processes?" : L"?"),
                     tree ? L"Kill tree" : L"Kill", true, [this, pid, tree] {
                         app_.Request("process.kill", json{{"pid", pid}, {"tree", tree}},
                                      [this](bool ok, const json& data, const std::string& e) {
                                          if (ok)
                                              app_.Toast(L"Terminated " + std::to_wstring(data.value("killed", json::array()).size()) +
                                                             L" process(es)",
                                                         ToastKind::Success);
                                          else
                                              app_.Toast(text::Widen(e), ToastKind::Error);
                                          if (mode_ == 1) Load();
                                      });
                     });
    }

    void PaintTelemetryDetail(UI& ui, Rect r) {
        ui.Card(r);
        const json& d = detail_;
        Rect head = r.TakeTop(60);
        ui.g.Text(CategoryLabel(S(d, "category")), Rect{head.x + 20, head.y + 14, head.w - 80, 30}, theme::kText, 17.0f,
                  DWRITE_FONT_WEIGHT_SEMI_BOLD);
        if (ui.IconButton(MakeId("act-close"), Rect{head.Right() - 44, head.y + 14, 32, 32}, icon::kCancel)) {
            detail_ = json::object();
            return;
        }
        ui.BeginScroll(MakeId("act-drawer"), drawerScroll_, r);
        float x = r.x + 20, w = r.w - 44;
        float y = r.y - drawerScroll_.offset + 4;
        std::string verdict = S(d, "verdict");
        if (!verdict.empty()) {
            ui.Badge(x, y + 11, Capitalize(verdict), VerdictColor(verdict));
            y += 36;
        }
        y += SectionTitle(ui, x, y, w, L"EVENT");
        y += DetailField(ui, x, y, w, L"Time", FormatTime(I(d, "ts")));
        y += DetailField(ui, x, y, w, L"Process", W(d, "image"), true);
        y += DetailField(ui, x, y, w, L"Process ID", std::to_wstring(I(d, "pid")));
        if (!W(d, "user").empty()) y += DetailField(ui, x, y, w, L"User", W(d, "user"));
        y += DetailField(ui, x, y, w, L"Target", W(d, "target"), true);
        json fields = d.value("fields", json::object());
        if (fields.is_object() && !fields.empty()) {
            y += 6;
            y += SectionTitle(ui, x, y, w, L"SIGMA FIELDS");
            for (auto it = fields.begin(); it != fields.end(); ++it) {
                std::wstring value = it->is_string() ? text::Widen(it->get<std::string>()) : text::Widen(it->dump());
                if (!value.empty()) y += DetailField(ui, x, y, w, text::Widen(it.key()), value, true);
            }
        }
        ui.EndScroll(drawerScroll_, y + drawerScroll_.offset - r.y + 12);
    }

    void PaintDetail(UI& ui, Rect r) {
        if (mode_ == 2) {
            PaintTelemetryDetail(ui, r);
            return;
        }
        ui.Card(r);
        const json& d = detail_;
        bool running = !detailExtra_.empty() && !detailExtra_.value("exited", false);
        Rect head = r.TakeTop(60);
        ui.g.Text(FileNameOf(W(d, "image")), Rect{head.x + 20, head.y + 14, head.w - 80, 30}, theme::kText, 17.0f,
                  DWRITE_FONT_WEIGHT_SEMI_BOLD);
        if (ui.IconButton(MakeId("act-close"), Rect{head.Right() - 44, head.y + 14, 32, 32}, icon::kCancel)) {
            detail_ = json::object();
            return;
        }
        Rect actions = r.TakeBottom(68);
        ui.g.Line(actions.x, actions.y, actions.Right(), actions.y, theme::kBorder);
        float aw = (actions.w - 50) / 2;
        int64_t pid = I(d, "pid");
        if (ui.Button(MakeId("act-kill"), Rect{actions.x + 20, actions.y + 16, aw, 38}, L"Kill process", ButtonStyle::Danger,
                      icon::kKill, running))
            Kill(pid, false);
        if (ui.Button(MakeId("act-killtree"), Rect{actions.x + 30 + aw, actions.y + 16, aw, 38}, L"Kill tree",
                      ButtonStyle::Secondary, icon::kKill, running))
            Kill(pid, true);

        ui.BeginScroll(MakeId("act-drawer"), drawerScroll_, r);
        float x = r.x + 20, w = r.w - 44;
        float y = r.y - drawerScroll_.offset + 4;
        std::string verdict = S(d, "verdict");
        float bx = x;
        bx += ui.Badge(bx, y + 11, running ? L"Running" : L"Exited", running ? theme::kSuccess : theme::kTextMuted) + 8;
        if (!verdict.empty()) ui.Badge(bx, y + 11, Capitalize(verdict), VerdictColor(verdict));
        y += 36;
        y += SectionTitle(ui, x, y, w, L"PROCESS");
        y += DetailField(ui, x, y, w, L"Image", W(d, "image"), true);
        y += DetailField(ui, x, y, w, L"Command line", W(d, "commandLine"), true);
        y += DetailField(ui, x, y, w, L"Process ID / Parent ID",
                         std::to_wstring(pid) + L" / " + std::to_wstring(I(d, "ppid")));
        y += DetailField(ui, x, y, w, L"User", W(d, "user"));
        if (!W(d, "integrity").empty()) y += DetailField(ui, x, y, w, L"Integrity level", W(d, "integrity"));
        y += DetailField(ui, x, y, w, L"Started", FormatTime(I(d, "ts")));
        y += 6;
        y += SectionTitle(ui, x, y, w, L"PARENT");
        y += DetailField(ui, x, y, w, L"Parent image", W(d, "parentImage"), true);
        if (!detailExtra_.empty() && !W(detailExtra_, "parentCommandLine").empty())
            y += DetailField(ui, x, y, w, L"Parent command line", W(detailExtra_, "parentCommandLine"), true);
        if (!detailExtra_.empty()) {
            y += 6;
            y += SectionTitle(ui, x, y, w, L"FILE");
            if (!W(detailExtra_, "description").empty())
                y += DetailField(ui, x, y, w, L"Description", W(detailExtra_, "description"));
            if (!W(detailExtra_, "company").empty()) y += DetailField(ui, x, y, w, L"Company", W(detailExtra_, "company"));
            if (!W(detailExtra_, "originalFileName").empty())
                y += DetailField(ui, x, y, w, L"Original file name", W(detailExtra_, "originalFileName"));
            if (!W(detailExtra_, "fileVersion").empty())
                y += DetailField(ui, x, y, w, L"Version", W(detailExtra_, "fileVersion"));
            if (!W(detailExtra_, "sha256").empty()) y += DetailField(ui, x, y, w, L"SHA-256", W(detailExtra_, "sha256"), true);
            if (!W(detailExtra_, "sha1").empty()) y += DetailField(ui, x, y, w, L"SHA-1", W(detailExtra_, "sha1"), true);
            if (!W(detailExtra_, "md5").empty()) y += DetailField(ui, x, y, w, L"MD5", W(detailExtra_, "md5"), true);
        }
        ui.EndScroll(drawerScroll_, y + drawerScroll_.offset - r.y + 12);
    }

    int mode_ = 0;
    bool live_ = true;
    json events_ = json::array();
    json processes_ = json::array();
    json telemetry_ = json::array();
    json telemetryShown_ = json::array();
    int group_ = 0;
    json detail_ = json::object();
    json detailExtra_ = json::object();
    std::wstring search_;
    bool searchDirty_ = false;
    int searchDelay_ = 0;
    int ticks_ = 0;
    size_t newRows_ = 0;
    TableState table_;
    ScrollState drawerScroll_;
};

}  // namespace

std::unique_ptr<Page> CreateActivityPage(App& app) { return std::make_unique<ActivityPage>(app); }

}  // namespace bastion::console
