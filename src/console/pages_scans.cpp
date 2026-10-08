// Bastion console - Scans page (EPP).
#include <algorithm>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

class ScansPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Scans"; }
    const wchar_t* Subtitle() const override { return L"On-demand YARA scanning \x2014 detected files are deleted automatically"; }

    void OnShow() override {
        LoadHistory();
        app_.Request("scan.status", json::object(), [this](bool ok, const json& d, const std::string&) {
            if (ok) scan_ = d;
        });
    }

    void OnEvent(const std::string& topic, const json& data) override {
        if (topic != "scan") return;
        bool wasRunning = scan_.value("running", false);
        scan_ = data;
        if (wasRunning && !data.value("running", false)) {
            LoadHistory();
            int64_t det = I(data, "detections");
            app_.Toast(det ? L"Scan finished: " + std::to_wstring(det) + L" threat(s) removed" : L"Scan finished: no threats found",
                       det ? ToastKind::Warning : ToastKind::Success);
        }
    }

    void Paint(UI& ui, Rect area) override {
        bool running = scan_.value("running", false);
        Rect cards = area.TakeTop(168);
        area.TakeTop(theme::kGap);
        float cw = (cards.w - 2 * theme::kGap) / 3;
        ScanCard(ui, Rect{cards.x, cards.y, cw, cards.h}, icon::kQuickScan, L"Quick scan",
                 L"Running programs, startup locations, downloads, desktop and temporary folders.", "quick", running);
        ScanCard(ui, Rect{cards.x + cw + theme::kGap, cards.y, cw, cards.h}, icon::kFullScan, L"Full scan",
                 L"Every file on all fixed drives. Runs at low priority to stay out of your way.", "full", running);
        CustomCard(ui, Rect{cards.x + 2 * (cw + theme::kGap), cards.y, cw, cards.h}, running);

        Rect progress = area.TakeTop(176);
        area.TakeTop(theme::kGap);
        PaintProgress(ui, progress, running);

        ui.g.Text(L"Scan history", Rect{area.x, area.y, area.w, 24}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        area.TakeTop(32);
        static const std::vector<Column> cols = {{L"STARTED", 160}, {L"TYPE", 100},     {L"TRIGGER", 100}, {L"STATUS", 110},
                                                 {L"FILES", 100},   {L"DETECTIONS", 110}, {L"DURATION", 100}, {L"TARGET", -1}};
        int rows = static_cast<int>(history_.size());
        ui.Table(MakeId("scan-history"), table_, area, cols, rows, [&](int row, int col, const Rect& c, bool) {
            const json& s = history_[static_cast<size_t>(row)];
            switch (col) {
                case 0: ui.g.Text(FormatTime(I(s, "started")), c, theme::kTextSecondary, 12.5f); break;
                case 1: ui.g.Text(Capitalize(S(s, "type")), c, theme::kText, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD); break;
                case 2: ui.g.Text(S(s, "trigger") == "schedule" ? L"Scheduled" : L"Manual", c, theme::kTextSecondary, 12.5f); break;
                case 3: {
                    std::string st = S(s, "status");
                    D2D1_COLOR_F color = st == "completed" ? theme::kSuccess : st == "running" ? theme::kInfo : theme::kWarning;
                    ui.Badge(c.x, c.CenterY(), Capitalize(st), color);
                    break;
                }
                case 4: ui.g.Text(std::to_wstring(I(s, "files")), c, theme::kTextSecondary, 12.5f); break;
                case 5: {
                    int64_t d = I(s, "detections");
                    ui.g.Text(std::to_wstring(d), c, d ? theme::kDanger : theme::kTextSecondary, 12.5f,
                              d ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_NORMAL);
                    break;
                }
                case 6: {
                    int64_t f = I(s, "finished");
                    ui.g.Text(f ? FormatDuration(f - I(s, "started")) : L"-", c, theme::kTextSecondary, 12.5f);
                    break;
                }
                case 7: ui.g.Text(W(s, "target"), c, theme::kTextSecondary, 12.5f); break;
            }
        });
    }

private:
    void LoadHistory() {
        app_.Request("scan.history", json{{"limit", 100}}, [this](bool ok, const json& d, const std::string&) {
            if (ok) history_ = d.value("items", json::array());
        });
    }

    void Start(const std::string& type, const std::vector<std::wstring>& paths = {}) {
        json args = {{"type", type}};
        if (!paths.empty()) {
            json p = json::array();
            for (const auto& x : paths) p.push_back(text::Narrow(x));
            args["paths"] = p;
        }
        app_.Request("scan.start", args, [this](bool ok, const json& d, const std::string& err) {
            if (ok) {
                scan_ = d;
                app_.Toast(L"Scan started", ToastKind::Success);
                LoadHistory();
            } else {
                app_.Toast(text::Widen(err), ToastKind::Error);
            }
        });
    }

    void ScanCard(UI& ui, const Rect& r, wchar_t glyph, const std::wstring& title, const std::wstring& desc,
                  const std::string& type, bool running) {
        ui.Card(r);
        Rect ic{r.x + 20, r.y + 20, 40, 40};
        ui.g.FillRound(ic, 10, theme::kAccentSoft);
        ui.g.Icon(glyph, ic, theme::kAccentHover, 17);
        ui.g.Text(title, Rect{ic.Right() + 14, r.y + 28, r.w - 90, 24}, theme::kText, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        TextStyle ts;
        ts.size = 12.5f;
        ts.wrap = true;
        ts.valign = Align::Leading;
        ui.g.Text(desc, Rect{r.x + 20, r.y + 72, r.w - 40, 40}, theme::kTextSecondary, ts);
        if (ui.Button(MakeId(type.c_str(), 77), Rect{r.x + 20, r.Bottom() - 54, 140, 36}, L"Start scan", ButtonStyle::Primary,
                      icon::kPlay, !running))
            Start(type);
    }

    void CustomCard(UI& ui, const Rect& r, bool running) {
        ui.Card(r);
        Rect ic{r.x + 20, r.y + 20, 40, 40};
        ui.g.FillRound(ic, 10, theme::kAccentSoft);
        ui.g.Icon(icon::kCustomScan, ic, theme::kAccentHover, 17);
        ui.g.Text(L"Custom scan", Rect{ic.Right() + 14, r.y + 28, r.w - 90, 24}, theme::kText, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        Id pid = MakeId("scan-custom-path");
        ui.TextBox(pid, Rect{r.x + 20, r.y + 74, r.w - 40, 36}, customPath_, L"C:\\Users\\Public\\Downloads", false, icon::kFolder);
        bool enter = ui.TextBoxEnter(pid);
        float bw = (r.w - 50) / 2;
        if (ui.Button(MakeId("scan-browse"), Rect{r.x + 20, r.Bottom() - 54, bw, 36}, L"Browse...", ButtonStyle::Secondary,
                      icon::kFolder)) {
            std::wstring folder = app_.PickFolder(L"Choose a folder to scan");
            if (!folder.empty()) customPath_ = folder;
        }
        if ((ui.Button(MakeId("scan-custom-start"), Rect{r.x + 30 + bw, r.Bottom() - 54, bw, 36}, L"Scan", ButtonStyle::Primary,
                       icon::kPlay, !running && !customPath_.empty()) ||
             enter) &&
            !running && !customPath_.empty())
            Start("custom", {customPath_});
    }

    void Stat(UI& ui, float x, float y, float w, const std::wstring& label, const std::wstring& value,
              const D2D1_COLOR_F& color = theme::kText) {
        ui.g.Text(label, Rect{x, y, w, 18}, theme::kTextMuted, 11.5f);
        ui.g.Text(value, Rect{x, y + 18, w, 28}, color, 19.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    }

    void PaintProgress(UI& ui, const Rect& r, bool running) {
        ui.Card(r);
        float x = r.x + 24;
        if (running) {
            ui.Spinner(x + 10, r.y + 34, 10);
            ui.g.Text(Capitalize(S(scan_, "type")) + L" scan in progress", Rect{x + 32, r.y + 22, r.w - 220, 24}, theme::kText,
                      15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
            if (ui.Button(MakeId("scan-cancel"), Rect{r.Right() - 144, r.y + 18, 120, 34}, L"Cancel", ButtonStyle::Secondary,
                          icon::kStop)) {
                app_.Request("scan.cancel", json::object());
            }
            ui.ProgressBar(Rect{x, r.y + 64, r.w - 48, 6}, -1);
        } else {
            bool any = scan_.contains("id") && I(scan_, "id") > 0;
            ui.g.Icon(icon::kHistory, Rect{x, r.y + 22, 22, 24}, theme::kTextSecondary, 15);
            std::wstring title = any ? L"Last scan: " + Capitalize(S(scan_, "type")) + L" \x00B7 " + Capitalize(S(scan_, "status")) +
                                           L" \x00B7 " + FormatAgo(I(scan_, "started"))
                                     : L"No scan has run during this session";
            ui.g.Text(title, Rect{x + 32, r.y + 22, r.w - 80, 24}, theme::kText, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
            ui.ProgressBar(Rect{x, r.y + 64, r.w - 48, 6}, any ? 1.0f : 0.0f,
                           I(scan_, "detections") ? theme::kDanger : theme::kSuccess);
        }
        float sw = (r.w - 48) / 6;
        float sy = r.y + 86;
        int64_t started = I(scan_, "started");
        int64_t finished = I(scan_, "finished");
        int64_t elapsed = started ? ((running || !finished) ? win::NowUnixMs() - started : finished - started) : 0;
        int64_t det = I(scan_, "detections");
        Stat(ui, x, sy, sw, L"Files scanned", std::to_wstring(I(scan_, "files")));
        Stat(ui, x + sw, sy, sw, L"Threats removed", std::to_wstring(det), det ? theme::kDanger : theme::kText);
        Stat(ui, x + 2 * sw, sy, sw, L"Skipped", std::to_wstring(I(scan_, "skipped")));
        Stat(ui, x + 3 * sw, sy, sw, L"Errors", std::to_wstring(I(scan_, "errors")));
        Stat(ui, x + 4 * sw, sy, sw, L"Data scanned", FormatBytes(static_cast<uint64_t>(I(scan_, "bytes"))));
        Stat(ui, x + 5 * sw, sy, sw, L"Elapsed", started ? FormatDuration(elapsed) : L"-");
        if (running) {
            TextStyle ts;
            ts.size = 11.5f;
            ts.mono = true;
            ui.g.Text(W(scan_, "currentPath"), Rect{x, r.Bottom() - 26, r.w - 48, 18}, theme::kTextMuted, ts);
        }
    }

    json scan_ = json::object();
    json history_ = json::array();
    std::wstring customPath_;
    TableState table_;
};

}  // namespace

std::unique_ptr<Page> CreateScansPage(App& app) { return std::make_unique<ScansPage>(app); }

}  // namespace bastion::console
