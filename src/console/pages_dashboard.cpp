// Bastion console - Dashboard page.
#include <algorithm>
#include <cmath>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

const char* kSeverities[] = {"critical", "high", "medium", "low", "informational"};

class DashboardPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Dashboard"; }
    const wchar_t* Subtitle() const override { return L"Protection overview for this endpoint"; }

    void OnShow() override { Load(); }
    void OnTick() override {
        if (++ticks_ % 20 == 0) Load();
    }
    void OnEvent(const std::string& topic, const json&) override {
        if (topic == "threat") Load();
    }

    void Paint(UI& ui, Rect area) override {
        ui.BeginScroll(MakeId("dash-scroll"), scroll_, area);
        float y = area.y - scroll_.offset;
        float w = area.w - 12;
        Rect row{area.x, y, w, 112};
        PaintKpis(ui, row);
        y += 112 + theme::kGap;
        PaintProtection(ui, Rect{area.x, y, w, 156});
        y += 156 + theme::kGap;
        float leftW = std::floor((w - theme::kGap) * 0.64f);
        float rightW = w - theme::kGap - leftW;
        PaintChart(ui, Rect{area.x, y, leftW, 300});
        PaintDonut(ui, Rect{area.x + leftW + theme::kGap, y, rightW, 300});
        y += 300 + theme::kGap;
        PaintRecent(ui, Rect{area.x, y, leftW, 330});
        PaintScanCard(ui, Rect{area.x + leftW + theme::kGap, y, rightW, 330});
        y += 330;
        ui.EndScroll(scroll_, y - (area.y - scroll_.offset));
    }

private:
    void Load() {
        if (loading_) return;
        loading_ = true;
        app_.Request("dashboard", json{{"days", 14}}, [this](bool ok, const json& data, const std::string&) {
            loading_ = false;
            if (ok) dash_ = data;
        });
    }

    void Kpi(UI& ui, const Rect& r, wchar_t glyph, const D2D1_COLOR_F& color, const std::wstring& value,
             const std::wstring& label, const std::wstring& sub) {
        ui.Card(r);
        Rect ic{r.x + 20, r.y + 22, 40, 40};
        D2D1_COLOR_F soft = color;
        soft.a = 0.16f;
        ui.g.FillRound(ic, 10, soft);
        ui.g.Icon(glyph, ic, color, 17);
        ui.g.Text(label, Rect{ic.Right() + 14, r.y + 18, r.w - 90, 20}, theme::kTextSecondary, 12.5f);
        ui.g.Text(value, Rect{ic.Right() + 14, r.y + 38, r.w - 90, 34}, theme::kText, 26.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        ui.g.Text(sub, Rect{r.x + 20, r.Bottom() - 32, r.w - 40, 18}, theme::kTextMuted, 11.5f);
    }

    void PaintKpis(UI& ui, Rect r) {
        const json& st = app_.Status();
        json c = st.value("counters", json::object());
        float w = (r.w - 3 * theme::kGap) / 4;
        int64_t active = I(c, "threatsActive");
        Kpi(ui, Rect{r.x, r.y, w, r.h}, icon::kWarning, active ? theme::kDanger : theme::kSuccess,
            std::to_wstring(active), L"Active threats", active ? L"Unresolved, requires review" : L"No unresolved threats");
        Kpi(ui, Rect{r.x + (w + theme::kGap), r.y, w, r.h}, icon::kBug, theme::kSevHigh,
            std::to_wstring(I(c, "threats24h")), L"Detections (24h)", L"Behavioral, static and tamper");
        Kpi(ui, Rect{r.x + 2 * (w + theme::kGap), r.y, w, r.h}, icon::kShield, theme::kAccent,
            std::to_wstring(I(c, "processesBlocked")), L"Executions prevented", L"Blocked before running (since start)");
        Kpi(ui, Rect{r.x + 3 * (w + theme::kGap), r.y, w, r.h}, icon::kActivity, theme::kInfo,
            std::to_wstring(I(c, "eventsToday")), L"Process events (24h)", L"Process creations analysed");
    }

    void Chip(UI& ui, const Rect& r, bool good, const std::wstring& label, const std::wstring& value) {
        ui.g.FillRound(r, 8, theme::kCardRaised);
        D2D1_COLOR_F c = good ? theme::kSuccess : theme::kWarning;
        ui.g.Icon(good ? icon::kCheck : icon::kWarning, Rect{r.x + 10, r.y, 20, r.h}, c, 12);
        ui.g.Text(label, Rect{r.x + 36, r.y + 6, r.w - 44, 18}, theme::kTextSecondary, 11.5f);
        ui.g.Text(value, Rect{r.x + 36, r.y + 23, r.w - 44, 20}, theme::kText, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    }

    void PaintProtection(UI& ui, Rect r) {
        const json& st = app_.Status();
        json policy = st.value("policy", json::object());
        json driver = st.value("driver", json::object());
        bool kernel = driver.value("connected", false);
        bool prot = st.value("protected", false);
        bool protect = policy.value("protectMode", true);
        D2D1_COLOR_F color = prot && protect ? theme::kSuccess : kernel ? theme::kWarning : theme::kDanger;
        std::wstring title = prot && protect ? L"Your endpoint is protected"
                             : kernel        ? L"Protection needs attention"
                                             : L"Protection degraded";
        std::wstring detail = prot && protect
                                  ? L"Real-time prevention, file scanning and anti-tamper protection are active."
                              : !kernel ? L"The kernel sensor is not loaded. Telemetry comes from ETW and self-protection is off."
                              : !protect ? L"Detect mode: threats are reported but not blocked."
                                         : L"Tamper protection is disabled or maintenance mode is active.";
        ui.Card(r);
        D2D1_COLOR_F soft = color;
        soft.a = 0.14f;
        Rect shield{r.x + 24, r.y + 28, 64, 64};
        ui.g.FillRound(shield, 16, soft);
        ui.g.Icon(prot && protect ? icon::kShield : icon::kWarning, shield, color, 28);
        float textW = std::min(330.0f, r.w * 0.30f);
        ui.g.Text(title, Rect{shield.Right() + 18, r.y + 30, textW, 28}, theme::kText, 18.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        TextStyle ts;
        ts.size = 12.5f;
        ts.wrap = true;
        ts.valign = Align::Leading;
        ui.g.Text(detail, Rect{shield.Right() + 18, r.y + 62, textW, 60}, theme::kTextSecondary, ts);

        // component chips (2 rows x 3)
        float gx = shield.Right() + 18 + textW + 20;
        float gw = r.Right() - 20 - gx;
        if (gw < 300) return;
        float cw = (gw - 2 * 10) / 3, ch = 50;
        json rules = st.value("rules", json::object());
        std::wstring sched = L"Off";
        if (policy.value("scheduledScan", false)) {
            wchar_t buf[48];
            swprintf(buf, 48, L"%ls daily %02lld:%02lld", Capitalize(S(policy, "scheduledScanType")).c_str(),
                     static_cast<long long>(I(policy, "scheduledScanHour")),
                     static_cast<long long>(I(policy, "scheduledScanMinute")));
            sched = buf;
        }
        struct ChipData {
            bool good;
            std::wstring label, value;
        } chips[6] = {
            {kernel, L"Kernel sensor", kernel ? L"Connected" : L"Not loaded"},
            {protect && policy.value("preventionVerdicts", true), L"EDR response",
             protect ? (policy.value("preventionVerdicts", true) ? L"Pre-execution block" : L"Kill on detection")
                     : L"Detect only"},
            {prot, L"Tamper protection", policy.value("tamperProtection", true) ? (prot ? L"Enforced" : L"Not enforced") : L"Disabled"},
            {policy.value("onExecuteScan", true), L"On-execute scanning", policy.value("onExecuteScan", true) ? L"On" : L"Off"},
            {I(rules, "sigma") + I(rules, "yara") > 0, L"Rules loaded",
             std::to_wstring(I(rules, "sigma")) + L" Sigma, " + std::to_wstring(I(rules, "yara")) + L" YARA"},
            {policy.value("scheduledScan", false), L"Scheduled scan", sched},
        };
        for (int i = 0; i < 6; ++i) {
            float cx = gx + static_cast<float>(i % 3) * (cw + 10);
            float cy = r.y + 24 + static_cast<float>(i / 3) * (ch + 10);
            Chip(ui, Rect{cx, cy, cw, ch}, chips[i].good, chips[i].label, chips[i].value);
        }
    }

    void PaintChart(UI& ui, Rect r) {
        ui.Card(r);
        ui.g.Text(L"Detections \x2014 last 14 days", Rect{r.x + 20, r.y + 16, r.w - 40, 22}, theme::kText, 14.0f,
                  DWRITE_FONT_WEIGHT_SEMI_BOLD);
        // legend
        float lx = r.Right() - 20;
        for (int i = 3; i >= 0; --i) {
            std::wstring name = SeverityLabel(kSeverities[i]);
            float tw = ui.g.MeasureText(name, 11.5f) + 22;
            lx -= tw;
            ui.g.Circle(lx + 5, r.y + 27, 4, SeverityColor(kSeverities[i]));
            ui.g.Text(name, Rect{lx + 13, r.y + 18, tw, 18}, theme::kTextSecondary, 11.5f);
        }
        json days = dash_.value("days", json::array());
        Rect plot{r.x + 48, r.y + 56, r.w - 68, r.h - 96};
        int64_t maxV = 1;
        for (const auto& d : days) maxV = std::max(maxV, I(d, "total"));
        // nice ceiling
        int64_t step = maxV <= 4 ? 1 : maxV <= 10 ? 2 : maxV <= 25 ? 5 : maxV <= 50 ? 10 : (maxV / 50 + 1) * 10;
        int64_t top = ((maxV + step - 1) / step) * step;
        for (int64_t v = 0; v <= top; v += step) {
            float gy = plot.Bottom() - plot.h * static_cast<float>(v) / static_cast<float>(top);
            ui.g.Line(plot.x, gy, plot.Right(), gy, v == 0 ? theme::kBorderStrong : theme::kBorder, 1.0f);
            ui.g.Text(std::to_wstring(v), Rect{r.x + 8, gy - 9, 32, 18}, theme::kTextMuted, 11.0f, DWRITE_FONT_WEIGHT_NORMAL,
                      Align::Trailing);
        }
        if (days.empty()) {
            ui.g.Text(L"No data yet", plot, theme::kTextMuted, 13.0f, DWRITE_FONT_WEIGHT_NORMAL, Align::Center);
            return;
        }
        float slot = plot.w / static_cast<float>(days.size());
        float barW = std::min(28.0f, slot * 0.56f);
        int hovered = -1;
        for (size_t i = 0; i < days.size(); ++i) {
            const json& d = days[i];
            float bx = plot.x + slot * static_cast<float>(i) + (slot - barW) / 2;
            float by = plot.Bottom();
            Id bid = MakeId("dash-bar", i);
            ui.Region(bid, Rect{plot.x + slot * static_cast<float>(i), plot.y, slot, plot.h}, Cursor::Arrow);
            if (ui.Hot(bid)) {
                hovered = static_cast<int>(i);
                ui.g.FillRound(Rect{plot.x + slot * static_cast<float>(i) + 2, plot.y, slot - 4, plot.h}, 6,
                               Rgb(0xFFFFFF, 0.03f));
            }
            for (int s = 4; s >= 0; --s) {
                int64_t n = I(d, kSeverities[s]);
                if (n <= 0) continue;
                float h = plot.h * static_cast<float>(n) / static_cast<float>(top);
                by -= h;
                ui.g.FillRound(Rect{bx, by, barW, h}, 3, SeverityColor(kSeverities[s]));
            }
            if (I(d, "total") == 0) ui.g.FillRound(Rect{bx, plot.Bottom() - 3, barW, 3}, 1.5f, theme::kBorderStrong);
            if (i % 2 == days.size() % 2 || days.size() <= 8) {
                std::wstring label = W(d, "date");
                if (label.size() >= 10) label = label.substr(5);
                ui.g.Text(label, Rect{plot.x + slot * static_cast<float>(i) - 10, plot.Bottom() + 8, slot + 20, 16},
                          theme::kTextMuted, 10.5f, DWRITE_FONT_WEIGHT_NORMAL, Align::Center);
            }
        }
        if (hovered >= 0) {
            const json& d = days[static_cast<size_t>(hovered)];
            float tx = std::min(plot.Right() - 160, plot.x + slot * static_cast<float>(hovered) + slot);
            Rect tip{tx, plot.y + 4, 160, 132};
            ui.g.FillRound(tip, 8, theme::kCardRaised);
            ui.g.StrokeRound(tip, 8, theme::kBorderStrong);
            ui.g.Text(W(d, "date"), Rect{tip.x + 12, tip.y + 8, tip.w - 24, 18}, theme::kText, 12.0f,
                      DWRITE_FONT_WEIGHT_SEMI_BOLD);
            for (int s = 0; s < 4; ++s) {
                float ly = tip.y + 30 + static_cast<float>(s) * 18;
                ui.g.Circle(tip.x + 16, ly + 9, 4, SeverityColor(kSeverities[s]));
                ui.g.Text(SeverityLabel(kSeverities[s]), Rect{tip.x + 26, ly, 80, 18}, theme::kTextSecondary, 11.5f);
                ui.g.Text(std::to_wstring(I(d, kSeverities[s])), Rect{tip.x + 26, ly, tip.w - 40, 18}, theme::kText, 11.5f,
                          DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Trailing);
            }
            ui.g.Text(std::to_wstring(I(d, "events")) + L" process events", Rect{tip.x + 12, tip.y + 106, tip.w - 24, 18},
                      theme::kTextMuted, 11.0f);
        }
    }

    void PaintDonut(UI& ui, Rect r) {
        ui.Card(r);
        ui.g.Text(L"By severity", Rect{r.x + 20, r.y + 16, r.w - 40, 22}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        json sev = dash_.value("severity", json::object());
        int64_t total = 0;
        for (const char* s : kSeverities) total += I(sev, s);
        float radius = std::min(r.w * 0.22f, 70.0f);
        float cx = r.x + 28 + radius, cy = r.y + 56 + (r.h - 76) / 2;
        ui.g.Ring(cx, cy, radius, 18, 0, 360, theme::kCardRaised);
        if (total > 0) {
            float start = 0;
            for (const char* s : kSeverities) {
                int64_t n = I(sev, s);
                if (n <= 0) continue;
                float sweep = 360.0f * static_cast<float>(n) / static_cast<float>(total);
                ui.g.Ring(cx, cy, radius, 18, start + 1.0f, std::max(0.5f, sweep - 2.0f), SeverityColor(s));
                start += sweep;
            }
        }
        ui.g.Text(std::to_wstring(total), Rect{cx - radius, cy - 20, radius * 2, 30}, theme::kText, 24.0f,
                  DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
        ui.g.Text(L"threats", Rect{cx - radius, cy + 8, radius * 2, 18}, theme::kTextMuted, 11.5f, DWRITE_FONT_WEIGHT_NORMAL,
                  Align::Center);
        float lx = cx + radius + 32, ly = cy - 54;
        for (int i = 0; i < 5; ++i) {
            ui.g.FillRound(Rect{lx, ly + 5, 10, 10}, 3, SeverityColor(kSeverities[i]));
            ui.g.Text(SeverityLabel(kSeverities[i]), Rect{lx + 18, ly, 90, 20}, theme::kTextSecondary, 12.5f);
            ui.g.Text(std::to_wstring(I(sev, kSeverities[i])), Rect{lx + 18, ly, r.Right() - lx - 40, 20}, theme::kText, 12.5f,
                      DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Trailing);
            ly += 24;
        }
    }

    void PaintRecent(UI& ui, Rect r) {
        ui.Card(r);
        ui.g.Text(L"Recent threats", Rect{r.x + 20, r.y + 16, r.w - 140, 22}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        if (ui.Link(MakeId("dash-all-threats"), Rect{r.Right() - 90, r.y + 16, 76, 22}, L"View all \x203A"))
            app_.Navigate(kThreats);
        json recent = dash_.value("recent", json::array());
        if (recent.empty()) {
            EmptyState(ui, Rect{r.x, r.y + 40, r.w, r.h - 40}, icon::kShield, L"No threats detected",
                       L"Detections from Sigma, YARA and anti-tamper appear here.");
            return;
        }
        float y = r.y + 50;
        for (size_t i = 0; i < recent.size() && y + 44 <= r.Bottom() - 8; ++i) {
            const json& t = recent[i];
            Rect row{r.x + 10, y, r.w - 20, 44};
            Id rid = MakeId("dash-recent", static_cast<uint64_t>(I(t, "id")));
            ui.Region(rid, row);
            if (ui.Hot(rid)) ui.g.FillRound(row, 8, theme::kRowHover);
            std::string sev = S(t, "severity");
            ui.g.FillRound(Rect{row.x + 10, row.y + 12, 4, 20}, 2, SeverityColor(sev));
            float right = row.Right() - 10;
            std::wstring action = ActionLabel(S(t, "action"));
            float aw = ui.BadgeWidth(action);
            ui.Badge(right - aw, row.CenterY(), action, ActionColor(S(t, "action")));
            right -= aw + 12;
            std::wstring ago = FormatAgo(I(t, "ts"));
            ui.g.Text(ago, Rect{right - 80, row.y, 80, row.h}, theme::kTextMuted, 11.5f, DWRITE_FONT_WEIGHT_NORMAL,
                      Align::Trailing);
            right -= 92;
            ui.g.Text(W(t, "ruleName"), Rect{row.x + 26, row.y + 5, right - row.x - 26, 20}, theme::kText, 13.0f,
                      DWRITE_FONT_WEIGHT_SEMI_BOLD);
            ui.g.Text(EngineLabel(S(t, "engine")) + L" \x00B7 " + FileNameOf(W(t, "path")),
                      Rect{row.x + 26, row.y + 23, right - row.x - 26, 18}, theme::kTextSecondary, 11.5f);
            if (ui.Clicked(rid)) app_.OpenThreat(I(t, "id"));
            y += 46;
        }
    }

    void PaintScanCard(UI& ui, Rect r) {
        ui.Card(r);
        ui.g.Text(L"File scanning", Rect{r.x + 20, r.y + 16, r.w - 40, 22}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        const json& st = app_.Status();
        json scan = st.value("scan", json::object());
        float y = r.y + 52;
        if (scan.value("running", false)) {
            ui.g.Text(L"Scan in progress", Rect{r.x + 20, y, r.w - 40, 20}, theme::kAccentHover, 13.0f,
                      DWRITE_FONT_WEIGHT_SEMI_BOLD);
            ui.ProgressBar(Rect{r.x + 20, y + 28, r.w - 40, 6}, -1);
            ui.g.Text(std::to_wstring(I(scan, "files")) + L" files scanned \x00B7 " + std::to_wstring(I(scan, "detections")) +
                          L" detections",
                      Rect{r.x + 20, y + 42, r.w - 40, 18}, theme::kTextSecondary, 12.0f);
            y += 74;
        } else if (st.contains("lastScan") && st["lastScan"].is_object()) {
            const json& last = st["lastScan"];
            ui.g.Text(L"Last scan", Rect{r.x + 20, y, r.w - 40, 18}, theme::kTextMuted, 11.5f);
            ui.g.Text(Capitalize(S(last, "type")) + L" scan \x00B7 " + FormatAgo(I(last, "started")),
                      Rect{r.x + 20, y + 18, r.w - 40, 22}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
            ui.g.Text(std::to_wstring(I(last, "files")) + L" files \x00B7 " + std::to_wstring(I(last, "detections")) +
                          L" detections \x00B7 " + Capitalize(S(last, "status")),
                      Rect{r.x + 20, y + 42, r.w - 40, 18}, theme::kTextSecondary, 12.0f);
            y += 74;
        } else {
            ui.g.Text(L"No scan has been run yet.", Rect{r.x + 20, y, r.w - 40, 20}, theme::kTextSecondary, 13.0f);
            y += 40;
        }
        y += 8;
        float bw = (r.w - 40 - 10) / 2;
        bool running = scan.value("running", false);
        if (ui.Button(MakeId("dash-quick"), Rect{r.x + 20, y, bw, 38}, L"Quick scan", ButtonStyle::Primary, icon::kQuickScan,
                      !running))
            Start("quick");
        if (ui.Button(MakeId("dash-full"), Rect{r.x + 30 + bw, y, bw, 38}, L"Full scan", ButtonStyle::Secondary,
                      icon::kFullScan, !running))
            Start("full");
        y += 58;
        ui.g.Line(r.x + 20, y, r.Right() - 20, y, theme::kBorder);
        y += 14;
        ui.g.Text(L"Self test", Rect{r.x + 20, y, r.w - 40, 18}, theme::kTextMuted, 11.5f);
        TextStyle ts;
        ts.size = 12.0f;
        ts.wrap = true;
        ts.valign = Align::Leading;
        ui.g.Text(L"Run \"bastionctl test edr\" or \"bastionctl test epp\" from an elevated prompt to verify detection "
                  L"and response end-to-end.",
                  Rect{r.x + 20, y + 20, r.w - 40, 60}, theme::kTextSecondary, ts);
    }

    void Start(const char* type) {
        app_.Request("scan.start", json{{"type", type}}, [this](bool ok, const json&, const std::string& err) {
            if (ok) {
                app_.Toast(L"Scan started", ToastKind::Success);
                app_.RefreshStatus();
                app_.Navigate(kScans);
            } else {
                app_.Toast(text::Widen(err), ToastKind::Error);
            }
        });
    }

    json dash_ = json::object();
    ScrollState scroll_;
    bool loading_ = false;
    int ticks_ = 0;
};

}  // namespace

std::unique_ptr<Page> CreateDashboardPage(App& app) { return std::make_unique<DashboardPage>(app); }

}  // namespace bastion::console
