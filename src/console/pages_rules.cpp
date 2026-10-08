// Bastion console - Rules page (Sigma for EDR, YARA for EPP).
#include <algorithm>

#include "../common/text.h"
#include "app.h"

namespace bastion::console {

using namespace ui;

namespace {

class RulesPage : public Page {
public:
    using Page::Page;
    const wchar_t* Title() const override { return L"Rules"; }
    const wchar_t* Subtitle() const override { return L"Detection content: Sigma rules drive EDR, YARA rules drive file scanning"; }

    void OnShow() override { Load(); }
    void OnEvent(const std::string& topic, const json&) override {
        if (topic == "rules") Load();
    }

    void Paint(UI& ui, Rect area) override {
        Rect toolbar = area.TakeTop(40);
        area.TakeTop(10);
        int m = ui.Segmented(MakeId("rules-mode"), Rect{toolbar.x, toolbar.y + 2, 320, 36}, {L"Sigma  (EDR)", L"YARA  (EPP)"},
                             mode_);
        if (m >= 0 && m != mode_) {
            mode_ = m;
            selected_ = -1;
            table_.selected = -1;
        }
        float x = toolbar.Right();
        float w1 = ui.ButtonWidth(L"Import rule file", icon::kImport);
        if (ui.Button(MakeId("rules-import"), Rect{x - w1, toolbar.y + 2, w1, 36}, L"Import rule file", ButtonStyle::Primary,
                      icon::kImport))
            Import();
        x -= w1 + 10;
        float w2 = ui.ButtonWidth(L"Reload", icon::kRefresh);
        if (ui.Button(MakeId("rules-reload"), Rect{x - w2, toolbar.y + 2, w2, 36}, L"Reload", ButtonStyle::Secondary,
                      icon::kRefresh)) {
            app_.Request("rules.reload", json::object(), [this](bool ok, const json& d, const std::string& e) {
                if (ok) {
                    rules_ = d;
                    app_.Toast(L"Rules recompiled", ToastKind::Success);
                } else {
                    app_.Toast(text::Widen(e), ToastKind::Error);
                }
            });
        }
        x -= w2 + 10;
        float w3 = ui.ButtonWidth(L"Open folder", icon::kFolder);
        std::wstring folder = mode_ == 0 ? W(rules_.value("paths", json::object()), "customSigma")
                                         : W(rules_.value("paths", json::object()), "customYara");
        if (ui.Button(MakeId("rules-folder"), Rect{x - w3, toolbar.y + 2, w3, 36}, L"Open folder", ButtonStyle::Ghost,
                      icon::kFolder, !folder.empty()))
            app_.OpenFolder(folder);

        // summary strip
        Rect info = area.TakeTop(46);
        area.TakeTop(8);
        ui.g.FillRound(info, 8, theme::kAccentSoft);
        ui.g.Icon(icon::kInfoGlyph, Rect{info.x + 12, info.y, 20, info.h}, theme::kAccentHover, 14);
        std::wstring summary;
        if (mode_ == 0) {
            size_t total = rules_.value("sigma", json::array()).size(), active = 0, unsupported = 0;
            for (const auto& r : rules_.value("sigma", json::array())) {
                if (!r.value("supported", false)) ++unsupported;
                else if (r.value("enabled", true)) ++active;
            }
            summary = std::to_wstring(active) + L" active of " + std::to_wstring(total) + L" Sigma rules (" +
                      std::to_wstring(unsupported) + L" unsupported). Custom rules: " + folder +
                      L"  \x2014 only 'process_creation' rules apply.";
        } else {
            summary = std::to_wstring(I(rules_.value("yara", json::object()), "ruleCount")) +
                      L" active YARA rules. Custom rules: " + folder + L"  \x2014 files matching a rule are deleted.";
        }
        ui.g.Text(summary, Rect{info.x + 40, info.y, info.w - 52, info.h}, theme::kText, 12.5f);

        Rect tableRect = area;
        if (selected_ >= 0) {
            Rect drawer = tableRect.TakeRight(420);
            tableRect.TakeRight(theme::kGap);
            if (mode_ == 0) PaintSigmaDetail(ui, drawer);
            else PaintYaraDetail(ui, drawer);
        }
        if (mode_ == 0) PaintSigmaTable(ui, tableRect);
        else PaintYaraTable(ui, tableRect);
    }

private:
    void Load() {
        app_.Request("rules.list", json::object(), [this](bool ok, const json& d, const std::string&) {
            if (ok) rules_ = d;
        });
    }

    void SetEnabled(const std::string& kind, const std::string& id, bool enabled) {
        app_.Request("rules.setEnabled", json{{"kind", kind}, {"id", id}, {"enabled", enabled}},
                     [this, enabled](bool ok, const json&, const std::string& e) {
                         if (!ok) app_.Toast(text::Widen(e), ToastKind::Error);
                         else app_.Toast(enabled ? L"Rule enabled" : L"Rule disabled", ToastKind::Success);
                         Load();
                     });
    }

    void Import() {
        std::wstring path = app_.PickFile(L"Import a YARA (.yar) or Sigma (.yml) rule file");
        if (path.empty()) return;
        std::string content;
        if (!win::ReadFileBytes(path, content, 2u << 20)) {
            app_.Toast(L"Cannot read the file (max 2 MB)", ToastKind::Error);
            return;
        }
        std::wstring name = FileNameOf(path);
        std::wstring lower = text::Lower(name);
        auto ends = [&](const wchar_t* ext) {
            size_t n = wcslen(ext);
            return lower.size() > n && lower.compare(lower.size() - n, n, ext) == 0;
        };
        std::string kind = (ends(L".yar") || ends(L".yara")) ? "yara" : (ends(L".yml") || ends(L".yaml")) ? "sigma" : "";
        if (kind.empty()) {
            app_.Toast(L"Unsupported file type: use .yar/.yara or .yml/.yaml", ToastKind::Error);
            return;
        }
        app_.Request("rules.import", json{{"kind", kind}, {"name", text::Narrow(name)}, {"content", content}},
                     [this, name, kind](bool ok, const json& d, const std::string& e) {
                         if (!ok) {
                             ModalSpec spec;
                             spec.title = L"Import failed";
                             spec.message = name + L"\n\n" + text::Widen(e);
                             spec.cancelLabel = L"Close";
                             spec.confirmLabel = L"OK";
                             spec.onConfirm = [](const std::vector<std::wstring>&) { return std::wstring(); };
                             app_.ShowModal(std::move(spec));
                             return;
                         }
                         std::wstring msg = L"Imported " + name;
                         if (d.contains("warnings") && !d["warnings"].empty())
                             msg += L" (" + std::to_wstring(d["warnings"].size()) + L" unsupported rule(s) skipped)";
                         app_.Toast(msg, ToastKind::Success);
                         mode_ = kind == "yara" ? 1 : 0;
                         Load();
                     });
    }

    void RemoveRuleFile(const std::string& kind, const std::wstring& name) {
        app_.Confirm(L"Delete rule file?", L"Remove the custom rule file " + name + L"? Its rules stop being applied immediately.",
                     L"Delete", true, [this, kind, name] {
                         app_.Request("rules.delete", json{{"kind", kind}, {"name", text::Narrow(name)}},
                                      [this](bool ok, const json&, const std::string& e) {
                                          if (ok) app_.Toast(L"Rule file deleted", ToastKind::Success);
                                          else app_.Toast(text::Widen(e), ToastKind::Error);
                                          selected_ = -1;
                                          table_.selected = -1;
                                          Load();
                                      });
                     });
    }

    // ------------------------------------------------------------------ Sigma

    void PaintSigmaTable(UI& ui, const Rect& r) {
        json rules = rules_.value("sigma", json::array());
        static const std::vector<Column> cols = {{L"ON", 70},     {L"LEVEL", 104}, {L"TITLE", -2.2f},
                                                 {L"STATUS", 120}, {L"SOURCE", -1.2f}, {L"TECHNIQUES", -1}};
        int clicked = ui.Table(MakeId("sigma-table"), table_, r, cols, static_cast<int>(rules.size()),
                               [&](int row, int col, const Rect& c, bool) {
                                   const json& rule = rules[static_cast<size_t>(row)];
                                   bool supported = rule.value("supported", false);
                                   switch (col) {
                                       case 0: {
                                           bool on = rule.value("enabled", true);
                                           if (ui.Toggle(MakeId(S(rule, "id").c_str(), 31), c.x, c.CenterY() - 11, on, supported))
                                               SetEnabled("sigma", S(rule, "id"), on);
                                           break;
                                       }
                                       case 1: {
                                           std::string lvl = S(rule, "level");
                                           ui.Badge(c.x, c.CenterY(), SeverityLabel(lvl), SeverityColor(lvl));
                                           break;
                                       }
                                       case 2:
                                           ui.g.Text(W(rule, "title"), c, supported ? theme::kText : theme::kTextMuted, 13.0f,
                                                     DWRITE_FONT_WEIGHT_SEMI_BOLD);
                                           break;
                                       case 3: {
                                           std::wstring st = !supported ? L"Unsupported"
                                                             : rule.value("enabled", true) ? L"Active"
                                                                                           : L"Disabled";
                                           D2D1_COLOR_F color = !supported ? theme::kWarning
                                                                : rule.value("enabled", true) ? theme::kSuccess
                                                                                              : theme::kTextMuted;
                                           ui.Badge(c.x, c.CenterY(), st, color);
                                           break;
                                       }
                                       case 4:
                                           ui.g.Text(W(rule, "source"), c, theme::kTextSecondary, 12.5f);
                                           break;
                                       case 5: {
                                           std::wstring techs;
                                           for (const auto& t : rule.value("tags", json::array())) {
                                               std::string tag = t.get<std::string>();
                                               if (tag.rfind("attack.t", 0) == 0) {
                                                   if (!techs.empty()) techs += L", ";
                                                   std::wstring id = text::Widen(tag.substr(7));
                                                   for (auto& ch : id) ch = static_cast<wchar_t>(towupper(ch));
                                                   techs += id;
                                               }
                                           }
                                           ui.g.Text(techs, c, theme::kTextSecondary, 12.0f);
                                           break;
                                       }
                                   }
                               });
        if (clicked >= 0) {
            selected_ = clicked;
            drawerScroll_.offset = 0;
        }
    }

    void PaintSigmaDetail(UI& ui, Rect r) {
        json rules = rules_.value("sigma", json::array());
        if (selected_ >= static_cast<int>(rules.size())) {
            selected_ = -1;
            return;
        }
        const json& rule = rules[static_cast<size_t>(selected_)];
        ui.Card(r);
        Rect head = r.TakeTop(56);
        std::string lvl = S(rule, "level");
        float bx = head.x + 20;
        bx += ui.Badge(bx, head.y + 28, SeverityLabel(lvl), SeverityColor(lvl), true) + 8;
        ui.Badge(bx, head.y + 28, rule.value("builtin", false) ? L"Built-in" : L"Custom", theme::kAccentHover);
        if (ui.IconButton(MakeId("sigma-close"), Rect{head.Right() - 44, head.y + 12, 32, 32}, icon::kCancel)) {
            selected_ = -1;
            return;
        }
        bool custom = !rule.value("builtin", false);
        Rect actions = r.TakeBottom(custom ? 68.0f : 0.0f);
        if (custom) {
            ui.g.Line(actions.x, actions.y, actions.Right(), actions.y, theme::kBorder);
            std::wstring source = W(rule, "source");
            std::wstring file = FileNameOf(source);
            if (ui.Button(MakeId("sigma-delete"), Rect{actions.x + 20, actions.y + 16, actions.w - 40, 38}, L"Delete rule file",
                          ButtonStyle::Danger, icon::kDelete))
                RemoveRuleFile("sigma", file);
        }
        ui.BeginScroll(MakeId("sigma-drawer"), drawerScroll_, r);
        float x = r.x + 20, w = r.w - 44, y = r.y - drawerScroll_.offset + 4;
        TextStyle title;
        title.size = 16.0f;
        title.weight = DWRITE_FONT_WEIGHT_SEMI_BOLD;
        title.wrap = true;
        title.valign = Align::Leading;
        float th = std::max(24.0f, ui.g.MeasureWrapped(W(rule, "title"), w, 16.0f));
        ui.g.Text(W(rule, "title"), Rect{x, y, w, th + 4}, theme::kText, title);
        y += th + 16;
        if (!rule.value("supported", false)) {
            y += DetailField(ui, x, y, w, L"Why this rule is not applied", W(rule, "error"));
        } else {
            bool on = rule.value("enabled", true);
            ui.g.Text(L"Enabled", Rect{x, y, w, 22}, theme::kText, 13.0f);
            if (ui.Toggle(MakeId("sigma-detail-toggle"), x + w - 40, y, on)) SetEnabled("sigma", S(rule, "id"), on);
            y += 36;
        }
        if (!W(rule, "description").empty()) y += DetailField(ui, x, y, w, L"Description", W(rule, "description"));
        y += DetailField(ui, x, y, w, L"Rule ID", W(rule, "id"), true);
        y += DetailField(ui, x, y, w, L"Source", W(rule, "source"), true);
        if (!W(rule, "author").empty()) y += DetailField(ui, x, y, w, L"Author", W(rule, "author"));
        if (!W(rule, "status").empty()) y += DetailField(ui, x, y, w, L"Maturity", Capitalize(S(rule, "status")));
        std::wstring tags;
        for (const auto& t : rule.value("tags", json::array())) {
            if (!tags.empty()) tags += L"\n";
            tags += text::Widen(t.get<std::string>());
        }
        if (!tags.empty()) y += DetailField(ui, x, y, w, L"Tags", tags, true);
        ui.EndScroll(drawerScroll_, y + drawerScroll_.offset - r.y + 12);
    }

    // ------------------------------------------------------------------ YARA

    void PaintYaraTable(UI& ui, const Rect& r) {
        json files = rules_.value("yara", json::object()).value("files", json::array());
        static const std::vector<Column> cols = {{L"STATUS", 110}, {L"FILE", -1.4f}, {L"SOURCE", 100}, {L"RULES", 90},
                                                 {L"DETAILS", -2}};
        int clicked = ui.Table(MakeId("yara-table"), table_, r, cols, static_cast<int>(files.size()),
                               [&](int row, int col, const Rect& c, bool) {
                                   const json& f = files[static_cast<size_t>(row)];
                                   bool ok = f.value("ok", false);
                                   switch (col) {
                                       case 0:
                                           ui.Badge(c.x, c.CenterY(), ok ? L"Loaded" : L"Error", ok ? theme::kSuccess : theme::kDanger);
                                           break;
                                       case 1:
                                           ui.g.Text(W(f, "name"), c, theme::kText, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
                                           break;
                                       case 2:
                                           ui.g.Text(f.value("builtin", false) ? L"Built-in" : L"Custom", c, theme::kTextSecondary, 12.5f);
                                           break;
                                       case 3:
                                           ui.g.Text(std::to_wstring(f.value("rules", json::array()).size()), c, theme::kTextSecondary, 12.5f);
                                           break;
                                       case 4: {
                                           std::wstring d;
                                           if (!ok) {
                                               d = W(f, "error");
                                           } else {
                                               for (const auto& rule : f.value("rules", json::array())) {
                                                   if (!d.empty()) d += L", ";
                                                   d += W(rule, "name");
                                               }
                                           }
                                           ui.g.Text(d, c, ok ? theme::kTextSecondary : theme::kDanger, 12.0f);
                                           break;
                                       }
                                   }
                               });
        if (clicked >= 0) {
            selected_ = clicked;
            drawerScroll_.offset = 0;
        }
    }

    void PaintYaraDetail(UI& ui, Rect r) {
        json files = rules_.value("yara", json::object()).value("files", json::array());
        if (selected_ >= static_cast<int>(files.size())) {
            selected_ = -1;
            return;
        }
        const json& f = files[static_cast<size_t>(selected_)];
        ui.Card(r);
        Rect head = r.TakeTop(56);
        ui.g.Text(W(f, "name"), Rect{head.x + 20, head.y + 14, head.w - 80, 28}, theme::kText, 16.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
        if (ui.IconButton(MakeId("yara-close"), Rect{head.Right() - 44, head.y + 12, 32, 32}, icon::kCancel)) {
            selected_ = -1;
            return;
        }
        bool custom = !f.value("builtin", false);
        Rect actions = r.TakeBottom(custom ? 68.0f : 0.0f);
        if (custom) {
            ui.g.Line(actions.x, actions.y, actions.Right(), actions.y, theme::kBorder);
            if (ui.Button(MakeId("yara-delete"), Rect{actions.x + 20, actions.y + 16, actions.w - 40, 38}, L"Delete rule file",
                          ButtonStyle::Danger, icon::kDelete))
                RemoveRuleFile("yara", W(f, "name"));
        }
        ui.BeginScroll(MakeId("yara-drawer"), drawerScroll_, r);
        float x = r.x + 20, w = r.w - 44, y = r.y - drawerScroll_.offset + 4;
        y += DetailField(ui, x, y, w, L"Path", W(f, "path"), true);
        if (!f.value("ok", false)) {
            y += DetailField(ui, x, y, w, L"Compilation error", W(f, "error"), true);
        } else {
            y += SectionTitle(ui, x, y, w, L"RULES");
            for (const auto& rule : f.value("rules", json::array())) {
                Rect row{x - 8, y, w + 16, 40};
                ui.g.FillRound(row, 8, theme::kCardRaised);
                ui.g.Text(W(rule, "name"), Rect{x + 4, y, w - 60, 40}, theme::kText, 13.0f);
                bool on = rule.value("enabled", true);
                if (ui.Toggle(MakeId(S(rule, "name").c_str(), 91), x + w - 44, y + 9, on)) SetEnabled("yara", S(rule, "name"), on);
                y += 46;
            }
        }
        ui.EndScroll(drawerScroll_, y + drawerScroll_.offset - r.y + 12);
    }

    json rules_ = json::object();
    int mode_ = 0;
    int selected_ = -1;
    TableState table_;
    ScrollState drawerScroll_;
};

}  // namespace

std::unique_ptr<Page> CreateRulesPage(App& app) { return std::make_unique<RulesPage>(app); }

}  // namespace bastion::console
