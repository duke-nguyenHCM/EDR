// Bastion console - immediate-mode widget toolkit.
#include "widgets.h"

#include <commctrl.h>

#include <algorithm>
#include <cmath>

namespace bastion::ui {

Id MakeId(const char* label, uint64_t salt) {
    uint64_t h = 1469598103934665603ULL ^ (salt * 0x9E3779B97F4A7C15ULL);
    for (const char* p = label; *p; ++p) {
        h ^= static_cast<unsigned char>(*p);
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

UI::UI(Gfx& gfx, HWND window) : g(gfx), hwnd(window) {
    editBrush_ = CreateSolidBrush(RGB(0x15, 0x13, 0x2A));
    CreateEditFont();
}

UI::~UI() {
    for (auto& [id, e] : edits_)
        if (e.hwnd) DestroyWindow(e.hwnd);
    if (editFont_) DeleteObject(editFont_);
    if (editBrush_) DeleteObject(editBrush_);
}

void UI::CreateEditFont() {
    if (editFont_) DeleteObject(editFont_);
    int px = static_cast<int>(std::lround(13.5f * g.Scale()));
    editFont_ = CreateFontW(-px, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                            CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    for (auto& [id, e] : edits_)
        if (e.hwnd) SendMessageW(e.hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(editFont_), TRUE);
}

void UI::OnDpiChanged() {
    CreateEditFont();
    for (auto& [id, e] : edits_) e.lastRect = RECT{};
}

HBRUSH UI::EditBackgroundBrush() { return editBrush_; }

// ------------------------------------------------------------------ frame

void UI::BeginFrame() {
    lastRegions_.swap(regions_);
    regions_.clear();
    clipStack_.clear();
    layer_ = 0;
    modalActive_ = false;
    animate_ = false;
    clicked_ = pendingClick_;
    dblClicked_ = pendingDbl_;
    rightClicked_ = pendingRight_;
    pendingClick_ = pendingDbl_ = pendingRight_ = 0;
    wheel_ = pendingWheel_;
    pendingWheel_ = 0;
    key_ = pendingKey_;
    pendingKey_ = 0;
    for (auto& [id, e] : edits_) e.used = false;
}

void UI::EndFrame() {
    for (auto& [id, e] : edits_) {
        if (!e.used && e.hwnd && IsWindowVisible(e.hwnd)) ShowWindow(e.hwnd, SW_HIDE);
        e.enter = false;
    }
    if (focusRequest_) {
        auto it = edits_.find(focusRequest_);
        if (it != edits_.end() && it->second.hwnd && it->second.used) SetFocus(it->second.hwnd);
        focusRequest_ = 0;
    }
    clicked_ = dblClicked_ = rightClicked_ = 0;
    wheel_ = 0;
    // Hot may have changed because the layout changed under a still mouse.
    Id newHot = 0;
    int topLayer = modalOpen_ ? modalLayer_ : 0;
    for (auto it = regions_.rbegin(); it != regions_.rend(); ++it) {
        if (it->layer >= topLayer && it->rect.Contains(mx_, my_)) {
            newHot = it->id;
            break;
        }
    }
    hot_ = newHot;
}

// ------------------------------------------------------------------ input

bool UI::OnMouseMove(float x, float y) {
    mx_ = x;
    my_ = y;
    Id newHot = 0;
    int topLayer = modalOpen_ ? modalLayer_ : 0;
    for (auto it = regions_.rbegin(); it != regions_.rend(); ++it) {
        if (it->layer >= topLayer && it->rect.Contains(x, y)) {
            newHot = it->id;
            break;
        }
    }
    bool changed = newHot != hot_;
    hot_ = newHot;
    return changed || active_ != 0;
}

bool UI::OnMouseDown() {
    active_ = hot_;
    pressY_ = my_;
    if (active_) SetCapture(hwnd);
    // Clicking the canvas removes focus from native edits.
    if (GetFocus() != hwnd) SetFocus(hwnd);
    return true;
}

bool UI::OnMouseUp() {
    if (active_ && active_ == hot_) pendingClick_ = active_;
    active_ = 0;
    if (GetCapture() == hwnd) ReleaseCapture();
    return true;
}

bool UI::OnDoubleClick() {
    pendingDbl_ = hot_;
    return true;
}

bool UI::OnRightClick() {
    pendingRight_ = hot_;
    return hot_ != 0;
}

bool UI::OnWheel(float delta) {
    pendingWheel_ += delta;
    wheelX_ = mx_;
    wheelY_ = my_;
    return true;
}

void UI::OnMouseLeave() {
    mx_ = my_ = -1;
    hot_ = 0;
}

bool UI::OnKey(UINT vk) {
    pendingKey_ = vk;
    return true;
}

Cursor UI::CurrentCursor() const {
    for (auto it = regions_.rbegin(); it != regions_.rend(); ++it) {
        if (it->id == hot_) return it->cursor;
    }
    return Cursor::Arrow;
}

// ------------------------------------------------------------------ regions / clipping

Rect UI::ClipRect(const Rect& r) const {
    if (clipStack_.empty()) return r;
    const Rect& c = clipStack_.back();
    float x0 = std::max(r.x, c.x), y0 = std::max(r.y, c.y);
    float x1 = std::min(r.Right(), c.Right()), y1 = std::min(r.Bottom(), c.Bottom());
    if (x1 <= x0 || y1 <= y0) return Rect{0, 0, 0, 0};
    return Rect{x0, y0, x1 - x0, y1 - y0};
}

void UI::Region(Id id, const Rect& r, Cursor cursor) {
    Rect clipped = ClipRect(r);
    if (clipped.w <= 0 || clipped.h <= 0) return;
    regions_.push_back(RegionInfo{clipped, id, cursor, layer_});
}

void UI::PushClip(const Rect& r) {
    Rect c = clipStack_.empty() ? r : ClipRect(r);
    clipStack_.push_back(c);
    g.PushClip(c);
}

void UI::PopClip() {
    if (clipStack_.empty()) return;
    clipStack_.pop_back();
    g.PopClip();
}

void UI::BeginModal() {
    modalLayer_ = ++layer_;
    modalActive_ = true;
}

void UI::EndModal() { modalActive_ = false; }

// ------------------------------------------------------------------ widgets

float UI::ButtonWidth(const std::wstring& label, wchar_t glyph) {
    return g.MeasureText(label, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD) + 32.0f + (glyph ? 24.0f : 0.0f);
}

bool UI::Button(Id id, const Rect& r, const std::wstring& label, ButtonStyle style, wchar_t glyph, bool enabled) {
    if (enabled) Region(id, r);
    bool hot = enabled && Hot(id);
    bool pressed = enabled && Pressed(id);
    D2D1_COLOR_F bg = theme::kCardRaised, fg = theme::kText, border = theme::kBorder;
    switch (style) {
        case ButtonStyle::Primary:
            bg = pressed ? theme::kAccentPressed : hot ? theme::kAccentHover : theme::kAccent;
            fg = theme::kTextOnAccent;
            border = bg;
            break;
        case ButtonStyle::Danger:
            bg = pressed ? Rgb(0xC8323D) : hot ? Rgb(0xF2646D) : theme::kDanger;
            fg = theme::kTextOnAccent;
            border = bg;
            break;
        case ButtonStyle::Secondary:
            bg = pressed ? theme::kCardRaised : hot ? theme::kCardHover : theme::kCardRaised;
            border = hot ? theme::kBorderStrong : theme::kBorder;
            break;
        case ButtonStyle::Ghost:
            bg = pressed ? theme::kCardRaised : hot ? theme::kCardHover : Rgb(0, 0.0f);
            border = Rgb(0, 0.0f);
            fg = theme::kTextSecondary;
            break;
    }
    if (!enabled) {
        bg.a *= 0.45f;
        fg = theme::kTextMuted;
    }
    g.FillRound(r, 7.0f, bg);
    if (style == ButtonStyle::Secondary) g.StrokeRound(r, 7.0f, border);
    float textW = g.MeasureText(label, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    float total = textW + (glyph ? 22.0f : 0.0f);
    float x = r.CenterX() - total / 2;
    if (glyph) {
        g.Icon(glyph, Rect{x, r.y, 16, r.h}, fg, 13.0f);
        x += 22.0f;
    }
    g.Text(label, Rect{x, r.y, textW + 2, r.h}, fg, 13.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    return enabled && Clicked(id);
}

bool UI::IconButton(Id id, const Rect& r, wchar_t glyph, const D2D1_COLOR_F& color, bool enabled) {
    if (enabled) Region(id, r);
    if (enabled && (Hot(id) || Pressed(id))) g.FillRound(r, 6.0f, Pressed(id) ? theme::kCardRaised : theme::kCardHover);
    D2D1_COLOR_F c = color;
    if (!enabled) c.a *= 0.4f;
    g.Icon(glyph, r, c, 14.0f);
    return enabled && Clicked(id);
}

bool UI::Toggle(Id id, float x, float y, bool& value, bool enabled) {
    Rect r{x, y, 40, 22};
    if (enabled) Region(id, r);
    bool changed = false;
    if (enabled && Clicked(id)) {
        value = !value;
        changed = true;
    }
    D2D1_COLOR_F track = value ? theme::kAccent : theme::kBorderStrong;
    if (!enabled) track.a *= 0.45f;
    if (enabled && Hot(id) && value) track = theme::kAccentHover;
    g.FillRound(r, 11.0f, track);
    float knobX = value ? r.Right() - 11.0f : r.x + 11.0f;
    g.Circle(knobX, r.CenterY(), 7.5f, enabled ? Rgb(0xFFFFFF) : Rgb(0xB0B0C0));
    return changed;
}

int UI::Segmented(Id id, const Rect& r, const std::vector<std::wstring>& items, int selected) {
    g.FillRound(r, 8.0f, theme::kInputBg);
    g.StrokeRound(r, 8.0f, theme::kBorder);
    if (items.empty()) return -1;
    float w = r.w / static_cast<float>(items.size());
    int result = -1;
    for (size_t i = 0; i < items.size(); ++i) {
        Rect cell{r.x + w * static_cast<float>(i), r.y, w, r.h};
        Id cid = id ^ (0x1000 + i);
        Region(cid, cell);
        bool sel = static_cast<int>(i) == selected;
        if (sel) g.FillRound(cell.Inset(3), 6.0f, theme::kAccent);
        else if (Hot(cid)) g.FillRound(cell.Inset(3), 6.0f, theme::kCardHover);
        g.Text(items[i], cell, sel ? theme::kTextOnAccent : theme::kTextSecondary, 12.5f,
               sel ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL, Align::Center);
        if (Clicked(cid)) result = static_cast<int>(i);
    }
    return result;
}

float UI::BadgeWidth(const std::wstring& label) {
    return g.MeasureText(label, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD) + 18.0f;
}

float UI::Badge(float x, float centerY, const std::wstring& label, const D2D1_COLOR_F& color, bool filled) {
    float w = BadgeWidth(label);
    Rect r{x, centerY - 11.0f, w, 22.0f};
    D2D1_COLOR_F bg = color;
    bg.a = filled ? 1.0f : 0.16f;
    g.FillRound(r, 11.0f, bg);
    g.Text(label, r, filled ? theme::kTextOnAccent : color, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
    return w;
}

void UI::Card(const Rect& r, const D2D1_COLOR_F& fill) {
    g.FillRound(r, theme::kRadius, fill);
    g.StrokeRound(r, theme::kRadius, theme::kBorder);
}

void UI::ProgressBar(const Rect& r, float fraction, const D2D1_COLOR_F& color) {
    g.FillRound(r, r.h / 2, theme::kInputBg);
    if (fraction < 0) {
        // Indeterminate: a sliding segment.
        float seg = r.w * 0.28f;
        float t = static_cast<float>(std::fmod(time * 0.65, 1.0));
        float x = r.x - seg + (r.w + seg) * t;
        PushClip(r);
        g.FillRound(Rect{x, r.y, seg, r.h}, r.h / 2, color);
        PopClip();
        RequestAnimation();
        return;
    }
    fraction = std::clamp(fraction, 0.0f, 1.0f);
    if (fraction > 0) g.FillRound(Rect{r.x, r.y, std::max(r.h, r.w * fraction), r.h}, r.h / 2, color);
}

void UI::Spinner(float cx, float cy, float radius, const D2D1_COLOR_F& color) {
    float start = static_cast<float>(std::fmod(time * 360.0, 360.0));
    g.Ring(cx, cy, radius, 2.5f, 0, 360, Rgb(0xFFFFFF, 0.08f));
    g.Ring(cx, cy, radius, 2.5f, start, 100, color);
    RequestAnimation();
}

bool UI::Link(Id id, const Rect& r, const std::wstring& label, float size) {
    Region(id, r);
    g.Text(label, r, Hot(id) ? theme::kAccentHover : theme::kAccent, size, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    return Clicked(id);
}

// ------------------------------------------------------------------ text box

LRESULT CALLBACK UI::EditProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, UINT_PTR, DWORD_PTR refData) {
    auto* box = reinterpret_cast<EditBox*>(refData);
    if (msg == WM_KEYDOWN && wp == VK_RETURN) {
        box->enter = true;
        InvalidateRect(GetParent(hwnd), nullptr, FALSE);
        return 0;
    }
    if (msg == WM_CHAR && (wp == L'\r' || wp == L'\n')) return 0;  // no beep
    if (msg == WM_NCDESTROY) RemoveWindowSubclass(hwnd, &UI::EditProc, 1);
    return DefSubclassProc(hwnd, msg, wp, lp);
}

bool UI::TextBox(Id id, const Rect& r, std::wstring& value, const std::wstring& placeholder, bool password,
                 wchar_t glyph) {
    bool focused = false;
    auto it = edits_.find(id);
    if (it != edits_.end() && it->second.hwnd) focused = GetFocus() == it->second.hwnd;
    g.FillRound(r, 7.0f, theme::kInputBg);
    g.StrokeRound(r, 7.0f, focused ? theme::kAccent : theme::kBorder, focused ? 1.5f : 1.0f);
    float left = 10.0f;
    if (glyph) {
        g.Icon(glyph, Rect{r.x + 8, r.y, 18, r.h}, theme::kTextMuted, 12.0f);
        left = 30.0f;
    }
    Rect inner{r.x + left, r.y, r.w - left - 8, r.h};

    if (modalOpen_ && !modalActive_) {
        // Page under a modal: draw a static copy, native windows would float above the overlay.
        std::wstring shown = password ? std::wstring(value.size(), L'\x2022') : value;
        g.Text(shown.empty() ? placeholder : shown, inner, shown.empty() ? theme::kTextMuted : theme::kText, 13.5f);
        return false;
    }

    EditBox& box = edits_[id];
    if (!box.hwnd) {
        DWORD style = WS_CHILD | ES_AUTOHSCROLL | (password ? ES_PASSWORD : 0);
        box.hwnd = CreateWindowExW(0, L"EDIT", value.c_str(), style, 0, 0, 10, 10, hwnd, nullptr,
                                   GetModuleHandleW(nullptr), nullptr);
        box.password = password;
        box.text = value;
        SendMessageW(box.hwnd, WM_SETFONT, reinterpret_cast<WPARAM>(editFont_), TRUE);
        SendMessageW(box.hwnd, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN, 0);
        if (!placeholder.empty()) SendMessageW(box.hwnd, EM_SETCUEBANNER, FALSE, reinterpret_cast<LPARAM>(placeholder.c_str()));
        SetWindowSubclass(box.hwnd, &UI::EditProc, 1, reinterpret_cast<DWORD_PTR>(&box));
    }
    box.used = true;

    bool changed = false;
    if (box.changed) {
        value = box.text;
        box.changed = false;
        changed = true;
    } else if (box.text != value) {
        // Programmatic update from the page.
        box.text = value;
        SetWindowTextW(box.hwnd, value.c_str());
    }

    float scale = g.Scale();
    int lineH = static_cast<int>(std::lround(20.0f * scale));
    RECT pr{static_cast<LONG>(std::lround(inner.x * scale)),
            static_cast<LONG>(std::lround(inner.CenterY() * scale)) - lineH / 2,
            static_cast<LONG>(std::lround(inner.Right() * scale)), 0};
    pr.bottom = pr.top + lineH;
    // Hide if clipped away by a scroll area.
    Rect visible = ClipRect(r);
    bool show = visible.h >= r.h - 1.0f;
    if (!show) {
        if (IsWindowVisible(box.hwnd)) ShowWindow(box.hwnd, SW_HIDE);
        g.Text(value, inner, theme::kText, 13.5f);
        return changed;
    }
    if (memcmp(&pr, &box.lastRect, sizeof(RECT)) != 0) {
        SetWindowPos(box.hwnd, HWND_TOP, pr.left, pr.top, pr.right - pr.left, pr.bottom - pr.top,
                     SWP_NOACTIVATE | SWP_SHOWWINDOW);
        box.lastRect = pr;
    } else if (!IsWindowVisible(box.hwnd)) {
        ShowWindow(box.hwnd, SW_SHOWNA);
    }
    Region(id, r, Cursor::IBeam);
    if (Clicked(id)) SetFocus(box.hwnd);
    return changed;
}

bool UI::TextBoxEnter(Id id) {
    auto it = edits_.find(id);
    return it != edits_.end() && it->second.enter;
}

void UI::FocusTextBox(Id id) { focusRequest_ = id; }

bool UI::HandleEditCommand(HWND edit, UINT notification) {
    if (notification != EN_CHANGE) return false;
    for (auto& [id, box] : edits_) {
        if (box.hwnd == edit) {
            int len = GetWindowTextLengthW(edit);
            std::wstring text(static_cast<size_t>(len) + 1, L'\0');
            GetWindowTextW(edit, text.data(), len + 1);
            text.resize(static_cast<size_t>(len));
            if (text != box.text) {
                box.text = text;
                box.changed = true;
                return true;
            }
            return false;
        }
    }
    return false;
}

// ------------------------------------------------------------------ scrolling

void UI::Scrollbar(Id id, ScrollState& s, const Rect& track) {
    if (s.content <= s.view + 0.5f) return;
    float ratio = s.view / s.content;
    float thumbH = std::max(28.0f, track.h * ratio);
    float maxOff = s.content - s.view;
    float thumbY = track.y + (track.h - thumbH) * (s.offset / maxOff);
    Rect thumb{track.x, thumbY, track.w, thumbH};
    Id tid = id ^ 0x5C20LL;
    Region(tid, thumb, Cursor::Arrow);
    if (Pressed(tid)) {
        if (!s.dragging) {
            s.dragging = true;
            s.dragOrigin = s.offset;
        }
        float dy = my_ - pressY_;
        s.offset = s.dragOrigin + dy * (maxOff / std::max(1.0f, track.h - thumbH));
        s.Clamp();
        thumbY = track.y + (track.h - thumbH) * (s.offset / maxOff);
        thumb.y = thumbY;
    } else {
        s.dragging = false;
    }
    bool hot = Hot(tid) || Pressed(tid);
    g.FillRound(thumb.Inset(hot ? 0.0f : 1.5f, 0), 4.0f, hot ? Rgb(0x6A6494) : Rgb(0x4A4570));
}

void UI::BeginScroll(Id id, ScrollState& s, const Rect& viewport) {
    (void)id;
    s.view = viewport.h;
    if (wheel_ != 0 && viewport.Contains(wheelX_, wheelY_) && s.content > s.view) {
        s.offset -= wheel_ * 48.0f;
        s.Clamp();
        wheel_ = 0;
    }
    PushClip(viewport);
}

void UI::EndScroll(ScrollState& s, float contentHeight) {
    Rect viewport = clipStack_.empty() ? Rect{} : clipStack_.back();
    PopClip();
    s.content = contentHeight;
    s.Clamp();
    Scrollbar(MakeId(&s), s, Rect{viewport.Right() - 8, viewport.y + 2, 6, viewport.h - 4});
}

// ------------------------------------------------------------------ table

int UI::Table(Id id, TableState& st, const Rect& r, const std::vector<Column>& columns, int rows,
              const std::function<void(int, int, const Rect&, bool)>& drawCell, float rowHeight) {
    st.doubleClicked = -1;
    const float headerH = 36.0f;
    g.FillRound(r, theme::kRadius, theme::kCard);

    // column layout
    float fixed = 0, weights = 0;
    for (const auto& c : columns) {
        if (c.width > 0) fixed += c.width;
        else weights += -c.width;
    }
    float flexW = std::max(0.0f, r.w - 16.0f - fixed);
    std::vector<float> xs, ws;
    float x = r.x + 8.0f;
    for (const auto& c : columns) {
        float w = c.width > 0 ? c.width : (weights > 0 ? flexW * (-c.width) / weights : 0);
        xs.push_back(x);
        ws.push_back(w);
        x += w;
    }

    // header
    Rect header{r.x, r.y, r.w, headerH};
    for (size_t c = 0; c < columns.size(); ++c) {
        TextStyle ts;
        ts.size = 11.5f;
        ts.weight = DWRITE_FONT_WEIGHT_SEMI_BOLD;
        ts.align = columns[c].align;
        g.Text(columns[c].title, Rect{xs[c] + 8, header.y, ws[c] - 16, headerH}, theme::kTextMuted, ts);
    }
    g.Line(r.x, r.y + headerH, r.Right(), r.y + headerH, theme::kBorder);

    Rect body{r.x, r.y + headerH + 1, r.w, r.h - headerH - 1};
    st.scroll.view = body.h;
    st.scroll.content = rowHeight * static_cast<float>(rows);
    if (wheel_ != 0 && body.Contains(wheelX_, wheelY_)) {
        st.scroll.offset -= wheel_ * rowHeight * 3.0f;
        wheel_ = 0;
    }
    st.scroll.Clamp();

    // keyboard navigation
    if (key_ != 0 && rows > 0 && st.selected >= 0 && !modalOpen_) {
        int sel = st.selected;
        if (key_ == VK_DOWN) sel = std::min(rows - 1, sel + 1);
        else if (key_ == VK_UP) sel = std::max(0, sel - 1);
        else if (key_ == VK_NEXT) sel = std::min(rows - 1, sel + static_cast<int>(body.h / rowHeight));
        else if (key_ == VK_PRIOR) sel = std::max(0, sel - static_cast<int>(body.h / rowHeight));
        if (sel != st.selected) {
            st.selected = sel;
            st.scroll.ScrollTo(rowHeight * static_cast<float>(sel), rowHeight);
            key_ = 0;
        }
    }

    int clickedRow = -1;
    PushClip(body);
    int first = static_cast<int>(st.scroll.offset / rowHeight);
    int last = std::min(rows, first + static_cast<int>(body.h / rowHeight) + 2);
    for (int row = std::max(0, first); row < last; ++row) {
        float y = body.y + rowHeight * static_cast<float>(row) - st.scroll.offset;
        Rect rowRect{r.x + 4, y, r.w - 8, rowHeight};
        Id rid = id ^ (0x7000000ULL + static_cast<uint64_t>(row));
        Region(rid, rowRect);
        bool sel = row == st.selected;
        if (sel) g.FillRound(rowRect.Inset(0, 1), 6.0f, theme::kRowSelected);
        else if (Hot(rid)) g.FillRound(rowRect.Inset(0, 1), 6.0f, theme::kRowHover);
        else if (row % 2 == 1) g.FillRound(rowRect.Inset(0, 1), 6.0f, theme::kRowAlt);
        for (size_t c = 0; c < columns.size(); ++c) {
            Rect cell{xs[c] + 8, y, ws[c] - 16, rowHeight};
            if (cell.w > 4) drawCell(row, static_cast<int>(c), cell, sel);
        }
        if (Clicked(rid)) {
            st.selected = row;
            clickedRow = row;
        }
        if (DoubleClicked(rid)) {
            st.selected = row;
            st.doubleClicked = row;
        }
    }
    PopClip();
    if (rows == 0) g.Text(L"No items", body, theme::kTextMuted, 13.0f, DWRITE_FONT_WEIGHT_NORMAL, Align::Center);
    Scrollbar(id, st.scroll, Rect{r.Right() - 9, body.y + 4, 6, body.h - 8});
    return clickedRow;
}

}  // namespace bastion::ui
