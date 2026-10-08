// Bastion console - immediate-mode widget toolkit on top of Gfx.
//
// Every paint rebuilds the list of interactive regions. Mouse input received
// between frames is resolved against the previous frame's regions and
// consumed by the widgets in the next frame (e.g. Button() returns true once
// after a click). Text entry uses native EDIT controls positioned over the
// Direct2D surface.
#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

#include "gfx.h"
#include "theme.h"

namespace bastion::ui {

using Id = uint64_t;
Id MakeId(const char* label, uint64_t salt = 0);
inline Id MakeId(const void* p, uint64_t salt = 0) {
    return (reinterpret_cast<uint64_t>(p) * 0x9E3779B97F4A7C15ULL) ^ (salt * 0xC2B2AE3D27D4EB4FULL) ^ 0x51ED27ULL;
}

enum class Cursor { Arrow, Hand, IBeam };
enum class ButtonStyle { Primary, Secondary, Danger, Ghost };

struct ScrollState {
    float offset = 0;
    float content = 0;
    float view = 0;
    bool dragging = false;
    float dragOrigin = 0;
    void Clamp() {
        float maxOff = content > view ? content - view : 0;
        if (offset > maxOff) offset = maxOff;
        if (offset < 0) offset = 0;
    }
    void ScrollTo(float top, float height) {
        if (top < offset) offset = top;
        else if (top + height > offset + view) offset = top + height - view;
        Clamp();
    }
};

struct Column {
    std::wstring title;
    float width;          // > 0 fixed DIPs, <= 0 flexible weight (-1 = 1 share)
    Align align = Align::Leading;
};

struct TableState {
    ScrollState scroll;
    int selected = -1;
    int doubleClicked = -1;  // set for one frame
};

class UI {
public:
    UI(Gfx& g, HWND hwnd);
    ~UI();

    Gfx& g;
    HWND hwnd;
    double time = 0;          // seconds since start (animations)

    // ---- frame lifecycle (called by the app around painting)
    void BeginFrame();
    void EndFrame();
    bool WantsAnimation() const { return animate_; }
    void RequestAnimation() { animate_ = true; }

    // ---- input from the window procedure (DIP coordinates). Return true if a repaint is needed.
    bool OnMouseMove(float x, float y);
    bool OnMouseDown();
    bool OnMouseUp();
    bool OnDoubleClick();
    bool OnRightClick();
    bool OnWheel(float delta);
    void OnMouseLeave();
    bool OnKey(UINT vk);
    Cursor CurrentCursor() const;
    bool HandleEditCommand(HWND edit, UINT notification);
    HBRUSH EditBackgroundBrush();
    void OnDpiChanged();

    float MouseX() const { return mx_; }
    float MouseY() const { return my_; }

    // ---- regions & state
    void Region(Id id, const Rect& r, Cursor cursor = Cursor::Hand);
    bool Hot(Id id) const { return hot_ == id && id != 0; }
    bool Pressed(Id id) const { return active_ == id && id != 0; }
    bool Clicked(Id id) const { return clicked_ == id && id != 0; }
    bool DoubleClicked(Id id) const { return dblClicked_ == id && id != 0; }
    bool RightClicked(Id id) const { return rightClicked_ == id && id != 0; }
    UINT KeyPressed() const { return key_; }
    void ConsumeKey() { key_ = 0; }

    // Clip interactive regions (and drawing) to a rectangle.
    void PushClip(const Rect& r);
    void PopClip();

    // Modal layer: while active, only regions registered after BeginModal() receive input
    // and native edit boxes of the underlying page are hidden.
    void BeginModal();
    void EndModal();
    bool ModalActive() const { return modalActive_; }
    void SetModalOpen(bool open) { modalOpen_ = open; }

    // ---- widgets
    bool Button(Id id, const Rect& r, const std::wstring& label, ButtonStyle style = ButtonStyle::Primary,
                wchar_t glyph = 0, bool enabled = true);
    float ButtonWidth(const std::wstring& label, wchar_t glyph = 0);
    bool IconButton(Id id, const Rect& r, wchar_t glyph, const D2D1_COLOR_F& color = theme::kTextSecondary,
                    bool enabled = true);
    bool Toggle(Id id, float x, float y, bool& value, bool enabled = true);  // 40x22
    int Segmented(Id id, const Rect& r, const std::vector<std::wstring>& items, int selected);
    float Badge(float x, float centerY, const std::wstring& label, const D2D1_COLOR_F& color, bool filled = false);
    float BadgeWidth(const std::wstring& label);
    void Card(const Rect& r, const D2D1_COLOR_F& fill = theme::kCard);
    void ProgressBar(const Rect& r, float fraction, const D2D1_COLOR_F& color = theme::kAccent);
    bool Link(Id id, const Rect& r, const std::wstring& label, float size = 13.0f);
    void Spinner(float cx, float cy, float radius, const D2D1_COLOR_F& color = theme::kAccent);

    // Native text box. Returns true when the text changed this frame.
    bool TextBox(Id id, const Rect& r, std::wstring& value, const std::wstring& placeholder = L"",
                 bool password = false, wchar_t glyph = 0);
    bool TextBoxEnter(Id id);
    void FocusTextBox(Id id);

    // Virtualized table. drawCell is called for visible cells only.
    // Returns the row clicked this frame (or -1).
    int Table(Id id, TableState& st, const Rect& r, const std::vector<Column>& columns, int rows,
              const std::function<void(int row, int col, const Rect& cell, bool selected)>& drawCell,
              float rowHeight = theme::kRowHeight);

    // Scrollable area: content is drawn at (viewport.y - scroll.offset).
    void BeginScroll(Id id, ScrollState& s, const Rect& viewport);
    void EndScroll(ScrollState& s, float contentHeight);

private:
    struct RegionInfo {
        Rect rect;
        Id id;
        Cursor cursor;
        int layer;
    };
    struct EditBox {
        HWND hwnd = nullptr;
        bool used = false;
        bool changed = false;
        bool enter = false;
        bool password = false;
        std::wstring text;
        RECT lastRect{};
    };
    void Scrollbar(Id id, ScrollState& s, const Rect& track);
    Rect ClipRect(const Rect& r) const;
    void CreateEditFont();
    static LRESULT CALLBACK EditProc(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

    std::vector<RegionInfo> regions_;
    std::vector<RegionInfo> lastRegions_;
    std::vector<Rect> clipStack_;
    int layer_ = 0;
    int modalLayer_ = 0;
    bool modalActive_ = false;
    bool modalOpen_ = false;

    float mx_ = -1, my_ = -1;
    float pressY_ = 0;
    Id hot_ = 0, active_ = 0;
    Id clicked_ = 0, dblClicked_ = 0, rightClicked_ = 0;
    Id pendingClick_ = 0, pendingDbl_ = 0, pendingRight_ = 0;
    float wheel_ = 0, pendingWheel_ = 0;
    float wheelX_ = 0, wheelY_ = 0;
    UINT key_ = 0, pendingKey_ = 0;
    bool animate_ = false;

    std::map<Id, EditBox> edits_;
    HFONT editFont_ = nullptr;
    HBRUSH editBrush_ = nullptr;
    Id focusRequest_ = 0;
};

}  // namespace bastion::ui
