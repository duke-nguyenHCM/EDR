// Bastion console - Direct2D / DirectWrite rendering helpers.
#pragma once

#include "../common/winutil.h"

#include <d2d1.h>
#include <dwrite.h>

#include <map>
#include <string>
#include <tuple>

namespace bastion::ui {

struct Rect {
    float x = 0, y = 0, w = 0, h = 0;

    float Right() const { return x + w; }
    float Bottom() const { return y + h; }
    float CenterX() const { return x + w / 2; }
    float CenterY() const { return y + h / 2; }
    bool Contains(float px, float py) const { return px >= x && py >= y && px < x + w && py < y + h; }
    Rect Inset(float dx, float dy) const { return {x + dx, y + dy, w - 2 * dx, h - 2 * dy}; }
    Rect Inset(float d) const { return Inset(d, d); }
    // Slices that consume space from an edge (returns the slice, shrinks *this).
    Rect TakeTop(float hh) {
        Rect r{x, y, w, hh};
        y += hh;
        h -= hh;
        return r;
    }
    Rect TakeBottom(float hh) {
        Rect r{x, Bottom() - hh, w, hh};
        h -= hh;
        return r;
    }
    Rect TakeLeft(float ww) {
        Rect r{x, y, ww, h};
        x += ww;
        w -= ww;
        return r;
    }
    Rect TakeRight(float ww) {
        Rect r{Right() - ww, y, ww, h};
        w -= ww;
        return r;
    }
    D2D1_RECT_F D2D() const { return D2D1::RectF(x, y, x + w, y + h); }
};

enum class Align { Leading, Center, Trailing };

struct TextStyle {
    float size = 13.0f;
    DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL;
    Align align = Align::Leading;
    Align valign = Align::Center;
    bool wrap = false;
    bool icon = false;
    bool mono = false;
};

class Gfx {
public:
    ~Gfx();
    bool Init(HWND hwnd);
    void Resize(UINT width, UINT height);
    void SetDpi(float dpi);
    float Dpi() const { return dpi_; }
    float Scale() const { return dpi_ / 96.0f; }

    bool Begin();
    void End();
    void AbortFrame();  // ends a frame interrupted by an exception

    ID2D1RenderTarget* Target() { return rt_; }
    ID2D1Factory* Factory() { return factory_; }

    void Clear(const D2D1_COLOR_F& c);
    void Fill(const Rect& r, const D2D1_COLOR_F& c);
    void FillRound(const Rect& r, float radius, const D2D1_COLOR_F& c);
    void StrokeRound(const Rect& r, float radius, const D2D1_COLOR_F& c, float width = 1.0f);
    void Line(float x1, float y1, float x2, float y2, const D2D1_COLOR_F& c, float width = 1.0f);
    void Circle(float cx, float cy, float radius, const D2D1_COLOR_F& c);
    void Ring(float cx, float cy, float radius, float thickness, float startDeg, float sweepDeg, const D2D1_COLOR_F& c);

    void Text(const std::wstring& s, const Rect& r, const D2D1_COLOR_F& c, const TextStyle& style);
    void Text(const std::wstring& s, const Rect& r, const D2D1_COLOR_F& c, float size,
              DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL, Align align = Align::Leading);
    void Icon(wchar_t glyph, const Rect& r, const D2D1_COLOR_F& c, float size = 16.0f);
    float MeasureText(const std::wstring& s, float size, DWRITE_FONT_WEIGHT weight = DWRITE_FONT_WEIGHT_NORMAL);
    float MeasureWrapped(const std::wstring& s, float width, float size, bool mono = false);

    void PushClip(const Rect& r);
    void PopClip();

private:
    IDWriteTextFormat* Format(const TextStyle& style);
    ID2D1SolidColorBrush* Brush(const D2D1_COLOR_F& c);
    void CreateTarget();
    void DiscardTarget();

    HWND hwnd_ = nullptr;
    float dpi_ = 96.0f;
    ID2D1Factory* factory_ = nullptr;
    IDWriteFactory* dwrite_ = nullptr;
    ID2D1HwndRenderTarget* rt_ = nullptr;
    ID2D1SolidColorBrush* brush_ = nullptr;
    int clipDepth_ = 0;
    bool inFrame_ = false;
    struct FormatEntry {
        IDWriteTextFormat* format = nullptr;
        IDWriteInlineObject* ellipsis = nullptr;
    };
    std::map<std::tuple<int, int, int, int, int>, FormatEntry> formats_;
};

}  // namespace bastion::ui
