// Bastion console - Direct2D / DirectWrite rendering helpers.
#include "gfx.h"

#include <algorithm>
#include <cmath>

namespace bastion::ui {

namespace {
template <typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}
constexpr float kPi = 3.14159265358979f;
}  // namespace

Gfx::~Gfx() {
    for (auto& [k, f] : formats_) {
        SafeRelease(f.ellipsis);
        SafeRelease(f.format);
    }
    DiscardTarget();
    SafeRelease(dwrite_);
    SafeRelease(factory_);
}

bool Gfx::Init(HWND hwnd) {
    hwnd_ = hwnd;
    if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &factory_))) return false;
    if (FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                                   reinterpret_cast<IUnknown**>(&dwrite_))))
        return false;
    dpi_ = static_cast<float>(GetDpiForWindow(hwnd));
    CreateTarget();
    return rt_ != nullptr;
}

void Gfx::CreateTarget() {
    if (rt_) return;
    RECT rc;
    GetClientRect(hwnd_, &rc);
    D2D1_RENDER_TARGET_PROPERTIES props = D2D1::RenderTargetProperties();
    props.dpiX = dpi_;
    props.dpiY = dpi_;
    D2D1_HWND_RENDER_TARGET_PROPERTIES hprops = D2D1::HwndRenderTargetProperties(
        hwnd_, D2D1::SizeU(static_cast<UINT32>(rc.right - rc.left), static_cast<UINT32>(rc.bottom - rc.top)));
    if (FAILED(factory_->CreateHwndRenderTarget(props, hprops, &rt_))) {
        rt_ = nullptr;
        return;
    }
    rt_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
    rt_->CreateSolidColorBrush(D2D1::ColorF(1, 1, 1, 1), &brush_);
}

void Gfx::DiscardTarget() {
    SafeRelease(brush_);
    SafeRelease(rt_);
}

void Gfx::Resize(UINT width, UINT height) {
    if (rt_) rt_->Resize(D2D1::SizeU(width, height));
}

void Gfx::SetDpi(float dpi) {
    dpi_ = dpi;
    if (rt_) rt_->SetDpi(dpi, dpi);
}

bool Gfx::Begin() {
    CreateTarget();
    if (!rt_) return false;
    rt_->BeginDraw();
    inFrame_ = true;
    clipDepth_ = 0;
    return true;
}

void Gfx::AbortFrame() {
    if (!rt_ || !inFrame_) return;
    while (clipDepth_ > 0) PopClip();
    End();
}

void Gfx::End() {
    if (!rt_ || !inFrame_) return;
    inFrame_ = false;
    HRESULT hr = rt_->EndDraw();
    if (hr == static_cast<HRESULT>(D2DERR_RECREATE_TARGET)) DiscardTarget();
}

ID2D1SolidColorBrush* Gfx::Brush(const D2D1_COLOR_F& c) {
    brush_->SetColor(c);
    return brush_;
}

void Gfx::Clear(const D2D1_COLOR_F& c) { rt_->Clear(c); }

void Gfx::Fill(const Rect& r, const D2D1_COLOR_F& c) { rt_->FillRectangle(r.D2D(), Brush(c)); }

void Gfx::FillRound(const Rect& r, float radius, const D2D1_COLOR_F& c) {
    rt_->FillRoundedRectangle(D2D1::RoundedRect(r.D2D(), radius, radius), Brush(c));
}

void Gfx::StrokeRound(const Rect& r, float radius, const D2D1_COLOR_F& c, float width) {
    Rect in = r.Inset(width / 2);
    rt_->DrawRoundedRectangle(D2D1::RoundedRect(in.D2D(), radius, radius), Brush(c), width);
}

void Gfx::Line(float x1, float y1, float x2, float y2, const D2D1_COLOR_F& c, float width) {
    rt_->DrawLine(D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), Brush(c), width);
}

void Gfx::Circle(float cx, float cy, float radius, const D2D1_COLOR_F& c) {
    rt_->FillEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), radius, radius), Brush(c));
}

void Gfx::Ring(float cx, float cy, float radius, float thickness, float startDeg, float sweepDeg,
               const D2D1_COLOR_F& c) {
    if (sweepDeg <= 0.01f) return;
    if (sweepDeg >= 359.99f) {
        rt_->DrawEllipse(D2D1::Ellipse(D2D1::Point2F(cx, cy), radius, radius), Brush(c), thickness);
        return;
    }
    // Arcs are tessellated into short line segments (exact enough at UI sizes
    // and independent of arc support in the renderer).
    ID2D1PathGeometry* path = nullptr;
    if (FAILED(factory_->CreatePathGeometry(&path))) return;
    ID2D1GeometrySink* sink = nullptr;
    if (SUCCEEDED(path->Open(&sink))) {
        int steps = std::max(2, static_cast<int>(sweepDeg / 3.0f));
        auto point = [&](float deg) {
            float a = (deg - 90.0f) * kPi / 180.0f;
            return D2D1::Point2F(cx + radius * std::cos(a), cy + radius * std::sin(a));
        };
        sink->BeginFigure(point(startDeg), D2D1_FIGURE_BEGIN_HOLLOW);
        for (int i = 1; i <= steps; ++i) sink->AddLine(point(startDeg + sweepDeg * static_cast<float>(i) / steps));
        sink->EndFigure(D2D1_FIGURE_END_OPEN);
        sink->Close();
        sink->Release();
        rt_->DrawGeometry(path, Brush(c), thickness);
    }
    path->Release();
}

IDWriteTextFormat* Gfx::Format(const TextStyle& style) {
    auto key = std::make_tuple(static_cast<int>(style.size * 10), static_cast<int>(style.weight), style.wrap ? 1 : 0,
                               style.icon ? 1 : 0, style.mono ? 1 : 0);
    auto it = formats_.find(key);
    if (it != formats_.end()) return it->second.format;
    const wchar_t* family = style.icon ? L"Segoe MDL2 Assets" : (style.mono ? L"Cascadia Mono" : L"Segoe UI");
    FormatEntry entry;
    HRESULT hr = dwrite_->CreateTextFormat(family, nullptr, style.weight, DWRITE_FONT_STYLE_NORMAL,
                                           DWRITE_FONT_STRETCH_NORMAL, style.size, L"en-us", &entry.format);
    if (FAILED(hr) && style.mono)
        hr = dwrite_->CreateTextFormat(L"Consolas", nullptr, style.weight, DWRITE_FONT_STYLE_NORMAL,
                                       DWRITE_FONT_STRETCH_NORMAL, style.size, L"en-us", &entry.format);
    if (FAILED(hr)) return nullptr;
    if (style.wrap) {
        entry.format->SetWordWrapping(DWRITE_WORD_WRAPPING_WRAP);
    } else {
        entry.format->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
        if (SUCCEEDED(dwrite_->CreateEllipsisTrimmingSign(entry.format, &entry.ellipsis))) {
            DWRITE_TRIMMING trimming{DWRITE_TRIMMING_GRANULARITY_CHARACTER, 0, 0};
            entry.format->SetTrimming(&trimming, entry.ellipsis);
        }
    }
    formats_[key] = entry;
    return entry.format;
}

void Gfx::Text(const std::wstring& s, const Rect& r, const D2D1_COLOR_F& c, const TextStyle& style) {
    if (s.empty() || r.w <= 0 || r.h <= 0) return;
    IDWriteTextFormat* f = Format(style);
    if (!f) return;
    f->SetTextAlignment(style.align == Align::Center     ? DWRITE_TEXT_ALIGNMENT_CENTER
                        : style.align == Align::Trailing ? DWRITE_TEXT_ALIGNMENT_TRAILING
                                                         : DWRITE_TEXT_ALIGNMENT_LEADING);
    f->SetParagraphAlignment(style.valign == Align::Center     ? DWRITE_PARAGRAPH_ALIGNMENT_CENTER
                             : style.valign == Align::Trailing ? DWRITE_PARAGRAPH_ALIGNMENT_FAR
                                                               : DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    rt_->DrawTextW(s.c_str(), static_cast<UINT32>(s.size()), f, r.D2D(), Brush(c),
                   style.wrap ? D2D1_DRAW_TEXT_OPTIONS_NONE : D2D1_DRAW_TEXT_OPTIONS_CLIP);
}

void Gfx::Text(const std::wstring& s, const Rect& r, const D2D1_COLOR_F& c, float size, DWRITE_FONT_WEIGHT weight,
               Align align) {
    TextStyle st;
    st.size = size;
    st.weight = weight;
    st.align = align;
    Text(s, r, c, st);
}

void Gfx::Icon(wchar_t glyph, const Rect& r, const D2D1_COLOR_F& c, float size) {
    TextStyle st;
    st.size = size;
    st.icon = true;
    st.align = Align::Center;
    Text(std::wstring(1, glyph), r, c, st);
}

float Gfx::MeasureText(const std::wstring& s, float size, DWRITE_FONT_WEIGHT weight) {
    TextStyle st;
    st.size = size;
    st.weight = weight;
    IDWriteTextFormat* f = Format(st);
    if (!f || s.empty()) return 0;
    IDWriteTextLayout* layout = nullptr;
    if (FAILED(dwrite_->CreateTextLayout(s.c_str(), static_cast<UINT32>(s.size()), f, 10000.0f, 1000.0f, &layout)))
        return 0;
    DWRITE_TEXT_METRICS m{};
    layout->GetMetrics(&m);
    layout->Release();
    return m.widthIncludingTrailingWhitespace;
}

float Gfx::MeasureWrapped(const std::wstring& s, float width, float size, bool mono) {
    TextStyle st;
    st.size = size;
    st.wrap = true;
    st.mono = mono;
    IDWriteTextFormat* f = Format(st);
    if (!f || s.empty() || width <= 0) return 0;
    f->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
    f->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_NEAR);
    IDWriteTextLayout* layout = nullptr;
    if (FAILED(dwrite_->CreateTextLayout(s.c_str(), static_cast<UINT32>(s.size()), f, width, 100000.0f, &layout)))
        return 0;
    DWRITE_TEXT_METRICS m{};
    layout->GetMetrics(&m);
    layout->Release();
    return m.height;
}

void Gfx::PushClip(const Rect& r) {
    rt_->PushAxisAlignedClip(r.D2D(), D2D1_ANTIALIAS_MODE_ALIASED);
    ++clipDepth_;
}

void Gfx::PopClip() {
    if (clipDepth_ <= 0) return;
    rt_->PopAxisAlignedClip();
    --clipDepth_;
}

}  // namespace bastion::ui
