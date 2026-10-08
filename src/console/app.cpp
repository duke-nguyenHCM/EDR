// Bastion console - application shell.
#include "app.h"

#include <dwmapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <windowsx.h>

#include <algorithm>
#include <cmath>

#include "../common/bastion_version.h"
#include "../common/text.h"

namespace bastion::console {

using namespace ui;

namespace {

constexpr UINT WM_APP_RESULT = WM_APP + 1;
constexpr UINT WM_APP_EVENT = WM_APP + 2;
constexpr UINT WM_APP_CONNECTION = WM_APP + 3;
constexpr UINT_PTR kTickTimer = 1;
constexpr UINT_PTR kAnimTimer = 2;
constexpr wchar_t kWindowClass[] = L"BastionConsoleWindow";

struct ResultMsg {
    uint64_t id;
    std::string cmd;
    bool ok;
    json data;
    std::string error;
};

struct EventMsg {
    std::string topic;
    json data;
};

struct NavItem {
    wchar_t glyph;
    const wchar_t* label;
};
constexpr NavItem kNav[kPageCount] = {
    {icon::kHome, L"Dashboard"}, {icon::kWarning, L"Threats"}, {icon::kActivity, L"Activity"},
    {icon::kScan, L"Scans"},     {icon::kRules, L"Rules"},     {icon::kSettings, L"Settings"},
};

}  // namespace

// ======================================================================= helpers

std::wstring W(const json& j, const char* key) {
    if (!j.is_object() || !j.contains(key) || j[key].is_null()) return L"";
    if (j[key].is_string()) return text::Widen(j[key].get<std::string>());
    return text::Widen(j[key].dump());
}

std::string S(const json& j, const char* key) {
    if (!j.is_object() || !j.contains(key) || !j[key].is_string()) return "";
    return j[key].get<std::string>();
}

int64_t I(const json& j, const char* key) {
    if (!j.is_object() || !j.contains(key)) return 0;
    const json& v = j[key];
    if (v.is_number_integer()) return v.get<int64_t>();
    if (v.is_number_unsigned()) return static_cast<int64_t>(v.get<uint64_t>());
    if (v.is_number_float()) return static_cast<int64_t>(v.get<double>());
    if (v.is_boolean()) return v.get<bool>() ? 1 : 0;
    return 0;
}

std::wstring FormatTime(int64_t ms) { return ms > 0 ? text::Widen(win::FormatLocalTime(ms)) : L"-"; }

std::wstring FormatAgo(int64_t ms) {
    if (ms <= 0) return L"never";
    int64_t d = (win::NowUnixMs() - ms) / 1000;
    if (d < 60) return L"just now";
    if (d < 3600) return std::to_wstring(d / 60) + L" min ago";
    if (d < 86400) return std::to_wstring(d / 3600) + L" h ago";
    return std::to_wstring(d / 86400) + L" d ago";
}

std::wstring FormatBytes(uint64_t b) {
    const wchar_t* units[] = {L"B", L"KB", L"MB", L"GB", L"TB"};
    double v = static_cast<double>(b);
    int u = 0;
    while (v >= 1024 && u < 4) {
        v /= 1024;
        ++u;
    }
    wchar_t buf[32];
    swprintf(buf, 32, u == 0 ? L"%.0f %ls" : L"%.1f %ls", v, units[u]);
    return buf;
}

std::wstring FormatDuration(int64_t ms) {
    int64_t s = ms / 1000;
    wchar_t buf[32];
    if (s < 60) swprintf(buf, 32, L"%llds", static_cast<long long>(s));
    else if (s < 3600) swprintf(buf, 32, L"%lldm %llds", static_cast<long long>(s / 60), static_cast<long long>(s % 60));
    else swprintf(buf, 32, L"%lldh %lldm", static_cast<long long>(s / 3600), static_cast<long long>((s % 3600) / 60));
    return buf;
}

std::wstring FileNameOf(const std::wstring& path) {
    size_t p = path.find_last_of(L"\\/");
    return p == std::wstring::npos ? path : path.substr(p + 1);
}

D2D1_COLOR_F SeverityColor(const std::string& s) {
    if (s == "critical") return theme::kSevCritical;
    if (s == "high") return theme::kSevHigh;
    if (s == "medium") return theme::kSevMedium;
    if (s == "low") return theme::kSevLow;
    return theme::kSevInfo;
}

std::wstring Capitalize(const std::string& s) {
    std::wstring w = text::Widen(s);
    if (!w.empty()) w[0] = static_cast<wchar_t>(towupper(w[0]));
    for (auto& c : w)
        if (c == L'_') c = L' ';
    return w;
}

std::wstring SeverityLabel(const std::string& s) { return s.empty() ? L"Info" : Capitalize(s == "informational" ? "info" : s); }

std::wstring EngineLabel(const std::string& e) {
    if (e == "sigma") return L"Behavioral";
    if (e == "yara") return L"Static";
    if (e == "tamper") return L"Anti-Tamper";
    return Capitalize(e);
}

D2D1_COLOR_F ActionColor(const std::string& a) {
    if (a.find("blocked") != std::string::npos || a == "killed" || a.find("deleted") != std::string::npos ||
        a == "pending_reboot" || a == "manual")
        return theme::kSuccess;
    if (a == "alert") return theme::kWarning;
    if (a.find("fail") != std::string::npos) return theme::kDanger;
    return theme::kTextSecondary;
}

std::wstring ActionLabel(const std::string& a) {
    if (a == "kill_failed") return L"Kill failed";
    if (a == "pending_reboot") return L"Delete at reboot";
    if (a == "blocked, deleted") return L"Blocked + deleted";
    if (a == "manual") return L"Mitigated";
    if (a == "alert") return L"Alert only";
    return Capitalize(a);
}

D2D1_COLOR_F StatusColor(const std::string& s) {
    if (s == "active") return theme::kDanger;
    if (s == "mitigated") return theme::kSuccess;
    return theme::kTextSecondary;
}

float SectionTitle(UI& ui, float x, float y, float w, const std::wstring& title) {
    ui.g.Text(title, Rect{x, y, w, 22}, theme::kTextMuted, 11.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    return 26.0f;
}

float DetailField(UI& ui, float x, float y, float w, const std::wstring& label, const std::wstring& value, bool mono) {
    ui.g.Text(label, Rect{x, y, w, 18}, theme::kTextMuted, 11.5f);
    std::wstring v = value.empty() ? L"-" : value;
    float h = std::max(18.0f, ui.g.MeasureWrapped(v, w, 13.0f, mono)) + 2.0f;
    TextStyle st;
    st.size = 13.0f;
    st.wrap = true;
    st.mono = mono;
    st.valign = Align::Leading;
    ui.g.Text(v, Rect{x, y + 19, w, h}, theme::kText, st);
    return 19 + h + 12;
}

void EmptyState(UI& ui, const Rect& r, wchar_t glyph, const std::wstring& title, const std::wstring& detail) {
    float cy = r.CenterY() - 30;
    ui.g.Circle(r.CenterX(), cy, 30, theme::kAccentSoft);
    ui.g.Icon(glyph, Rect{r.CenterX() - 30, cy - 30, 60, 60}, theme::kAccent, 24);
    ui.g.Text(title, Rect{r.x, cy + 42, r.w, 24}, theme::kText, 15.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
    ui.g.Text(detail, Rect{r.x, cy + 68, r.w, 20}, theme::kTextSecondary, 13.0f, DWRITE_FONT_WEIGHT_NORMAL,
              Align::Center);
}

// ======================================================================= App

App::App() {
    QueryPerformanceFrequency(&qpcFreq_);
    QueryPerformanceCounter(&qpcStart_);
}

App::~App() {
    stop_ = true;
    workCv_.notify_all();
    if (worker_.joinable()) worker_.join();
    client_.Close();
}

void App::Invalidate() {
    if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
}

float App::ToDip(int px) const { return static_cast<float>(px) / gfx_->Scale(); }

int App::Run(HINSTANCE instance, int show) {
    WNDCLASSEXW wc{sizeof(wc)};
    wc.style = CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = &App::WndProc;
    wc.hInstance = instance;
    wc.hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1));
    wc.hIconSm = LoadIconW(instance, MAKEINTRESOURCEW(1));
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.lpszClassName = kWindowClass;
    RegisterClassExW(&wc);

    UINT dpi = GetDpiForSystem();
    int w = MulDiv(1360, static_cast<int>(dpi), 96), h = MulDiv(860, static_cast<int>(dpi), 96);
    RECT work{};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    w = std::min(w, static_cast<int>(work.right - work.left));
    h = std::min(h, static_cast<int>(work.bottom - work.top));
    int x = work.left + (work.right - work.left - w) / 2, y = work.top + (work.bottom - work.top - h) / 2;
    hwnd_ = CreateWindowExW(0, kWindowClass, L"Bastion Endpoint Security", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN, x, y,
                            w, h, nullptr, nullptr, instance, this);
    if (!hwnd_) return 1;
    ApplyDarkTitleBar();

    pages_.push_back(CreateDashboardPage(*this));
    pages_.push_back(CreateThreatsPage(*this));
    pages_.push_back(CreateActivityPage(*this));
    pages_.push_back(CreateScansPage(*this));
    pages_.push_back(CreateRulesPage(*this));
    pages_.push_back(CreateSettingsPage(*this));

    client_.SetEventHandler([this](const std::string& topic, const json& data) {
        PostMessageW(hwnd_, WM_APP_EVENT, 0, reinterpret_cast<LPARAM>(new EventMsg{topic, data}));
    });
    client_.SetDisconnectHandler([this] {
        connected_ = false;
        reconnect_ = true;
        PostMessageW(hwnd_, WM_APP_CONNECTION, 0, 0);
        workCv_.notify_all();
    });
    worker_ = std::thread([this] { WorkerLoop(); });

    SetTimer(hwnd_, kTickTimer, 1000, nullptr);
    ShowWindow(hwnd_, show);
    UpdateWindow(hwnd_);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return static_cast<int>(msg.wParam);
}

void App::ApplyDarkTitleBar() {
    BOOL dark = TRUE;
    // 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (19 on Windows 10 before 20H1).
    if (FAILED(DwmSetWindowAttribute(hwnd_, 20, &dark, sizeof(dark)))) DwmSetWindowAttribute(hwnd_, 19, &dark, sizeof(dark));
    COLORREF caption = RGB(0x18, 0x15, 0x30);
    DwmSetWindowAttribute(hwnd_, 35 /* DWMWA_CAPTION_COLOR, Windows 11 */, &caption, sizeof(caption));
    COLORREF border = RGB(0x2E, 0x2A, 0x4C);
    DwmSetWindowAttribute(hwnd_, 34 /* DWMWA_BORDER_COLOR */, &border, sizeof(border));
}

// ----------------------------------------------------------------------- agent worker

void App::WorkerLoop() {
    while (!stop_) {
        if (!client_.Connected()) {
            if (connected_) {
                connected_ = false;
                PostMessageW(hwnd_, WM_APP_CONNECTION, 0, 0);
            }
            std::string err;
            if (client_.Connect(1500, &err)) {
                json ignored;
                client_.Call("subscribe", json{{"topics", {"process", "threat", "scan", "rules", "status"}}}, ignored);
                connected_ = true;
                connectError_.clear();
                PostMessageW(hwnd_, WM_APP_CONNECTION, 1, 0);
            } else {
                connectError_ = err;
                PostMessageW(hwnd_, WM_APP_CONNECTION, 0, 0);
                // Fail queued requests while disconnected, then retry in a moment.
                std::deque<Work> failed;
                {
                    std::lock_guard<std::mutex> lock(workMu_);
                    failed.swap(work_);
                }
                for (auto& w : failed)
                    PostMessageW(hwnd_, WM_APP_RESULT, 0,
                                 reinterpret_cast<LPARAM>(new ResultMsg{w.id, w.cmd, false, json(), err}));
                std::unique_lock<std::mutex> lock(workMu_);
                workCv_.wait_for(lock, std::chrono::seconds(3), [&] { return stop_.load(); });
                continue;
            }
        }
        Work w;
        {
            std::unique_lock<std::mutex> lock(workMu_);
            workCv_.wait(lock, [&] { return stop_ || !work_.empty() || !client_.Connected(); });
            if (stop_) break;
            if (work_.empty()) continue;
            w = std::move(work_.front());
            work_.pop_front();
        }
        json data;
        std::string err;
        bool ok = client_.Call(w.cmd, w.args, data, &err, 120000);
        PostMessageW(hwnd_, WM_APP_RESULT, 0,
                     reinterpret_cast<LPARAM>(new ResultMsg{w.id, w.cmd, ok, std::move(data), err}));
    }
}

void App::Request(const std::string& cmd, const json& args, ResultCallback cb) {
    uint64_t id = nextWork_++;
    if (cb) callbacks_[id] = std::move(cb);
    {
        std::lock_guard<std::mutex> lock(workMu_);
        work_.push_back(Work{id, cmd, args});
    }
    workCv_.notify_all();
}

void App::RefreshStatus() {
    if (statusPending_ || !connected_) return;
    statusPending_ = true;
    Request("status", json::object(), [this](bool ok, const json& data, const std::string&) {
        statusPending_ = false;
        if (ok) {
            status_ = data;
            Invalidate();
        }
    });
}

void App::OnAgentEvent(const std::string& topic, const json& data) {
    if (topic == "threat") {
        std::string sev = S(data, "severity");
        std::wstring msg = W(data, "ruleName") + L" \x2014 " + ActionLabel(S(data, "action"));
        Toast(msg, sev == "critical" || sev == "high" ? ToastKind::Error : ToastKind::Warning);
        RefreshStatus();
    } else if (topic == "rules") {
        RefreshStatus();
    }
    for (auto& p : pages_) p->OnEvent(topic, data);
    Invalidate();
}

// ----------------------------------------------------------------------- navigation & dialogs

void App::Navigate(int page) {
    if (page < 0 || page >= kPageCount) return;
    current_ = page;
    if (connected_) pages_[page]->OnShow();
    Invalidate();
}

void App::OpenThreat(int64_t id) {
    pendingThreat_ = id;
    Navigate(kThreats);
}

void App::Toast(const std::wstring& text, ToastKind kind) {
    double now = ui_ ? ui_->time : 0;
    toasts_.push_back(ToastItem{text, kind, now + 6.0});
    if (toasts_.size() > 4) toasts_.erase(toasts_.begin());
    Invalidate();
}

void App::ShowModal(ModalSpec spec) {
    modalValues_.clear();
    for (const auto& f : spec.fields) modalValues_.push_back(f.value);
    modalError_.clear();
    modal_ = std::make_unique<ModalSpec>(std::move(spec));
    if (ui_ && !modal_->fields.empty()) ui_->FocusTextBox(MakeId("modal-field", 0));
    Invalidate();
}

void App::Confirm(const std::wstring& title, const std::wstring& message, const std::wstring& confirmLabel, bool danger,
                  std::function<void()> onYes) {
    ModalSpec spec;
    spec.title = title;
    spec.message = message;
    spec.confirmLabel = confirmLabel;
    spec.danger = danger;
    spec.onConfirm = [onYes](const std::vector<std::wstring>&) {
        if (onYes) onYes();
        return std::wstring();
    };
    ShowModal(std::move(spec));
}

std::wstring App::PickFolder(const std::wstring& title) {
    std::wstring result;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        DWORD opts = 0;
        dlg->GetOptions(&opts);
        dlg->SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        dlg->SetTitle(title.c_str());
        if (SUCCEEDED(dlg->Show(hwnd_))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item))) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                    result = path;
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return result;
}

std::wstring App::PickFile(const std::wstring& title) {
    std::wstring result;
    IFileOpenDialog* dlg = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dlg)))) {
        COMDLG_FILTERSPEC filters[] = {{L"Rule files (*.yar;*.yara;*.yml;*.yaml)", L"*.yar;*.yara;*.yml;*.yaml"},
                                       {L"YARA rules (*.yar;*.yara)", L"*.yar;*.yara"},
                                       {L"Sigma rules (*.yml;*.yaml)", L"*.yml;*.yaml"},
                                       {L"All files", L"*.*"}};
        dlg->SetFileTypes(ARRAYSIZE(filters), filters);
        dlg->SetTitle(title.c_str());
        if (SUCCEEDED(dlg->Show(hwnd_))) {
            IShellItem* item = nullptr;
            if (SUCCEEDED(dlg->GetResult(&item))) {
                PWSTR path = nullptr;
                if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
                    result = path;
                    CoTaskMemFree(path);
                }
                item->Release();
            }
        }
        dlg->Release();
    }
    return result;
}

void App::CopyText(const std::wstring& textValue) {
    if (!OpenClipboard(hwnd_)) return;
    EmptyClipboard();
    size_t bytes = (textValue.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        memcpy(GlobalLock(mem), textValue.c_str(), bytes);
        GlobalUnlock(mem);
        SetClipboardData(CF_UNICODETEXT, mem);
    }
    CloseClipboard();
    Toast(L"Copied to clipboard", ToastKind::Success);
}

void App::OpenFolder(const std::wstring& path) {
    ShellExecuteW(hwnd_, L"open", L"explorer.exe", (L"\"" + path + L"\"").c_str(), nullptr, SW_SHOWNORMAL);
}

// ----------------------------------------------------------------------- painting

void App::PaintSidebar(UI& ui, Rect r) {
    Gfx& g = ui.g;
    g.Fill(r, theme::kSidebarBg);
    g.Line(r.Right() - 0.5f, r.y, r.Right() - 0.5f, r.Bottom(), theme::kBorder);

    // brand
    Rect brand = r.TakeTop(84);
    Rect logo{brand.x + 22, brand.y + 24, 36, 36};
    g.FillRound(logo, 10, theme::kAccent);
    g.Icon(icon::kShield, logo, theme::kTextOnAccent, 18);
    g.Text(L"BASTION", Rect{logo.Right() + 12, logo.y - 1, 160, 22}, theme::kText, 17.0f, DWRITE_FONT_WEIGHT_BOLD);
    g.Text(L"Endpoint Security", Rect{logo.Right() + 12, logo.y + 19, 160, 18}, theme::kTextSecondary, 11.5f);

    r.TakeTop(12);
    int64_t activeThreats = 0;
    if (status_.contains("counters")) activeThreats = I(status_["counters"], "threatsActive");
    for (int i = 0; i < kPageCount; ++i) {
        Rect item = r.TakeTop(44).Inset(12, 3);
        Id id = MakeId("nav", static_cast<uint64_t>(i));
        ui.Region(id, item);
        bool sel = i == current_;
        if (sel) {
            g.FillRound(item, 8, theme::kAccentSoft);
            g.FillRound(Rect{item.x, item.y + 9, 3, item.h - 18}, 1.5f, theme::kAccent);
        } else if (ui.Hot(id)) {
            g.FillRound(item, 8, theme::kCardHover);
        }
        D2D1_COLOR_F fg = sel ? theme::kText : theme::kTextSecondary;
        g.Icon(kNav[i].glyph, Rect{item.x + 12, item.y, 20, item.h}, sel ? theme::kAccentHover : fg, 15);
        g.Text(kNav[i].label, Rect{item.x + 44, item.y, item.w - 90, item.h}, fg, 13.5f,
               sel ? DWRITE_FONT_WEIGHT_SEMI_BOLD : DWRITE_FONT_WEIGHT_NORMAL);
        if (i == kThreats && activeThreats > 0) {
            std::wstring n = activeThreats > 99 ? L"99+" : std::to_wstring(activeThreats);
            float bw = std::max(22.0f, g.MeasureText(n, 11.5f, DWRITE_FONT_WEIGHT_BOLD) + 12);
            Rect b{item.Right() - bw - 10, item.CenterY() - 10, bw, 20};
            g.FillRound(b, 10, theme::kDanger);
            g.Text(n, b, theme::kTextOnAccent, 11.5f, DWRITE_FONT_WEIGHT_BOLD, Align::Center);
        }
        if (ui.Clicked(id)) Navigate(i);
    }

    // agent status card
    Rect card = r.TakeBottom(132).Inset(14, 14);
    g.FillRound(card, 10, theme::kCard);
    g.StrokeRound(card, 10, theme::kBorder);
    std::wstring state = L"Disconnected";
    std::wstring detail = L"Agent service not reachable";
    D2D1_COLOR_F color = theme::kTextMuted;
    if (connected_) {
        std::string sensor = S(status_, "sensor");
        bool prot = status_.value("protected", false);
        if (sensor == "kernel" && prot) {
            state = L"Protected";
            detail = L"Kernel sensor active";
            color = theme::kSuccess;
        } else if (sensor == "kernel") {
            state = L"Partially protected";
            detail = L"Tamper protection off";
            color = theme::kWarning;
        } else if (sensor == "etw") {
            state = L"Degraded";
            detail = L"Kernel driver not loaded";
            color = theme::kWarning;
        } else if (!status_.empty()) {
            state = L"At risk";
            detail = L"No telemetry sensor";
            color = theme::kDanger;
        } else {
            state = L"Connecting";
            detail = L"";
        }
    }
    D2D1_COLOR_F halo = color;
    halo.a = 0.22f;
    g.Circle(card.x + 22, card.y + 26, 9, halo);
    g.Circle(card.x + 22, card.y + 26, 5, color);
    g.Text(state, Rect{card.x + 36, card.y + 14, card.w - 44, 24}, theme::kText, 14.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    g.Text(detail, Rect{card.x + 16, card.y + 44, card.w - 28, 18}, theme::kTextSecondary, 12.0f);
    std::wstring ver = L"Agent " + (connected_ ? W(status_, "version") : std::wstring(L"-")) + L"  \x00B7  Console " +
                       text::Widen(BST_VERSION_STRING);
    g.Text(ver, Rect{card.x + 16, card.y + 66, card.w - 28, 18}, theme::kTextMuted, 11.0f);
    g.Text(win::ComputerName(), Rect{card.x + 16, card.y + 84, card.w - 28, 18},
           theme::kTextMuted, 11.0f);
}

void App::PaintHeader(UI& ui, Rect r) {
    Gfx& g = ui.g;
    Page& page = *pages_[current_];
    Rect content = r.Inset(theme::kPad, 0);
    g.Text(page.Title(), Rect{content.x, r.y + 14, content.w * 0.6f, 30}, theme::kText, 22.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    g.Text(page.Subtitle(), Rect{content.x, r.y + 44, content.w * 0.6f, 20}, theme::kTextSecondary, 12.5f);

    // right side: mode pill + refresh
    float x = content.Right();
    Rect refresh{x - 36, r.y + 20, 36, 36};
    if (ui.IconButton(MakeId("hdr-refresh"), refresh, icon::kRefresh, theme::kTextSecondary, connected_)) {
        RefreshStatus();
        pages_[current_]->OnShow();
    }
    x = refresh.x - 12;
    if (connected_ && status_.contains("policy")) {
        bool protect = status_["policy"].value("protectMode", true);
        std::wstring label = protect ? L"Protect mode" : L"Detect mode";
        float w = ui.g.MeasureText(label, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD) + 40;
        Rect pill{x - w, r.y + 22, w, 32};
        g.FillRound(pill, 16, protect ? Rgb(0x2FBF71, 0.14f) : Rgb(0xF2A93B, 0.14f));
        g.Icon(protect ? icon::kShield : icon::kInfoGlyph, Rect{pill.x + 8, pill.y, 20, pill.h},
               protect ? theme::kSuccess : theme::kWarning, 13);
        g.Text(label, Rect{pill.x + 30, pill.y, w - 36, pill.h}, protect ? theme::kSuccess : theme::kWarning, 12.5f,
               DWRITE_FONT_WEIGHT_SEMI_BOLD);
        x = pill.x - 10;
        if (status_.value("maintenance", json::object()).value("active", false)) {
            std::wstring m = L"Maintenance";
            float mw = ui.g.MeasureText(m, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD) + 24;
            Rect mp{x - mw, r.y + 22, mw, 32};
            g.FillRound(mp, 16, Rgb(0xEF4F5A, 0.16f));
            g.Text(m, mp, theme::kDanger, 12.5f, DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
        }
    }
}

void App::PaintDisconnected(UI& ui, Rect r) {
    Rect box{r.CenterX() - 260, r.CenterY() - 150, 520, 260};
    ui.Card(box);
    ui.g.Circle(box.CenterX(), box.y + 62, 30, Rgb(0xEF4F5A, 0.15f));
    ui.g.Icon(icon::kWarning, Rect{box.CenterX() - 30, box.y + 32, 60, 60}, theme::kDanger, 24);
    ui.g.Text(L"Cannot reach the Bastion agent", Rect{box.x, box.y + 104, box.w, 26}, theme::kText, 17.0f,
              DWRITE_FONT_WEIGHT_SEMI_BOLD, Align::Center);
    std::wstring detail = connectError_.empty() ? L"Connecting to the agent service..." : text::Widen(connectError_);
    ui.g.Text(detail, Rect{box.x + 20, box.y + 134, box.w - 40, 20}, theme::kTextSecondary, 13.0f,
              DWRITE_FONT_WEIGHT_NORMAL, Align::Center);
    ui.g.Text(L"Make sure the BastionAgent service is running (services.msc).",
              Rect{box.x + 20, box.y + 156, box.w - 40, 20}, theme::kTextMuted, 12.0f, DWRITE_FONT_WEIGHT_NORMAL,
              Align::Center);
    Rect btn{box.CenterX() - 70, box.y + 196, 140, 36};
    if (ui.Button(MakeId("retry-connect"), btn, L"Retry now", ButtonStyle::Primary, icon::kRefresh)) workCv_.notify_all();
}

void App::PaintToasts(UI& ui, Rect r) {
    double now = ui.time;
    toasts_.erase(std::remove_if(toasts_.begin(), toasts_.end(), [&](const ToastItem& t) { return t.expires < now; }),
                  toasts_.end());
    float y = r.Bottom() - 20;
    for (auto it = toasts_.rbegin(); it != toasts_.rend(); ++it) {
        float w = 380, h = 54;
        Rect box{r.Right() - w - 20, y - h, w, h};
        D2D1_COLOR_F c = it->kind == ToastKind::Error     ? theme::kDanger
                         : it->kind == ToastKind::Warning ? theme::kWarning
                         : it->kind == ToastKind::Success ? theme::kSuccess
                                                          : theme::kInfo;
        ui.g.FillRound(box, 10, theme::kCardRaised);
        ui.g.StrokeRound(box, 10, theme::kBorderStrong);
        ui.g.FillRound(Rect{box.x, box.y, 4, box.h}, 2, c);
        wchar_t glyph = it->kind == ToastKind::Error ? icon::kWarning
                        : it->kind == ToastKind::Success ? icon::kCheck
                                                        : icon::kInfoGlyph;
        ui.g.Icon(glyph, Rect{box.x + 12, box.y, 24, box.h}, c, 15);
        ui.g.Text(it->text, Rect{box.x + 44, box.y, box.w - 56, box.h}, theme::kText, 13.0f);
        y -= h + 10;
    }
}

void App::PaintModal(UI& ui, Rect full) {
    Gfx& g = ui.g;
    g.Fill(full, theme::kOverlay);
    ModalSpec& m = *modal_;
    float w = 480;
    float msgH = m.message.empty() ? 0 : g.MeasureWrapped(m.message, w - 48, 13.5f) + 16;
    float h = 76 + msgH + static_cast<float>(m.fields.size()) * 66 + (modalError_.empty() ? 0 : 28) + 72;
    Rect box{full.CenterX() - w / 2, full.CenterY() - h / 2, w, h};
    ui.Region(MakeId("modal-bg"), full, Cursor::Arrow);  // swallow clicks behind the dialog
    g.FillRound(box, 12, theme::kCardRaised);
    g.StrokeRound(box, 12, theme::kBorderStrong);
    float y = box.y + 24;
    g.Text(m.title, Rect{box.x + 24, y, w - 48, 28}, theme::kText, 17.0f, DWRITE_FONT_WEIGHT_SEMI_BOLD);
    y += 40;
    if (!m.message.empty()) {
        TextStyle st;
        st.size = 13.5f;
        st.wrap = true;
        st.valign = Align::Leading;
        g.Text(m.message, Rect{box.x + 24, y, w - 48, msgH}, theme::kTextSecondary, st);
        y += msgH;
    }
    bool submit = false;
    for (size_t i = 0; i < m.fields.size(); ++i) {
        g.Text(m.fields[i].label, Rect{box.x + 24, y, w - 48, 20}, theme::kTextSecondary, 12.5f);
        Id fid = MakeId("modal-field", i);
        ui.TextBox(fid, Rect{box.x + 24, y + 22, w - 48, 36}, modalValues_[i], L"", m.fields[i].password);
        if (ui.TextBoxEnter(fid)) submit = true;
        y += 66;
    }
    if (!modalError_.empty()) {
        g.Icon(icon::kError, Rect{box.x + 24, y, 18, 22}, theme::kDanger, 13);
        g.Text(modalError_, Rect{box.x + 48, y, w - 72, 22}, theme::kDanger, 12.5f);
        y += 28;
    }
    float bw = std::max(110.0f, ui.ButtonWidth(m.confirmLabel));
    Rect ok{box.Right() - 24 - bw, box.Bottom() - 24 - 38, bw, 38};
    Rect cancel{ok.x - 12 - 110, ok.y, 110, 38};
    bool cancelled = ui.Button(MakeId("modal-cancel"), cancel, m.cancelLabel, ButtonStyle::Secondary);
    if (ui.KeyPressed() == VK_ESCAPE) {
        cancelled = true;
        ui.ConsumeKey();
    }
    if (ui.Button(MakeId("modal-ok"), ok, m.confirmLabel, m.danger ? ButtonStyle::Danger : ButtonStyle::Primary) ||
        (ui.KeyPressed() == VK_RETURN && m.fields.empty()))
        submit = true;
    if (cancelled) {
        modal_.reset();
        Invalidate();
        return;
    }
    if (submit) {
        ModalSpec* current = modal_.get();
        std::vector<std::wstring> values = modalValues_;
        std::wstring err = m.onConfirm ? m.onConfirm(values) : L"";
        // The handler may have opened a follow-up dialog; only close our own.
        if (modal_.get() == current) {
            if (err.empty()) modal_.reset();
            else modalError_ = err;
        }
        Invalidate();
    }
}

void App::Render() {
    if (!gfx_->Begin()) return;
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    ui_->time = static_cast<double>(now.QuadPart - qpcStart_.QuadPart) / static_cast<double>(qpcFreq_.QuadPart);
    ui_->SetModalOpen(modal_ != nullptr);
    ui_->BeginFrame();
    gfx_->Clear(theme::kAppBg);

    RECT rc;
    GetClientRect(hwnd_, &rc);
    Rect full{0, 0, ToDip(rc.right), ToDip(rc.bottom)};
    Rect area = full;
    PaintSidebar(*ui_, area.TakeLeft(theme::kSidebarWidth));
    PaintHeader(*ui_, area.TakeTop(theme::kHeaderHeight));
    Rect content{area.x + theme::kPad, area.y + 4, area.w - 2 * theme::kPad, area.h - theme::kPad - 4};
    if (!connected_) {
        PaintDisconnected(*ui_, content);
    } else {
        pages_[current_]->Paint(*ui_, content);
    }
    PaintToasts(*ui_, full);
    if (modal_) {
        ui_->BeginModal();
        PaintModal(*ui_, full);
        ui_->EndModal();
    }
    ui_->EndFrame();
    gfx_->End();

    if (ui_->WantsAnimation() || !toasts_.empty())
        SetTimer(hwnd_, kAnimTimer, ui_->WantsAnimation() ? 16 : 250, nullptr);
    else
        KillTimer(hwnd_, kAnimTimer);
}

// ----------------------------------------------------------------------- window procedure

LRESULT CALLBACK App::WndProc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    App* self = nullptr;
    if (msg == WM_NCCREATE) {
        auto* cs = reinterpret_cast<CREATESTRUCTW*>(lp);
        self = static_cast<App*>(cs->lpCreateParams);
        self->hwnd_ = hwnd;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    } else {
        self = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    }
    if (!self) return DefWindowProcW(hwnd, msg, wp, lp);
    return self->HandleMessage(msg, wp, lp);
}

void App::ReportError(const char* where, const std::exception& e) {
    std::string line = std::string("BastionConsole: ") + where + ": " + e.what() + "\n";
    OutputDebugStringA(line.c_str());
    wchar_t temp[MAX_PATH];
    if (GetTempPathW(MAX_PATH, temp)) {
        win::Handle f(CreateFileW(win::JoinPath(temp, L"BastionConsole.log").c_str(), FILE_APPEND_DATA, FILE_SHARE_READ,
                                  nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        DWORD written = 0;
        if (f) WriteFile(f.Get(), line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
    Toast(L"Internal error (" + text::Widen(where) + L"): " + text::Widen(e.what()), ToastKind::Error);
}

LRESULT App::HandleMessage(UINT msg, WPARAM wp, LPARAM lp) {
    // Unexpected data must never take the console down.
    try {
        return HandleMessageUnsafe(msg, wp, lp);
    } catch (const std::exception& e) {
        ReportError(msg == WM_PAINT ? "render" : "message", e);
        if (msg == WM_PAINT) {
            ValidateRect(hwnd_, nullptr);
            if (gfx_) gfx_->AbortFrame();
        }
        return 0;
    }
}

LRESULT App::HandleMessageUnsafe(UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_CREATE:
            gfx_ = std::make_unique<Gfx>();
            if (!gfx_->Init(hwnd_)) return -1;
            ui_ = std::make_unique<UI>(*gfx_, hwnd_);
            return 0;
        case WM_SIZE:
            if (gfx_) gfx_->Resize(LOWORD(lp), HIWORD(lp));
            Invalidate();
            return 0;
        case WM_GETMINMAXINFO: {
            auto* mmi = reinterpret_cast<MINMAXINFO*>(lp);
            UINT dpi = GetDpiForWindow(hwnd_);
            mmi->ptMinTrackSize.x = MulDiv(1100, static_cast<int>(dpi), 96);
            mmi->ptMinTrackSize.y = MulDiv(700, static_cast<int>(dpi), 96);
            return 0;
        }
        case WM_DPICHANGED: {
            gfx_->SetDpi(static_cast<float>(HIWORD(wp)));
            ui_->OnDpiChanged();
            auto* r = reinterpret_cast<RECT*>(lp);
            SetWindowPos(hwnd_, nullptr, r->left, r->top, r->right - r->left, r->bottom - r->top,
                         SWP_NOZORDER | SWP_NOACTIVATE);
            Invalidate();
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            BeginPaint(hwnd_, &ps);
            Render();
            EndPaint(hwnd_, &ps);
            return 0;
        }
        case WM_MOUSEMOVE: {
            if (!trackingMouse_) {
                TRACKMOUSEEVENT tme{sizeof(tme), TME_LEAVE, hwnd_, 0};
                TrackMouseEvent(&tme);
                trackingMouse_ = true;
            }
            if (ui_->OnMouseMove(ToDip(GET_X_LPARAM(lp)), ToDip(GET_Y_LPARAM(lp)))) Invalidate();
            return 0;
        }
        case WM_MOUSELEAVE:
            trackingMouse_ = false;
            ui_->OnMouseLeave();
            Invalidate();
            return 0;
        case WM_LBUTTONDOWN:
            ui_->OnMouseMove(ToDip(GET_X_LPARAM(lp)), ToDip(GET_Y_LPARAM(lp)));
            ui_->OnMouseDown();
            Invalidate();
            return 0;
        case WM_LBUTTONUP:
            ui_->OnMouseMove(ToDip(GET_X_LPARAM(lp)), ToDip(GET_Y_LPARAM(lp)));
            ui_->OnMouseUp();
            Invalidate();
            return 0;
        case WM_LBUTTONDBLCLK:
            ui_->OnMouseMove(ToDip(GET_X_LPARAM(lp)), ToDip(GET_Y_LPARAM(lp)));
            ui_->OnMouseDown();
            ui_->OnDoubleClick();
            Invalidate();
            return 0;
        case WM_RBUTTONUP:
            ui_->OnMouseMove(ToDip(GET_X_LPARAM(lp)), ToDip(GET_Y_LPARAM(lp)));
            if (ui_->OnRightClick()) Invalidate();
            return 0;
        case WM_MOUSEWHEEL: {
            POINT pt{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            ScreenToClient(hwnd_, &pt);
            ui_->OnMouseMove(ToDip(pt.x), ToDip(pt.y));
            ui_->OnWheel(static_cast<float>(GET_WHEEL_DELTA_WPARAM(wp)) / WHEEL_DELTA);
            Invalidate();
            return 0;
        }
        case WM_KEYDOWN:
            if (wp == VK_F5) {
                RefreshStatus();
                if (connected_) pages_[current_]->OnShow();
            }
            ui_->OnKey(static_cast<UINT>(wp));
            Invalidate();
            return 0;
        case WM_SETCURSOR:
            if (LOWORD(lp) == HTCLIENT) {
                Cursor c = ui_->CurrentCursor();
                SetCursor(LoadCursorW(nullptr, c == Cursor::Hand ? IDC_HAND : c == Cursor::IBeam ? IDC_IBEAM : IDC_ARROW));
                return TRUE;
            }
            break;
        case WM_CTLCOLOREDIT: {
            HDC dc = reinterpret_cast<HDC>(wp);
            SetTextColor(dc, RGB(0xED, 0xEB, 0xFA));
            SetBkColor(dc, RGB(0x15, 0x13, 0x2A));
            return reinterpret_cast<LRESULT>(ui_->EditBackgroundBrush());
        }
        case WM_COMMAND:
            if (lp && ui_->HandleEditCommand(reinterpret_cast<HWND>(lp), HIWORD(wp))) Invalidate();
            return 0;
        case WM_TIMER:
            if (wp == kTickTimer) {
                ++tick_;
                if (tick_ % 3 == 0) RefreshStatus();
                if (connected_) pages_[current_]->OnTick();
                if (!toasts_.empty()) Invalidate();
            } else if (wp == kAnimTimer) {
                Invalidate();
            }
            return 0;
        case WM_APP_RESULT: {
            std::unique_ptr<ResultMsg> r(reinterpret_cast<ResultMsg*>(lp));
            auto it = callbacks_.find(r->id);
            if (it != callbacks_.end()) {
                ResultCallback cb = std::move(it->second);
                callbacks_.erase(it);
                try {
                    cb(r->ok, r->data, r->error);
                } catch (const std::exception& e) {
                    ReportError(("result of " + r->cmd).c_str(), e);
                }
            }
            Invalidate();
            return 0;
        }
        case WM_APP_EVENT: {
            std::unique_ptr<EventMsg> e(reinterpret_cast<EventMsg*>(lp));
            try {
                OnAgentEvent(e->topic, e->data);
            } catch (const std::exception& ex) {
                ReportError(("event " + e->topic).c_str(), ex);
            }
            return 0;
        }
        case WM_APP_CONNECTION:
            if (wp == 1) {
                RefreshStatus();
                pages_[current_]->OnShow();
            }
            Invalidate();
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd_, kTickTimer);
            KillTimer(hwnd_, kAnimTimer);
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd_, msg, wp, lp);
}

}  // namespace bastion::console
