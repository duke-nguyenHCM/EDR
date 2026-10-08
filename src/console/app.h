// Bastion console - application shell (window, navigation, agent connection).
#pragma once

#include "../common/winutil.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../common/ipc.h"
#include "gfx.h"
#include "widgets.h"

namespace bastion::console {

using json = nlohmann::json;
using ui::Rect;
using ui::UI;

class App;

class Page {
public:
    explicit Page(App& app) : app_(app) {}
    virtual ~Page() = default;
    virtual const wchar_t* Title() const = 0;
    virtual const wchar_t* Subtitle() const { return L""; }
    virtual void OnShow() {}
    virtual void OnEvent(const std::string& topic, const json& data) {}
    virtual void OnTick() {}
    virtual void Paint(UI& ui, Rect area) = 0;

protected:
    App& app_;
};

std::unique_ptr<Page> CreateDashboardPage(App& app);
std::unique_ptr<Page> CreateThreatsPage(App& app);
std::unique_ptr<Page> CreateActivityPage(App& app);
std::unique_ptr<Page> CreateScansPage(App& app);
std::unique_ptr<Page> CreateRulesPage(App& app);
std::unique_ptr<Page> CreateSettingsPage(App& app);

enum PageIndex { kDashboard = 0, kThreats, kActivity, kScans, kRules, kSettings, kPageCount };

enum class ToastKind { Info, Success, Warning, Error };

using ResultCallback = std::function<void(bool ok, const json& data, const std::string& error)>;

struct ModalField {
    std::wstring label;
    std::wstring value;
    bool password = false;
};

struct ModalSpec {
    std::wstring title;
    std::wstring message;
    std::vector<ModalField> fields;
    std::wstring confirmLabel = L"OK";
    std::wstring cancelLabel = L"Cancel";
    bool danger = false;
    // Return an empty string to close, or an error message to keep the dialog open.
    std::function<std::wstring(const std::vector<std::wstring>& values)> onConfirm;
};

class App {
public:
    App();
    ~App();
    int Run(HINSTANCE instance, int show);

    // Agent requests run on a worker thread; callbacks run on the UI thread.
    void Request(const std::string& cmd, const json& args, ResultCallback cb = nullptr);
    bool Connected() const { return connected_; }
    const json& Status() const { return status_; }
    void RefreshStatus();

    void Navigate(int page);
    void OpenThreat(int64_t id);
    int64_t TakePendingThreat() {
        int64_t id = pendingThreat_;
        pendingThreat_ = 0;
        return id;
    }
    void Toast(const std::wstring& text, ToastKind kind = ToastKind::Info);
    void ShowModal(ModalSpec spec);
    void Confirm(const std::wstring& title, const std::wstring& message, const std::wstring& confirmLabel, bool danger,
                 std::function<void()> onYes);
    void Invalidate();
    HWND Hwnd() const { return hwnd_; }

    std::wstring PickFolder(const std::wstring& title);
    std::wstring PickFile(const std::wstring& title);
    void CopyText(const std::wstring& text);
    void OpenFolder(const std::wstring& path);

private:
    static LRESULT CALLBACK WndProc(HWND, UINT, WPARAM, LPARAM);
    LRESULT HandleMessage(UINT msg, WPARAM wp, LPARAM lp);
    LRESULT HandleMessageUnsafe(UINT msg, WPARAM wp, LPARAM lp);
    void ReportError(const char* where, const std::exception& e);
    void Render();
    void PaintSidebar(UI& ui, Rect r);
    void PaintHeader(UI& ui, Rect r);
    void PaintDisconnected(UI& ui, Rect r);
    void PaintToasts(UI& ui, Rect r);
    void PaintModal(UI& ui, Rect r);
    void WorkerLoop();
    void OnAgentEvent(const std::string& topic, const json& data);
    void ApplyDarkTitleBar();
    float ToDip(int px) const;

    HWND hwnd_ = nullptr;
    std::unique_ptr<ui::Gfx> gfx_;
    std::unique_ptr<UI> ui_;
    std::vector<std::unique_ptr<Page>> pages_;
    int current_ = kDashboard;
    int64_t pendingThreat_ = 0;
    LARGE_INTEGER qpcStart_{}, qpcFreq_{};
    bool trackingMouse_ = false;

    // agent connection
    ipc::Client client_;
    std::thread worker_;
    std::mutex workMu_;
    std::condition_variable workCv_;
    struct Work {
        uint64_t id;
        std::string cmd;
        json args;
    };
    std::deque<Work> work_;
    std::map<uint64_t, ResultCallback> callbacks_;
    uint64_t nextWork_ = 1;
    std::atomic<bool> stop_{false};
    std::atomic<bool> connected_{false};
    std::atomic<bool> reconnect_{true};
    std::string connectError_;
    json status_ = json::object();
    bool statusPending_ = false;
    int tick_ = 0;

    struct ToastItem {
        std::wstring text;
        ToastKind kind;
        double expires;
    };
    std::vector<ToastItem> toasts_;
    std::unique_ptr<ModalSpec> modal_;
    std::vector<std::wstring> modalValues_;
    std::wstring modalError_;
};

// ---- shared formatting helpers for pages
std::wstring W(const json& j, const char* key);
std::string S(const json& j, const char* key);
int64_t I(const json& j, const char* key);
std::wstring FormatTime(int64_t unixMs);
std::wstring FormatAgo(int64_t unixMs);
std::wstring FormatBytes(uint64_t bytes);
std::wstring FormatDuration(int64_t ms);
std::wstring FileNameOf(const std::wstring& path);
D2D1_COLOR_F SeverityColor(const std::string& severity);
std::wstring SeverityLabel(const std::string& severity);
std::wstring EngineLabel(const std::string& engine);
D2D1_COLOR_F ActionColor(const std::string& action);
std::wstring ActionLabel(const std::string& action);
D2D1_COLOR_F StatusColor(const std::string& status);
std::wstring Capitalize(const std::string& s);

// Draws "Label" above a wrapped value inside a details panel; returns the height used.
float DetailField(UI& ui, float x, float y, float w, const std::wstring& label, const std::wstring& value,
                  bool mono = false);
// Section title inside a panel; returns the height used.
float SectionTitle(UI& ui, float x, float y, float w, const std::wstring& title);
// Empty-state placeholder.
void EmptyState(UI& ui, const Rect& r, wchar_t glyph, const std::wstring& title, const std::wstring& detail);

}  // namespace bastion::console
