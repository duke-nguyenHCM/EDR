// Bastion console - visual theme (dark, high contrast, purple accent).
#pragma once

#include <d2d1.h>

namespace bastion::ui {

constexpr D2D1_COLOR_F Rgb(unsigned rgb, float a = 1.0f) {
    return D2D1_COLOR_F{((rgb >> 16) & 0xFF) / 255.0f, ((rgb >> 8) & 0xFF) / 255.0f, (rgb & 0xFF) / 255.0f, a};
}

namespace theme {
// surfaces
inline constexpr D2D1_COLOR_F kAppBg = Rgb(0x121020);
inline constexpr D2D1_COLOR_F kSidebarBg = Rgb(0x181530);
inline constexpr D2D1_COLOR_F kHeaderBg = Rgb(0x121020);
inline constexpr D2D1_COLOR_F kCard = Rgb(0x1C1933);
inline constexpr D2D1_COLOR_F kCardRaised = Rgb(0x23203D);
inline constexpr D2D1_COLOR_F kCardHover = Rgb(0x29254A);
inline constexpr D2D1_COLOR_F kBorder = Rgb(0x2E2A4C);
inline constexpr D2D1_COLOR_F kBorderStrong = Rgb(0x403A66);
inline constexpr D2D1_COLOR_F kInputBg = Rgb(0x15132A);
inline constexpr D2D1_COLOR_F kRowAlt = Rgb(0x1F1C38);
inline constexpr D2D1_COLOR_F kRowHover = Rgb(0x2A2650);
inline constexpr D2D1_COLOR_F kRowSelected = Rgb(0x3A2F7A);
inline constexpr D2D1_COLOR_F kOverlay = Rgb(0x07060F, 0.72f);

// text
inline constexpr D2D1_COLOR_F kText = Rgb(0xEDEBFA);
inline constexpr D2D1_COLOR_F kTextSecondary = Rgb(0xA9A4C9);
inline constexpr D2D1_COLOR_F kTextMuted = Rgb(0x736D98);
inline constexpr D2D1_COLOR_F kTextOnAccent = Rgb(0xFFFFFF);

// accents
inline constexpr D2D1_COLOR_F kAccent = Rgb(0x7B5CFA);
inline constexpr D2D1_COLOR_F kAccentHover = Rgb(0x8F74FF);
inline constexpr D2D1_COLOR_F kAccentPressed = Rgb(0x6646E6);
inline constexpr D2D1_COLOR_F kAccentSoft = Rgb(0x7B5CFA, 0.18f);
inline constexpr D2D1_COLOR_F kSuccess = Rgb(0x2FBF71);
inline constexpr D2D1_COLOR_F kWarning = Rgb(0xF2A93B);
inline constexpr D2D1_COLOR_F kDanger = Rgb(0xEF4F5A);
inline constexpr D2D1_COLOR_F kInfo = Rgb(0x4AA3F2);

// severities
inline constexpr D2D1_COLOR_F kSevCritical = Rgb(0xEF4F5A);
inline constexpr D2D1_COLOR_F kSevHigh = Rgb(0xF2884B);
inline constexpr D2D1_COLOR_F kSevMedium = Rgb(0xF2C94C);
inline constexpr D2D1_COLOR_F kSevLow = Rgb(0x4AA3F2);
inline constexpr D2D1_COLOR_F kSevInfo = Rgb(0x8E8AB0);

// metrics (DIPs)
inline constexpr float kSidebarWidth = 236.0f;
inline constexpr float kHeaderHeight = 72.0f;
inline constexpr float kPad = 24.0f;
inline constexpr float kGap = 16.0f;
inline constexpr float kRadius = 10.0f;
inline constexpr float kRowHeight = 40.0f;
}  // namespace theme

// Segoe MDL2 Assets glyphs (present on Windows 10 and 11).
namespace icon {
inline constexpr wchar_t kHome = 0xE80F;
inline constexpr wchar_t kShield = 0xEA18;
inline constexpr wchar_t kWarning = 0xE7BA;
inline constexpr wchar_t kActivity = 0xE9D9;   // Diagnostic
inline constexpr wchar_t kScan = 0xE721;       // Search
inline constexpr wchar_t kRules = 0xE943;      // Code
inline constexpr wchar_t kSettings = 0xE713;
inline constexpr wchar_t kRefresh = 0xE72C;
inline constexpr wchar_t kPlay = 0xE768;
inline constexpr wchar_t kStop = 0xE71A;
inline constexpr wchar_t kDelete = 0xE74D;
inline constexpr wchar_t kAdd = 0xE710;
inline constexpr wchar_t kCancel = 0xE711;
inline constexpr wchar_t kCheck = 0xE73E;
inline constexpr wchar_t kInfoGlyph = 0xE946;
inline constexpr wchar_t kError = 0xE783;
inline constexpr wchar_t kFolder = 0xE8B7;
inline constexpr wchar_t kImport = 0xE8B5;
inline constexpr wchar_t kLock = 0xE72E;
inline constexpr wchar_t kUnlock = 0xE785;
inline constexpr wchar_t kCommand = 0xE756;
inline constexpr wchar_t kDocument = 0xE8A5;
inline constexpr wchar_t kBug = 0xEBE8;
inline constexpr wchar_t kFilter = 0xE71C;
inline constexpr wchar_t kClock = 0xE917;
inline constexpr wchar_t kChevronRight = 0xE76C;
inline constexpr wchar_t kCopy = 0xE8C8;
inline constexpr wchar_t kProcessing = 0xE9F5;
inline constexpr wchar_t kDisconnected = 0xF384;  // not on all builds; falls back gracefully
inline constexpr wchar_t kPlug = 0xE8A7;           // OpenInNewWindow as connection hint
inline constexpr wchar_t kPause = 0xE769;
inline constexpr wchar_t kKill = 0xE8BB;           // ChromeClose
inline constexpr wchar_t kChip = 0xE950;           // Component
inline constexpr wchar_t kHistory = 0xE81C;
inline constexpr wchar_t kQuickScan = 0xE945;      // LightningBolt
inline constexpr wchar_t kFullScan = 0xEDA2;       // HardDrive
inline constexpr wchar_t kCustomScan = 0xE8DA;     // OpenLocal
}  // namespace icon

}  // namespace bastion::ui
