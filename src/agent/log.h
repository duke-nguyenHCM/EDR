// Bastion Endpoint Security - agent logging (rotating file + debugger/console).
#pragma once

#include <cstdarg>
#include <string>

namespace bastion::log {

enum class Level { Debug, Info, Warn, Error };

void Init(const std::wstring& directory, bool console);
void SetLevel(Level level);
void Write(Level level, const char* fmt, ...);
void Shutdown();

}  // namespace bastion::log

#define LOGD(...) ::bastion::log::Write(::bastion::log::Level::Debug, __VA_ARGS__)
#define LOGI(...) ::bastion::log::Write(::bastion::log::Level::Info, __VA_ARGS__)
#define LOGW(...) ::bastion::log::Write(::bastion::log::Level::Warn, __VA_ARGS__)
#define LOGE(...) ::bastion::log::Write(::bastion::log::Level::Error, __VA_ARGS__)
