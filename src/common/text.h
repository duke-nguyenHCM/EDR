// Bastion Endpoint Security - portable text helpers (UTF-8 <-> wide, case folding).
// Works with 16-bit wchar_t (Windows, UTF-16) and 32-bit wchar_t (POSIX, UTF-32).
#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace bastion::text {

std::wstring Widen(std::string_view utf8);
std::string Narrow(std::wstring_view wide);

// Lower-cases in place. ASCII fast path; non-ASCII uses the platform's
// Unicode case mapping (CharLowerBuffW on Windows, towlower elsewhere).
void LowerInPlace(std::wstring& s);
std::wstring Lower(std::wstring_view s);
std::string LowerAscii(std::string_view s);

bool IEquals(std::wstring_view a, std::wstring_view b);      // ASCII-insensitive
bool IEqualsAscii(std::string_view a, std::string_view b);

// UTF-16 code units of a wide string (identity on Windows).
std::u16string ToUtf16(std::wstring_view s);

std::vector<uint8_t> ToUtf8Bytes(std::wstring_view s);
std::vector<uint8_t> ToUtf16LEBytes(std::wstring_view s);
std::vector<uint8_t> ToUtf16BEBytes(std::wstring_view s);

std::string Base64Encode(const uint8_t* data, size_t size);
inline std::string Base64Encode(const std::vector<uint8_t>& v) { return Base64Encode(v.data(), v.size()); }

std::string Hex(const uint8_t* data, size_t size);

// Trim ASCII whitespace.
std::string_view Trim(std::string_view s);
std::wstring_view Trim(std::wstring_view s);

}  // namespace bastion::text
