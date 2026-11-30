// Bastion Endpoint Security - YARA engine wrapper.
#include "yara_engine.h"

#include "../common/winutil.h"

#include <yara.h>

#include <algorithm>

#include "../common/text.h"
#include "log.h"

namespace bastion::agent {

namespace {

struct CompileErrors {
    std::string text;
};

void CompilerCallback(int errorLevel, const char* fileName, int lineNumber, const YR_RULE* rule, const char* message,
                      void* userData) {
    (void)fileName;
    (void)rule;
    if (errorLevel != YARA_ERROR_LEVEL_ERROR) return;
    auto* errors = static_cast<CompileErrors*>(userData);
    if (!errors->text.empty()) errors->text += "; ";
    errors->text += "line " + std::to_string(lineNumber) + ": " + (message ? message : "error");
}

std::vector<std::wstring> ListRuleFiles(const std::wstring& dir) {
    std::vector<std::wstring> out;
    for (const wchar_t* pattern : {L"*.yar", L"*.yara"}) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(win::JoinPath(dir, pattern).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) out.push_back(win::JoinPath(dir, fd.cFileName));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(out.begin(), out.end());
    return out;
}

// Rule identifiers defined in a compiled rule set.
std::vector<std::string> RuleNames(YR_RULES* rules) {
    std::vector<std::string> names;
    YR_RULE* rule;
    yr_rules_foreach(rules, rule) { names.emplace_back(rule->identifier); }
    return names;
}

bool CompileSources(const std::vector<std::pair<std::string, std::string>>& sources, YR_RULES** out,
                    std::string* error) {
    YR_COMPILER* compiler = nullptr;
    if (yr_compiler_create(&compiler) != ERROR_SUCCESS) {
        if (error) *error = "yr_compiler_create failed";
        return false;
    }
    CompileErrors errors;
    yr_compiler_set_callback(compiler, CompilerCallback, &errors);
    int failures = 0;
    for (const auto& [ns, src] : sources) failures += yr_compiler_add_string(compiler, src.c_str(), ns.c_str());
    bool ok = failures == 0 && yr_compiler_get_rules(compiler, out) == ERROR_SUCCESS;
    if (!ok && error) *error = errors.text.empty() ? "compilation failed" : errors.text;
    yr_compiler_destroy(compiler);
    return ok;
}

struct ScanContext {
    std::vector<YaraMatch>* matches;
};

int ScanCallback(YR_SCAN_CONTEXT* context, int message, void* messageData, void* userData) {
    (void)context;
    if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    auto* ctx = static_cast<ScanContext*>(userData);
    auto* rule = static_cast<YR_RULE*>(messageData);
    YaraMatch m;
    m.rule = rule->identifier;
    m.ns = rule->ns && rule->ns->name ? rule->ns->name : "";
    m.severity = "high";
    YR_META* meta;
    yr_rule_metas_foreach(rule, meta) {
        if (meta->type != META_TYPE_STRING || !meta->string) continue;
        std::string id = meta->identifier;
        if (id == "description") m.description = meta->string;
        else if (id == "severity") m.severity = text::LowerAscii(meta->string);
        else if (id == "mitre") m.mitre = meta->string;
        else if (id == "response") m.response = text::LowerAscii(meta->string);
        else if (id == "scope") m.scope = text::LowerAscii(meta->string);
    }
    ctx->matches->push_back(std::move(m));
    return CALLBACK_CONTINUE;
}

}  // namespace

YaraEngine::YaraEngine() {
    int rc = yr_initialize();
    if (rc != ERROR_SUCCESS) LOGE("yara: yr_initialize failed (%d)", rc);
}

YaraEngine::~YaraEngine() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        rules_.reset();
    }
    yr_finalize();
}

bool YaraEngine::Validate(const std::string& source, std::string* error, std::vector<std::string>* rules) {
    YR_RULES* compiled = nullptr;
    if (!CompileSources({{"validate", source}}, &compiled, error)) return false;
    if (rules) *rules = RuleNames(compiled);
    yr_rules_destroy(compiled);
    return true;
}

YaraLoadReport YaraEngine::Load(const std::vector<std::pair<std::wstring, bool>>& dirs,
                                const std::vector<std::string>& disabledRules) {
    YaraLoadReport report;
    std::vector<std::pair<std::string, std::string>> good;
    for (const auto& [dir, builtin] : dirs) {
        for (const auto& file : ListRuleFiles(dir)) {
            YaraFileReport fr;
            fr.path = file;
            fr.builtin = builtin;
            std::string source;
            if (!win::ReadFileBytes(file, source, 32u << 20)) {
                fr.error = "cannot read file";
                report.files.push_back(std::move(fr));
                continue;
            }
            // Each file gets its own namespace so identical rule names in
            // different files do not collide.
            std::string ns = (builtin ? "builtin:" : "custom:") + text::Narrow(file.substr(file.find_last_of(L'\\') + 1));
            YR_RULES* single = nullptr;
            if (CompileSources({{ns, source}}, &single, &fr.error)) {
                fr.ok = true;
                fr.rules = RuleNames(single);
                yr_rules_destroy(single);
                good.emplace_back(ns, std::move(source));
            }
            report.files.push_back(std::move(fr));
        }
    }

    YR_RULES* combined = nullptr;
    std::string error;
    if (!good.empty() && !CompileSources(good, &combined, &error)) {
        LOGE("yara: combined compilation failed: %s", error.c_str());
        combined = nullptr;
    }
    size_t count = 0;
    if (combined) {
        YR_RULE* rule;
        yr_rules_foreach(combined, rule) {
            if (std::find(disabledRules.begin(), disabledRules.end(), rule->identifier) != disabledRules.end())
                yr_rule_disable(rule);
            else
                ++count;
        }
    }
    report.ruleCount = count;
    std::shared_ptr<YR_RULES> next(combined, [](YR_RULES* r) {
        if (r) yr_rules_destroy(r);
    });
    {
        std::lock_guard<std::mutex> lock(mu_);
        rules_ = combined ? next : nullptr;
        report_ = report;
    }
    ruleCount_ = count;
    ++generation_;
    LOGI("yara: %zu rules active from %zu files", count, report.files.size());
    return report;
}

std::shared_ptr<YR_RULES> YaraEngine::Current() const {
    std::lock_guard<std::mutex> lock(mu_);
    return rules_;
}

YaraLoadReport YaraEngine::LastReport() const {
    std::lock_guard<std::mutex> lock(mu_);
    return report_;
}

namespace {

// No C++ objects with destructors here: required for __try (MSVC).
int ScanMemoryGuarded(YR_RULES* rules, const uint8_t* data, size_t size, void* context, int timeoutSec) {
#ifdef _MSC_VER
    __try {
        return yr_rules_scan_mem(rules, data, size, SCAN_FLAGS_REPORT_RULES_MATCHING, ScanCallback, context,
                                 timeoutSec);
    } __except (GetExceptionCode() == EXCEPTION_IN_PAGE_ERROR ? EXCEPTION_EXECUTE_HANDLER
                                                               : EXCEPTION_CONTINUE_SEARCH) {
        return -1;
    }
#else
    return yr_rules_scan_mem(rules, data, size, SCAN_FLAGS_REPORT_RULES_MATCHING, ScanCallback, context, timeoutSec);
#endif
}

}  // namespace

// Memory and script rules are too loose for anything else (files on disk
// mention the same strings in articles, research notes and tools).
static void DropOutOfScope(std::vector<YaraMatch>& matches, ScanContent content) {
    matches.erase(std::remove_if(matches.begin(), matches.end(),
                                 [&](const YaraMatch& m) {
                                     if (m.scope == "memory") return content != ScanContent::ProcessMemory;
                                     if (m.scope == "script") return content != ScanContent::Script;
                                     return false;
                                 }),
                  matches.end());
}

bool YaraEngine::ScanMemory(const uint8_t* data, size_t size, int timeoutSec, std::vector<YaraMatch>& matches,
                            std::string* error, ScanContent content) const {
    bool ok = ScanBuffer(data, size, timeoutSec, matches, error);
    DropOutOfScope(matches, content);
    return ok;
}

bool YaraEngine::ScanBuffer(const uint8_t* data, size_t size, int timeoutSec, std::vector<YaraMatch>& matches,
                            std::string* error) const {
    matches.clear();
    auto rules = Current();
    if (!rules || size == 0) return true;
    ScanContext ctx{&matches};
    int rc = ScanMemoryGuarded(rules.get(), data, size, &ctx, timeoutSec);
    if (rc == -1) {
        if (error) *error = "in-page error while reading the file";
        return false;
    }
    if (rc != ERROR_SUCCESS) {
        if (error) *error = rc == ERROR_SCAN_TIMEOUT ? "scan timeout" : "yara error " + std::to_string(rc);
        return rc == ERROR_SCAN_TIMEOUT && !matches.empty();
    }
    return true;
}

bool YaraEngine::ScanFile(const std::wstring& path, int timeoutSec, std::vector<YaraMatch>& matches,
                          std::string* error) const {
    matches.clear();
    auto rules = Current();
    if (!rules) return true;  // nothing to match
    win::Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) {
        if (error) *error = win::ErrorMessageA(GetLastError());
        return false;
    }
    LARGE_INTEGER size{};
    if (GetFileSizeEx(file.Get(), &size) && size.QuadPart == 0) return true;
    ScanContext ctx{&matches};
    int rc = yr_rules_scan_fd(rules.get(), file.Get(), SCAN_FLAGS_REPORT_RULES_MATCHING, ScanCallback, &ctx, timeoutSec);
    DropOutOfScope(matches, ScanContent::File);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = rc == ERROR_SCAN_TIMEOUT ? "scan timeout" : "yara error " + std::to_string(rc);
        return rc == ERROR_SCAN_TIMEOUT && !matches.empty();
    }
    return true;
}

}  // namespace bastion::agent
