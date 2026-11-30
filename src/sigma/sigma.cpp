// Bastion Endpoint Security - Sigma rule engine implementation.
#include "sigma.h"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <deque>
#include <map>
#include <optional>
#include <set>
#include <cstdlib>
#include <functional>
#include <regex>
#include <stdexcept>

#include "../common/text.h"

namespace bastion::sigma {

// ---------------------------------------------------------------------------
// Fields and levels
// ---------------------------------------------------------------------------

namespace {

struct FieldNameEntry {
    const char* name;
    Field field;
};

// Order must match enum Field.
constexpr FieldNameEntry kFieldNames[] = {
    {"Image", Field::Image},
    {"OriginalFileName", Field::OriginalFileName},
    {"CommandLine", Field::CommandLine},
    {"CurrentDirectory", Field::CurrentDirectory},
    {"User", Field::User},
    {"IntegrityLevel", Field::IntegrityLevel},
    {"LogonId", Field::LogonId},
    {"TerminalSessionId", Field::TerminalSessionId},
    {"ProcessId", Field::ProcessId},
    {"ParentProcessId", Field::ParentProcessId},
    {"ParentImage", Field::ParentImage},
    {"ParentCommandLine", Field::ParentCommandLine},
    {"ParentUser", Field::ParentUser},
    {"Hashes", Field::Hashes},
    {"md5", Field::Md5},
    {"sha1", Field::Sha1},
    {"sha256", Field::Sha256},
    {"Imphash", Field::Imphash},
    {"Product", Field::Product},
    {"Company", Field::Company},
    {"Description", Field::Description},
    {"FileVersion", Field::FileVersion},
    {"TargetFilename", Field::TargetFilename},
    {"SourceFilename", Field::SourceFilename},
    {"EventType", Field::EventType},
    {"TargetObject", Field::TargetObject},
    {"Details", Field::Details},
    {"Protocol", Field::Protocol},
    {"Initiated", Field::Initiated},
    {"SourceIp", Field::SourceIp},
    {"SourcePort", Field::SourcePort},
    {"SourceHostname", Field::SourceHostname},
    {"DestinationIp", Field::DestinationIp},
    {"DestinationPort", Field::DestinationPort},
    {"DestinationHostname", Field::DestinationHostname},
    {"DestinationIsIpv6", Field::DestinationIsIpv6},
    {"QueryName", Field::QueryName},
    {"QueryStatus", Field::QueryStatus},
    {"QueryResults", Field::QueryResults},
    {"ImageLoaded", Field::ImageLoaded},
    {"Signed", Field::Signed},
    {"Signature", Field::Signature},
    {"SignatureStatus", Field::SignatureStatus},
    {"SourceImage", Field::SourceImage},
    {"TargetImage", Field::TargetImage},
    {"SourceProcessId", Field::SourceProcessId},
    {"TargetProcessId", Field::TargetProcessId},
    {"SourceUser", Field::SourceUser},
    {"TargetUser", Field::TargetUser},
    {"StartAddress", Field::StartAddress},
    {"StartModule", Field::StartModule},
    {"StartFunction", Field::StartFunction},
    {"GrantedAccess", Field::GrantedAccess},
};
static_assert(sizeof(kFieldNames) / sizeof(kFieldNames[0]) == kFieldCount, "field table mismatch");

constexpr size_t kCategoryCount = static_cast<size_t>(Category::Count);

struct CategoryInfo {
    const char* name;
    std::vector<Field> fields;    // fields defined for the event type
    std::vector<Field> keywords;  // fields searched by keyword (field-less) selections
};

// Order must match enum Category.
const std::array<CategoryInfo, kCategoryCount>& Categories() {
    using F = Field;
    static const std::array<CategoryInfo, kCategoryCount> table = [] {
        const std::vector<F> peInfo = {F::Hashes, F::Md5, F::Sha1, F::Sha256, F::Signed, F::Signature,
                                       F::SignatureStatus, F::OriginalFileName, F::Description, F::Product,
                                       F::Company, F::FileVersion};
        auto with = [](std::vector<F> a, const std::vector<F>& b) {
            a.insert(a.end(), b.begin(), b.end());
            return a;
        };
        const std::vector<F> registry = {F::Image, F::ProcessId, F::User, F::EventType, F::TargetObject, F::Details};
        return std::array<CategoryInfo, kCategoryCount>{{
            {"process_creation",
             {F::Image, F::OriginalFileName, F::CommandLine, F::CurrentDirectory, F::User, F::IntegrityLevel,
              F::LogonId, F::TerminalSessionId, F::ProcessId, F::ParentProcessId, F::ParentImage,
              F::ParentCommandLine, F::ParentUser, F::Hashes, F::Md5, F::Sha1, F::Sha256, F::Imphash, F::Product,
              F::Company, F::Description, F::FileVersion},
             {F::CommandLine, F::Image, F::OriginalFileName, F::ParentCommandLine, F::ParentImage, F::User}},
            {"file_event", {F::Image, F::ProcessId, F::User, F::TargetFilename}, {F::Image, F::TargetFilename}},
            {"file_rename",
             {F::Image, F::ProcessId, F::User, F::TargetFilename, F::SourceFilename},
             {F::Image, F::TargetFilename, F::SourceFilename}},
            {"file_delete", {F::Image, F::ProcessId, F::User, F::TargetFilename}, {F::Image, F::TargetFilename}},
            {"registry_add", registry, {F::Image, F::TargetObject}},
            {"registry_set", registry, {F::Image, F::TargetObject, F::Details}},
            {"registry_delete", registry, {F::Image, F::TargetObject}},
            {"network_connection",
             {F::Image, F::ProcessId, F::User, F::Protocol, F::Initiated, F::SourceIp, F::SourcePort,
              F::SourceHostname, F::DestinationIp, F::DestinationPort, F::DestinationHostname,
              F::DestinationIsIpv6},
             {F::Image, F::DestinationIp, F::DestinationHostname}},
            {"dns_query",
             {F::Image, F::ProcessId, F::User, F::QueryName, F::QueryStatus, F::QueryResults},
             {F::Image, F::QueryName, F::QueryResults}},
            {"image_load", with({F::Image, F::ProcessId, F::User, F::ImageLoaded}, peInfo), {F::Image, F::ImageLoaded}},
            {"driver_load",
             {F::ImageLoaded, F::Hashes, F::Md5, F::Sha1, F::Sha256, F::Signed, F::Signature, F::SignatureStatus},
             {F::ImageLoaded}},
            {"create_remote_thread",
             {F::SourceImage, F::TargetImage, F::SourceProcessId, F::TargetProcessId, F::SourceUser, F::TargetUser,
              F::StartAddress, F::StartModule, F::StartFunction},
             {F::SourceImage, F::TargetImage, F::StartModule}},
            {"process_access",
             {F::SourceImage, F::TargetImage, F::SourceProcessId, F::TargetProcessId, F::SourceUser, F::TargetUser,
              F::GrantedAccess},
             {F::SourceImage, F::TargetImage}},
        }};
    }();
    return table;
}

constexpr uint32_t Bit(Category c) { return 1u << static_cast<uint32_t>(c); }
constexpr uint32_t kRegistryMask = Bit(Category::RegistryAdd) | Bit(Category::RegistrySet) | Bit(Category::RegistryDelete);

// Logsource category of a rule -> event categories it applies to.
uint32_t RuleCategoryMask(const std::string& category) {
    if (category == "registry_event") return kRegistryMask;
    auto c = CategoryFromName(category);
    return c ? Bit(*c) : 0;
}

class SigmaError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

}  // namespace

const char* CategoryName(Category c) {
    auto i = static_cast<size_t>(c);
    return i < kCategoryCount ? Categories()[i].name : "?";
}

std::optional<Category> CategoryFromName(const std::string& name) {
    for (size_t i = 0; i < kCategoryCount; ++i)
        if (name == Categories()[i].name) return static_cast<Category>(i);
    return std::nullopt;
}

bool FieldInCategory(Field field, Category category) {
    auto i = static_cast<size_t>(category);
    if (i >= kCategoryCount) return false;
    const auto& fields = Categories()[i].fields;
    return std::find(fields.begin(), fields.end(), field) != fields.end();
}

const char* FieldName(Field f) {
    auto i = static_cast<size_t>(f);
    return i < kFieldCount ? kFieldNames[i].name : "?";
}

std::optional<Field> FieldFromName(const std::string& name) {
    for (const auto& e : kFieldNames) {
        if (text::IEqualsAscii(name, e.name)) return e.field;
    }
    // Common aliases used by some rule sets.
    if (text::IEqualsAscii(name, "ProcessCommandLine")) return Field::CommandLine;
    if (text::IEqualsAscii(name, "NewProcessName")) return Field::Image;
    if (text::IEqualsAscii(name, "ParentProcessName")) return Field::ParentImage;
    if (text::IEqualsAscii(name, "SubjectUserName")) return Field::User;
    return std::nullopt;
}

const char* LevelName(Level level) {
    switch (level) {
        case Level::Informational: return "informational";
        case Level::Low: return "low";
        case Level::Medium: return "medium";
        case Level::High: return "high";
        case Level::Critical: return "critical";
    }
    return "medium";
}

Level LevelFromName(const std::string& name) {
    std::string n = text::LowerAscii(name);
    if (n == "informational" || n == "info") return Level::Informational;
    if (n == "low") return Level::Low;
    if (n == "high") return Level::High;
    if (n == "critical") return Level::Critical;
    return Level::Medium;
}

// ---------------------------------------------------------------------------
// Per-event lazy field cache
// ---------------------------------------------------------------------------

class EventView {
public:
    explicit EventView(const IEvent& event) : event_(event), category_(event.GetCategory()) {}

    Category category() const { return category_; }

    const std::wstring* Raw(Field f) {
        auto i = static_cast<size_t>(f);
        if (!fetched_[i]) {
            raw_[i] = event_.Get(f);
            fetched_[i] = true;
        }
        return raw_[i];
    }

    const std::wstring* Lower(Field f) {
        auto i = static_cast<size_t>(f);
        if (!lowered_[i]) {
            lowered_[i] = true;
            if (const std::wstring* r = Raw(f)) {
                lower_[i] = text::Lower(*r);
                hasLower_[i] = true;
            }
        }
        return hasLower_[i] ? &lower_[i] : nullptr;
    }

private:
    const IEvent& event_;
    Category category_;
    std::array<const std::wstring*, kFieldCount> raw_{};
    std::array<bool, kFieldCount> fetched_{};
    std::array<bool, kFieldCount> lowered_{};
    std::array<bool, kFieldCount> hasLower_{};
    std::array<std::wstring, kFieldCount> lower_;
};

// ---------------------------------------------------------------------------
// Compiled representation
// ---------------------------------------------------------------------------

namespace detail {

enum class Op : uint8_t { Equals, StartsWith, EndsWith, Contains, Glob, Any, Regex, Exists, Null, NumCmp, FieldRef };
enum class Cmp : uint8_t { Lt, Lte, Gt, Gte };

// A glob unit: literal character or '?'.
struct GlobSegment {
    std::wstring chars;
    std::vector<bool> any;  // any[i] == true -> chars[i] is a '?' placeholder
};

struct Pattern {
    Op op = Op::Equals;
    bool cased = false;
    std::wstring text;                    // Equals/StartsWith/EndsWith/Contains
    bool leadingStar = false;             // Glob
    bool trailingStar = false;            // Glob
    std::vector<GlobSegment> segments;    // Glob
    std::shared_ptr<std::wregex> regex;   // Regex
    bool expect = true;                   // Exists
    Cmp cmp = Cmp::Lt;                    // NumCmp
    double number = 0;                    // NumCmp
    Field ref = Field::Image;             // FieldRef
};

struct FieldCond {
    Field field = Field::Image;
    bool keyword = false;  // search kKeywordFields
    bool all = false;      // all patterns must match (|all)
    std::vector<Pattern> patterns;
};

// OR over alternatives, AND within an alternative.
struct Selection {
    std::string name;
    std::vector<std::vector<FieldCond>> alternatives;
};

struct CondNode {
    enum class Kind { And, Or, Not, Ref, OneOf, AllOf } kind = Kind::Ref;
    std::vector<std::unique_ptr<CondNode>> children;
    std::vector<int> refs;  // Ref: refs[0]; OneOf/AllOf: matching selections
};

}  // namespace detail

using namespace detail;

struct CompiledRule {
    const RuleInfo* info = nullptr;
    uint32_t categories = 0;  // bit per Category the rule applies to
    std::vector<Selection> selections;
    std::unique_ptr<CondNode> condition;
};

enum class CorrelationType : uint8_t { EventCount, ValueCount, Temporal, TemporalOrdered };

struct CompiledCorrelation {
    RuleInfo* info = nullptr;
    CorrelationType type = CorrelationType::EventCount;
    std::vector<std::string> ruleRefs;           // names or ids, as written
    std::vector<const RuleInfo*> rules;          // resolved by Finalize()
    std::vector<Field> groupBy;
    int64_t timespanMs = 0;
    std::optional<Field> valueField;             // value_count
    std::string op = "gte";                      // gt, gte, lt, lte, eq, neq
    double threshold = 1;
    bool generate = false;                       // base rules also alert on their own
};

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

namespace {

bool SegmentAt(const GlobSegment& seg, std::wstring_view s, size_t pos) {
    if (pos + seg.chars.size() > s.size()) return false;
    for (size_t i = 0; i < seg.chars.size(); ++i) {
        if (!seg.any[i] && seg.chars[i] != s[pos + i]) return false;
    }
    return true;
}

size_t SegmentFind(const GlobSegment& seg, std::wstring_view s, size_t from) {
    if (seg.chars.size() > s.size()) return std::wstring_view::npos;
    for (size_t p = from; p + seg.chars.size() <= s.size(); ++p) {
        if (SegmentAt(seg, s, p)) return p;
    }
    return std::wstring_view::npos;
}

// Glob with '*' between segments. Leftmost placement of middle segments is
// optimal because '*' absorbs any gap.
bool GlobMatch(const Pattern& p, std::wstring_view s) {
    const auto& segs = p.segments;
    if (segs.empty()) return p.leadingStar || p.trailingStar || s.empty();
    if (segs.size() == 1 && !p.leadingStar && !p.trailingStar) {
        return segs[0].chars.size() == s.size() && SegmentAt(segs[0], s, 0);
    }
    size_t first = 0, last = segs.size();
    size_t pos = 0;
    size_t end = s.size();
    if (!p.leadingStar) {
        if (!SegmentAt(segs[0], s, 0)) return false;
        pos = segs[0].chars.size();
        first = 1;
    }
    if (!p.trailingStar && last > first) {
        const auto& tail = segs[last - 1];
        if (tail.chars.size() > end || tail.chars.size() + pos > end) return false;
        if (!SegmentAt(tail, s, end - tail.chars.size())) return false;
        end -= tail.chars.size();
        --last;
    }
    std::wstring_view window = s.substr(0, end);
    for (size_t i = first; i < last; ++i) {
        size_t at = SegmentFind(segs[i], window, pos);
        if (at == std::wstring_view::npos) return false;
        pos = at + segs[i].chars.size();
    }
    return pos <= end;
}

bool ParseNumber(const std::wstring& s, double& out) {
    std::string n = text::Narrow(s);
    if (n.empty()) return false;
    char* endp = nullptr;
    const char* b = n.c_str();
    double v = (n.size() > 2 && n[0] == '0' && (n[1] == 'x' || n[1] == 'X'))
                   ? static_cast<double>(std::strtoull(b, &endp, 16))
                   : std::strtod(b, &endp);
    if (endp == b) return false;
    out = v;
    return true;
}

constexpr size_t kRegexInputCap = 4096;

bool MatchPattern(const Pattern& p, EventView& view, Field f) {
    switch (p.op) {
        case Op::Exists: {
            const std::wstring* raw = view.Raw(f);
            return (raw != nullptr) == p.expect;
        }
        case Op::Null: {
            const std::wstring* raw = view.Raw(f);
            return raw == nullptr || raw->empty();
        }
        case Op::Any:
            return view.Raw(f) != nullptr;
        case Op::Regex: {
            const std::wstring* raw = view.Raw(f);
            if (!raw) return false;
            auto endIt = raw->size() > kRegexInputCap ? raw->begin() + kRegexInputCap : raw->end();
            try {
                return std::regex_search(raw->begin(), endIt, *p.regex);
            } catch (const std::exception&) {
                return false;  // e.g. regex complexity exhausted
            }
        }
        case Op::NumCmp: {
            const std::wstring* raw = view.Raw(f);
            double v = 0;
            if (!raw || !ParseNumber(*raw, v)) return false;
            switch (p.cmp) {
                case Cmp::Lt: return v < p.number;
                case Cmp::Lte: return v <= p.number;
                case Cmp::Gt: return v > p.number;
                case Cmp::Gte: return v >= p.number;
            }
            return false;
        }
        case Op::FieldRef: {
            const std::wstring* a = p.cased ? view.Raw(f) : view.Lower(f);
            const std::wstring* b = p.cased ? view.Raw(p.ref) : view.Lower(p.ref);
            return a && b && *a == *b;
        }
        default:
            break;
    }

    const std::wstring* value = p.cased ? view.Raw(f) : view.Lower(f);
    if (!value) return false;
    std::wstring_view v(*value);
    switch (p.op) {
        case Op::Equals:
            return v == p.text;
        case Op::StartsWith:
            return v.size() >= p.text.size() && v.compare(0, p.text.size(), p.text) == 0;
        case Op::EndsWith:
            return v.size() >= p.text.size() && v.compare(v.size() - p.text.size(), p.text.size(), p.text) == 0;
        case Op::Contains:
            return v.find(p.text) != std::wstring_view::npos;
        case Op::Glob:
            return GlobMatch(p, v);
        default:
            return false;
    }
}

bool MatchFieldCond(const FieldCond& fc, EventView& view) {
    auto matchOne = [&](const Pattern& p) {
        if (!fc.keyword) return MatchPattern(p, view, fc.field);
        for (Field kf : Categories()[static_cast<size_t>(view.category())].keywords) {
            if (MatchPattern(p, view, kf)) return true;
        }
        return false;
    };
    if (fc.all) {
        for (const auto& p : fc.patterns) {
            if (!matchOne(p)) return false;
        }
        return !fc.patterns.empty();
    }
    for (const auto& p : fc.patterns) {
        if (matchOne(p)) return true;
    }
    return false;
}

bool MatchSelection(const Selection& sel, EventView& view) {
    for (const auto& alt : sel.alternatives) {
        bool ok = true;
        for (const auto& fc : alt) {
            if (!MatchFieldCond(fc, view)) {
                ok = false;
                break;
            }
        }
        if (ok) return true;
    }
    return false;
}

struct EvalContext {
    const CompiledRule& rule;
    EventView& view;
    std::vector<int8_t>& cache;  // -1 unknown, 0 false, 1 true

    bool Sel(int idx) {
        int8_t& c = cache[static_cast<size_t>(idx)];
        if (c < 0) c = MatchSelection(rule.selections[static_cast<size_t>(idx)], view) ? 1 : 0;
        return c == 1;
    }

    bool Eval(const CondNode& n) {
        switch (n.kind) {
            case CondNode::Kind::Ref:
                return Sel(n.refs[0]);
            case CondNode::Kind::Not:
                return !Eval(*n.children[0]);
            case CondNode::Kind::And:
                for (const auto& c : n.children)
                    if (!Eval(*c)) return false;
                return true;
            case CondNode::Kind::Or:
                for (const auto& c : n.children)
                    if (Eval(*c)) return true;
                return false;
            case CondNode::Kind::OneOf:
                for (int r : n.refs)
                    if (Sel(r)) return true;
                return false;
            case CondNode::Kind::AllOf:
                for (int r : n.refs)
                    if (!Sel(r)) return false;
                return !n.refs.empty();
        }
        return false;
    }
};

// ---------------------------------------------------------------------------
// Value compilation (modifiers, wildcards, encodings)
// ---------------------------------------------------------------------------

// Token stream of a Sigma string: literal chars, '*' and '?'.
struct Tok {
    enum class Kind : uint8_t { Char, Star, Any } kind;
    wchar_t ch;
};
using TokString = std::vector<Tok>;

// Sigma escaping (pySigma semantics): '\' escapes '*', '?' and '\'; any
// other backslash is literal.
TokString ParseWildcards(const std::wstring& s) {
    TokString out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        wchar_t c = s[i];
        if (c == L'\\' && i + 1 < s.size() && (s[i + 1] == L'*' || s[i + 1] == L'?' || s[i + 1] == L'\\')) {
            out.push_back({Tok::Kind::Char, s[i + 1]});
            ++i;
        } else if (c == L'*') {
            out.push_back({Tok::Kind::Star, 0});
        } else if (c == L'?') {
            out.push_back({Tok::Kind::Any, 0});
        } else {
            out.push_back({Tok::Kind::Char, c});
        }
    }
    return out;
}

TokString Literal(const std::wstring& s) {
    TokString out;
    out.reserve(s.size());
    for (wchar_t c : s) out.push_back({Tok::Kind::Char, c});
    return out;
}

bool IsLiteral(const TokString& t, std::wstring* text) {
    std::wstring s;
    for (const auto& k : t) {
        if (k.kind != Tok::Kind::Char) return false;
        s.push_back(k.ch);
    }
    if (text) *text = std::move(s);
    return true;
}

struct Variant {
    TokString toks;
    bool hasBytes = false;
    std::vector<uint8_t> bytes;
};

std::vector<uint8_t> VariantBytes(const Variant& v) {
    if (v.hasBytes) return v.bytes;
    std::wstring lit;
    if (!IsLiteral(v.toks, &lit)) throw SigmaError("wildcards are not allowed with encoding modifiers");
    return text::ToUtf8Bytes(lit);
}

// Windows command line switch variants: '-' and '/' plus unicode dashes.
std::vector<Variant> ExpandWindash(const std::vector<Variant>& in) {
    static const wchar_t kDashes[] = {L'-', L'/', 0x2013, 0x2014, 0x2015};
    std::vector<Variant> out;
    for (const auto& v : in) {
        std::vector<size_t> positions;
        for (size_t i = 0; i < v.toks.size(); ++i) {
            const auto& t = v.toks[i];
            if (t.kind == Tok::Kind::Char && (t.ch == L'-' || t.ch == L'/')) {
                bool wordStart = (i == 0) || (v.toks[i - 1].kind == Tok::Kind::Char && v.toks[i - 1].ch == L' ') ||
                                 v.toks[i - 1].kind == Tok::Kind::Star;
                if (wordStart) positions.push_back(i);
            }
        }
        if (positions.empty()) {
            out.push_back(v);
            continue;
        }
        size_t combos = 1;
        for (size_t k = 0; k < positions.size() && combos <= 125; ++k) combos *= 5;
        if (combos > 125) {
            // Too many switches: substitute uniformly to bound the expansion.
            for (wchar_t d : kDashes) {
                Variant nv = v;
                for (size_t p : positions) nv.toks[p].ch = d;
                out.push_back(std::move(nv));
            }
            continue;
        }
        for (size_t c = 0; c < combos; ++c) {
            Variant nv = v;
            size_t x = c;
            for (size_t p : positions) {
                nv.toks[p].ch = kDashes[x % 5];
                x /= 5;
            }
            out.push_back(std::move(nv));
        }
    }
    return out;
}

Pattern CompileTokens(const TokString& toksIn, bool cased) {
    TokString toks;
    // Collapse consecutive stars.
    for (const auto& t : toksIn) {
        if (t.kind == Tok::Kind::Star && !toks.empty() && toks.back().kind == Tok::Kind::Star) continue;
        toks.push_back(t);
    }
    Pattern p;
    p.cased = cased;
    bool lead = !toks.empty() && toks.front().kind == Tok::Kind::Star;
    bool trail = toks.size() > (lead ? 1u : 0u) && toks.back().kind == Tok::Kind::Star;
    size_t b = lead ? 1 : 0;
    size_t e = toks.size() - (trail ? 1 : 0);
    if (lead && toks.size() == 1) {
        p.op = Op::Any;  // "*" matches any present value
        return p;
    }

    bool innerWild = false;
    for (size_t i = b; i < e; ++i) {
        if (toks[i].kind != Tok::Kind::Char) innerWild = true;
    }
    auto lowerChar = [&](wchar_t c) {
        if (cased) return c;
        std::wstring s(1, c);
        text::LowerInPlace(s);
        return s[0];
    };

    if (!innerWild) {
        std::wstring lit;
        for (size_t i = b; i < e; ++i) lit.push_back(toks[i].ch);
        if (!cased) text::LowerInPlace(lit);
        p.text = std::move(lit);
        p.op = lead && trail ? Op::Contains : lead ? Op::EndsWith : trail ? Op::StartsWith : Op::Equals;
        return p;
    }

    p.op = Op::Glob;
    p.leadingStar = lead;
    p.trailingStar = trail;
    GlobSegment cur;
    for (size_t i = b; i < e; ++i) {
        const auto& t = toks[i];
        if (t.kind == Tok::Kind::Star) {
            p.segments.push_back(std::move(cur));
            cur = GlobSegment{};
        } else if (t.kind == Tok::Kind::Any) {
            cur.chars.push_back(L'?');
            cur.any.push_back(true);
        } else {
            cur.chars.push_back(lowerChar(t.ch));
            cur.any.push_back(false);
        }
    }
    p.segments.push_back(std::move(cur));
    return p;
}

std::shared_ptr<std::wregex> CompileRegex(const std::string& patternUtf8, bool icase) {
    std::string pat = patternUtf8;
    if (pat.rfind("(?i)", 0) == 0) {
        icase = true;
        pat = pat.substr(4);
    }
    auto flags = std::regex_constants::ECMAScript | std::regex_constants::optimize;
    if (icase) flags |= std::regex_constants::icase;
    try {
        return std::make_shared<std::wregex>(text::Widen(pat), flags);
    } catch (const std::regex_error& e) {
        throw SigmaError("invalid regular expression '" + patternUtf8 + "': " + e.what());
    }
}

struct ModifierSet {
    std::vector<std::string> ordered;  // value-transforming modifiers in order
    bool all = false;
    bool cased = false;
    bool re = false;
    bool reI = false;
    bool exists = false;
    bool fieldref = false;
    std::optional<Cmp> cmp;
};

ModifierSet ParseModifiers(const std::vector<std::string>& mods) {
    ModifierSet m;
    for (const auto& raw : mods) {
        std::string mod = text::LowerAscii(raw);
        if (mod == "all") m.all = true;
        else if (mod == "cased") m.cased = true;
        else if (mod == "re") m.re = true;
        else if (mod == "i" || mod == "ignorecase") m.reI = true;
        else if (mod == "m" || mod == "multiline" || mod == "s" || mod == "dotall") { /* best effort */ }
        else if (mod == "exists") m.exists = true;
        else if (mod == "fieldref") m.fieldref = true;
        else if (mod == "lt") m.cmp = Cmp::Lt;
        else if (mod == "lte") m.cmp = Cmp::Lte;
        else if (mod == "gt") m.cmp = Cmp::Gt;
        else if (mod == "gte") m.cmp = Cmp::Gte;
        else if (mod == "contains" || mod == "startswith" || mod == "endswith" || mod == "base64" ||
                 mod == "base64offset" || mod == "wide" || mod == "utf16le" || mod == "utf16be" ||
                 mod == "utf16" || mod == "windash")
            m.ordered.push_back(mod);
        else
            throw SigmaError("unsupported modifier '" + raw + "'");
    }
    return m;
}

std::vector<Pattern> CompileStringValue(const std::wstring& value, const ModifierSet& m) {
    bool encoded = std::any_of(m.ordered.begin(), m.ordered.end(), [](const std::string& s) {
        return s == "base64" || s == "base64offset" || s == "wide" || s == "utf16le" || s == "utf16be" ||
               s == "utf16";
    });
    std::vector<Variant> variants(1);
    variants[0].toks = encoded ? Literal(value) : ParseWildcards(value);

    for (const auto& mod : m.ordered) {
        if (mod == "contains" || mod == "startswith" || mod == "endswith") {
            for (auto& v : variants) {
                if (v.hasBytes) throw SigmaError("'" + mod + "' applied to binary value");
                if (mod != "startswith" && (v.toks.empty() || v.toks.front().kind != Tok::Kind::Star))
                    v.toks.insert(v.toks.begin(), {Tok::Kind::Star, 0});
                if (mod != "endswith" && (v.toks.empty() || v.toks.back().kind != Tok::Kind::Star))
                    v.toks.push_back({Tok::Kind::Star, 0});
            }
        } else if (mod == "windash") {
            variants = ExpandWindash(variants);
        } else if (mod == "wide" || mod == "utf16le" || mod == "utf16be" || mod == "utf16") {
            for (auto& v : variants) {
                std::wstring lit;
                if (!IsLiteral(v.toks, &lit)) throw SigmaError("wildcards are not allowed with '" + mod + "'");
                if (mod == "utf16be") {
                    v.bytes = text::ToUtf16BEBytes(lit);
                } else {
                    v.bytes = text::ToUtf16LEBytes(lit);
                    if (mod == "utf16") v.bytes.insert(v.bytes.begin(), {0xFF, 0xFE});
                }
                v.hasBytes = true;
            }
        } else if (mod == "base64") {
            for (auto& v : variants) {
                auto bytes = VariantBytes(v);
                v.toks = Literal(text::Widen(text::Base64Encode(bytes)));
                v.hasBytes = false;
                v.bytes.clear();
            }
        } else if (mod == "base64offset") {
            std::vector<Variant> out;
            static const size_t kStart[3] = {0, 2, 3};
            static const int kEnd[3] = {0, -3, -2};
            for (const auto& v : variants) {
                auto bytes = VariantBytes(v);
                for (size_t i = 0; i < 3; ++i) {
                    std::vector<uint8_t> padded(i, static_cast<uint8_t>(' '));
                    padded.insert(padded.end(), bytes.begin(), bytes.end());
                    std::string enc = text::Base64Encode(padded);
                    int endOff = kEnd[(bytes.size() + i) % 3];
                    size_t endPos = endOff == 0 ? enc.size() : enc.size() - static_cast<size_t>(-endOff);
                    if (endPos <= kStart[i]) continue;
                    Variant nv;
                    nv.toks = Literal(text::Widen(enc.substr(kStart[i], endPos - kStart[i])));
                    out.push_back(std::move(nv));
                }
            }
            variants = std::move(out);
        }
    }

    std::vector<Pattern> patterns;
    for (const auto& v : variants) {
        if (v.hasBytes) throw SigmaError("encoding modifier without base64/base64offset is not supported");
        patterns.push_back(CompileTokens(v.toks, m.cased));
    }
    return patterns;
}

std::vector<const YAML::Node*> ValueList(const YAML::Node& node, std::vector<YAML::Node>& storage) {
    std::vector<const YAML::Node*> out;
    storage.clear();
    if (node.IsSequence()) {
        for (const auto& item : node) storage.push_back(item);
    } else {
        storage.push_back(node);
    }
    for (const auto& n : storage) out.push_back(&n);
    return out;
}

FieldCond CompileFieldCond(const std::string& key, const YAML::Node& valueNode) {
    FieldCond fc;
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t bar = key.find('|', start);
        parts.push_back(key.substr(start, bar == std::string::npos ? std::string::npos : bar - start));
        if (bar == std::string::npos) break;
        start = bar + 1;
    }
    const std::string fieldName = parts[0];
    std::vector<std::string> mods(parts.begin() + 1, parts.end());

    if (fieldName.empty()) {
        fc.keyword = true;
    } else {
        auto f = FieldFromName(fieldName);
        if (!f) throw SigmaError("unsupported field '" + fieldName + "'");
        fc.field = *f;
    }

    ModifierSet m = ParseModifiers(mods);
    fc.all = m.all;
    if (fc.keyword && !m.re) {
        bool hasPos = std::any_of(m.ordered.begin(), m.ordered.end(), [](const std::string& s) {
            return s == "contains" || s == "startswith" || s == "endswith";
        });
        if (!hasPos) m.ordered.push_back("contains");
    }

    std::vector<YAML::Node> storage;
    for (const YAML::Node* vn : ValueList(valueNode, storage)) {
        if (vn->IsNull()) {
            if (m.exists) throw SigmaError("'exists' requires true/false");
            Pattern p;
            p.op = Op::Null;
            fc.patterns.push_back(std::move(p));
            continue;
        }
        if (!vn->IsScalar()) throw SigmaError("field '" + fieldName + "' has a non-scalar value");
        const std::string& raw = vn->Scalar();

        if (m.exists) {
            Pattern p;
            p.op = Op::Exists;
            p.expect = text::LowerAscii(raw) == "true" || raw == "yes" || raw == "1";
            fc.patterns.push_back(std::move(p));
        } else if (m.re) {
            Pattern p;
            p.op = Op::Regex;
            p.regex = CompileRegex(raw, m.reI);
            fc.patterns.push_back(std::move(p));
        } else if (m.cmp) {
            Pattern p;
            p.op = Op::NumCmp;
            p.cmp = *m.cmp;
            if (!ParseNumber(text::Widen(raw), p.number)) throw SigmaError("numeric modifier needs a number");
            fc.patterns.push_back(std::move(p));
        } else if (m.fieldref) {
            Pattern p;
            p.op = Op::FieldRef;
            p.cased = m.cased;
            auto rf = FieldFromName(raw);
            if (!rf) throw SigmaError("unsupported fieldref '" + raw + "'");
            p.ref = *rf;
            fc.patterns.push_back(std::move(p));
        } else {
            for (auto& p : CompileStringValue(text::Widen(raw), m)) fc.patterns.push_back(std::move(p));
        }
    }
    if (fc.patterns.empty()) throw SigmaError("field '" + fieldName + "' has no values");
    return fc;
}

Selection CompileSelection(const std::string& name, const YAML::Node& node) {
    Selection sel;
    sel.name = name;
    auto compileMap = [](const YAML::Node& map) {
        std::vector<FieldCond> conds;
        for (const auto& kv : map) {
            conds.push_back(CompileFieldCond(kv.first.Scalar(), kv.second));
        }
        if (conds.empty()) throw SigmaError("empty selection map");
        return conds;
    };

    if (node.IsMap()) {
        sel.alternatives.push_back(compileMap(node));
    } else if (node.IsSequence()) {
        bool allMaps = true, allScalars = true;
        for (const auto& item : node) {
            allMaps = allMaps && item.IsMap();
            allScalars = allScalars && (item.IsScalar() || item.IsNull());
        }
        if (allMaps) {
            for (const auto& item : node) sel.alternatives.push_back(compileMap(item));
        } else if (allScalars) {
            sel.alternatives.push_back({CompileFieldCond("", node)});
        } else {
            throw SigmaError("selection '" + name + "' mixes maps and keywords");
        }
    } else if (node.IsScalar()) {
        sel.alternatives.push_back({CompileFieldCond("", node)});
    } else {
        throw SigmaError("selection '" + name + "' is empty");
    }
    return sel;
}

// ---------------------------------------------------------------------------
// Condition parser
// ---------------------------------------------------------------------------

class ConditionParser {
public:
    ConditionParser(const std::string& text, const std::vector<Selection>& sels) : sels_(sels) {
        Tokenize(text);
    }

    std::unique_ptr<CondNode> Parse() {
        auto n = ParseOr();
        if (pos_ != toks_.size()) throw SigmaError("unexpected token '" + toks_[pos_] + "' in condition");
        return n;
    }

private:
    void Tokenize(const std::string& s) {
        size_t i = 0;
        while (i < s.size()) {
            char c = s[i];
            if (std::isspace(static_cast<unsigned char>(c))) {
                ++i;
            } else if (c == '(' || c == ')') {
                toks_.emplace_back(1, c);
                ++i;
            } else if (c == '|') {
                throw SigmaError("aggregation expressions are not supported");
            } else {
                size_t b = i;
                while (i < s.size() && !std::isspace(static_cast<unsigned char>(s[i])) && s[i] != '(' && s[i] != ')')
                    ++i;
                toks_.push_back(s.substr(b, i - b));
            }
        }
    }

    bool PeekKw(const char* kw) const {
        return pos_ < toks_.size() && text::IEqualsAscii(toks_[pos_], kw);
    }

    std::unique_ptr<CondNode> ParseOr() {
        auto left = ParseAnd();
        if (!PeekKw("or")) return left;
        auto node = std::make_unique<CondNode>();
        node->kind = CondNode::Kind::Or;
        node->children.push_back(std::move(left));
        while (PeekKw("or")) {
            ++pos_;
            node->children.push_back(ParseAnd());
        }
        return node;
    }

    std::unique_ptr<CondNode> ParseAnd() {
        auto left = ParseNot();
        if (!PeekKw("and")) return left;
        auto node = std::make_unique<CondNode>();
        node->kind = CondNode::Kind::And;
        node->children.push_back(std::move(left));
        while (PeekKw("and")) {
            ++pos_;
            node->children.push_back(ParseNot());
        }
        return node;
    }

    std::unique_ptr<CondNode> ParseNot() {
        if (PeekKw("not")) {
            ++pos_;
            auto node = std::make_unique<CondNode>();
            node->kind = CondNode::Kind::Not;
            node->children.push_back(ParseNot());
            return node;
        }
        return ParsePrimary();
    }

    static bool GlobName(const std::string& pattern, const std::string& name) {
        // Simple '*' glob over selection identifiers.
        size_t p = 0, n = 0, star = std::string::npos, mark = 0;
        while (n < name.size()) {
            if (p < pattern.size() && (pattern[p] == name[n] || pattern[p] == '?')) {
                ++p;
                ++n;
            } else if (p < pattern.size() && pattern[p] == '*') {
                star = p++;
                mark = n;
            } else if (star != std::string::npos) {
                p = star + 1;
                n = ++mark;
            } else {
                return false;
            }
        }
        while (p < pattern.size() && pattern[p] == '*') ++p;
        return p == pattern.size();
    }

    std::unique_ptr<CondNode> ParsePrimary() {
        if (pos_ >= toks_.size()) throw SigmaError("unexpected end of condition");
        const std::string tok = toks_[pos_];
        if (tok == "(") {
            ++pos_;
            auto n = ParseOr();
            if (pos_ >= toks_.size() || toks_[pos_] != ")") throw SigmaError("missing ')' in condition");
            ++pos_;
            return n;
        }
        if (pos_ + 1 < toks_.size() && text::IEqualsAscii(toks_[pos_ + 1], "of")) {
            std::string quant = text::LowerAscii(tok);
            if (pos_ + 2 >= toks_.size()) throw SigmaError("missing target after 'of'");
            const std::string target = toks_[pos_ + 2];
            pos_ += 3;
            auto node = std::make_unique<CondNode>();
            if (quant == "all") node->kind = CondNode::Kind::AllOf;
            else if (quant == "1" || quant == "any") node->kind = CondNode::Kind::OneOf;
            else throw SigmaError("unsupported quantifier '" + tok + "'");
            for (size_t i = 0; i < sels_.size(); ++i) {
                const std::string& name = sels_[i].name;
                bool hit = text::IEqualsAscii(target, "them") ? (name.empty() || name[0] != '_') : GlobName(target, name);
                if (hit) node->refs.push_back(static_cast<int>(i));
            }
            if (node->refs.empty()) throw SigmaError("'" + target + "' matches no selection");
            return node;
        }
        ++pos_;
        for (size_t i = 0; i < sels_.size(); ++i) {
            if (sels_[i].name == tok) {
                auto node = std::make_unique<CondNode>();
                node->kind = CondNode::Kind::Ref;
                node->refs.push_back(static_cast<int>(i));
                return node;
            }
        }
        throw SigmaError("condition references undefined selection '" + tok + "'");
    }

    const std::vector<Selection>& sels_;
    std::vector<std::string> toks_;
    size_t pos_ = 0;
};

std::string ScalarOr(const YAML::Node& n, const char* key, const std::string& def = {}) {
    const YAML::Node v = n[key];
    if (v && v.IsScalar()) return v.Scalar();
    return def;
}

std::vector<std::string> StringList(const YAML::Node& n, const char* key) {
    std::vector<std::string> out;
    const YAML::Node v = n[key];
    if (!v) return out;
    if (v.IsSequence()) {
        for (const auto& item : v)
            if (item.IsScalar()) out.push_back(item.Scalar());
    } else if (v.IsScalar()) {
        out.push_back(v.Scalar());
    }
    return out;
}

// Every field a rule uses must exist in (one of) its event types.
void ValidateFields(const CompiledRule& rule) {
    auto defined = [&](Field f) {
        for (size_t c = 0; c < kCategoryCount; ++c)
            if ((rule.categories & (1u << c)) && FieldInCategory(f, static_cast<Category>(c))) return true;
        return false;
    };
    for (const auto& sel : rule.selections)
        for (const auto& alt : sel.alternatives)
            for (const auto& fc : alt) {
                if (!fc.keyword && !defined(fc.field))
                    throw SigmaError(std::string("unsupported field '") + FieldName(fc.field) + "' for this log source");
                for (const auto& p : fc.patterns)
                    if (p.op == Op::FieldRef && !defined(p.ref))
                        throw SigmaError(std::string("unsupported fieldref '") + FieldName(p.ref) + "'");
            }
}

int64_t ParseTimespan(const std::string& s) {
    if (s.size() < 2) throw SigmaError("invalid timespan '" + s + "'");
    char unit = s.back();
    long long n = 0;
    try {
        n = std::stoll(s.substr(0, s.size() - 1));
    } catch (...) {
        throw SigmaError("invalid timespan '" + s + "'");
    }
    if (n <= 0) throw SigmaError("invalid timespan '" + s + "'");
    switch (unit) {
        case 's': return n * 1000;
        case 'm': return n * 60 * 1000;
        case 'h': return n * 3600 * 1000;
        case 'd': return n * 86400 * 1000;
        default: throw SigmaError("invalid timespan unit in '" + s + "'");
    }
}

std::unique_ptr<CompiledCorrelation> CompileCorrelation(const YAML::Node& doc, RuleInfo* info) {
    auto c = std::make_unique<CompiledCorrelation>();
    c->info = info;
    const YAML::Node corr = doc["correlation"];
    if (!corr.IsMap()) throw SigmaError("correlation must be a map");
    std::string type = ScalarOr(corr, "type");
    if (type == "event_count") c->type = CorrelationType::EventCount;
    else if (type == "value_count") c->type = CorrelationType::ValueCount;
    else if (type == "temporal") c->type = CorrelationType::Temporal;
    else if (type == "temporal_ordered") c->type = CorrelationType::TemporalOrdered;
    else throw SigmaError("unsupported correlation type '" + type + "'");
    if (corr["aliases"]) throw SigmaError("correlation aliases are not supported");
    c->ruleRefs = StringList(corr, "rules");
    if (c->ruleRefs.empty()) throw SigmaError("correlation needs 'rules'");
    for (const auto& g : StringList(corr, "group-by")) {
        auto f = FieldFromName(g);
        if (!f) throw SigmaError("unsupported group-by field '" + g + "'");
        c->groupBy.push_back(*f);
    }
    c->timespanMs = ParseTimespan(ScalarOr(corr, "timespan"));
    std::string generate = text::LowerAscii(ScalarOr(corr, "generate", ScalarOr(doc, "generate", "false")));
    c->generate = generate == "true" || generate == "yes";

    const YAML::Node cond = corr["condition"];
    if (c->type == CorrelationType::EventCount || c->type == CorrelationType::ValueCount) {
        if (!cond || !cond.IsMap()) throw SigmaError("correlation needs a condition map");
        bool haveOp = false;
        for (const auto& kv : cond) {
            std::string key = kv.first.Scalar();
            if (key == "field") {
                auto f = FieldFromName(kv.second.Scalar());
                if (!f) throw SigmaError("unsupported value_count field '" + kv.second.Scalar() + "'");
                c->valueField = *f;
            } else if (key == "gt" || key == "gte" || key == "lt" || key == "lte" || key == "eq" || key == "neq") {
                c->op = key;
                if (!ParseNumber(text::Widen(kv.second.Scalar()), c->threshold))
                    throw SigmaError("correlation condition needs a number");
                haveOp = true;
            } else {
                throw SigmaError("unsupported correlation condition '" + key + "'");
            }
        }
        if (!haveOp) throw SigmaError("correlation condition needs an operator");
        if (c->type == CorrelationType::ValueCount && !c->valueField)
            throw SigmaError("value_count needs condition.field");
    }
    return c;
}

}  // namespace

// ---------------------------------------------------------------------------
// RuleSet
// ---------------------------------------------------------------------------

RuleSet::RuleSet() = default;
RuleSet::~RuleSet() = default;

size_t RuleSet::AddYaml(const std::string& yaml, const std::string& sourceName) {
    std::vector<YAML::Node> docs;
    try {
        docs = YAML::LoadAll(yaml);
    } catch (const std::exception& e) {
        auto info = std::make_unique<RuleInfo>();
        info->source = sourceName;
        info->title = sourceName;
        info->error = std::string("YAML parse error: ") + e.what();
        infos_.push_back(std::move(info));
        return 0;
    }

    size_t added = 0;
    for (const auto& doc : docs) {
        if (!doc || !doc.IsMap()) continue;
        auto info = std::make_unique<RuleInfo>();
        info->source = sourceName;
        try {
            info->title = ScalarOr(doc, "title", sourceName);
            info->id = ScalarOr(doc, "id");
            info->status = ScalarOr(doc, "status");
            info->description = ScalarOr(doc, "description");
            info->author = ScalarOr(doc, "author");
            info->date = ScalarOr(doc, "date");
            info->level = LevelFromName(ScalarOr(doc, "level", "medium"));
            info->tags = StringList(doc, "tags");
            info->references = StringList(doc, "references");
            info->falsepositives = StringList(doc, "falsepositives");
            if (info->id.empty()) info->id = sourceName + ":" + info->title;

            info->name = ScalarOr(doc, "name");
            if (ScalarOr(doc, "action") == "global") throw SigmaError("legacy 'action: global' documents are not supported");

            if (doc["correlation"]) {
                // Resolved by Finalize(); unsupported until then.
                correlations_.push_back(CompileCorrelation(doc, info.get()));
                info->correlation = true;
                info->error = "correlation not resolved";
                infos_.push_back(std::move(info));
                continue;
            }

            const YAML::Node logsource = doc["logsource"];
            std::string category = logsource ? text::LowerAscii(ScalarOr(logsource, "category")) : "";
            std::string product = logsource ? text::LowerAscii(ScalarOr(logsource, "product")) : "";
            uint32_t categories = RuleCategoryMask(category);
            if (categories == 0)
                throw SigmaError("logsource category '" + (category.empty() ? std::string("<none>") : category) +
                                 "' is not supported");
            if (!product.empty() && product != "windows")
                throw SigmaError("logsource product '" + product + "' is not supported");
            info->category = category;

            const YAML::Node detection = doc["detection"];
            if (!detection || !detection.IsMap()) throw SigmaError("missing detection section");
            if (detection["timeframe"]) throw SigmaError("timeframe/aggregation is not supported");

            auto compiled = std::make_unique<CompiledRule>();
            compiled->categories = categories;
            std::vector<std::string> conditions;
            for (const auto& kv : detection) {
                const std::string key = kv.first.Scalar();
                if (key == "condition") {
                    if (kv.second.IsSequence()) {
                        for (const auto& c : kv.second) conditions.push_back(c.Scalar());
                    } else {
                        conditions.push_back(kv.second.Scalar());
                    }
                    continue;
                }
                compiled->selections.push_back(CompileSelection(key, kv.second));
            }
            if (conditions.empty()) throw SigmaError("missing condition");
            ValidateFields(*compiled);
            if (conditions.size() == 1) {
                compiled->condition = ConditionParser(conditions[0], compiled->selections).Parse();
            } else {
                auto orNode = std::make_unique<CondNode>();
                orNode->kind = CondNode::Kind::Or;
                for (const auto& c : conditions)
                    orNode->children.push_back(ConditionParser(c, compiled->selections).Parse());
                compiled->condition = std::move(orNode);
            }
            info->supported = true;
            compiled->info = info.get();
            compiled_.push_back(std::move(compiled));
            ++added;
        } catch (const std::exception& e) {
            info->supported = false;
            info->error = e.what();
        }
        infos_.push_back(std::move(info));
    }
    return added;
}

void RuleSet::Finalize() {
    for (auto& corr : correlations_) {
        RuleInfo* info = corr->info;
        corr->rules.clear();
        try {
            for (const auto& ref : corr->ruleRefs) {
                const RuleInfo* found = nullptr;
                for (const auto& r : infos_) {
                    if (r->correlation || !r->supported) continue;
                    if ((!r->name.empty() && r->name == ref) || r->id == ref) {
                        found = r.get();
                        break;
                    }
                }
                if (!found) throw SigmaError("correlation references unknown or unsupported rule '" + ref + "'");
                corr->rules.push_back(found);
            }
            if (corr->rules.empty()) throw SigmaError("correlation has no rules");
            // Group-by and value fields must exist in every referenced rule's event type.
            for (const RuleInfo* r : corr->rules) {
                uint32_t mask = RuleCategoryMask(r->category);
                auto check = [&](Field f) {
                    for (size_t c = 0; c < kCategoryCount; ++c)
                        if ((mask & (1u << c)) && FieldInCategory(f, static_cast<Category>(c))) return;
                    throw SigmaError(std::string("field '") + FieldName(f) + "' is not available in " + r->category);
                };
                for (Field f : corr->groupBy) check(f);
                if (corr->valueField) check(*corr->valueField);
            }
            info->category = corr->rules.front()->category;
            info->supported = true;
            info->error.clear();
        } catch (const std::exception& e) {
            info->supported = false;
            info->error = e.what();
        }
    }
    // Base rules of a correlation with "generate: false" only feed it.
    for (auto& r : infos_) r->standalone = true;
    for (const auto& corr : correlations_) {
        if (!corr->info->supported || corr->generate) continue;
        for (const RuleInfo* r : corr->rules) const_cast<RuleInfo*>(r)->standalone = false;
    }
}

void RuleSet::SetDisabled(const std::vector<std::string>& ids) { disabled_ = ids; }

bool RuleSet::IsDisabled(const std::string& id) const {
    return std::find(disabled_.begin(), disabled_.end(), id) != disabled_.end();
}

size_t RuleSet::SupportedCount() const {
    size_t n = compiled_.size();
    for (const auto& c : correlations_)
        if (c->info->supported) ++n;
    return n;
}

std::vector<Match> RuleSet::Evaluate(const IEvent& event) const {
    std::vector<Match> matches;
    EventView view(event);
    std::vector<int8_t> cache;
    const uint32_t category = Bit(event.GetCategory());
    for (const auto& rule : compiled_) {
        if (!(rule->categories & category)) continue;
        if (!disabled_.empty() && IsDisabled(rule->info->id)) continue;
        cache.assign(rule->selections.size(), -1);
        EvalContext ctx{*rule, view, cache};
        if (ctx.Eval(*rule->condition)) matches.push_back(Match{rule->info});
    }
    return matches;
}

// ---------------------------------------------------------------------------
// Correlator
// ---------------------------------------------------------------------------

namespace {

constexpr size_t kMaxGroupsPerRule = 10000;
constexpr size_t kMaxEntriesPerGroup = 4096;

struct Entry {
    int64_t time;
    uint32_t rule;        // index into the correlation's rules
    std::wstring value;   // value_count
};

int64_t NowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

bool Compare(const std::string& op, double value, double threshold) {
    if (op == "gt") return value > threshold;
    if (op == "gte") return value >= threshold;
    if (op == "lt") return value < threshold;
    if (op == "lte") return value <= threshold;
    if (op == "eq") return value == threshold;
    return value != threshold;  // neq
}

}  // namespace

struct Correlator::State {
    struct Group {
        std::deque<Entry> entries;
        int64_t lastSeen = 0;
    };
    std::vector<std::map<std::wstring, Group>> groups;  // per correlation rule
};

Correlator::Correlator(std::shared_ptr<const RuleSet> rules) : rules_(std::move(rules)), state_(std::make_unique<State>()) {
    state_->groups.resize(rules_ ? rules_->correlations_.size() : 0);
}

Correlator::~Correlator() = default;

std::vector<Match> Correlator::Process(const IEvent& event, const std::vector<Match>& matches) {
    std::vector<Match> fired;
    if (!rules_ || matches.empty() || rules_->correlations_.empty()) return fired;
    const int64_t now = event.TimeMs() ? event.TimeMs() : NowMs();
    EventView view(event);
    std::lock_guard<std::mutex> lock(mu_);
    for (size_t ci = 0; ci < rules_->correlations_.size(); ++ci) {
        const CompiledCorrelation& corr = *rules_->correlations_[ci];
        if (!corr.info->supported || rules_->IsDisabled(corr.info->id)) continue;
        for (const auto& m : matches) {
            auto it = std::find(corr.rules.begin(), corr.rules.end(), m.rule);
            if (it == corr.rules.end()) continue;
            uint32_t ruleIndex = static_cast<uint32_t>(it - corr.rules.begin());

            std::wstring key;
            for (Field f : corr.groupBy) {
                const std::wstring* v = view.Lower(f);
                key += v ? *v : std::wstring();
                key += L'\x1f';
            }
            auto& groups = state_->groups[ci];
            if (groups.size() >= kMaxGroupsPerRule && !groups.count(key)) {
                // Evict the least recently seen group.
                auto oldest = std::min_element(groups.begin(), groups.end(), [](const auto& a, const auto& b) {
                    return a.second.lastSeen < b.second.lastSeen;
                });
                groups.erase(oldest);
            }
            State::Group& g = groups[key];
            g.lastSeen = now;
            Entry e{now, ruleIndex, {}};
            if (corr.valueField) {
                const std::wstring* v = view.Lower(*corr.valueField);
                e.value = v ? *v : std::wstring();
            }
            g.entries.push_back(std::move(e));
            while (!g.entries.empty() && (now - g.entries.front().time > corr.timespanMs ||
                                          g.entries.size() > kMaxEntriesPerGroup))
                g.entries.pop_front();

            bool hit = false;
            switch (corr.type) {
                case CorrelationType::EventCount:
                    hit = Compare(corr.op, static_cast<double>(g.entries.size()), corr.threshold);
                    break;
                case CorrelationType::ValueCount: {
                    std::set<std::wstring> values;
                    for (const auto& x : g.entries) values.insert(x.value);
                    hit = Compare(corr.op, static_cast<double>(values.size()), corr.threshold);
                    break;
                }
                case CorrelationType::Temporal: {
                    std::vector<bool> seen(corr.rules.size(), false);
                    for (const auto& x : g.entries) seen[x.rule] = true;
                    hit = std::all_of(seen.begin(), seen.end(), [](bool b) { return b; });
                    break;
                }
                case CorrelationType::TemporalOrdered: {
                    uint32_t next = 0;
                    for (const auto& x : g.entries)
                        if (x.rule == next && ++next == corr.rules.size()) break;
                    hit = next == corr.rules.size();
                    break;
                }
            }
            if (hit) {
                fired.push_back(Match{corr.info});
                groups.erase(key);  // fire once per burst
                break;              // this correlation is done for this event
            }
        }
    }
    return fired;
}

}  // namespace bastion::sigma
