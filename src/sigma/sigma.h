// Bastion Endpoint Security - Sigma rule engine (process_creation).
//
// Rules are parsed from YAML once and compiled into matcher trees:
//   * values are pre-lowercased and classified (equals / startswith / endswith /
//     contains / glob / regex) so evaluation is allocation-free,
//   * field values are lowercased lazily, at most once per event and field,
//   * expensive fields (hashes, version info) are fetched lazily through
//     IEvent, so they are only computed when a rule actually needs them,
//   * conditions short-circuit and cache selection results per event.
//
// The engine is portable C++17 (unit-tested on Linux, shipped on Windows).
#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bastion::sigma {

// Sysmon EventID 1 compatible field set.
enum class Field : uint8_t {
    Image,
    OriginalFileName,
    CommandLine,
    CurrentDirectory,
    User,
    IntegrityLevel,
    LogonId,
    TerminalSessionId,
    ProcessId,
    ParentProcessId,
    ParentImage,
    ParentCommandLine,
    ParentUser,
    Hashes,
    Md5,
    Sha1,
    Sha256,
    Imphash,
    Product,
    Company,
    Description,
    FileVersion,
    Count
};

constexpr size_t kFieldCount = static_cast<size_t>(Field::Count);

const char* FieldName(Field f);
std::optional<Field> FieldFromName(const std::string& name);

// Data source for one event. Returning nullptr means "field not present".
// Implementations may compute values lazily; the engine calls Get() at most
// once per field per evaluation.
class IEvent {
public:
    virtual ~IEvent() = default;
    virtual const std::wstring* Get(Field field) const = 0;
};

enum class Level : uint8_t { Informational = 0, Low = 1, Medium = 2, High = 3, Critical = 4 };
const char* LevelName(Level level);
Level LevelFromName(const std::string& name);

struct RuleInfo {
    std::string id;
    std::string title;
    std::string status;
    std::string description;
    std::string author;
    std::string date;
    std::string source;          // file the rule came from
    Level level = Level::Medium;
    std::vector<std::string> tags;
    std::vector<std::string> references;
    std::vector<std::string> falsepositives;
    bool supported = false;      // false: parsed but cannot be evaluated
    std::string error;           // why it is unsupported / failed to parse
};

class EventView;
struct CompiledRule;

// Result of evaluating one event: the matching rules.
struct Match {
    const RuleInfo* rule;
};

class RuleSet {
public:
    RuleSet();
    ~RuleSet();
    RuleSet(const RuleSet&) = delete;
    RuleSet& operator=(const RuleSet&) = delete;

    // Parses one YAML document stream (may contain multiple documents).
    // Every document becomes a RuleInfo entry (supported or not).
    // Returns the number of supported rules added.
    size_t AddYaml(const std::string& yaml, const std::string& sourceName);

    // Evaluates all enabled, supported rules. Thread-safe (const, no shared mutable state).
    std::vector<Match> Evaluate(const IEvent& event) const;

    // Disables rules by id (e.g. from policy). Call before sharing the set.
    void SetDisabled(const std::vector<std::string>& ids);
    bool IsDisabled(const std::string& id) const;

    const std::vector<std::unique_ptr<RuleInfo>>& Rules() const { return infos_; }
    size_t SupportedCount() const;

private:
    std::vector<std::unique_ptr<RuleInfo>> infos_;
    std::vector<std::unique_ptr<CompiledRule>> compiled_;
    std::vector<std::string> disabled_;
};

}  // namespace bastion::sigma
