// Bastion Endpoint Security - Sigma rule engine.
//
// Supported log sources (product windows): process_creation, file_event,
// file_rename, file_delete, registry_add / registry_set / registry_delete /
// registry_event, network_connection, dns_query, image_load, driver_load,
// create_remote_thread and process_access, with Sysmon field names.
// Correlation rules (Sigma v2: event_count, value_count, temporal,
// temporal_ordered) are evaluated by a separate, stateful Correlator.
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
#include <mutex>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace bastion::sigma {

// Sysmon compatible field set (all event types).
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
    // file, registry, network, DNS, image/driver load, thread and access events
    TargetFilename,
    SourceFilename,
    EventType,
    TargetObject,
    Details,
    Protocol,
    Initiated,
    SourceIp,
    SourcePort,
    SourceHostname,
    DestinationIp,
    DestinationPort,
    DestinationHostname,
    DestinationIsIpv6,
    QueryName,
    QueryStatus,
    QueryResults,
    ImageLoaded,
    Signed,
    Signature,
    SignatureStatus,
    SourceImage,
    TargetImage,
    SourceProcessId,
    TargetProcessId,
    SourceUser,
    TargetUser,
    StartAddress,
    StartModule,
    StartFunction,
    GrantedAccess,
    Count
};

constexpr size_t kFieldCount = static_cast<size_t>(Field::Count);

const char* FieldName(Field f);
std::optional<Field> FieldFromName(const std::string& name);

// Event types (Sigma logsource categories). registry_event in a rule matches
// all three registry categories.
enum class Category : uint8_t {
    ProcessCreation,
    FileEvent,
    FileRename,
    FileDelete,
    RegistryAdd,
    RegistrySet,
    RegistryDelete,
    NetworkConnection,
    DnsQuery,
    ImageLoad,
    DriverLoad,
    CreateRemoteThread,
    ProcessAccess,
    Count
};
const char* CategoryName(Category c);
std::optional<Category> CategoryFromName(const std::string& name);
// Whether a field is defined for events of the category.
bool FieldInCategory(Field field, Category category);

// Data source for one event. Returning nullptr means "field not present".
// Implementations may compute values lazily; the engine calls Get() at most
// once per field per evaluation.
class IEvent {
public:
    virtual ~IEvent() = default;
    virtual const std::wstring* Get(Field field) const = 0;
    virtual Category GetCategory() const { return Category::ProcessCreation; }
    // Event time in milliseconds (Unix epoch); 0 means "now". Used by correlation rules.
    virtual int64_t TimeMs() const { return 0; }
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
    std::string name;            // optional "name", referenced by correlation rules
    std::string category;        // logsource category (correlations: of their first rule)
    bool correlation = false;    // a correlation rule
    bool standalone = true;      // false: only feeds correlation rules ("generate: false")
    Level level = Level::Medium;
    std::vector<std::string> tags;
    std::vector<std::string> references;
    std::vector<std::string> falsepositives;
    bool supported = false;      // false: parsed but cannot be evaluated
    std::string error;           // why it is unsupported / failed to parse
};

class EventView;
struct CompiledRule;
struct CompiledCorrelation;
class Correlator;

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

    // Resolves correlation rules against the loaded rules. Call once after
    // the last AddYaml(); correlation rules stay unsupported until then.
    void Finalize();

    // Evaluates all enabled, supported detection rules for the event's
    // category. Matches of rules with standalone == false are included (they
    // feed the Correlator) and must not be reported on their own.
    // Thread-safe (const, no shared mutable state).
    std::vector<Match> Evaluate(const IEvent& event) const;

    // Disables rules by id (e.g. from policy). Call before sharing the set.
    void SetDisabled(const std::vector<std::string>& ids);
    bool IsDisabled(const std::string& id) const;

    const std::vector<std::unique_ptr<RuleInfo>>& Rules() const { return infos_; }
    size_t SupportedCount() const;

private:
    friend class Correlator;
    std::vector<std::unique_ptr<RuleInfo>> infos_;
    std::vector<std::unique_ptr<CompiledRule>> compiled_;
    std::vector<std::unique_ptr<CompiledCorrelation>> correlations_;
    std::vector<std::string> disabled_;
};

// Stateful evaluation of correlation rules over a stream of events. One
// instance per rule set; thread-safe. State is bounded per correlation rule.
class Correlator {
public:
    explicit Correlator(std::shared_ptr<const RuleSet> rules);
    ~Correlator();
    // Feeds the matches RuleSet::Evaluate returned for `event`; returns the
    // correlation rules that fired. A fired rule's state for that group is reset.
    std::vector<Match> Process(const IEvent& event, const std::vector<Match>& matches);

private:
    struct State;
    std::shared_ptr<const RuleSet> rules_;
    std::mutex mu_;
    std::unique_ptr<State> state_;
};

}  // namespace bastion::sigma
