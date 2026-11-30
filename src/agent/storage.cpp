// Bastion Endpoint Security - local event / threat store.
#include "storage.h"

#include <sqlite3.h>

#include <chrono>
#include <map>

#include "../common/text.h"
#include "../common/winutil.h"
#include "log.h"

namespace bastion::agent {

namespace {

constexpr int64_t kDayMs = 24LL * 60 * 60 * 1000;
constexpr int64_t kMaxEvents = 500000;

class Stmt {
public:
    Stmt(sqlite3* db, const char* sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &stmt_, nullptr) != SQLITE_OK) {
            LOGE("sqlite: prepare failed: %s (%s)", sqlite3_errmsg(db), sql);
            stmt_ = nullptr;
        }
    }
    ~Stmt() {
        if (stmt_) sqlite3_finalize(stmt_);
    }
    Stmt(const Stmt&) = delete;
    Stmt& operator=(const Stmt&) = delete;

    explicit operator bool() const { return stmt_ != nullptr; }
    Stmt& Bind(int i, int64_t v) {
        if (stmt_) sqlite3_bind_int64(stmt_, i, v);
        return *this;
    }
    Stmt& Bind(int i, const std::string& v) {
        if (stmt_) sqlite3_bind_text(stmt_, i, v.c_str(), static_cast<int>(v.size()), SQLITE_TRANSIENT);
        return *this;
    }
    bool Step() { return stmt_ && sqlite3_step(stmt_) == SQLITE_ROW; }
    bool Run() {
        if (!stmt_) return false;
        int rc = sqlite3_step(stmt_);
        sqlite3_reset(stmt_);
        sqlite3_clear_bindings(stmt_);
        return rc == SQLITE_DONE || rc == SQLITE_ROW;
    }
    int64_t Int(int col) const { return sqlite3_column_int64(stmt_, col); }
    std::string Text(int col) const {
        const unsigned char* t = sqlite3_column_text(stmt_, col);
        return t ? reinterpret_cast<const char*>(t) : "";
    }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

std::string LikePattern(const std::string& s) {
    std::string out = "%";
    for (char c : s) {
        if (c == '%' || c == '_' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    out.push_back('%');
    return out;
}

// Local-time day boundaries are what users expect on charts.
int64_t LocalOffsetMs() {
    TIME_ZONE_INFORMATION tzi;
    DWORD r = GetTimeZoneInformation(&tzi);
    LONG bias = tzi.Bias;
    if (r == TIME_ZONE_ID_DAYLIGHT) bias += tzi.DaylightBias;
    else if (r == TIME_ZONE_ID_STANDARD) bias += tzi.StandardBias;
    return -static_cast<int64_t>(bias) * 60 * 1000;
}

std::string DayLabel(int64_t dayIndex, int64_t offsetMs) {
    int64_t ms = dayIndex * kDayMs - offsetMs + kDayMs / 2;
    return win::FormatLocalTime(ms).substr(0, 10);
}

ThreatRecord ReadThreat(Stmt& s) {
    ThreatRecord t;
    t.id = s.Int(0);
    t.ts = s.Int(1);
    t.engine = s.Text(2);
    t.ruleId = s.Text(3);
    t.ruleName = s.Text(4);
    t.severity = s.Text(5);
    t.status = s.Text(6);
    t.action = s.Text(7);
    t.path = s.Text(8);
    t.pid = static_cast<uint32_t>(s.Int(9));
    t.commandLine = s.Text(10);
    t.user = s.Text(11);
    t.parentImage = s.Text(12);
    t.sha256 = s.Text(13);
    t.description = s.Text(14);
    t.mitre = s.Text(15);
    t.details = s.Text(16);
    t.eventId = s.Int(17);
    t.resolvedTs = s.Int(18);
    return t;
}

constexpr const char* kThreatColumns =
    "id, ts, engine, rule_id, rule_name, severity, status, action, path, pid, cmdline, user, parent_image, sha256, "
    "description, mitre, details, event_id, resolved_ts";

}  // namespace

json ToJson(const TelemetryRecord& t) {
    json fields = json::parse(t.fields, nullptr, false);
    return json{{"id", t.id},         {"ts", t.ts},         {"category", t.category}, {"pid", t.pid},
                {"image", t.image},   {"target", t.target}, {"user", t.user},
                {"fields", fields.is_discarded() ? json::object() : fields},
                {"verdict", t.verdict}, {"threats", t.threats}};
}

json ToJson(const EventRecord& e) {
    return json{{"id", e.id},           {"ts", e.ts},
                {"pid", e.pid},         {"ppid", e.ppid},
                {"session", e.session}, {"image", e.image},
                {"commandLine", e.commandLine}, {"parentImage", e.parentImage},
                {"user", e.user},       {"integrity", e.integrity},
                {"verdict", e.verdict}, {"sensor", e.sensor},
                {"threats", e.threats}};
}

json ToJson(const ThreatRecord& t) {
    json details = t.details.empty() ? json::object() : json::parse(t.details, nullptr, false);
    if (details.is_discarded()) details = json::object();
    return json{{"id", t.id},
                {"ts", t.ts},
                {"engine", t.engine},
                {"ruleId", t.ruleId},
                {"ruleName", t.ruleName},
                {"severity", t.severity},
                {"status", t.status},
                {"action", t.action},
                {"path", t.path},
                {"pid", t.pid},
                {"commandLine", t.commandLine},
                {"user", t.user},
                {"parentImage", t.parentImage},
                {"sha256", t.sha256},
                {"description", t.description},
                {"mitre", t.mitre},
                {"details", details},
                {"eventId", t.eventId},
                {"resolvedTs", t.resolvedTs}};
}

json ToJson(const ScanRecord& s) {
    return json{{"id", s.id},           {"type", s.type},          {"target", s.target},
                {"trigger", s.trigger}, {"started", s.started},    {"finished", s.finished},
                {"files", s.files},     {"detections", s.detections}, {"errors", s.errors},
                {"skipped", s.skipped}, {"bytes", s.bytes},        {"status", s.status}};
}

Storage::~Storage() { Close(); }

bool Storage::Exec(const char* sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, sql, nullptr, nullptr, &err) != SQLITE_OK) {
        LOGE("sqlite: %s", err ? err : "unknown error");
        sqlite3_free(err);
        return false;
    }
    return true;
}

bool Storage::Open(const std::wstring& path, std::string* error) {
    size_t slash = path.find_last_of(L'\\');
    if (slash != std::wstring::npos) win::EnsureDirectory(path.substr(0, slash));
    std::string utf8 = text::Narrow(path);
    if (sqlite3_open_v2(utf8.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
        if (error) *error = db_ ? sqlite3_errmsg(db_) : "sqlite3_open failed";
        if (db_) sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    sqlite3_busy_timeout(db_, 5000);
    Exec("PRAGMA journal_mode=WAL;");
    Exec("PRAGMA synchronous=NORMAL;");
    Exec("PRAGMA temp_store=MEMORY;");
    Exec("PRAGMA cache_size=-8000;");  // ~8 MB page cache
    bool ok = Exec(
        "CREATE TABLE IF NOT EXISTS events("
        " id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, pid INTEGER, ppid INTEGER, session INTEGER,"
        " image TEXT, cmdline TEXT, parent_image TEXT, user TEXT, integrity TEXT, verdict TEXT,"
        " sensor TEXT, threats INTEGER DEFAULT 0);"
        "CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);"
        "CREATE TABLE IF NOT EXISTS threats("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, engine TEXT, rule_id TEXT, rule_name TEXT,"
        " severity TEXT, status TEXT, action TEXT, path TEXT, pid INTEGER, cmdline TEXT, user TEXT,"
        " parent_image TEXT, sha256 TEXT, description TEXT, mitre TEXT, details TEXT, event_id INTEGER,"
        " resolved_ts INTEGER DEFAULT 0);"
        "CREATE INDEX IF NOT EXISTS idx_threats_ts ON threats(ts);"
        "CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status);"
        "CREATE TABLE IF NOT EXISTS telemetry("
        " id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, category TEXT, pid INTEGER, image TEXT, target TEXT,"
        " user TEXT, fields TEXT, verdict TEXT, threats INTEGER DEFAULT 0);"
        "CREATE INDEX IF NOT EXISTS telemetry_ts ON telemetry(ts);"
        "CREATE INDEX IF NOT EXISTS telemetry_category ON telemetry(category, id);"
        "CREATE TABLE IF NOT EXISTS scans("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, type TEXT, target TEXT, trigger TEXT, started INTEGER,"
        " finished INTEGER, files INTEGER, detections INTEGER, errors INTEGER, skipped INTEGER, bytes INTEGER,"
        " status TEXT);");
    if (!ok) {
        if (error) *error = "failed to create schema";
        return false;
    }
    {
        Stmt s(db_, "SELECT COALESCE(MAX(id), 0) FROM events");
        if (s.Step()) nextEventId_ = s.Int(0) + 1;
    }
    {
        Stmt s(db_, "SELECT COALESCE(MAX(id), 0) FROM telemetry");
        if (s.Step()) nextTelemetryId_ = s.Int(0) + 1;
    }
    // Scans interrupted by a reboot/crash.
    Exec("UPDATE scans SET status='cancelled' WHERE status='running';");
    stop_ = false;
    writer_ = std::thread([this] { WriterLoop(); });
    return true;
}

void Storage::Close() {
    if (writer_.joinable()) {
        {
            std::lock_guard<std::mutex> lock(queueMu_);
            stop_ = true;
        }
        queueCv_.notify_all();
        writer_.join();
    }
    std::lock_guard<std::mutex> lock(dbMu_);
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

void Storage::QueueTelemetry(TelemetryRecord t) {
    std::lock_guard<std::mutex> lock(queueMu_);
    if (pendingTelemetry_.size() > 20000) return;  // back-pressure
    t.id = nextTelemetryId_++;
    pendingTelemetry_.push_back(std::move(t));
    if (pendingTelemetry_.size() >= 256) queueCv_.notify_one();
}

void Storage::QueueEvent(EventRecord e) {
    std::lock_guard<std::mutex> lock(queueMu_);
    if (pending_.size() > 20000) return;  // back-pressure: drop rather than grow unbounded
    pending_.push_back(std::move(e));
    if (pending_.size() >= 256) queueCv_.notify_one();
}

void Storage::UpdateEventVerdict(int64_t id, const std::string& verdict, int threats) {
    std::lock_guard<std::mutex> lock(queueMu_);
    pendingVerdicts_.push_back({id, {verdict, threats}});
}

void Storage::WriterLoop() {
    std::vector<EventRecord> batch;
    std::vector<TelemetryRecord> telemetry;
    std::vector<std::pair<int64_t, std::pair<std::string, int>>> verdicts;
    for (;;) {
        bool stopping;
        {
            std::unique_lock<std::mutex> lock(queueMu_);
            queueCv_.wait_for(lock, std::chrono::milliseconds(500),
                              [&] { return stop_ || pending_.size() >= 256 || pendingTelemetry_.size() >= 256; });
            batch.swap(pending_);
            telemetry.swap(pendingTelemetry_);
            verdicts.swap(pendingVerdicts_);
            stopping = stop_;
        }
        if (!batch.empty() || !verdicts.empty() || !telemetry.empty()) {
            std::lock_guard<std::mutex> lock(dbMu_);
            Exec("BEGIN;");
            FlushPending(batch);
            if (!telemetry.empty()) {
                Stmt s(db_,
                       "INSERT OR REPLACE INTO telemetry(id, ts, category, pid, image, target, user, fields, verdict,"
                       " threats) VALUES(?,?,?,?,?,?,?,?,?,?)");
                for (const auto& t : telemetry) {
                    s.Bind(1, t.id).Bind(2, t.ts).Bind(3, t.category).Bind(4, int64_t(t.pid)).Bind(5, t.image);
                    s.Bind(6, t.target).Bind(7, t.user).Bind(8, t.fields).Bind(9, t.verdict).Bind(10, int64_t(t.threats));
                    s.Run();
                }
                telemetry.clear();
            }
            if (!verdicts.empty()) {
                Stmt s(db_, "UPDATE events SET verdict=?, threats=? WHERE id=?");
                for (auto& [id, v] : verdicts) s.Bind(1, v.first).Bind(2, v.second).Bind(3, id).Run();
            }
            Exec("COMMIT;");
            batch.clear();
            verdicts.clear();
        }
        if (stopping) break;
    }
}

void Storage::FlushPending(std::vector<EventRecord>& batch) {
    if (batch.empty()) return;
    Stmt s(db_,
           "INSERT OR REPLACE INTO events(id, ts, pid, ppid, session, image, cmdline, parent_image, user, integrity,"
           " verdict, sensor, threats) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)");
    for (const auto& e : batch) {
        s.Bind(1, e.id).Bind(2, e.ts).Bind(3, int64_t(e.pid)).Bind(4, int64_t(e.ppid)).Bind(5, int64_t(e.session));
        s.Bind(6, e.image).Bind(7, e.commandLine).Bind(8, e.parentImage).Bind(9, e.user).Bind(10, e.integrity);
        s.Bind(11, e.verdict).Bind(12, e.sensor).Bind(13, int64_t(e.threats));
        s.Run();
    }
}

int64_t Storage::InsertThreat(ThreatRecord& t) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_,
           "INSERT INTO threats(ts, engine, rule_id, rule_name, severity, status, action, path, pid, cmdline, user,"
           " parent_image, sha256, description, mitre, details, event_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    s.Bind(1, t.ts).Bind(2, t.engine).Bind(3, t.ruleId).Bind(4, t.ruleName).Bind(5, t.severity).Bind(6, t.status);
    s.Bind(7, t.action).Bind(8, t.path).Bind(9, int64_t(t.pid)).Bind(10, t.commandLine).Bind(11, t.user);
    s.Bind(12, t.parentImage).Bind(13, t.sha256).Bind(14, t.description).Bind(15, t.mitre).Bind(16, t.details);
    s.Bind(17, t.eventId);
    if (!s.Run()) return 0;
    t.id = sqlite3_last_insert_rowid(db_);
    return t.id;
}

bool Storage::UpdateThreat(int64_t id, const std::string& status, const std::string& action) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_,
           "UPDATE threats SET status=COALESCE(NULLIF(?, ''), status), action=COALESCE(NULLIF(?, ''), action),"
           " resolved_ts=CASE WHEN ?='resolved' THEN ? ELSE resolved_ts END WHERE id=?");
    s.Bind(1, status).Bind(2, action).Bind(3, status).Bind(4, win::NowUnixMs()).Bind(5, id);
    return s.Run() && sqlite3_changes(db_) > 0;
}

bool Storage::GetThreat(int64_t id, ThreatRecord& out) {
    std::lock_guard<std::mutex> lock(dbMu_);
    std::string sql = std::string("SELECT ") + kThreatColumns + " FROM threats WHERE id=?";
    Stmt s(db_, sql.c_str());
    s.Bind(1, id);
    if (!s.Step()) return false;
    out = ReadThreat(s);
    return true;
}

std::vector<ThreatRecord> Storage::ListThreats(int limit, int offset, const std::string& status,
                                               const std::string& search, int64_t* total) {
    std::lock_guard<std::mutex> lock(dbMu_);
    std::string where = " WHERE 1=1";
    if (!status.empty() && status != "all") where += " AND status=?1";
    if (!search.empty())
        where += " AND (rule_name LIKE ?2 ESCAPE '\\' OR path LIKE ?2 ESCAPE '\\' OR cmdline LIKE ?2 ESCAPE '\\'"
                 " OR user LIKE ?2 ESCAPE '\\' OR sha256 LIKE ?2 ESCAPE '\\')";
    auto bind = [&](Stmt& s) {
        if (!status.empty() && status != "all") s.Bind(1, status);
        if (!search.empty()) s.Bind(2, LikePattern(search));
    };
    if (total) {
        Stmt c(db_, ("SELECT COUNT(*) FROM threats" + where).c_str());
        bind(c);
        *total = c.Step() ? c.Int(0) : 0;
    }
    std::string sql = std::string("SELECT ") + kThreatColumns + " FROM threats" + where +
                      " ORDER BY id DESC LIMIT ?3 OFFSET ?4";
    Stmt s(db_, sql.c_str());
    bind(s);
    s.Bind(3, int64_t(limit)).Bind(4, int64_t(offset));
    std::vector<ThreatRecord> out;
    while (s.Step()) out.push_back(ReadThreat(s));
    return out;
}

int Storage::ResolveAllThreats() {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "UPDATE threats SET status='resolved', resolved_ts=? WHERE status!='resolved'");
    s.Bind(1, win::NowUnixMs());
    s.Run();
    return sqlite3_changes(db_);
}

int64_t Storage::CountThreats(const std::string& status, int64_t sinceMs) {
    std::lock_guard<std::mutex> lock(dbMu_);
    std::string sql = "SELECT COUNT(*) FROM threats WHERE ts >= ?1";
    if (!status.empty()) sql += " AND status = ?2";
    Stmt s(db_, sql.c_str());
    s.Bind(1, sinceMs);
    if (!status.empty()) s.Bind(2, status);
    return s.Step() ? s.Int(0) : 0;
}

std::vector<TelemetryRecord> Storage::ListTelemetry(int limit, int64_t beforeId, const std::string& category,
                                                    const std::string& search) {
    std::lock_guard<std::mutex> lock(dbMu_);
    std::string sql =
        "SELECT id, ts, category, pid, image, target, user, fields, verdict, threats FROM telemetry"
        " WHERE (?1 <= 0 OR id < ?1)";
    if (!category.empty()) sql += " AND category = ?2";
    if (!search.empty())
        sql += " AND (image LIKE ?3 ESCAPE '\\' OR target LIKE ?3 ESCAPE '\\' OR user LIKE ?3 ESCAPE '\\'"
               " OR fields LIKE ?3 ESCAPE '\\')";
    sql += " ORDER BY id DESC LIMIT ?4";
    Stmt s(db_, sql.c_str());
    s.Bind(1, beforeId);
    if (!category.empty()) s.Bind(2, category);
    if (!search.empty()) s.Bind(3, LikePattern(search));
    s.Bind(4, int64_t(limit));
    std::vector<TelemetryRecord> out;
    while (s.Step()) {
        TelemetryRecord t;
        t.id = s.Int(0);
        t.ts = s.Int(1);
        t.category = s.Text(2);
        t.pid = static_cast<uint32_t>(s.Int(3));
        t.image = s.Text(4);
        t.target = s.Text(5);
        t.user = s.Text(6);
        t.fields = s.Text(7);
        t.verdict = s.Text(8);
        t.threats = static_cast<int>(s.Int(9));
        out.push_back(std::move(t));
    }
    return out;
}

json Storage::TelemetryCounts(int64_t sinceMs) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "SELECT category, COUNT(*) FROM telemetry WHERE ts >= ? GROUP BY category");
    s.Bind(1, sinceMs);
    json out = json::object();
    while (s.Step()) out[s.Text(0)] = s.Int(1);
    return out;
}

std::vector<EventRecord> Storage::ListEvents(int limit, int64_t beforeId, const std::string& search) {
    std::lock_guard<std::mutex> lock(dbMu_);
    std::string sql =
        "SELECT id, ts, pid, ppid, session, image, cmdline, parent_image, user, integrity, verdict, sensor, threats"
        " FROM events WHERE (?1 <= 0 OR id < ?1)";
    if (!search.empty())
        sql += " AND (image LIKE ?2 ESCAPE '\\' OR cmdline LIKE ?2 ESCAPE '\\' OR parent_image LIKE ?2 ESCAPE '\\'"
               " OR user LIKE ?2 ESCAPE '\\' OR CAST(pid AS TEXT) = ?3)";
    sql += " ORDER BY id DESC LIMIT ?4";
    Stmt s(db_, sql.c_str());
    s.Bind(1, beforeId);
    if (!search.empty()) s.Bind(2, LikePattern(search)).Bind(3, search);
    s.Bind(4, int64_t(limit));
    std::vector<EventRecord> out;
    while (s.Step()) {
        EventRecord e;
        e.id = s.Int(0);
        e.ts = s.Int(1);
        e.pid = static_cast<uint32_t>(s.Int(2));
        e.ppid = static_cast<uint32_t>(s.Int(3));
        e.session = static_cast<uint32_t>(s.Int(4));
        e.image = s.Text(5);
        e.commandLine = s.Text(6);
        e.parentImage = s.Text(7);
        e.user = s.Text(8);
        e.integrity = s.Text(9);
        e.verdict = s.Text(10);
        e.sensor = s.Text(11);
        e.threats = static_cast<int>(s.Int(12));
        out.push_back(std::move(e));
    }
    return out;
}

int64_t Storage::CountEvents(int64_t sinceMs) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "SELECT COUNT(*) FROM events WHERE ts >= ?");
    s.Bind(1, sinceMs);
    return s.Step() ? s.Int(0) : 0;
}

int64_t Storage::InsertScan(ScanRecord& r) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "INSERT INTO scans(type, target, trigger, started, finished, files, detections, errors, skipped, bytes,"
                " status) VALUES(?,?,?,?,?,?,?,?,?,?,?)");
    s.Bind(1, r.type).Bind(2, r.target).Bind(3, r.trigger).Bind(4, r.started).Bind(5, r.finished);
    s.Bind(6, int64_t(r.files)).Bind(7, int64_t(r.detections)).Bind(8, int64_t(r.errors));
    s.Bind(9, int64_t(r.skipped)).Bind(10, int64_t(r.bytes)).Bind(11, r.status);
    if (!s.Run()) return 0;
    r.id = sqlite3_last_insert_rowid(db_);
    return r.id;
}

void Storage::UpdateScan(const ScanRecord& r) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "UPDATE scans SET finished=?, files=?, detections=?, errors=?, skipped=?, bytes=?, status=? WHERE id=?");
    s.Bind(1, r.finished).Bind(2, int64_t(r.files)).Bind(3, int64_t(r.detections)).Bind(4, int64_t(r.errors));
    s.Bind(5, int64_t(r.skipped)).Bind(6, int64_t(r.bytes)).Bind(7, r.status).Bind(8, r.id);
    s.Run();
}

std::vector<ScanRecord> Storage::ListScans(int limit) {
    std::lock_guard<std::mutex> lock(dbMu_);
    Stmt s(db_, "SELECT id, type, target, trigger, started, finished, files, detections, errors, skipped, bytes, status"
                " FROM scans ORDER BY id DESC LIMIT ?");
    s.Bind(1, int64_t(limit));
    std::vector<ScanRecord> out;
    while (s.Step()) {
        ScanRecord r;
        r.id = s.Int(0);
        r.type = s.Text(1);
        r.target = s.Text(2);
        r.trigger = s.Text(3);
        r.started = s.Int(4);
        r.finished = s.Int(5);
        r.files = static_cast<uint64_t>(s.Int(6));
        r.detections = static_cast<uint64_t>(s.Int(7));
        r.errors = static_cast<uint64_t>(s.Int(8));
        r.skipped = static_cast<uint64_t>(s.Int(9));
        r.bytes = static_cast<uint64_t>(s.Int(10));
        r.status = s.Text(11);
        out.push_back(std::move(r));
    }
    return out;
}

bool Storage::LastScan(ScanRecord& out) {
    auto scans = ListScans(1);
    if (scans.empty()) return false;
    out = scans[0];
    return true;
}

json Storage::Dashboard(int days) {
    const int64_t now = win::NowUnixMs();
    const int64_t offset = LocalOffsetMs();
    const int64_t today = (now + offset) / kDayMs;
    const int64_t firstDay = today - days + 1;
    const int64_t since = firstDay * kDayMs - offset;

    std::map<int64_t, json> perDay;
    for (int64_t d = firstDay; d <= today; ++d)
        perDay[d] = json{{"date", DayLabel(d, offset)}, {"critical", 0}, {"high", 0}, {"medium", 0}, {"low", 0},
                         {"informational", 0}, {"total", 0}, {"events", 0}};

    json result;
    std::lock_guard<std::mutex> lock(dbMu_);
    {
        Stmt s(db_, "SELECT (ts + ?1) / ?2 AS d, severity, COUNT(*) FROM threats WHERE ts >= ?3 GROUP BY d, severity");
        s.Bind(1, offset).Bind(2, kDayMs).Bind(3, since);
        while (s.Step()) {
            auto it = perDay.find(s.Int(0));
            if (it == perDay.end()) continue;
            std::string sev = s.Text(1);
            int64_t n = s.Int(2);
            if (it->second.contains(sev)) it->second[sev] = it->second[sev].get<int64_t>() + n;
            it->second["total"] = it->second["total"].get<int64_t>() + n;
        }
    }
    {
        Stmt s(db_, "SELECT (ts + ?1) / ?2 AS d, COUNT(*) FROM events WHERE ts >= ?3 GROUP BY d");
        s.Bind(1, offset).Bind(2, kDayMs).Bind(3, since);
        while (s.Step()) {
            auto it = perDay.find(s.Int(0));
            if (it != perDay.end()) it->second["events"] = s.Int(1);
        }
    }
    json daysArr = json::array();
    for (auto& [d, v] : perDay) daysArr.push_back(v);
    result["days"] = daysArr;

    json severity = json::object();
    {
        Stmt s(db_, "SELECT severity, COUNT(*) FROM threats WHERE ts >= ? GROUP BY severity");
        s.Bind(1, since);
        while (s.Step()) severity[s.Text(0)] = s.Int(1);
    }
    result["severity"] = severity;

    json engines = json::object();
    {
        Stmt s(db_, "SELECT engine, COUNT(*) FROM threats WHERE ts >= ? GROUP BY engine");
        s.Bind(1, since);
        while (s.Step()) engines[s.Text(0)] = s.Int(1);
    }
    result["engines"] = engines;

    json top = json::array();
    {
        Stmt s(db_, "SELECT rule_name, severity, COUNT(*) c FROM threats WHERE ts >= ? GROUP BY rule_name"
                    " ORDER BY c DESC LIMIT 5");
        s.Bind(1, since);
        while (s.Step()) top.push_back(json{{"rule", s.Text(0)}, {"severity", s.Text(1)}, {"count", s.Int(2)}});
    }
    result["topRules"] = top;

    json status = json::object();
    {
        Stmt s(db_, "SELECT status, COUNT(*) FROM threats GROUP BY status");
        while (s.Step()) status[s.Text(0)] = s.Int(1);
    }
    result["status"] = status;

    json recent = json::array();
    {
        std::string sql = std::string("SELECT ") + kThreatColumns + " FROM threats ORDER BY id DESC LIMIT 6";
        Stmt s(db_, sql.c_str());
        while (s.Step()) recent.push_back(ToJson(ReadThreat(s)));
    }
    result["recent"] = recent;
    {
        Stmt s(db_, "SELECT COUNT(*) FROM events WHERE ts >= ?");
        s.Bind(1, today * kDayMs - offset);
        result["eventsToday"] = s.Step() ? s.Int(0) : 0;
    }
    return result;
}

void Storage::Prune(int eventRetentionDays, int threatRetentionDays) {
    const int64_t now = win::NowUnixMs();
    std::lock_guard<std::mutex> lock(dbMu_);
    {
        Stmt s(db_, "DELETE FROM events WHERE ts < ?");
        s.Bind(1, now - int64_t(eventRetentionDays) * kDayMs);
        s.Run();
    }
    {
        Stmt s(db_, "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?");
        s.Bind(1, kMaxEvents);
        s.Run();
    }
    {
        Stmt s(db_, "DELETE FROM telemetry WHERE ts < ?");
        s.Bind(1, now - int64_t(eventRetentionDays) * kDayMs);
        s.Run();
    }
    {
        Stmt s(db_, "DELETE FROM telemetry WHERE id <= (SELECT MAX(id) FROM telemetry) - ?");
        s.Bind(1, kMaxEvents * 2);
        s.Run();
    }
    {
        Stmt s(db_, "DELETE FROM threats WHERE ts < ? AND status = 'resolved'");
        s.Bind(1, now - int64_t(threatRetentionDays) * kDayMs);
        s.Run();
    }
    Exec("PRAGMA wal_checkpoint(TRUNCATE);");
}

}  // namespace bastion::agent
