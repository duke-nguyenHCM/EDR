// Bastion Endpoint Security - archive scanning (libarchive).
#include "archive_scanner.h"

#include <archive.h>
#include <archive_entry.h>

#include <cstring>
#include <memory>

#include "../common/text.h"
#include "../common/winutil.h"

namespace bastion::agent {

namespace {

struct ArchiveDeleter {
    void operator()(struct archive* a) const {
        if (a) archive_read_free(a);
    }
};
using ArchivePtr = std::unique_ptr<struct archive, ArchiveDeleter>;

ArchivePtr OpenReader() {
    ArchivePtr a(archive_read_new());
    if (!a) return a;
    archive_read_support_filter_all(a.get());
    archive_read_support_format_zip(a.get());
    archive_read_support_format_7zip(a.get());
    archive_read_support_format_rar(a.get());
    archive_read_support_format_rar5(a.get());
    archive_read_support_format_tar(a.get());
    archive_read_support_format_cab(a.get());
    archive_read_support_format_iso9660(a.get());
    archive_read_support_format_raw(a.get());  // a bare .gz/.bz2/.xz stream
    return a;
}

}  // namespace

bool ArchiveScanner::LooksLikeArchive(const uint8_t* d, size_t n) {
    auto at = [&](size_t off, const char* magic, size_t len) {
        return n >= off + len && std::memcmp(d + off, magic, len) == 0;
    };
    return at(0, "PK\x03\x04", 4) ||                       // zip, docx/xlsx/pptx, jar, apk
           at(0, "7z\xBC\xAF\x27\x1C", 6) ||               // 7z
           at(0, "Rar!\x1A\x07", 6) ||                     // rar 4/5
           at(0, "\x1F\x8B", 2) ||                         // gzip
           at(0, "BZh", 3) ||                              // bzip2
           at(0, "\xFD" "7zXZ", 5) ||                      // xz
           at(0, "MSCF", 4) ||                             // cab
           at(257, "ustar", 5) ||                          // tar
           at(0x8001, "CD001", 5);                         // iso9660
}

bool ArchiveScanner::LooksLikeArchiveFile(const std::wstring& path) {
    win::Handle f(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, 0, nullptr));
    if (!f) return false;
    uint8_t head[0x8010];
    DWORD read = 0;
    if (!ReadFile(f.Get(), head, sizeof(head), &read, nullptr)) return false;
    return LooksLikeArchive(head, read);
}

ArchiveScanResult ArchiveScanner::ScanFile(const std::wstring& path, int timeoutSec, const ArchiveLimits& limits) const {
    ArchiveScanResult result;
    std::string data;
    // Archives are read whole; the outer size limit is the per-member limit.
    if (!win::ReadFileBytes(path, data, static_cast<size_t>(limits.maxEntryBytes))) {
        result.error = "cannot read file";
        return result;
    }
    std::string name = text::Narrow(path.substr(path.find_last_of(L'\\') + 1));
    ScanBuffer(reinterpret_cast<const uint8_t*>(data.data()), data.size(), name, 0, limits, result, timeoutSec);
    return result;
}

bool ArchiveScanner::ScanBuffer(const uint8_t* data, size_t size, const std::string& prefix, int depth,
                                const ArchiveLimits& limits, ArchiveScanResult& result, int timeoutSec) const {
    ArchivePtr a = OpenReader();
    if (!a || archive_read_open_memory(a.get(), data, size) != ARCHIVE_OK) return false;
    if (depth == 0) result.archive = true;

    std::vector<uint8_t> member;
    struct archive_entry* entry = nullptr;
    int rc;
    while ((rc = archive_read_next_header(a.get(), &entry)) == ARCHIVE_OK || rc == ARCHIVE_WARN) {
        if (depth == 0 && archive_format(a.get()) == ARCHIVE_FORMAT_RAW && !LooksLikeArchive(data, size)) {
            result.archive = false;  // "raw" accepts anything: not an archive
            return false;
        }
        if (archive_entry_filetype(entry) != AE_IFREG) continue;
        if (++result.entries > limits.maxEntries) {
            result.bombSuspected = true;
            result.error = "too many members";
            return true;
        }
        const char* entryName = archive_entry_pathname(entry);
        std::string path = prefix + ">" + (entryName ? entryName : "?");
        if (archive_entry_is_encrypted(entry)) {
            ++result.skipped;
            continue;
        }
        int64_t declared = archive_entry_size_is_set(entry) ? archive_entry_size(entry) : -1;
        if (declared > static_cast<int64_t>(limits.maxEntryBytes)) {
            ++result.skipped;
            continue;
        }

        member.clear();
        const void* block = nullptr;
        size_t blockSize = 0;
        la_int64_t offset = 0;
        bool tooBig = false;
        while ((rc = archive_read_data_block(a.get(), &block, &blockSize, &offset)) == ARCHIVE_OK) {
            if (offset + blockSize > limits.maxEntryBytes) {
                tooBig = true;
                break;
            }
            if (member.size() < static_cast<size_t>(offset)) member.resize(static_cast<size_t>(offset));  // sparse
            member.insert(member.end(), static_cast<const uint8_t*>(block), static_cast<const uint8_t*>(block) + blockSize);
        }
        if (tooBig || (rc != ARCHIVE_EOF && rc != ARCHIVE_OK)) {
            ++result.skipped;
            if (rc == ARCHIVE_FATAL) break;
            continue;
        }
        result.bytes += member.size();
        if (result.bytes > limits.maxTotalBytes ||
            (size > 0 && result.bytes > (1ull << 20) && result.bytes / size > limits.maxRatio)) {
            result.bombSuspected = true;
            result.error = "extraction limit reached (possible decompression bomb)";
            return true;
        }

        std::vector<YaraMatch> matches;
        std::string error;
        yara_.ScanMemory(member.data(), member.size(), timeoutSec, matches, &error);
        if (!matches.empty()) {
            if (result.detectedEntry.empty()) result.detectedEntry = path;
            result.matches.insert(result.matches.end(), matches.begin(), matches.end());
            return true;  // one detection condemns the archive
        }
        if (depth + 1 < limits.maxDepth && LooksLikeArchive(member.data(), member.size())) {
            ScanBuffer(member.data(), member.size(), path, depth + 1, limits, result, timeoutSec);
            if (!result.matches.empty() || result.bombSuspected) return true;
        }
    }
    if (rc == ARCHIVE_FATAL && result.entries == 0) {
        const char* err = archive_error_string(a.get());
        if (depth == 0) result.error = err ? err : "unreadable archive";
        return false;
    }
    return true;
}

}  // namespace bastion::agent
