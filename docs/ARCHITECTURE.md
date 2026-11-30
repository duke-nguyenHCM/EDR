# Architecture

Bastion has four executables and one kernel driver:

| Component | Runs as | Language | Role |
|-----------|---------|----------|------|
| `BastionDrv.sys` | kernel (file system minifilter) | C, WDK | Process telemetry, pre-execution verdicts, kernel kill, anti-tamper |
| `BastionAgent.exe` | `LocalSystem` service, auto-start | C++17 | Detection (Sigma, YARA), response, storage, control API |
| `BastionConsole.exe` | elevated administrator | C++17, Direct2D | Management console |
| `bastionctl.exe` | elevated administrator / MSI custom actions | C++17 | CLI and installer helper |

All user-mode binaries link the CRT and third-party libraries statically (vcpkg triplet `x64-windows-static`). They have no runtime dependencies beyond Windows itself.

## Kernel driver

`BastionDrv.sys` is a WDM file system minifilter. It sits at altitude **328919**, load order group *FSFilter Anti-Virus*, and is started at boot (`SERVICE_SYSTEM_START`). It talks to the agent over the filter communication port `\BastionPort`. The shared structures are in [`src/common/bastion_protocol.h`](../src/common/bastion_protocol.h), protocol version 4.

### Process telemetry

`PsSetCreateProcessNotifyRoutineEx` reports every process creation and exit. The driver links with `/INTEGRITYCHECK`, which the routine requires. For each new process the driver captures:

* PID, parent PID, creating process and thread, session
* image path and command line
* parent image
* the token's user SID, integrity level, elevation and logon ID, read through `ZwOpenProcessTokenEx` on the new process

Strings are capped: image 1024 characters, command line 8192 characters. Truncation is reported in the event flags.

Events go into a bounded, non-paged queue of 8192 entries. A dedicated worker thread drains the queue with `FltSendMessage`. When the agent is slow or absent, events are dropped and counted rather than blocking the system. The counters are shown by `bastionctl status` and on the console's *Settings → Agent* card.

### Pre-execution verdicts

When the agent enables verdict mode, process creation becomes synchronous:

1. The notify routine sends the event to the agent and waits for a reply. The timeout is set by the agent, 1.5 s by default.
2. The agent evaluates Sigma rules and, if the image is small enough, YARA. It answers `ALLOW` or `BLOCK`.
3. `BLOCK` sets `CreateInfo->CreationStatus = STATUS_ACCESS_DENIED`. The process never executes a single instruction.

Several safeguards keep a slow or broken agent from hanging the machine:

* **Timeout:** on timeout the process is allowed and the event is re-queued, flagged `VERDICT_TIMEOUT`. If the agent's late decision was "block", the agent kills the process.
* **Circuit breaker:** three consecutive timeouts suspend synchronous verdicts for 30 seconds.
* **Exempt creators:** processes created by the agent itself or by other protected processes never wait for a verdict.
* **Disconnect:** verdict mode is switched off when the agent disconnects.

### Kernel kill

`BstCmdKillProcess` terminates a process with `ZwTerminateProcess` from a kernel handle. This works on processes that deny user-mode `PROCESS_TERMINATE`, for example through a hardened DACL. It refuses PIDs 0 and 4, protected Bastion processes and critical system images: `smss`, `csrss`, `wininit`, `winlogon`, `services`, `lsass` and `lsaiso`. The agent also refuses to kill processes marked `ProcessBreakOnTermination` and protected Bastion processes.

### Anti-tamper

When tamper protection is on, the agent sets the protection flags `PROCESS | FILES | REGISTRY`.

| Mechanism | Protects | How |
|-----------|----------|-----|
| `ObRegisterCallbacks` (process and thread) | Agent process | Removes `PROCESS_TERMINATE`, `VM_WRITE`, `VM_OPERATION`, `CREATE_THREAD`, `SUSPEND_RESUME` and `SET_INFORMATION` from process handles, and terminate, suspend, set-context, set-information and impersonation rights from thread handles, when other processes open them. Kernel handles and protected processes are exempt. |
| `IRP_MJ_CREATE` pre/post | Install folder, `%ProgramData%\Bastion` | Denies opens that request write, append, attribute or EA changes, delete, `WRITE_DAC` or `WRITE_OWNER` in the protected paths. A fast path skips any name that contains neither "bastion" nor "~" (short names). Opens by file ID are checked after the create, once the name is known. |
| `IRP_MJ_SET_INFORMATION` | Same paths | Denies delete dispositions, truncation and extension (end-of-file and allocation size), renames and hard links, including renames and links *into* protected paths. |
| `CmRegisterCallbackEx` | `Services\BastionAgent`, `Services\BastionDrv`, `HKLM\SOFTWARE\Bastion` | Denies set/delete value, delete key, rename, security changes and hive restore/replace. Reads are never blocked. |
| Filter unload / instance teardown | Driver | `FilterUnloadCallback` and `InstanceQueryTeardown` return `STATUS_FLT_DO_NOT_DETACH` while protection is on. `FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP` blocks `sc stop`. |

Every blocked attempt becomes a *tamper* threat in the console, rate-limited to one report per 2 seconds per process and kind.

The protected paths and the agent image are read at boot from `HKLM\SYSTEM\CurrentControlSet\Services\BastionDrv\Parameters`:

* `ProtectedPaths` (`REG_MULTI_SZ`)
* `AgentImage`
* `TamperProtection`
* `DevMode`

`bastionctl driver install` writes these values. Afterwards they are themselves registry-protected. The driver resolves each DOS path to an NT device path through the `\??\X:` symbolic link, so the protection does not depend on drive letters in user mode.

### Trusted client

Only one client may connect to `\BastionPort` at a time, and the driver verifies it at connect time:

1. The client's image must be the configured `AgentImage`, which is protected by the file rules above.
2. The client must have been created by `services.exe` after the driver loaded, or have existed before the driver loaded (upgrade without reboot). The driver tracks this with a small table of trust candidates filled by the process notify routine.

An administrator therefore cannot copy the agent binary elsewhere, start it by hand and take over the port. `DevMode=1`, set with the MSI property `DEV_MODE=1`, relaxes check 2 for development machines only.

### Real-time file scanning

The minifilter also drives on-access and on-write scanning (`src/driver/scan.c`). The design follows Microsoft's AvScan minifilter sample.

* **On-access.** A user-mode open for read or execute of a file whose content has no current verdict waits in post-create for the agent's verdict. Opens for execute cover programs and DLLs, which the loader opens with execute access before mapping them.
  * The request goes over a second port, `\BastionScanPort`, so file scans never delay process events or verdicts. Only the agent instance holding the main port may connect to it.
  * The agent reads the file through a read-only section that the driver creates for it with `FltCreateSectionForDataScan`. It never reopens the file, which avoids sharing violations and recursion. If no section can be created, the agent reads the file by path; its own opens are exempt from scanning.
  * An infected file fails to open with `STATUS_VIRUS_INFECTED`, and the agent deletes it in the background.
* **On-write.** When a handle that modified a file is cleaned up (`IRP_MJ_CLEANUP` with `FO_FILE_MODIFIED`), the file is reported through the event queue. The writer never waits. The agent merges bursts of writes and scans the file about 500 ms later at background priority.
* **Verdict cache.** Each file has a stream context holding its verdict and the rule generation it was made with.
  * Any write (`IRP_MJ_WRITE`, including paging writes through mapped views) or size change marks it modified.
  * A rule reload changes the generation, which invalidates every verdict at once without walking the contexts.
  * A repeat open of an unchanged file costs one context lookup. Concurrent opens of a file being scanned wait for that one scan.
* **Scope.** By default (`onAccessScope = risky`) only file types that can carry code or exploits are scanned: programs and libraries, scripts, shortcuts, Office documents, PDF, archives and disk images. The extension is checked on the raw name in pre-create, so other opens cost no name query. `all` scans every file type.
* **Fail open.** Opens are allowed when the agent is not connected, on timeout (`onAccessTimeoutMs`, default 2 s), when 128 scans are already in flight, and for 30 s after 3 consecutive timeouts. Files larger than `onAccessMaxMB` (default 16 MB) open at once and are scanned asynchronously.
* **Exempt.** Kernel-mode callers, the agent, paging files, directories, alternate data streams and the product's own folders are never scanned.

## Agent service

```
 driver port ─► DriverClient (IOCP, 8 outstanding reads, 4 threads)
                   │ sync verdict requests          │ async events
                   ▼                                ▼
               Analyze()  ◄──────────────────  raw queue ◄── EtwMonitor (fallback)
                   │  Sigma + on-execute YARA
                   ▼
               commit queue ─► Commit(): kill / delete / threat / event / broadcast
                                         │
             SQLite (WAL) ◄──────────────┤──► alerts.jsonl (SIEM)
                                         └──► subscribed consoles (named pipe)
```

### Pipeline

* **Analyze** is thread-safe and runs on the driver's I/O completion threads for synchronous verdicts, or on the pipeline thread for asynchronous events. It:
  * builds a `ProcessInfo`, converting paths to DOS form and resolving the SID with a cache;
  * links the process to its parent through the process table;
  * evaluates Sigma;
  * when on-execute scanning is on, checks the image against the YARA verdict cache, or scans it inline if it is no larger than `syncScanMaxMB`.
* **Commit** runs on a single pipeline thread. It applies the response (kill, delete), writes threats and events, and broadcasts to consoles.

### Sigma evaluation

Rules are compiled once into matcher trees ([`src/sigma/sigma.h`](../src/sigma/sigma.h)):

* Values are lowercased and classified at load time as equals, prefix, suffix, substring, glob or regex.
* Event fields are lowercased lazily, at most once per event.
* Expensive fields are only computed when a rule needs them. These are the hashes, PE version information and `OriginalFileName`. An LRU `FileInfoCache` (4096 entries) keyed by path, size and modification time caches them.
* Conditions short-circuit, and selection results are memoized per event.

A typical process event is evaluated against all built-in rules in microseconds and does not touch the disk.

### Response decision

| Detection | Protect mode on | Protect mode off |
|-----------|-----------------|------------------|
| Sigma rule with level ≥ `responseLevel` (default *high*) | **Block** the process before it runs (verdict) or **kill** it (asynchronous path) | Alert |
| Sigma rule below `responseLevel` | Alert | Alert |
| YARA match on the process image (on-execute) | **Block or kill**, then **delete** the file | **Block or kill**, then **delete** the file |
| YARA match when a file is opened or loaded (on-access) | The open or DLL load **fails**, then the file is **deleted** | Same |
| YARA match after a file is written (on-write) | Kill processes running the file, **delete** the file | Same |
| YARA match during a scan | Kill processes running the file, **delete** the file | Same |

YARA detections are always remediated: the EPP deletes detected files, as specified. Paths in the policy's `exclusions` are never scanned or remediated.

If a file cannot be deleted because it is locked, the agent schedules deletion at reboot with `MOVEFILE_DELAY_UNTIL_REBOOT`, and the threat shows *pending reboot*.

### File scanning (EPP)

* **On-execute.** Every new process image is checked. Images up to `syncScanMaxMB` (default 4 MB) that are not already cached are scanned inline, so a malicious program is blocked before it runs. Larger images run and are scanned in the background; if they match, the process is killed and the file deleted.
* **On-access and on-write.** Files are scanned when opened or loaded, and after they are written. See [Real-time file scanning](#real-time-file-scanning). The `FileScanService` answers synchronous requests on a pool of half the logical cores (2 to 8 threads).
* **On-demand.** There are three kinds:
  * *Quick*: running process images, user Desktop/Downloads/Temp/AppData, Startup folders, `%ProgramData%`, `%SystemRoot%\Temp` and `%SystemRoot%\Tasks`.
  * *Full*: all fixed drives.
  * *Custom*: any path.
* **Scheduled.** A daily quick or full scan, 12:30 by default.

Performance measures:

* Scan threads use `THREAD_MODE_BACKGROUND_BEGIN`, so CPU and I/O run at background priority and yield to the user.
* The default is half the logical cores, at most 4.
* One producer enumerates directories into a bounded queue, and the workers scan open file handles with `yr_rules_scan_fd`.
* Files larger than `maxScanFileMB` (default 64 MB) are skipped. So are reparse points, OneDrive and other cloud placeholders (which would otherwise trigger downloads), `WinSxS`, `System Volume Information`, policy exclusions and the product's own folders.
* A **clean cache** keyed by FNV-1a(path | size | mtime) skips files that are unchanged since the last scan with the same rule generation. Reloading rules invalidates it. The cache holds at most 500,000 entries.

### Storage

`%ProgramData%\Bastion\Data\bastion.db` is SQLite in WAL mode with three tables: `events` (process events), `threats` and `scans`.

* Process events are inserted in batches, by a writer thread, in one transaction per batch.
* Every 6 hours, events older than `eventRetentionDays` (default 14) are pruned, and the event table is capped. Active threats are kept; resolved threats are pruned after 90 days.
* Every threat is also appended as one JSON line to `%ProgramData%\Bastion\Logs\alerts.jsonl` for SIEM forwarding, for example with a Splunk, Elastic or Wazuh file input. The file rotates at 32 MB.
* Alerts are rate-limited to 20 per rule per 10 minutes, so a looping script cannot flood the database. Responses such as block, kill and delete are always applied.

### Control API

The agent serves a message-mode named pipe, `\\.\pipe\BastionAgent.Control`, with one JSON request or response per message. Clients can subscribe to live events: `process`, `threat`, `scan` and `rules`.

* **Pipe ACL.** The DACL is `D:P(A;;GA;;;SY)(A;;GA;;;BA)`, so only SYSTEM and elevated administrators can open it. It is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so a squatter cannot pre-create it.
* **Client identification.** The agent identifies each client with `GetNamedPipeClientProcessId` and the client's image path:
  * *Trusted* clients are `BastionConsole.exe` and `bastionctl.exe` in the install folder. They have full API access, subject to the passphrase below.
  * *Restricted* clients are anything else, such as the temporary copy of `bastionctl` that the MSI runs during uninstall. They can only call `ping`, `status` and `maintenance`.
* **Passphrase.** When an agent passphrase is set, the following operations require it:
  * turning off tamper protection
  * changing the passphrase
  * entering maintenance mode (a running maintenance window may be extended without it)

  The passphrase is stored as PBKDF2-HMAC-SHA256 with 200,000 iterations and a random salt in `config.json`, which is tamper-protected.

### Maintenance mode

Maintenance mode suspends self-protection and prevention verdicts for 1 to 120 minutes and lets the service stop. The MSI enters it, passing `UNINSTALL_PASSPHRASE`, before uninstall or upgrade, twice: once as a best-effort immediate action before costing, because Windows Installer probes the installed binaries for write access while checking for files in use, and once as the authoritative deferred action, which rolls the uninstall back if the passphrase is wrong. The service accepts `SERVICE_CONTROL_STOP` only in these cases:

* tamper protection is off;
* maintenance mode is active;
* the driver is not connected, in which case there is no self-protection to preserve.

### Degraded mode (no driver)

If the driver is missing, unsigned or fails to load, the agent subscribes to the *Microsoft-Windows-Kernel-Process* ETW provider:

* Process creation events still flow through the same pipeline, so Sigma detection, alerts, kill and YARA scanning keep working.
* Pre-execution blocking and self-protection are unavailable. Responses happen after the process has started.

The console shows the sensor state and the reason. The agent retries the driver connection every 30 seconds, or immediately on `driver.reconnect`.

## Console

`BastionConsole.exe` is a plain Win32 window rendered with Direct2D and DirectWrite:

* **Rendering.** It uses an immediate-mode widget layer ([`src/console/widgets.h`](../src/console/widgets.h)) and repaints only on input, on agent events, on data refreshes, or while an animation is running.
* **Agent requests.** These run on a worker thread, and results are posted back to the UI thread, so a slow agent never freezes the window.
* **Tables.** Large tables such as events are virtualized and draw only visible rows.
* **Text input.** Text boxes are native `EDIT` controls, so IME, clipboard and accessibility work as users expect.
* **Window.** It is per-monitor DPI v2 aware and uses a dark title bar through DWM. The manifest requires administrator rights.

## Threat model and limitations

**In scope.** The product is designed to resist:

* Malware running as a standard user.
* Malware running as an elevated administrator that tries the usual ways to blind or remove an AV/EDR product:
  * killing or suspending the service or process
  * injecting into it
  * deleting or replacing its files or rules
  * changing service configuration or registry keys
  * unloading the minifilter
  * stopping the service
  * impersonating the agent on the driver port
  * squatting the control pipe

**Out of scope or limited:**

* **Kernel-level attackers.** An attacker with kernel code execution can disable any kernel sensor. This covers vulnerable signed drivers (BYOVD) and test-signing on a machine where an attacker controls boot settings. Enabling HVCI and Microsoft's vulnerable driver blocklist mitigates BYOVD and is recommended.
* **Safe Mode and offline modification.** The agent service does not run in Safe Mode, and an offline boot (WinPE, another OS) bypasses the driver entirely. Someone with physical access can remove the product; use BitLocker and firmware passwords against this.
* **Passphrase.** With no passphrase set, any elevated administrator can turn off tamper protection through the trusted console or CLI, by design. Set a passphrase for managed deployments.
* **Telemetry scope.** Only process creation is monitored, as specified. File, registry and network telemetry and memory scanning are not collected. Sigma rules for other log sources load but are marked unsupported.
* **Unavailable fields.** `CurrentDirectory` and `Imphash` are not available, because reading another process's PEB is avoided for performance and stability. Rules that need them never match on those fields.
* **Real-time scan coverage.** With the default *risky* scope, files with other extensions are scanned only by on-demand and scheduled scans, or when renamed to a risky type and opened. Kernel-mode readers and writers are not scanned; this includes files written by remote clients over SMB, which are caught when opened locally. Scripts passed inline on a command line are covered by Sigma rules, not YARA.
* **Fail open.** On-access scanning allows an open when the agent cannot answer in time. Malware that keeps the agent busy could get a file opened unscanned; the file is still scanned after it is written and by scheduled scans.
* **Timeouts.** When the agent is overloaded and a verdict times out, the process starts and is killed afterwards if it should have been blocked.
* **Signing.** Production deployment needs an attestation-signed driver; see [INSTALL.md](INSTALL.md).

## Performance budget

| Path | Cost |
|------|------|
| Process creation, verdict mode | One kernel/user round trip plus Sigma evaluation (microseconds). An inline YARA scan of small unknown images happens only on first execution; later executions hit the cache. |
| File I/O by other processes | One string search and one extension check in pre-create. No buffer copies. Writes cost one stream-context lookup. |
| Open of a risky file type | Cached verdict: one stream-context lookup. Unknown file: a round trip to the agent and an in-memory YARA scan of a mapped view (typically 1–10 ms for small files), once per file content. |
| File written | No wait. One event after the last handle is closed, scanned in the background. |
| Idle agent | Threads blocked on I/O and condition variables, plus a 1-second scheduler tick (maintenance expiry, driver reconnect, scheduled scan) and a retention pass every 6 hours. |
| Idle console | A 1-second tick that refreshes agent status every 3 seconds; repaints only when something changes. |
| Memory | The process table is bounded by live processes, with exited ones kept 5 minutes for lineage. The YARA clean cache is capped at 500,000 entries. The event queue in the kernel holds 8192 entries, and at most 128 synchronous file scans are in flight. |
