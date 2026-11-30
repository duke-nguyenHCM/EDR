# Architecture

Bastion has four executables and one kernel driver:

| Component | Runs as | Language | Role |
|-----------|---------|----------|------|
| `BastionDrv.sys` | kernel (file system minifilter) | C, WDK | Process telemetry, pre-execution verdicts, kernel kill, anti-tamper |
| `BastionAgent.exe` | `LocalSystem` service, auto-start | C++17 | Detection (Sigma, YARA), response, storage, control API |
| `BastionConsole.exe` | elevated administrator | C++17, Direct2D | Management console |
| `bastionctl.exe` | elevated administrator / MSI custom actions | C++17 | CLI and installer helper |
| `BastionAmsi.dll` | loaded into processes that use AMSI | C++17, Win32 only | AMSI provider: forwards script content to the agent |

All user-mode binaries link the CRT and third-party libraries statically (vcpkg triplet `x64-windows-static`). They have no runtime dependencies beyond Windows itself.

## Kernel driver

`BastionDrv.sys` is a WDM file system minifilter. It sits at altitude **328919**, load order group *FSFilter Anti-Virus*, and is started at boot (`SERVICE_SYSTEM_START`). It talks to the agent over the filter communication port `\BastionPort`. The shared structures are in [`src/common/bastion_protocol.h`](../src/common/bastion_protocol.h), protocol version 6.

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

### Kernel telemetry

Besides process creation, the driver reports these events through the same queue. Each kind can be switched off by policy (`BST_CMD_SET_TELEMETRY`), and telemetry may use at most three quarters of the queue so that process events and verdicts always have room.

| Event | Source | Notes |
|-------|--------|-------|
| File create, overwrite, rename, delete | Minifilter post-create and `IRP_MJ_SET_INFORMATION` | User-mode requestors only; product files and the agent's own I/O excluded |
| Registry key create, value set and delete, key rename | `CmRegisterCallbackEx` | Only persistence and defense-evasion locations (Run keys, services, IFEO and SilentProcessExit, Winlogon, AppInit, LSA, Defender and policy keys, COM and shell-open hijack paths, Office security settings); the first 512 bytes of value data are included |
| Image and driver load | `PsSetLoadImageNotifyRoutine` | DLL loads are evaluated by rules and stored only when one matches |
| Remote thread | `PsSetCreateThreadNotifyRoutine` | A thread created by one process inside another. The initial thread of a new process, created by its parent, is not reported |
| Process access | `ObRegisterCallbacks` | Handles opened to LSASS (and other watched PIDs set by the agent) with memory read/write, thread creation or handle duplication rights; repeats within 5 seconds are suppressed |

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
| Sigma rule on telemetry (file, registry, network, thread, access) with level ≥ `responseLevel` | **Kill** the acting process | Alert |
| Correlation rule with level ≥ `responseLevel` | **Block or kill** the process whose event completed the correlation | Alert |
| YARA match in process memory | **Kill** the process (alert for `response = "alert"` rules) | Same |
| YARA match in AMSI content | The script is **blocked** | Alert |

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

### Telemetry and behavioural detection

Kernel telemetry and two ETW providers, *Microsoft-Windows-Kernel-Network* (TCP connect and accept) and *Microsoft-Windows-DNS-Client* (event 3008), are turned into Sysmon-shaped events (`TelemetryEvent`). Each event:

* is evaluated against the Sigma rules of its logsource category (`file_event`, `registry_set`, `network_connection`, `dns_query`, `create_remote_thread`, `process_access` and so on); see [RULES.md](RULES.md#log-sources-and-fields);
* feeds the **correlator**, which keeps per-rule, per-group state for Sigma correlation rules (`event_count`, `value_count`, `temporal`, `temporal_ordered`), so a sequence such as "three discovery commands by one user within five minutes" or "a burst of file renames by one process" becomes one detection;
* is stored in the `telemetry` table, except DLL loads without a match. Network and DNS events are deduplicated per process and destination for a short window, and DNS answers are remembered so later connections carry `DestinationHostname`.

In Protect mode, a telemetry rule at or above the response level terminates the acting process (the source of a remote thread or process access, the writer of a file or key). These events are reported after the fact, so there is nothing to block.

### Memory scanning

The `MemoryScanner` reads other processes with `VirtualQueryEx` and `ReadProcessMemory` and runs YARA on each region:

* **Normal scans** cover executable private and mapped regions. **Deep scans** also cover writable private memory, which is where unpacked payloads and decrypted strings live.
* Rules with `meta: scope = "memory"` (`rules/yara/memory.yar`) run only here: reflectively loaded PE images, Metasploit stagers, Mimikatz in memory. Regions are scanned in their first 64 MB, and at most 512 MB per process.
* **Triggers.**
  * A remote thread into a process: that process is scanned deeply.
  * A newly started program that looks packed (a code section with entropy above 7.2, or packer section names such as `UPX0`, `.aspack` or `.MPRESS1`): it is scanned 3 and 15 seconds after it starts, once it has unpacked itself. This is the product's dynamic unpacking: the program does the unpacking and the scanner reads the result, instead of emulating it.
  * Quick and full scans, and `bastionctl scan memory [pid]`.
* A match terminates the process (unless every matching rule has `response = "alert"`) and records a threat with engine `memory`.

### Archive scanning

[libarchive](https://libarchive.org) opens zip, 7z, rar, tar, gzip, bzip2, xz, zstd, cab and iso files, and the zip containers of Office documents. Members are extracted into memory and scanned with the same rules as files; nested archives are opened up to 3 levels deep.

Limits stop archive bombs: 10,000 members, 64 MB per member, 512 MB extracted in total and a compression ratio of 250. Encrypted members cannot be read and are reported as skipped. On-demand and scheduled scans open archives directly. Archives written to disk are queued for a background archive scan after the on-write scan, so real-time scanning never waits on extraction. A detection deletes the whole archive and names the member in the threat (`archive.zip > docs/readme.com`).

### Script inspection (AMSI)

`BastionAmsi.dll` is registered as an AMSI provider (`HKLM\SOFTWARE\Microsoft\AMSI\Providers`). PowerShell, Windows Script Host, Office VBA, Excel 4.0 macros and .NET in-memory assembly loads call it with the content they are about to run, after the engine has undone the obfuscation it can see, for example a script decoded from base64 or built by string concatenation.

* The DLL holds no logic. It sends the content (up to 1 MB) with the application and content names to the agent over `\\.\pipe\BastionAgent.Amsi` and waits up to 3 seconds for a verdict; any failure means *not detected*, so a stopped agent never breaks scripts.
* The pipe must accept every process that runs scripts, including low-integrity and app-container ones, so requests are untrusted. The agent validates sizes, identifies the caller with `GetNamedPipeClientProcessId`, and serves requests on a fixed pool of 8 workers with read timeouts.
* Content is scanned with all YARA rules except `scope = "memory"` ones. Rules with `scope = "script"` (`rules/yara/scripts.yar`) run only on AMSI content: AMSI bypasses, reflective assembly loading, shellcode runners, offensive frameworks, download cradles.
* A match returns `AMSI_RESULT_DETECTED`: the engine refuses to run the content and a threat with engine `amsi` and a preview of the script is recorded. Rules with `response = "alert"` and Detect mode report without blocking.
* The provider's registry keys are protected by the driver.

### Exploit protection

The agent applies Windows process mitigations to applications commonly exploited through malicious documents. By default these are the Office applications, Adobe and Foxit PDF readers, and WordPad (policy `exploitProtectionApps`). It uses the same mechanism as Windows Security's *Exploit protection* program settings, `Image File Execution Options\<image>\MitigationOptions`:

* block image loads from remote shares;
* block image loads of files written by low-integrity code;
* terminate on heap corruption;
* bottom-up ASLR.

Bastion sets only fields that are not configured already, so administrator choices win. It records what it set under `HKLM\SOFTWARE\Bastion\ExploitProtection`; changing the list or turning the feature off restores the previous values exactly, and uninstall runs `bastionctl mitigations reset`. Settings apply to processes started after the change.

### Storage

`%ProgramData%\Bastion\Data\bastion.db` is SQLite in WAL mode with four tables: `events` (process events), `telemetry` (file, registry, network, DNS, module, thread and access events), `threats` and `scans`.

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
* **Telemetry scope.** Registry telemetry covers persistence and defense-evasion locations, not every key. Network telemetry covers TCP (UDP other than DNS is not recorded), and DNS telemetry relies on the DNS Client service, so programs that resolve names themselves (DNS over HTTPS) are not seen. Named pipes, WMI and scheduled-task activity are not collected; Sigma rules for those log sources are marked unsupported.
* **Memory scanning** is triggered, not continuous: code injected without a remote thread (APC, thread hijacking, module stomping) into a process that is not packed is found by the next quick or full scan.
* **AMSI** covers 64-bit processes only (the provider is not registered for 32-bit hosts), and only content the scripting engine hands to AMSI. Attackers can bypass AMSI from inside an already running process; the bypass techniques themselves are detected by `scripts.yar` and Sigma rules where they are visible.
* **Exploit protection** relies on Windows mitigations. Applications that load DLLs from network shares by design, such as some add-ins, need to be removed from `exploitProtectionApps`.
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
| Telemetry event | Kernel: one fixed-size copy into the event queue. Agent: Sigma rules for that category only, then a batched insert. Registry callbacks return immediately for keys outside the watched list. |
| AMSI scan | One local pipe round trip and an in-memory YARA scan of the script (typically under 1 ms for scripts of a few KB), in the scripting process's thread. |
| Memory scan | Background priority; only after the triggers above or on request. A normal scan reads only executable regions (a few MB per process). |
| Idle agent | Threads blocked on I/O and condition variables, plus a 1-second scheduler tick (maintenance expiry, driver reconnect, scheduled scan) and a retention pass every 6 hours. |
| Idle console | A 1-second tick that refreshes agent status every 3 seconds; repaints only when something changes. |
| Memory | The process table is bounded by live processes, with exited ones kept 5 minutes for lineage. The YARA clean cache is capped at 500,000 entries. The event queue in the kernel holds 8192 entries, and at most 128 synchronous file scans are in flight. |
