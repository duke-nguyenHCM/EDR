# Bastion Endpoint Security

<img src="assets/logo.png" width="72" align="right" alt="Bastion logo"/>

Bastion is a compact, business-class **EDR + EPP** agent for **Windows 10 and Windows 11 (x64)**, written in C/C++.

* **EDR**: a kernel sensor reports every new process. The agent evaluates **Sigma** rules against the process and its lineage, and in *Protect* mode **blocks** the process before it runs or **kills** it. Operators can kill any process or process tree from the console or CLI.
  * **Telemetry** beyond processes: file create/rename/delete, registry persistence locations, network connections and DNS queries, DLL and driver loads, remote threads (injection) and LSASS access, all evaluated with Sigma rules for the matching Sysmon log sources.
  * **Behavioural correlation**: Sigma correlation rules (`event_count`, `value_count`, `temporal`) turn sequences, such as mass file renames or a burst of discovery commands, into one detection.
* **EPP**: **YARA** scanning of files: real-time (files are scanned when opened, when a DLL is loaded and after they are written, with a per-file verdict cache so unchanged files are never rescanned), on-execute, on-demand (quick/full/custom) and scheduled. Detected files are **deleted**.
  * **Archive scanning** (zip, 7z, rar, tar, gz, cab, iso, Office files) with archive-bomb limits.
  * **Memory scanning** of injected and packed processes, after they unpack themselves, for code that never touches the disk.
  * **Script inspection (AMSI)**: PowerShell, Windows Script Host, Office macros and .NET hand their content to Bastion before running it, and malicious scripts are blocked.
  * **Exploit protection**: Windows mitigations for Office, PDF readers and WordPad (no DLLs from network shares or low-integrity code, heap protection, ASLR).
* **Self-protection**: a minifilter driver protects the agent process, its files and its registry keys, and refuses to unload. Malware running as administrator cannot simply kill or disable the product.
* **Management console**: a native Windows UI (Direct2D/DirectWrite, dark theme) with dashboard, threats, activity, scans, rules and settings, plus a scriptable CLI (`bastionctl`).
* **MSI** installer (WiX v5) that installs the driver, service, console, CLI and rules, and supports silent deployment.

```
┌────────────────────────── user mode ───────────────────────────┐
│ BastionConsole.exe ─┐                                           │
│ bastionctl.exe ─────┤ named pipe (JSON, admin-only, verified)   │
│                     ▼                                           │
│ BastionAgent.exe (LocalSystem service)                          │
│  ├─ Sigma engine + correlator ─► verdict / kill / alert         │
│  │    (process, file, registry, network, DNS, image, thread)    │
│  ├─ YARA engine ─► files, archives, process memory, AMSI        │
│  ├─ ETW: TCP connections, DNS queries                           │
│  ├─ AMSI pipe ◄── BastionAmsi.dll (PowerShell, WSH, Office)     │
│  ├─ exploit protection (IFEO mitigations)                       │
│  ├─ process table, enrichment (paths, users, hashes, PE info)   │
│  ├─ SQLite (events, telemetry, threats, scans) + alerts.jsonl   │
│  └─ ETW fallback sensor (degraded mode, no driver)              │
└───────────────────────────────▲─────────────────────────────────┘
               filter port: events ↑   ↓ commands / verdicts
┌───────────────────────────────┴──── kernel ─────────────────────┐
│ BastionDrv.sys (file system minifilter, altitude 328919)        │
│  ├─ PsSetCreateProcessNotifyRoutineEx → events + pre-exec block │
│  ├─ image load / thread / object callbacks → telemetry          │
│  ├─ ObRegisterCallbacks → strip terminate/inject rights         │
│  ├─ IRP_MJ_CREATE / WRITE / SET_INFO → protect, scan, telemetry │
│  ├─ CmRegisterCallbackEx → protect keys, registry telemetry     │
│  └─ kernel-mode process termination                             │
└─────────────────────────────────────────────────────────────────┘
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design and [docs/RULES.md](docs/RULES.md) for writing rules.

## Repository layout

| Path | Content |
|------|---------|
| `src/driver/` | Kernel minifilter (C, WDK): telemetry, prevention verdicts, anti-tamper, kill |
| `src/agent/` | Agent service (C++17): pipeline, Sigma/YARA engines, storage, IPC, scanning |
| `src/sigma/` | Portable Sigma engine (tested on Linux and Windows) |
| `src/console/` | Native management console (Direct2D) |
| `src/ctl/` | `bastionctl` command-line tool, also used by the MSI custom actions |
| `src/common/` | Shared protocol, IPC, text/Windows helpers |
| `rules/sigma/`, `rules/yara/` | Built-in detection content |
| `installer/` | WiX v5 MSI source and artwork |
| `tests/` | Sigma engine tests, rule corpus with expected results, YARA regression tests |
| `scripts/` | Build, asset generation and rule tooling |

## Building

Everything is built by CI (`.github/workflows/build.yml`) on `windows-2022`; the artifacts contain the MSI and a test-signing certificate. CI then installs the MSI on the runner and runs an end-to-end smoke test ([`scripts/smoke_test.ps1`](scripts/smoke_test.ps1)): EICAR detection and deletion, the EDR test rule, custom YARA/Sigma import, passphrase-protected tamper settings and uninstall. Runners cannot load test-signed drivers, so this covers the agent in degraded (ETW) mode; kernel features need a test-signing VM. To build locally you need:

* Visual Studio 2022 with *Desktop development with C++*, the **Windows Driver Kit** (WDK 10.0.26100+) and the Spectre-mitigated libraries
* CMake 3.21+, [vcpkg](https://github.com/microsoft/vcpkg) (`VCPKG_ROOT`), Python 3
* .NET SDK and WiX: `dotnet tool install --global wix --version 5.0.2` and `wix extension add --global WixToolset.UI.wixext/5.0.2`

```powershell
$env:VCPKG_ROOT = "C:\vcpkg"
.\scripts\build.ps1 -TestSign          # binaries + driver + MSI in out\dist
.\scripts\build.ps1 -CertThumbprint …  # sign with your own certificate instead
```

The portable parts (Sigma engine, rule corpus, YARA rules) can be tested on Linux:

```bash
cmake -S tests -B build-tests && cmake --build build-tests
./build-tests/sigma_tests rules/sigma tests/sigma_samples.yml
python3 tests/yara_tests.py
```

## Installing

```powershell
msiexec /i BastionEndpointSecurity-<version>-x64.msi                       # interactive
msiexec /i BastionEndpointSecurity-<version>-x64.msi /qn AGENT_PASSPHRASE="S3cure-Passphrase"
msiexec /x BastionEndpointSecurity-<version>-x64.msi /qn UNINSTALL_PASSPHRASE="S3cure-Passphrase"
```

**Driver signing.** 64-bit Windows only loads signed kernel drivers.

* **Production:** sign the driver with an EV code-signing certificate and submit it to Microsoft for *attestation signing* (Partner Center). The resulting driver loads on any Windows 10/11 machine, including with Secure Boot and HVCI enabled.
* **Test machines:** CI builds are test-signed. On a test VM, disable Secure Boot, run `Enable-TestSigning.ps1 -CertificatePath BastionTestSigning.cer` from the MSI artifact (it imports the certificate and runs `bcdedit /set testsigning on`), reboot, then install the MSI.

If the driver cannot load, the agent still runs in **degraded mode**: an ETW sensor provides telemetry, with no pre-execution blocking and no self-protection, and the console shows the reason.

See [docs/INSTALL.md](docs/INSTALL.md) for details, upgrade behaviour and troubleshooting.

## Using it

* **Console:** *Start → Bastion Endpoint Security* (elevation required).
* **CLI** (elevated prompt), in `C:\Program Files\Bastion`:

```text
bastionctl status                   bastionctl threats --status active
bastionctl scan quick --wait        bastionctl scan C:\Users\Public --wait
bastionctl kill 4242 --tree         bastionctl rules import my_rules.yar
bastionctl telemetry --category dns_query   bastionctl scan memory 4242
bastionctl mitigations status       bastionctl policy set protectMode=false responseLevel="critical"
bastionctl test edr                 bastionctl test epp
```

`bastionctl test edr` launches a harmless command matching the built-in *Bastion EDR Test Command* rule. In Protect mode the process is blocked before it runs. `bastionctl test epp` writes an EICAR test file and scans it; the file is detected and deleted.

## Adding rules

| Engine | Built-in (replaced on upgrade) | Custom (preserved) |
|--------|--------------------------------|--------------------|
| Sigma (EDR) | `C:\Program Files\Bastion\Rules\sigma` | `C:\ProgramData\Bastion\Rules\sigma` |
| YARA (EPP)  | `C:\Program Files\Bastion\Rules\yara`  | `C:\ProgramData\Bastion\Rules\yara`  |

Import rule files with the console (*Rules → Import rule file*) or `bastionctl rules import <file>`. Files are validated before they are activated. The folders are tamper-protected: drop files there directly only after disabling tamper protection or entering maintenance mode. The agent watches the folders and reloads automatically. Individual rules can be enabled or disabled in the console.

## Security model (summary)

* The agent service cannot be stopped, killed, injected into or reconfigured while tamper protection is on. Its files and registry keys are write-protected by the driver, and the driver refuses `fltmc unload/detach`.
* Only the genuine agent can connect to the driver. Its image must be the configured, protected binary, and it must have been started by `services.exe`.
* The control pipe admits SYSTEM and elevated administrators only. Clients outside the install folder are limited to `status`/`maintenance`.
* Disabling protection, maintenance mode and uninstalling require the agent passphrase, when one is set.

Limitations and the threat model are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#threat-model-and-limitations).

## Third-party components

[YARA](https://github.com/VirusTotal/yara) (BSD-3-Clause), [SQLite](https://sqlite.org) (public domain), [yaml-cpp](https://github.com/jbeder/yaml-cpp) (MIT), [nlohmann/json](https://github.com/nlohmann/json) (MIT), built via vcpkg and statically linked. The built-in Sigma and YARA rules are original content written for this project. The Sigma rules follow the [Sigma specification](https://github.com/SigmaHQ/sigma-specification), so SigmaHQ community rules (DRL 1.1) can be imported as custom rules.
