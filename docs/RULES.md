# Detection rules

Bastion uses two rule engines:

| Engine | Used by | Evaluated on | Response |
|--------|---------|--------------|----------|
| **Sigma** (`.yml`, `.yaml`) | EDR | Every new process | Alert. In Protect mode, rules at or above the response level (default *high*) block or kill the process. |
| **YARA** (`.yar`, `.yara`) | EPP | Process images when they start, plus on-demand and scheduled scans | The file is **deleted** and processes running it are killed |

## Where rules live

| | Built-in | Custom |
|-|----------|--------|
| Sigma | `C:\Program Files\Bastion\Rules\sigma` | `C:\ProgramData\Bastion\Rules\sigma` |
| YARA | `C:\Program Files\Bastion\Rules\yara` | `C:\ProgramData\Bastion\Rules\yara` |

* **Built-in rules** ship with the MSI and are replaced on upgrade. Do not edit them. Disable a built-in rule instead, and add a corrected copy as a custom rule.
* **Custom rules** are yours. They are kept on upgrade and also on uninstall, together with the rest of `C:\ProgramData\Bastion`.

### Adding rules

**Console:** *Rules → Import rule file*. **CLI** (elevated):

```powershell
bastionctl rules import .\my_rules.yar
bastionctl rules import .\proc_creation_suspicious_tool.yml
bastionctl rules list
bastionctl rules delete yara my_rules.yar
```

How import works:

* The agent validates the file before writing it to the custom folder. A file that fails to compile is rejected with the compiler error, and the active rule set is not touched.
* Sigma files must contain at least one rule this engine supports.
* File names may contain letters, digits, `.`, `_` and `-`. Files are limited to 2 MB.
* Importing a file with the name of an existing custom file replaces it.

**Copying files directly** also works for bulk deployment, for example with a software distribution tool:

1. Copy the files into the custom folders.
2. The agent notices the change and reloads all rules within a few seconds. Run `bastionctl rules reload` to force a reload.

The folders are tamper-protected, so the copy must run while tamper protection is off or in maintenance mode (`bastionctl maintenance --minutes 10`). With direct copies a broken file is not rejected up front: it is skipped at load time. The console shows it under *Rules* with its error, and the remaining files still load.

### Enabling and disabling rules

In the console, each rule has a toggle under *Rules*. Disabled rules are stored in the policy:

* Sigma rules by their `id`.
* YARA rules by their identifier.

```powershell
bastionctl policy get                     # disabledSigmaRules / disabledYaraRules
```

Disabling a YARA rule identifier disables every rule with that identifier, in all files.

---

## Sigma (EDR)

Bastion implements the [Sigma specification](https://github.com/SigmaHQ/sigma-specification) for Windows, including **correlation rules** (Sigma v2). Rules from the [SigmaHQ repository](https://github.com/SigmaHQ/sigma/tree/master/rules/windows) for the log sources below load without changes.

A rule is **supported** when:

* `logsource.category` is one of the [log sources](#log-sources-and-fields) below, and `logsource.product` is `windows` or absent;
* every field it uses exists for that log source;
* it uses no legacy aggregation (`| count()`) or `timeframe`; use a correlation rule instead.

Anything else is listed as *unsupported* in the console, with the reason, and never evaluated.

### Log sources and fields

Field names follow Sysmon and are case-sensitive, as in Sigma.

| Category | Sysmon equivalent | Fields |
|----------|-------------------|--------|
| `process_creation` | Event 1 | See the table below |
| `file_event` | Event 11 | `Image`, `ProcessId`, `User`, `TargetFilename` |
| `file_rename` | — | `Image`, `ProcessId`, `User`, `TargetFilename`, `SourceFilename` |
| `file_delete` | Event 23 | `Image`, `ProcessId`, `User`, `TargetFilename` |
| `registry_add`, `registry_set`, `registry_delete` (or `registry_event` for all three) | Events 12–14 | `Image`, `ProcessId`, `User`, `EventType`, `TargetObject`, `Details` |
| `network_connection` | Event 3 | `Image`, `ProcessId`, `User`, `Protocol`, `Initiated`, `SourceIp`, `SourcePort`, `SourceHostname`, `DestinationIp`, `DestinationPort`, `DestinationHostname`, `DestinationIsIpv6` |
| `dns_query` | Event 22 | `Image`, `ProcessId`, `User`, `QueryName`, `QueryStatus`, `QueryResults` |
| `image_load` | Event 7 | `Image`, `ProcessId`, `User`, `ImageLoaded`, plus `Hashes`, `OriginalFileName`, `Product`, `Company`, `Description`, `FileVersion` of the loaded file |
| `driver_load` | Event 6 | `ImageLoaded`, `Hashes`, `md5`, `sha1`, `sha256`, `Signed`, `Signature`, `SignatureStatus` |
| `create_remote_thread` | Event 8 | `SourceImage`, `TargetImage`, `SourceProcessId`, `TargetProcessId`, `SourceUser`, `TargetUser`, `StartAddress`, `StartModule`, `StartFunction` |
| `process_access` | Event 10 | `SourceImage`, `TargetImage`, `SourceProcessId`, `TargetProcessId`, `SourceUser`, `TargetUser`, `GrantedAccess` (hex, e.g. `0x1010`) |

Notes:

* Registry keys use Sysmon's notation: `HKLM\...`, `HKU\<SID>\...`, `HKCR\...`. Only persistence and defense-evasion locations are monitored (see [ARCHITECTURE.md](ARCHITECTURE.md#kernel-telemetry)). `Details` holds `DWORD (0x00000001)`, `QWORD (...)`, `Binary Data` or the string value.
* `process_access` events are collected for handles to LSASS with memory, thread-creation or handle-duplication rights.
* `image_load` events are evaluated for every DLL load but stored only when a rule matches.
* `StartFunction`, `SourceHostname` and `Signature` fields are accepted but usually empty.

#### `process_creation` fields

| Field | Example value | Notes |
|-------|---------------|-------|
| `Image` | `C:\Windows\System32\cmd.exe` | Full DOS path |
| `OriginalFileName` | `Cmd.Exe` | From the PE version resource; catches renamed binaries |
| `CommandLine` | `cmd /c whoami` | Up to 8192 characters |
| `ParentImage` | `C:\Windows\explorer.exe` | |
| `ParentCommandLine` | `C:\Windows\Explorer.EXE` | Present when the parent started while the agent was running |
| `User` | `CONTOSO\alice`, `NT AUTHORITY\SYSTEM` | |
| `ParentUser` | | Same format as `User` |
| `IntegrityLevel` | `Untrusted`, `Low`, `Medium`, `High`, `System` | |
| `LogonId` | `0x3e7` | Hex |
| `TerminalSessionId` | `1` | |
| `ProcessId`, `ParentProcessId` | `4242` | Decimal |
| `Hashes` | `MD5=…,SHA1=…,SHA256=…` | Hex, compared case-insensitively. Computed only when a rule uses it, and cached. |
| `md5`, `sha1`, `sha256` | | Single hashes, same format |
| `Product`, `Company`, `Description`, `FileVersion` | `Microsoft® Windows® Operating System` | From the PE version resource |
| `CurrentDirectory`, `Imphash` | | Accepted but never present, so selections on them never match. `CurrentDirectory\|exists: false` is true. |

Matching is case-insensitive unless the `cased` modifier is used.

### Value syntax and modifiers

Wildcards follow Sigma rules:

* `*` matches any run of characters and `?` matches exactly one.
* `\*` and `\?` are literal characters.
* `\\` is a literal backslash, so `\\*` is a backslash followed by a wildcard.
* A single backslash before any other character is literal, so Windows paths can be written naturally: `C:\Windows\*`.

Supported modifiers:

| Modifier | Meaning |
|----------|---------|
| `contains`, `startswith`, `endswith` | Substring, prefix and suffix match |
| `all` | All values of the list must match (default: any) |
| `re` | Regular expression (ECMAScript syntax). Add `i` for case-insensitive. `m` and `s` are accepted. |
| `base64`, `base64offset` | Match the base64 form of the value, at any of the three offsets for `base64offset` |
| `wide` / `utf16le`, `utf16be`, `utf16` | Encode the value as UTF-16 before base64. Combine with `base64` or `base64offset`, as in `CommandLine\|wide\|base64offset\|contains`. |
| `windash` | Also match `-`, `/`, `–`, `—` and `―` variants of command-line switches |
| `cased` | Case-sensitive match |
| `exists` | `true` or `false`: whether the field is present |
| `lt`, `lte`, `gt`, `gte` | Numeric comparison |
| `fieldref` | Compare with another field of the same event |

A `null` value matches when the field is absent or empty.

Keyword selections (lists of strings without a field name) search `CommandLine`, `Image`, `OriginalFileName`, `ParentCommandLine`, `ParentImage` and `User`.

### Conditions

Conditions support:

* `and`, `or`, `not` and parentheses
* `1 of selection_*`, `any of`, `all of selection_*`
* `1 of them` and `all of them`, which exclude identifiers that start with `_`, as in the specification

### Correlation rules

Correlation rules combine detections of other rules over time. They live in their own `.yml` files next to the rules they reference; the referenced rules can be in other files.

| Type | Fires when |
|------|------------|
| `event_count` | The referenced rules matched at least / at most N times within `timespan`, per `group-by` value |
| `value_count` | The referenced rules matched with at least N distinct values of `condition.field` within `timespan` |
| `temporal` | All referenced rules matched within `timespan`, in any order |
| `temporal_ordered` | All referenced rules matched within `timespan`, in the listed order |

Rules are referenced by `id` or `name`. `group-by` fields (for example `User`, `Image`, `ProcessId`) must exist in every referenced rule's log source. A referenced rule with `generate: false` only feeds correlations and raises no alert of its own.

```yaml
title: Possible Ransomware - Mass File Renames by One Process
correlation:
  type: value_count
  rules:
    - user_process_file_rename     # name (or id) of a file_rename rule
  group-by:
    - Image
  timespan: 1m
  condition:
    field: TargetFilename          # 50 different files renamed within a minute
    gte: 50
level: critical
```

State is kept in memory and bounded; it is lost when the agent restarts.

### Levels and response

`level` decides the response:

| Level | Console severity | In Protect mode (default response level `high`) |
|-------|------------------|---------------------------------------------------|
| `informational`, `low`, `medium` | Low / Medium | Alert only |
| `high`, `critical` | High / Critical | Process **blocked** before it runs (or killed if it is already running). For telemetry rules, the acting process is killed. |

Change the threshold with `bastionctl policy set responseLevel=critical` or on the *Settings → EDR policy* card. With `protectMode=false` every rule only alerts. Rules without a level default to `medium`.

**Before giving a rule `high` or `critical`, check its false positives carefully.** A matching process will not start. A rule that matches `explorer.exe` or a logon script can make a machine unusable until the rule is disabled. Start new rules at `medium`, watch *Threats* for a while, then raise the level.

### Example

```yaml
title: Suspicious Use of Tool.exe
id: 0b4c2a5e-8e0f-4d3b-9a77-3f7c5e1d2a10      # unique UUID: used to disable the rule
status: experimental
description: Detects Tool.exe exporting credentials, including renamed copies.
author: SOC team
date: 2026-10-08
references:
  - https://example.com/advisory
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\tool.exe'
    - OriginalFileName: 'tool.exe'
  selection_cli:
    CommandLine|contains|windash:
      - ' -export '
      - ' -dump '
  filter_admin_tools:
    ParentImage|startswith: 'C:\Program Files\AdminSuite\'
  condition: all of selection_* and not filter_admin_tools
falsepositives:
  - Backups made by the AdminSuite service
level: high
tags:
  - attack.credential-access
  - attack.t1003
```

`attack.tXXXX` tags appear as MITRE ATT&CK techniques on the threat, and tactic tags such as `attack.credential-access` are shown as tactics.

### Testing Sigma rules

The engine is portable, so rules can be tested on any machine before deployment. Write samples in [`tests/sigma_samples.yml`](../tests/sigma_samples.yml) format:

```yaml
- name: tool exporting credentials
  event:
    Image: C:\Temp\tool.exe
    CommandLine: tool.exe /export creds.txt
    ParentImage: C:\Windows\System32\cmd.exe
  expect: [0b4c2a5e-8e0f-4d3b-9a77-3f7c5e1d2a10]
- name: admin suite backup (must not alert)
  event:
    Image: C:\Program Files\AdminSuite\tool.exe
    CommandLine: tool.exe -export backup.bin
    ParentImage: C:\Program Files\AdminSuite\agent.exe
  expect: []
```

Then build and run the test tool against your rule folder:

```bash
cmake -S tests -B build-tests && cmake --build build-tests
./build-tests/sigma_tests path/to/rules path/to/samples.yml
```

On an endpoint, the end-to-end check is `bastionctl test edr`. It runs a harmless command that the built-in *Bastion EDR Test Command* rule detects.

---

## YARA (EPP)

Any valid YARA 4.x rule can be used. Modules built into the agent's YARA library, such as `pe` and `math`, can be imported. If a module is missing, `bastionctl rules import` reports a compile error.

Each file is compiled in its own namespace, so rules in different files may share names. Within one file, names must be unique. Files that fail to compile are skipped, and the other files still load.

### Metadata

The agent reads these optional `meta` fields:

| Field | Values | Used for |
|-------|--------|----------|
| `severity` | `low`, `medium`, `high`, `critical` (default `high`) | Threat severity in the console and SIEM output |
| `description` | text | Threat description |
| `mitre` | e.g. `T1486` | ATT&CK technique shown on the threat |
| `scope` | `memory`, `script` (default: everywhere) | `memory`: only process memory scans. `script`: only content submitted through AMSI. Use these for patterns that would be too loose on files, such as strings that also appear in articles and tools. |
| `response` | `alert` | Report only: no deletion, termination or blocking |

### Response

Unless the rule has `response = "alert"`, every YARA match is acted on, regardless of severity:

1. Processes running the file are killed. On execution, a match blocks the process before it starts. When a file is opened or a DLL loaded (on-access scanning), the open fails.
2. The file is **deleted**. A locked file is deleted at the next reboot.
3. A threat is recorded, with all matching rules and the file's MD5, SHA-1 and SHA-256.

The same rules also run on:

* **Archive members**: a match deletes the whole archive and names the member.
* **Process memory** (rules without `scope` or with `scope = "memory"`): the process is terminated.
* **AMSI content** (rules without `scope` or with `scope = "script"`): the script is blocked. Script content from PowerShell and Windows Script Host is UTF-16, so add the `wide` modifier to strings.

Deleted files cannot be restored. Rules must therefore be precise:

* Anchor strings to file structure (`uint16(0) == 0x5A4D`, `at 0`, `in (0..1024)`) and limit `filesize`.
* Require several independent strings, such as `3 of them`, rather than one common word.
* Never write rules that match generic Windows binaries, installers, scripting runtimes or archives.
* Add exclusions for build output folders, malware sample shares and similar paths (*Settings → Exclusions* in the console).

The product never scans or remediates its own install and data folders, which contain the rule files themselves.

### Example

```yara
rule Contoso_Loader_2026
{
    meta:
        description = "Contoso loader used in the October 2026 campaign"
        severity    = "critical"
        mitre       = "T1105"
        author      = "SOC team"
    strings:
        $mutex = "Global\\cl0ud-l0ader-26" wide ascii
        $ua    = "Mozilla/5.0 (CL-Agent)" ascii
        $xor   = { 8A 04 0E 34 5C 88 04 0F 41 3B CA 72 F3 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and 2 of them
}
```

### Testing YARA rules

Test with the standard `yara` tool before importing:

```bash
yara -r -s my_rules.yar /path/to/samples          # must match
yara -r my_rules.yar /path/to/clean/software      # must print nothing
```

[`tests/yara_tests.py`](../tests/yara_tests.py) shows the approach used for the built-in rules: crafted positives, negatives and a false-positive sweep. On an endpoint, `bastionctl test epp` writes the EICAR test file and verifies that it is detected and deleted.

## Built-in content

| File | Covers |
|------|--------|
| `rules/sigma/*.yml` | 59 rules. Process creation: credential theft (LSASS dumps, hive export, Mimikatz), defense evasion (AMSI bypass, Defender tampering, log clearing, security tool kills), ransomware precursors (shadow copy deletion, recovery disabling), LOLBins (certutil, bitsadmin, mshta, regsvr32, rundll32, WMIC), persistence (Run keys, scheduled tasks), discovery, Office and web-server child shells, exfiltration tools, and the EDR test rule. Telemetry: Run keys pointing to user-writable folders, IFEO debuggers, UAC bypass through `ms-settings`, Defender disabled through the registry, LSASS memory access, remote threads into LSASS or from script hosts and Office, unmanaged PowerShell, Office DLLs loaded from user folders, drivers loaded from user-writable paths, LOLBins connecting out, script hosts querying paste sites, Tor domains, executables dropped by Office or into Startup folders, ransomware extensions. Correlations: mass file renaming, discovery command bursts |
| `rules/yara/eicar.yar` | EICAR test file |
| `rules/yara/hacktools.yar` | Mimikatz, credential dumpers and similar offensive tools |
| `rules/yara/c2_frameworks.yar` | Common C2 implants and stagers |
| `rules/yara/ransomware.yar` | Ransom notes and ransomware traits |
| `rules/yara/webshells.yar` | PHP and ASPX web shells |
| `rules/yara/pua.yar` | Potentially unwanted applications |
| `rules/yara/memory.yar` | `scope = "memory"`: Mimikatz and Metasploit stagers in memory, reflectively loaded PE images, PE images in private memory (alert only) |
| `rules/yara/scripts.yar` | `scope = "script"`: AMSI bypasses, reflective assembly loading, shellcode runners, offensive PowerShell frameworks, download cradles (alert only), AMSI test content |

The rules are written for this project. They are a baseline, not a replacement for a maintained threat-intelligence feed: add your own rules and SigmaHQ content for your environment.
