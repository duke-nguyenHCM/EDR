# Installation and operations

## Requirements

* Windows 10 or Windows 11, **x64**, with administrator rights to install.
* The kernel driver must be signed in a way the machine accepts. See [Driver signing](#driver-signing).
* About 15 MB of disk for the program, plus the event database in `C:\ProgramData\Bastion`. The database is pruned to `eventRetentionDays`, 14 days by default.

## What gets installed

| Item | Location |
|------|----------|
| Agent service `BastionAgent` (LocalSystem, automatic start, restarts on failure) | `C:\Program Files\Bastion\BastionAgent.exe` |
| Kernel driver `BastionDrv` (file system minifilter, boot start) | `C:\Windows\System32\drivers\BastionDrv.sys` (INF/SYS reference copy in `C:\Program Files\Bastion\Driver`) |
| Console | `C:\Program Files\Bastion\BastionConsole.exe`, plus the Start menu shortcut *Bastion Endpoint Security* |
| CLI | `C:\Program Files\Bastion\bastionctl.exe` |
| AMSI provider | `C:\Program Files\Bastion\BastionAmsi.dll`, registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers` and `HKLM\SOFTWARE\Classes\CLSID\{5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27}` |
| Built-in rules | `C:\Program Files\Bastion\Rules\{sigma,yara}` |
| Policy, passphrase hash | `C:\ProgramData\Bastion\config.json` |
| Database | `C:\ProgramData\Bastion\Data\bastion.db` |
| Custom rules | `C:\ProgramData\Bastion\Rules\{sigma,yara}` |
| Logs | `C:\ProgramData\Bastion\Logs\agent.log`, `alerts.jsonl` |
| Registry | `HKLM\SOFTWARE\Bastion`, `HKLM\SYSTEM\CurrentControlSet\Services\{BastionAgent,BastionDrv}` |
| Exploit protection settings (written by the agent) | `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\<app>\MitigationOptions`, tracked in `HKLM\SOFTWARE\Bastion\ExploitProtection` |

The default policy is:

* **Protect mode** on, responding to Sigma rules of level *high* and above.
* **Prevention verdicts** and **on-execute scanning** on.
* **Real-time scanning** on access and on write, for risky file types.
* **Telemetry** on for files, registry, network, DNS, DLL and driver loads, thread injection and LSASS access.
* **Memory scanning**, **archive scanning**, **AMSI script inspection** and **exploit protection** on.
* A daily **quick scan** at 12:30.
* **Tamper protection** on.

Change the policy in the console under *Settings*, or with `bastionctl policy set key=value`. The keys for the protection features are:

| Key | Default | Meaning |
|-----|---------|---------|
| `protectMode`, `responseLevel` | `true`, `high` | Block and kill, or only alert |
| `onAccessScan`, `onWriteScan`, `onAccessScope` | `true`, `true`, `risky` | Real-time file scanning |
| `telemetryFile`, `telemetryRegistry`, `telemetryNetwork`, `telemetryDns`, `telemetryImageLoad`, `telemetryDriverLoad`, `telemetryThreads`, `telemetryProcessAccess` | `true` | Telemetry sources |
| `memoryScanning` | `true` | Automatic memory scans after injection and of packed programs |
| `archiveScanning` | `true` | Look inside archives and Office documents |
| `amsiScanning` | `true` | Scan and block scripts submitted through AMSI |
| `exploitProtection`, `exploitProtectionApps` | `true`, Office/PDF/WordPad | Windows mitigations, and the image names they apply to (`"winword.exe,excel.exe"` or a JSON array) |

## Installing

### Interactive

Run the MSI and follow the wizard: license, install folder, install. The console is in the Start menu. It asks for elevation because it manages a security service.

### Silent

```powershell
msiexec /i BastionEndpointSecurity-1.0.3-x64.msi /qn /l*v install.log AGENT_PASSPHRASE="S3cure-Passphrase"
```

| Property | Meaning |
|----------|---------|
| `INSTALLFOLDER` | Install directory. Default `C:\Program Files\Bastion`. Kept on upgrade. |
| `AGENT_PASSPHRASE` | Optional, at least 8 characters. Once set, it is required to turn off tamper protection, enter maintenance mode, uninstall or upgrade. It is not written to the MSI log. |
| `UNINSTALL_PASSPHRASE` | The current passphrase, for uninstall and upgrade. |
| `DEV_MODE=1` | Development machines only. The driver accepts any administrator process image as its client, which allows debugging the agent from Visual Studio. |

For Intune, Configuration Manager or Group Policy software installation, deploy the MSI with the same properties. For Intune, use a *Line-of-business app* with the command-line arguments above, or a Win32 app.

> **Use a passphrase for managed deployments.** Without one, any local administrator can turn off tamper protection from the console or CLI. That is convenient for single machines, but weaker against an attacker who already has admin rights.

### Verifying an installation

From an elevated prompt in `C:\Program Files\Bastion`:

```text
> bastionctl status
Bastion Endpoint Security 1.0.0.3 on WS-0142
  OS                 : Windows 11 Pro 24H2 (build 26100)
  Sensor             : kernel
  Kernel driver      : connected
  Protection         : ACTIVE
  EDR mode           : Protect (respond at level >= high, prevention on)
  ...
> bastionctl test edr      # harmless process matching the built-in test rule: blocked
> bastionctl test epp      # writes the EICAR test file and scans it: detected and deleted
```

Both tests create a threat in the console under *Threats*. Resolve the threats afterwards.

If `Sensor` shows `etw` and `Kernel driver` shows `NOT CONNECTED`, the driver did not load. See [Troubleshooting](#troubleshooting).

## Driver signing

64-bit Windows only loads kernel drivers with an acceptable signature.

### Production: attestation signing

1. Get an **EV code-signing certificate** and register the company in the [Windows Hardware Developer Program](https://learn.microsoft.com/windows-hardware/drivers/dashboard/) (Partner Center).
2. Build the driver: `.\scripts\build.ps1 -Steps configure,build,test,driver,stage`.
3. Package `out\stage\driver\BastionDrv.sys`, `BastionDrv.inf` and `out\stage\symbols\BastionDrv.pdb` into a CAB, and sign the CAB with the EV certificate.
4. Submit the CAB for **attestation signing** in Partner Center. Request Windows 10 and Windows 11 x64.
5. Download the signed package and build the MSI around the Microsoft-signed driver. The script signs everything else with your certificate and leaves the driver's signature intact:

   ```powershell
   .\scripts\build.ps1 -Steps stage,sign,msi -SignedDriver .\signed\BastionDrv.sys `
       -CertThumbprint <thumbprint> -TimestampUrl http://timestamp.digicert.com
   ```

An attestation-signed driver loads on retail Windows 10/11, including with Secure Boot and Memory Integrity (HVCI) on. The driver is built for HVCI: NX pool only, no executable allocations, and `/INTEGRITYCHECK`.

Minifilters in the *FSFilter Anti-Virus* load order group are normally also expected to have an altitude allocated by Microsoft. The value 328919 used here is a placeholder within that range. Request an official altitude from Microsoft before shipping and update `BST_DRIVER_ALTITUDE` in `src/common/bastion_protocol.h`.

### Test machines

CI builds are signed with a self-signed test certificate. The MSI artifact contains `BastionTestSigning.cer` and `Enable-TestSigning.ps1`. On a **test VM**:

1. Turn Secure Boot off in the VM settings. For Hyper-V: *Settings → Security → Enable Secure Boot*.
2. From an elevated PowerShell prompt:

   ```powershell
   .\Enable-TestSigning.ps1 -CertificatePath .\BastionTestSigning.cer
   Restart-Computer
   ```

3. Install the MSI.

Windows shows a *Test Mode* watermark while test signing is on. Undo the changes with `.\Enable-TestSigning.ps1 -CertificatePath .\BastionTestSigning.cer -Disable`.

Every CI run creates a new test certificate. Import the certificate that came with the MSI you are installing.

### Without a loadable driver

The product still installs and runs in **degraded mode**:

* An ETW sensor supplies process events, so Sigma detection, alerting, process kill and YARA scanning work.
* Processes are killed right after they start instead of being blocked, and there is no self-protection.
* The console shows *Kernel sensor: Not loaded* with the reason.

## Upgrading

Install the newer MSI over the old one. When a passphrase is set, pass it:

```powershell
msiexec /i BastionEndpointSecurity-1.1.0-x64.msi /qn UNINSTALL_PASSPHRASE="S3cure-Passphrase"
```

The upgrade proceeds as follows:

1. It enters maintenance mode, which checks the passphrase.
2. It removes the previous version: stops the agent and unloads the old driver.
3. It installs and loads the new driver and starts the new agent. The agent re-enables protection.

The policy, passphrase, custom rules, database and logs in `C:\ProgramData\Bastion` are kept. Built-in rules are replaced by the new version's. A reboot is not normally required.

Downgrades are blocked. To go back to an older version, uninstall first.

## Uninstalling

Use *Settings → Apps → Bastion Endpoint Security → Uninstall*, or:

```powershell
msiexec /x BastionEndpointSecurity-1.0.3-x64.msi /qn /l*v uninstall.log UNINSTALL_PASSPHRASE="S3cure-Passphrase"
```

With a passphrase set, an interactive uninstall from *Apps* fails, because the passphrase cannot be typed in there. Either uninstall from the command line as above, or enter maintenance mode first:

```powershell
& "C:\Program Files\Bastion\bastionctl.exe" maintenance --minutes 15 --passphrase "S3cure-Passphrase"
```

Then uninstall from *Apps* within those 15 minutes.

A wrong or missing passphrase makes the uninstall fail with error 1603. The machine stays protected and nothing is removed.

Uninstall also removes the AMSI provider registration and reverts the exploit protection settings the agent applied (`bastionctl mitigations reset`, which can also be run by hand).

`C:\ProgramData\Bastion` is kept after uninstall: database, logs, policy and custom rules. Delete it manually when the machine is decommissioned.

## Maintenance mode

Maintenance mode suspends self-protection and prevention verdicts for 1 to 120 minutes. During that time:

* the service can be stopped;
* files in the protected folders can be changed;
* the driver can be unloaded.

Detection, alerting and scanning keep running. Use it for troubleshooting or manual rule deployment:

```powershell
bastionctl maintenance --minutes 30 --passphrase "S3cure-Passphrase"
bastionctl maintenance end
```

Ending maintenance or letting it expire restores protection.

## SIEM integration

Every threat is appended as one JSON line to `C:\ProgramData\Bastion\Logs\alerts.jsonl`. The file rotates at 32 MB. Forward it with your log shipper (Splunk Universal Forwarder, Elastic Agent or Filebeat, Wazuh, NXLog). Fields include:

* time, engine (`sigma`, `yara` or `tamper`), rule id and name, severity
* action (`blocked`, `killed`, `deleted`, `alert` and so on) and status
* image path, command line, user, parent image, SHA-256
* MITRE technique, and engine-specific details

## Troubleshooting

| Symptom | Cause and fix |
|---------|---------------|
| `Kernel driver: NOT CONNECTED`, error *Windows cannot verify the digital signature* (577) | The driver is not acceptably signed. In production, use an attestation-signed driver. On a test VM, run `Enable-TestSigning.ps1` and reboot. |
| Driver loaded but `Sensor: etw` | The driver refused the agent as its client: the agent must be the `BastionAgent.exe` registered at install time and must be started by the service manager. Run `bastionctl driver reconnect`, check `agent.log`, and reinstall if the install folder was moved. |
| Console shows *Agent service not reachable* | Run `sc query BastionAgent`. The service restarts automatically after crashes. Check `C:\ProgramData\Bastion\Logs\agent.log`. |
| Console does not open, or *Access denied* | The console and CLI must run elevated. |
| Uninstall or upgrade fails with 1603 | Usually a wrong or missing `UNINSTALL_PASSPHRASE`. Search the `/l*v` log for `BstEnterMaintenance`. |
| A legitimate program is blocked or deleted | Under *Threats*, open the threat to see the rule. Disable the rule under *Rules*, or add a path exclusion under *Settings → Exclusions*. Deleted files cannot be restored, so reinstall the program. |
| An Office add-in or a document on a network share no longer loads | Exploit protection blocks DLLs from network shares in Office. Remove the application from `exploitProtectionApps`, or turn off `exploitProtection`. `bastionctl mitigations status` shows what is applied. |
| A PowerShell script fails with *This script contains malicious content* | AMSI script inspection blocked it. Open the threat (engine `amsi`) to see the rule and a preview of the script. Exclude the host program's path or disable the rule. |
| High CPU during scans | Scans run at background priority. Reduce the scan threads (`bastionctl policy set scanThreads=1`) or schedule full scans outside working hours. |
| Console problems | Errors are logged to `%TEMP%\BastionConsole.log`. |

### Recovery when the agent is broken and protection is on

If the agent cannot start, or the passphrase is lost, while protection is active, the product cannot be removed from within Windows. This is by design. Disable it offline from the Windows Recovery Environment:

1. Boot into WinRE (*Settings → System → Recovery → Advanced startup → Troubleshoot → Advanced options → Command Prompt*), or boot from Windows installation media.
2. Find the Windows drive. It is often `D:` in WinRE; check with `dir D:\Windows`.
3. Disable both services in the offline registry. Use the control set named by `HKLM\BST\Select\Current`, usually `ControlSet001`:

   ```bat
   reg load HKLM\BST D:\Windows\System32\config\SYSTEM
   reg add HKLM\BST\ControlSet001\Services\BastionDrv /v Start /t REG_DWORD /d 4 /f
   reg add HKLM\BST\ControlSet001\Services\BastionAgent /v Start /t REG_DWORD /d 4 /f
   reg unload HKLM\BST
   ```

4. Boot Windows normally and uninstall the MSI. No passphrase is needed when neither the agent nor the driver is running.

BitLocker protects this path against attackers with physical access: WinRE asks for the recovery key before the Windows drive can be modified.
