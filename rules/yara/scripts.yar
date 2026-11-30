/*
   Bastion Endpoint Security - built-in YARA rules
   Script content inspected through AMSI (PowerShell, Windows Script Host,
   Office VBA, .NET in-memory assemblies). Rules with scope = "script" are only
   applied to content submitted by the AMSI provider, after the scripting
   engine has removed obfuscation layers it could undo, never to files on disk.
   A match blocks the script; response = "alert" reports it and lets it run.
*/

rule Bastion_Script_AMSI_Test
{
    meta:
        description = "AMSI test content (Bastion marker or the AMSI test sample string)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "low"
        mitre = "T1059.001"
        scope = "script"
    strings:
        $bastion = "BASTION-AMSI-TEST-7F3A1C" ascii wide
        $amsi = "AMSI Test Sample: 7e72c3ce-861b-4339-8740-0ac1484c1386" ascii wide
    condition:
        any of them
}

rule Bastion_Script_AMSI_Bypass
{
    meta:
        description = "Attempt to disable AMSI from script (amsiInitFailed, AmsiScanBuffer patching)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "high"
        mitre = "T1562.001"
        scope = "script"
    strings:
        $u1 = "AmsiUtils" ascii wide nocase
        $u2 = "amsiInitFailed" ascii wide nocase
        $u3 = "amsiContext" ascii wide nocase
        $u4 = "amsiSession" ascii wide nocase
        $p1 = "AmsiScanBuffer" ascii wide nocase
        $p2 = "VirtualProtect" ascii wide nocase
        $p3 = "GetProcAddress" ascii wide nocase
        $p4 = "amsi.dll" ascii wide nocase
        $set = "SetValue" ascii wide nocase
    condition:
        ($u1 and 1 of ($u2, $u3, $u4) and $set) or ($p1 and $p2 and 1 of ($p3, $p4))
}

rule Bastion_Script_Reflective_Assembly_Load
{
    meta:
        description = "Script loads a base64-encoded PE or .NET assembly into memory"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "high"
        mitre = "T1620"
        scope = "script"
    strings:
        $b64 = "FromBase64String" ascii wide nocase
        $mz1 = "TVqQAAMAAAAEAAAA" ascii wide
        $mz2 = "TVpQAAIAAAAEAA8A" ascii wide
        $mz3 = "TVoAAAAAAAAAAAAA" ascii wide
        $load1 = "Reflection.Assembly]::Load" ascii wide nocase
        $load2 = "Invoke-ReflectivePEInjection" ascii wide nocase
        $load3 = "Reflection.Assembly\")::Load" ascii wide nocase
    condition:
        ($b64 and 1 of ($mz*) and 1 of ($load*)) or $load2
}

rule Bastion_Script_Shellcode_Runner
{
    meta:
        description = "Script allocates executable memory and runs shellcode (VirtualAlloc + CreateThread)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "high"
        mitre = "T1055"
        scope = "script"
    strings:
        $imp1 = "DllImport" ascii wide nocase
        $imp2 = "GetDelegateForFunctionPointer" ascii wide nocase
        $imp3 = "Add-Type" ascii wide nocase
        $a1 = "VirtualAlloc" ascii wide nocase
        $t1 = "CreateThread" ascii wide nocase
        $t2 = "CreateRemoteThread" ascii wide nocase
        $t3 = "QueueUserAPC" ascii wide nocase
        $c1 = "Copy(" ascii wide nocase
        $c2 = "RtlMoveMemory" ascii wide nocase
        $c3 = "WriteProcessMemory" ascii wide nocase
        $shell = "Invoke-Shellcode" ascii wide nocase
    condition:
        (1 of ($imp*) and $a1 and 1 of ($t*) and 1 of ($c*)) or $shell
}

rule Bastion_Script_Offensive_Framework
{
    meta:
        description = "Offensive PowerShell framework function (PowerSploit, Empire, Nishang)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "high"
        mitre = "T1059.001"
        scope = "script"
    strings:
        $f1 = "Invoke-Mimikatz" ascii wide nocase
        $f2 = "Invoke-TokenManipulation" ascii wide nocase
        $f3 = "Invoke-CredentialInjection" ascii wide nocase
        $f4 = "Get-GPPPassword" ascii wide nocase
        $f5 = "Invoke-PowerShellTcp" ascii wide nocase
        $f6 = "Invoke-Kerberoast" ascii wide nocase
        $f7 = "Invoke-DCSync" ascii wide nocase
        $f8 = "Get-Keystrokes" ascii wide nocase
        $fn = "function " ascii wide nocase
    condition:
        $fn and 1 of ($f*)
}

rule Bastion_Script_Download_Cradle
{
    meta:
        description = "Script downloads code and executes it directly (download cradle)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "medium"
        mitre = "T1105"
        scope = "script"
        response = "alert"
    strings:
        $d1 = "DownloadString(" ascii wide nocase
        $d2 = "DownloadData(" ascii wide nocase
        $d3 = "Invoke-WebRequest" ascii wide nocase
        $d4 = "Net.WebClient" ascii wide nocase
        $d5 = "Invoke-RestMethod" ascii wide nocase
        $x1 = "Invoke-Expression" ascii wide nocase
        $x2 = "IEX(" ascii wide nocase
        $x3 = "IEX (" ascii wide nocase
        $x4 = "| IEX" ascii wide nocase
        $x5 = "|IEX" ascii wide nocase
        $x6 = "Assembly]::Load" ascii wide nocase
    condition:
        1 of ($d*) and 1 of ($x*)
}
