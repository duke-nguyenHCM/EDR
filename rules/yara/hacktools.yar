/*
   Bastion Endpoint Security - built-in YARA rules
   Credential theft and Active Directory attack tooling.
*/

rule Bastion_HackTool_Mimikatz
{
    meta:
        description = "Mimikatz credential dumping tool (binary or in-memory dump)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1003"
    strings:
        $s1 = "sekurlsa" ascii wide nocase
        $s2 = "gentilkiwi" ascii wide
        $s3 = "Benjamin DELPY" ascii wide
        $s4 = "kiwi_passwords" ascii wide
        $s5 = "logonpasswords" ascii wide nocase
        $s6 = "mimilib" ascii wide
        $s7 = "lsadump::" ascii wide
        $s8 = "\\mimikatz" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and 3 of them
}

rule Bastion_HackTool_Rubeus
{
    meta:
        description = "Rubeus Kerberos abuse toolkit (.NET)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "high"
        mitre = "T1558"
    strings:
        $name = "Rubeus" ascii wide
        $c1 = "asktgt" ascii wide
        $c2 = "kerberoast" ascii wide
        $c3 = "asreproast" ascii wide
        $c4 = "s4u2self" ascii wide nocase
        $c5 = "harvest" ascii wide
        $c6 = "/ticket:" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $name and 3 of ($c*)
}

rule Bastion_HackTool_SharpHound
{
    meta:
        description = "SharpHound BloodHound data collector"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "high"
        mitre = "T1087.002"
    strings:
        $a = "SharpHound" ascii wide
        $b = "BloodHound" ascii wide
        $c = "CollectionMethod" ascii wide
        $d = "LdapFilter" ascii wide
        $e = "DCOnly" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and $a and 2 of ($b, $c, $d, $e)
}

rule Bastion_HackTool_LaZagne
{
    meta:
        description = "LaZagne password recovery tool (PyInstaller build)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "high"
        mitre = "T1555"
    strings:
        $a = "lazagne.config" ascii
        $b = "lazagne.softwares" ascii
        $c = "laZagne" ascii
        $d = "lazagne" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Bastion_HackTool_PowerSploit_Scripts
{
    meta:
        description = "Offensive PowerShell frameworks (PowerSploit, Invoke-Mimikatz, Empire modules)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $f1 = "function Invoke-Mimikatz" ascii wide nocase
        $f2 = "function Invoke-ReflectivePEInjection" ascii wide nocase
        $f3 = "function Invoke-Shellcode" ascii wide nocase
        $f4 = "function Get-GPPPassword" ascii wide nocase
        $f5 = "function Invoke-Kerberoast" ascii wide nocase
        $f6 = "function Invoke-TokenManipulation" ascii wide nocase
        $f7 = "function Invoke-DllInjection" ascii wide nocase
        $f8 = "function Get-Keystrokes" ascii wide nocase
    condition:
        filesize < 5MB and any of them
}
