/*
   Bastion Endpoint Security - built-in YARA rules
   Process memory. Rules with scope = "memory" are only applied to process
   memory, never to files on disk: they look for code as it exists after it
   was loaded, unpacked or injected, and some patterns would be too loose for
   files (articles, scripts and research notes mention the same strings).
   response = "alert" reports without terminating the process.
*/

rule Bastion_Memory_Mimikatz
{
    meta:
        description = "Mimikatz loaded in process memory (reflectively loaded or Invoke-Mimikatz)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "critical"
        mitre = "T1003.001"
        scope = "memory"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "lsadump::sam" ascii wide nocase
        $s3 = "gentilkiwi" ascii wide
        $s4 = "kiwi_passwords" ascii wide
        $s5 = "mimilib" ascii wide
        $s6 = "Benjamin DELPY" ascii wide
        $s7 = "sekurlsa::minidump" ascii wide nocase
    condition:
        3 of them
}

rule Bastion_Memory_Metasploit_Shellcode
{
    meta:
        description = "Metasploit block_api shellcode stager in executable memory"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "critical"
        mitre = "T1055"
        scope = "memory"
    strings:
        // x64: cld; and rsp,-16; call +0xc0; push r9; push r8; push rdx; push rcx; push rsi; xor rdx,rdx; mov rdx,gs:[rdx+0x60]
        $x64 = { FC 48 83 E4 F0 E8 C? 00 00 00 41 51 41 50 52 51 56 48 31 D2 65 48 8B 52 60 }
        // x86: cld; call +0x82; pushad; mov ebp,esp; xor eax,eax; mov edx,fs:[eax+0x30]
        $x86 = { FC E8 8? 00 00 00 60 89 E5 31 ?? 64 8B ?? 30 }
    condition:
        any of them
}

rule Bastion_Memory_Reflective_Loader_PE
{
    meta:
        description = "PE image exporting ReflectiveLoader mapped in private memory (reflective DLL injection)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "high"
        mitre = "T1620"
        scope = "memory"
    strings:
        $export = "ReflectiveLoader" ascii
    condition:
        uint16(0) == 0x5A4D and $export
}

rule Bastion_Memory_Private_PE_Image
{
    meta:
        description = "PE image in private executable memory (manually mapped or injected module)"
        author = "Bastion Security"
        date = "2026-11-30"
        severity = "medium"
        mitre = "T1055.001"
        scope = "memory"
        response = "alert"
    condition:
        uint16(0) == 0x5A4D and uint32(0x3C) < 0x400 and uint32(uint32(0x3C)) == 0x00004550
}
