/*
   Bastion Endpoint Security - built-in YARA rules
   Potentially unwanted applications that are not acceptable on business endpoints.
*/

rule Bastion_PUA_XMRig_Miner
{
    meta:
        description = "XMRig cryptocurrency miner"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "medium"
        mitre = "T1496"
    strings:
        $a = "xmrig" ascii wide nocase
        $b = "stratum+tcp://" ascii wide
        $c = "randomx" ascii wide nocase
        $d = "donate-level" ascii wide
    condition:
        uint16(0) == 0x5A4D and $a and 2 of ($b, $c, $d)
}
