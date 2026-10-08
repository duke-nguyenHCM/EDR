/*
   Bastion Endpoint Security - built-in YARA rules
   Ransomware binaries and ransom notes.
*/

rule Bastion_Ransomware_WannaCry
{
    meta:
        description = "WannaCry / WanaCrypt0r ransomware"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1486"
    strings:
        $a = "WNcry@2ol7" ascii
        $b = "tasksche.exe" ascii
        $c = "WanaCrypt0r" ascii wide
        $d = "msg/m_english.wnry" ascii
        $e = ".WNCRY" ascii wide
        $f = "WANACRY!" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Bastion_Ransomware_Note
{
    meta:
        description = "Generic ransom note (encryption claim plus payment and Tor instructions)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "high"
        mitre = "T1486"
    strings:
        $claim1 = "your files have been encrypted" ascii wide nocase
        $claim2 = "all your files are encrypted" ascii wide nocase
        $claim3 = "your network has been penetrated" ascii wide nocase
        $pay1 = "bitcoin" ascii wide nocase
        $pay2 = "BTC wallet" ascii wide nocase
        $pay3 = "monero" ascii wide nocase
        $tor1 = ".onion" ascii wide nocase
        $tor2 = "tor browser" ascii wide nocase
        $dec = "decrypt" ascii wide nocase
    condition:
        filesize < 200KB and uint16(0) != 0x5A4D and
        1 of ($claim*) and 1 of ($pay*) and 1 of ($tor*) and $dec
}
