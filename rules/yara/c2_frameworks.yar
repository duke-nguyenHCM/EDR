/*
   Bastion Endpoint Security - built-in YARA rules
   Command-and-control implants.
*/

rule Bastion_C2_CobaltStrike_Beacon
{
    meta:
        description = "Cobalt Strike Beacon payload (unobfuscated strings)"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1071"
    strings:
        $s1 = "%s as %s\\%s: %d" ascii
        $s2 = "Could not connect to pipe (%s): %d" ascii
        $s3 = "could not run command (w/ token) because of its length of %d bytes!" ascii
        $s4 = "I'm already in SMB mode" ascii
        $s5 = "could not spawn %s: %d" ascii
        $s6 = "beacon.x64.dll" ascii
        $s7 = "beacon.dll" ascii
        $s8 = "%02d/%02d/%02d %02d:%02d:%02d" ascii
    condition:
        filesize < 5MB and 3 of them
}

rule Bastion_C2_Meterpreter
{
    meta:
        description = "Metasploit Meterpreter payload"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1071"
    strings:
        $m1 = "metsrv.dll" ascii wide
        $m2 = "metsrv.x64.dll" ascii wide
        $r1 = "ReflectiveLoader" ascii
        $c1 = "stdapi_sys_process_execute" ascii
        $c2 = "core_channel_open" ascii
        $c3 = "stdapi_fs_file" ascii
        $c4 = "core_loadlib" ascii
    condition:
        filesize < 5MB and ((1 of ($m*) and $r1) or 3 of ($c*))
}
