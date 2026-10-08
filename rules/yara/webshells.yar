/*
   Bastion Endpoint Security - built-in YARA rules
   Web shells planted on servers.
*/

rule Bastion_Webshell_PHP_Generic
{
    meta:
        description = "PHP web shell executing attacker supplied input"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1505.003"
    strings:
        $php = "<?php" ascii nocase
        $e1 = /eval\s*\(\s*base64_decode\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $e2 = /eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[/ nocase
        $e3 = /assert\s*\(\s*\$_(POST|GET|REQUEST)\s*\[/ nocase
        $e4 = /(system|shell_exec|passthru|popen|proc_open)\s*\(\s*\$_(POST|GET|REQUEST)\s*\[/ nocase
        $e5 = /preg_replace\s*\(\s*['"].{1,20}\/e['"]\s*,\s*\$_(POST|GET|REQUEST)/ nocase
        $k1 = "c99shell" ascii nocase
        $k2 = "r57shell" ascii nocase
        $k3 = "b374k" ascii nocase
        $k4 = "WSO " ascii
    condition:
        filesize < 500KB and $php and (any of ($e*) or 2 of ($k*))
}

rule Bastion_Webshell_ASPX_Command
{
    meta:
        description = "ASP.NET web shell spawning cmd.exe from request input"
        author = "Bastion Security"
        date = "2026-10-08"
        severity = "critical"
        mitre = "T1505.003"
    strings:
        $page = "<%@ Page" ascii nocase
        $p1 = "ProcessStartInfo" ascii
        $p2 = "Process.Start" ascii
        $c1 = "cmd.exe" ascii nocase
        $c2 = "powershell" ascii nocase
        $r1 = "Request.Form" ascii
        $r2 = "Request.QueryString" ascii
        $r3 = "Request[" ascii
        $r4 = "Request.Item" ascii
    condition:
        filesize < 300KB and $page and 1 of ($p*) and 1 of ($c*) and 1 of ($r*)
}
