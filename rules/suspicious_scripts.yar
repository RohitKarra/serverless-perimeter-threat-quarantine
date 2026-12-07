/*
 * Suspicious script / macro heuristics.
 *
 * Flags scripting and macro behaviour frequently abused in malicious
 * uploads: PowerShell download cradles, shell reverse shells, and Office
 * macro auto-execution entry points. A match quarantines the file for
 * review; it is not, by itself, proof of malware.
 */
rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download cradle / encoded command"
        author = "serverless-perimeter-threat-quarantine"
        severity = "high"
        category = "heuristic"

    strings:
        $ps1 = "Invoke-WebRequest" ascii nocase
        $ps2 = "Invoke-Expression" ascii nocase
        $ps3 = "DownloadString" ascii nocase
        $ps4 = "DownloadFile" ascii nocase
        $ps5 = "powershell -enc" ascii nocase
        $ps6 = "FromBase64String" ascii nocase
        $ps7 = "Net.WebClient" ascii nocase

    condition:
        2 of them
}

rule Suspicious_Shell_Reverse_Shell
{
    meta:
        description = "Shell reverse-shell / socket patterns"
        author = "serverless-perimeter-threat-quarantine"
        severity = "high"
        category = "heuristic"

    strings:
        $s1 = "/dev/tcp/" ascii
        $s2 = "nc -e" ascii
        $s3 = "bash -i" ascii
        $s4 = "socket.socket" ascii
        $s5 = "subprocess.Popen" ascii
        $s6 = "os.system" ascii

    condition:
        2 of them
}

rule Suspicious_Office_Macro
{
    meta:
        description = "Office macro auto-execution entry points"
        author = "serverless-perimeter-threat-quarantine"
        severity = "medium"
        category = "heuristic"

    strings:
        $m1 = "AutoOpen" ascii nocase
        $m2 = "Auto_Open" ascii nocase
        $m3 = "Document_Open" ascii nocase
        $m4 = "Workbook_Open" ascii nocase
        $m5 = "Shell(" ascii
        $m6 = "CreateObject" ascii

    condition:
        2 of them
}
