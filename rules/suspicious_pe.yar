/*
 * Suspicious Windows PE / executable heuristics.
 *
 * These rules flag structural and behavioural indicators commonly seen in
 * malicious or suspicious executables delivered through file uploads:
 * embedded executables, dual extensions, and known packer / dropper
 * artefacts. They are heuristics, not a verdict of malware on their own;
 * a match routes the file to quarantine for analyst review.
 */
rule Suspicious_Embedded_PE
{
    meta:
        description = "Embedded MZ/PE executable inside a non-executable upload"
        author = "serverless-perimeter-threat-quarantine"
        severity = "high"
        category = "heuristic"

    strings:
        $mz = { 4D 5A }                    // "MZ" DOS header
        $pe = "This program cannot be run in DOS mode"
        $exe_ext = ".exe" ascii nocase
        $scr_ext = ".scr" ascii nocase

    condition:
        $mz at 0 or ($mz and $pe) or ($mz and ($exe_ext or $scr_ext))
}

rule Suspicious_Double_Extension
{
    meta:
        description = "Double-extension masquerade (e.g. invoice.pdf.exe)"
        author = "serverless-perimeter-threat-quarantine"
        severity = "medium"
        category = "heuristic"

    strings:
        $d1 = ".pdf.exe" ascii nocase
        $d2 = ".doc.exe" ascii nocase
        $d3 = ".xls.exe" ascii nocase
        $d4 = ".jpg.exe" ascii nocase
        $d5 = ".png.scr" ascii nocase
        $d6 = ".pdf.scr" ascii nocase

    condition:
        any of ($d*)
}

rule Suspicious_Packer_Strings
{
    meta:
        description = "Known packer / crypter section or tool strings"
        author = "serverless-perimeter-threat-quarantine"
        severity = "medium"
        category = "heuristic"

    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx2 = "UPX!" ascii
        $aspack = "ASPack" ascii
        $themida = "Themida" ascii
        $vmprotect = "VMProtect" ascii

    condition:
        any of them
}
