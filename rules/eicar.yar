/*
 * EICAR test-signature rule.
 *
 * The EICAR test string is the industry-standard harmless test file
 * (https://www.eicar.org/download-anti-malware-testfile/). It is NOT
 * malware. It exists so antivirus / detection pipelines can be tested
 * end-to-end without handling a real malicious sample.
 */
rule EICAR_Test_File
{
    meta:
        description = "EICAR Anti-Virus test file (harmless test signature)"
        author = "serverless-perimeter-threat-quarantine"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
        severity = "test"
        category = "test-signature"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}
