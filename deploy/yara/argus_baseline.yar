// ARGUS baseline static-analysis rules. Authored for this project (no third-party rule text); licensed with the repository.
// Each rule is an INDICATOR over bytes, not a verdict: metadata carries severity, confidence (0-100) and the limitation that goes into the report.

rule ARGUS_EICAR_Test_File
{
    meta:
        description = "EICAR anti-virus test string (a harmless industry test file, not malware)"
        severity = "info"
        confidence = 99
        limitation = "The EICAR string is a convention for testing scanners; it says nothing about intent."
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule ARGUS_UPX_Packer_Markers
{
    meta:
        description = "UPX packer section/marker strings present"
        severity = "low"
        confidence = 85
        limitation = "UPX is used by legitimate software as well; packing hides imports and code from static analysis."
    strings:
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
        $m = "UPX!" ascii
    condition:
        uint16(0) == 0x5A4D and (($s0 and $s1) or $m) or uint32(0) == 0x464C457F and $m
}

rule ARGUS_Process_Injection_API_Set
{
    meta:
        description = "Executable references the Windows API names used for classic remote-process injection"
        severity = "medium"
        confidence = 60
        limitation = "Debuggers, installers and security tools use these APIs legitimately; names appear in the file, whether they are called is not established."
    strings:
        $a = "VirtualAllocEx" ascii
        $b = "WriteProcessMemory" ascii
        $c = "CreateRemoteThread" ascii
    condition:
        uint16(0) == 0x5A4D and all of them
}
