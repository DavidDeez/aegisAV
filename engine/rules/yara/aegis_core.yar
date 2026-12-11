/*
 * AEGIS AV Core YARA Ruleset
 * Focused on high-signal, low-false-positive detection signatures.
 */

rule AEGIS_EICAR_Test_File
{
    meta:
        description = "Standard EICAR Anti-Malware Test File"
        severity = "confirmed"
        threat_name = "EICAR-Test-File"
        score = 100
        confidence = "1.0"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule AEGIS_SelfTest_Marker
{
    meta:
        description = "AEGIS AV Harmless End-to-End Self-Test Signature"
        severity = "confirmed"
        threat_name = "AEGIS-SelfTest-Signature"
        score = 100
        confidence = "1.0"
    strings:
        $marker = "AEGIS-AV-HARMLESS-TEST-MARKER-V1"
    condition:
        $marker
}

rule AEGIS_Ransomware_ShadowCopy_Deletion
{
    meta:
        description = "Detects commands commonly used by ransomware to destroy Windows Volume Shadow Copies and backups"
        severity = "high"
        threat_name = "Trojan.Ransom.ShadowCopyDelete"
        score = 85
        confidence = "0.9"
    strings:
        $vss1 = "vssadmin delete shadows" nocase
        $vss2 = "vssadmin.exe delete shadows" nocase
        $wmic = "wmic shadowcopy delete" nocase
        $wbadmin = "wbadmin delete catalog" nocase
        $bcd1 = "bcdedit /set {default} recoveryenabled no" nocase
        $bcd2 = "bcdedit /set {default} bootstatuspolicy ignoreallfailures" nocase
        $ps_vss = "Get-WmiObject Win32_ShadowCopy" nocase
    condition:
        (any of ($vss1, $vss2, $wmic, $wbadmin)) or ($bcd1 and $bcd2) or ($ps_vss and $bcd1)
}

rule AEGIS_Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "Detects obfuscated PowerShell download-and-execute or AMSI bypass patterns"
        severity = "high"
        threat_name = "Trojan.PowerShell.Downloader"
        score = 75
        confidence = "0.85"
    strings:
        $ps_enc1 = "-EncodedCommand" nocase
        $ps_enc2 = " -enc " nocase
        $ps_hidden = "-WindowStyle Hidden" nocase
        $ps_bypass = "-ExecutionPolicy Bypass" nocase
        $iex1 = "Invoke-Expression" nocase
        $iex2 = "IEX(" nocase
        $dl1 = "Net.WebClient" nocase
        $dl2 = "DownloadString" nocase
        $dl3 = "DownloadFile" nocase
        $b64 = "FromBase64String" nocase
        $amsi = "AmsiUtils" nocase
        $amsi2 = "amsiInitFailed" nocase
    condition:
        ($amsi or $amsi2) or
        (any of ($dl1, $dl2, $dl3) and any of ($iex1, $iex2, $ps_hidden, $ps_bypass)) or
        (any of ($ps_enc1, $ps_enc2) and $b64 and any of ($iex1, $iex2))
}

rule AEGIS_LOLBin_Script_Dropper
{
    meta:
        description = "Detects living-off-the-land binary download and execution patterns in scripts"
        severity = "suspicious"
        threat_name = "Heuristic.Script.LOLBinDropper"
        score = 65
        confidence = "0.75"
    strings:
        $certutil = "certutil -urlcache -split -f" nocase
        $bits = "bitsadmin /transfer" nocase
        $mshta = "mshta http" nocase
        $regsvr = "regsvr32 /s /n /u /i:http" nocase
        $rundll = "rundll32.exe javascript:" nocase
    condition:
        any of them
}

rule AEGIS_Ransomware_Note_Template
{
    meta:
        description = "Detects typical ransomware ransom note text patterns"
        severity = "suspicious"
        threat_name = "Heuristic.Ransom.Note"
        score = 60
        confidence = "0.7"
    strings:
        $s1 = "your files have been encrypted" nocase
        $s2 = "all your files are encrypted" nocase
        $s3 = "bitcoin" nocase
        $s4 = "monero" nocase
        $s5 = "tor browser" nocase
        $s6 = "decryptor" nocase
        $s7 = "decryption key" nocase
    condition:
        (any of ($s1, $s2)) and (2 of ($s3, $s4, $s5, $s6, $s7))
}
