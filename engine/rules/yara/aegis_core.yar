/*
 * AEGIS AV Core YARA Ruleset
 * Hex byte patterns are used for test signatures so the rule file never self-triggers.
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
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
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
        $marker = { 41 45 47 49 53 2D 41 56 2D 48 41 52 4D 4C 45 53 53 2D 54 45 53 54 2D 4D 41 52 4B 45 52 2D 56 31 }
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
