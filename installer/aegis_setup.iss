; AEGIS AV Inno Setup Installer Script (Windows 10/11 x64)
; Build with Inno Setup 6: iscc installer\aegis_setup.iss

[Setup]
AppName=AEGIS AV
AppVersion=1.0.0
AppPublisher=AEGIS Security Engineering
DefaultDirName={localappdata}\AEGIS_AV_App
DefaultGroupName=AEGIS AV
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.17763
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=dist
OutputBaseFilename=AEGIS_AV_Setup_1.0.0_x64
Compression=lzma
SolidCompression=yes

[Files]
Source: "..\engine\aegis_engine\*"; DestDir: "{app}\engine\aegis_engine"; Flags: recursesubdirs createallsubdirs
Source: "..\engine\rules\*"; DestDir: "{app}\engine\rules"; Flags: recursesubdirs createallsubdirs
Source: "..\engine\data\*"; DestDir: "{app}\engine\data"; Flags: recursesubdirs createallsubdirs
Source: "..\engine\ml\*"; DestDir: "{app}\engine\ml"; Flags: recursesubdirs createallsubdirs
Source: "..\engine\requirements.txt"; DestDir: "{app}\engine"
Source: "install_aegis.ps1"; DestDir: "{app}\installer"
Source: "uninstall_aegis.ps1"; DestDir: "{app}\installer"

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\installer\install_aegis.ps1"" -InstallDir ""{app}"""; Flags: runhidden waituntilterminated

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\installer\uninstall_aegis.ps1"" -InstallDir ""{app}"""; Flags: runhidden waituntilterminated
