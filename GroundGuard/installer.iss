; Instalador de GroundGuard (Inno Setup 6). Compilar con: ISCC installer.iss
; Requiere haber generado antes dist\GroundGuard.exe (ver build.bat)
; Guardar este archivo en UTF-8 CON BOM: sin BOM, Inno Setup lo lee como ANSI y rompe las tildes.

[Setup]
AppName=GroundGuard
AppVersion=0.4.0
AppPublisher=GroundGuard
DefaultDirName={autopf}\GroundGuard
DefaultGroupName=GroundGuard
OutputDir=installer
OutputBaseFilename=GroundGuard-Setup
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
UninstallDisplayName=GroundGuard
SetupIconFile=assets\groundguard.ico
UninstallDisplayIcon={app}\GroundGuard.exe
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "Crear icono en el escritorio"
Name: "autostart"; Description: "Iniciar GroundGuard con Windows (revisa cada USB al conectarlo)"

[Files]
Source: "dist\GroundGuard.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\GroundGuard"; Filename: "{app}\GroundGuard.exe"
Name: "{autodesktop}\GroundGuard"; Filename: "{app}\GroundGuard.exe"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GroundGuard"; ValueData: """{app}\GroundGuard.exe"" --minimized"; Tasks: autostart; Flags: uninsdeletevalue

[Run]
Filename: "{app}\GroundGuard.exe"; Parameters: "--scan"; Description: "Abrir GroundGuard y escanear toda la PC y los USB ahora"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "taskkill"; Parameters: "/F /IM GroundGuard.exe"; Flags: runhidden; RunOnceId: "KillGG"
