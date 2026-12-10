; Instalator SmartTransFTP (Inno Setup 6/7). Wersję podaje build_installer.bat: ISCC /DAppVersion=1.13
#ifndef AppVersion
  #define AppVersion "0.0"
#endif

[Setup]
; AppId musi zostać taki sam we wszystkich wersjach - dzięki temu nowa wersja nadpisuje starą
AppId={{14F4A7AF-28F7-44C8-A14A-816D82BF02DE}
AppName=SmartTransFTP
AppVersion={#AppVersion}
AppPublisher=yarek74
DefaultDirName={autopf}\SmartTransFTP
DefaultGroupName=SmartTransFTP
PrivilegesRequired=lowest
OutputDir=dist
OutputBaseFilename=SmartTransFTP-setup
SetupIconFile=smarttransftp.ico
UninstallDisplayIcon={app}\SmartTransFTP.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
ArchitecturesInstallIn64BitMode=x64compatible

#if FileExists(CompilerPath + "Languages\Polish.isl")
[Languages]
Name: "polish"; MessagesFile: "compiler:Languages\Polish.isl"
#endif

[Tasks]
Name: "desktopicon"; Description: "Utwórz skrót na pulpicie"; Flags: unchecked

[Files]
Source: "dist\SmartTransFTP\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion

[Icons]
Name: "{group}\SmartTransFTP"; Filename: "{app}\SmartTransFTP.exe"
Name: "{autodesktop}\SmartTransFTP"; Filename: "{app}\SmartTransFTP.exe"; Tasks: desktopicon

[Run]
; zwykła instalacja: pole „Uruchom program” na końcu kreatora
Filename: "{app}\SmartTransFTP.exe"; Description: "Uruchom SmartTransFTP"; Flags: nowait postinstall skipifsilent
; aktualizacja z poziomu programu (/SILENT): uruchom program ponownie bez pytania
Filename: "{app}\SmartTransFTP.exe"; Flags: nowait; Check: WizardSilent
