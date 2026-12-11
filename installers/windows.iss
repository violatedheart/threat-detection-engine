#ifndef AppVersion
  #error AppVersion must be supplied.
#endif

[Setup]
AppId={{C6B77648-F028-4FB7-B722-979DDAC821F6}
AppName=Threat Detection Engine
AppVersion={#AppVersion}
AppPublisher=violatedheart
AppPublisherURL=https://github.com/violatedheart/threat-detection-engine
DefaultDirName={localappdata}\Programs\Threat Detection Engine
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\Threat Detection Engine.exe
OutputDir=..\release
OutputBaseFilename=threat-detection-engine-{#AppVersion}-windows-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\dist\Threat Detection Engine\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{userprograms}\Threat Detection Engine"; Filename: "{app}\Threat Detection Engine.exe"

[Run]
Filename: "{app}\Threat Detection Engine.exe"; Description: "Start Threat Detection Engine"; Flags: nowait postinstall skipifsilent
