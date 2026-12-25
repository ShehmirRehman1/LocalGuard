; LocalGuard Windows Installer (Inno Setup 6)
; Installs exclusively to Program Files (Admin-writable ACL) so unprivileged users
; cannot tamper with DLLs loaded by the elevated LocalGuard.Broker helper.

#ifndef MyAppVersion
  #define MyAppVersion "1.5.0"
#endif

#ifndef SourceDir
  #define SourceDir "..\artifacts\LocalGuard-release"
#endif

#define MyAppName "LocalGuard"
#define RunningNames "Local\LocalGuard.Gui.SingleInstance,Local\LocalGuard.Maintenance.Execution"
#define MyAppPublisher "LocalGuard"
#define MyAppExeName "LocalGuard.App.exe"
#define MyAppId "{{9B6B4F8E-6C8A-4D1F-A82E-1B7D8F41C902}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/ShehmirRehman1/LocalGuard
AppSupportURL=https://github.com/ShehmirRehman1/LocalGuard/issues
AppUpdatesURL=https://github.com/ShehmirRehman1/LocalGuard/releases
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern dynamic
SetupIconFile=..\src\LocalGuard.App\Assets\LocalGuard.ico
OutputBaseFilename=LocalGuard-Setup-{#MyAppVersion}-win-x64
AppMutex={#RunningNames}
UninstallDisplayIcon={app}\{#MyAppExeName}
; Uncomment and pass /DSignTool="signtool ..." in CI once a code-signing certificate is configured:
; #ifdef SignTool
; SignTool=default
; SignedUninstaller=yes
; #endif

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Excludes: "checksums.txt"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent
; After an update that LocalGuard started itself. Never as administrator.
Filename: "{app}\{#MyAppExeName}"; Parameters: "--updated"; Flags: nowait runasoriginaluser; Check: OpensAgain

[Registry]
; The name under which LocalGuard's notifications appear. LocalGuard adds it with its first notification.
Root: HKCU; Subkey: "Software\Classes\AppUserModelId\LocalGuard"; Flags: dontcreatekey uninsdeletekey

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""LocalGuard\ScheduledScan"" /F"; Flags: runhidden
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""LocalGuard\AutoUpdate"" /F"; Flags: runhidden

[Code]
function OpensAgain(): Boolean;
begin
  Result := CompareText(ExpandConstant('{param:REOPEN|no}'), 'yes') = 0;
end;

// This runs after Windows gave its permission. LocalGuard waits for the signal and closes only then.
function InitializeSetup(): Boolean;
var
  Waited: Integer;
begin
  if OpensAgain() then
  begin
    CreateMutex('LocalGuard.Setup.Ready');
    Waited := 0;
    while CheckForMutexes('{#RunningNames}') and (Waited < 30000) do
    begin
      Sleep(100);
      Waited := Waited + 100;
    end;
  end;
  Result := True;
end;
