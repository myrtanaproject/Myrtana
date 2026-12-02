; Inno Setup script for Myrtana. Built by build_installer.ps1 (stages 1-2 first):
;   "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" build\installer\MyrtanaSetup.iss
; Input:  build\installer\dist\Myrtana\ (PyInstaller folder + tor\ + licenses\),
;         build\installer\work\license_page.txt (AGPL-3.0 + Tor BSD-3-Clause),
;         build\installer\THIRD_PARTY_LICENSES.txt.
; Output: build\installer\out\MyrtanaSetup.exe
; No code signing (not yet decided), no auto-update, no channel account.

#define AppName "Myrtana"
#define AppVersion "1.0"
#define AppExe "Myrtana.exe"
#define DataDirName "Myrtana"

[Setup]
AppId={{E2774603-93C6-415E-8149-45FB71046907}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher=Myrtana project
AppPublisherURL=https://myrtanaproject.blogspot.com/
AppSupportURL=https://myrtanaproject.blogspot.com/
; M5: the program folder is always {autopf}\Myrtana (Program Files: only administrators may write);
; another folder (an old install, /DIR=) is refused in PrepareToInstall.
DefaultDirName={autopf}\{#AppName}
DisableDirPage=yes
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
; One UAC prompt at the start; the program itself runs without elevation.
PrivilegesRequired=admin
; L12: the only per-user area (the default data folder) is resolved for the user who started Setup
; (OriginalUserLocalAppData, ExecAsOriginalUser), not for the elevated account; hence no warning.
UsedUserAreasWarning=no
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
LicenseFile=work\license_page.txt
OutputDir=out
OutputBaseFilename=MyrtanaSetup
SetupIconFile=..\..\assets\myrtana_tg.ico
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName} {#AppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "dist\Myrtana\*"; DestDir: "{app}"; Excludes: "\THIRD_PARTY_LICENSES.txt"; Flags: ignoreversion recursesubdirs createallsubdirs
; third-party licence texts in the install folder (source kept in build\installer)
Source: "THIRD_PARTY_LICENSES.txt"; DestDir: "{app}"; Flags: ignoreversion
; icon file for the Start menu and desktop shortcuts
Source: "..\..\assets\myrtana_tg.ico"; DestDir: "{app}"; Flags: ignoreversion

[Dirs]
; The data folder is never removed by the uninstaller itself (see CurUninstallStepChanged).
; Its ACL is restricted after the install (RestrictDataDir): the user who started Setup, SYSTEM, Administrators.
Name: "{code:GetDataDir}"; Flags: uninsneveruninstall

[INI]
Filename: "{app}\myrtana.ini"; Section: "Data"; Key: "Folder"; String: "{code:GetDataDirIni}"; Flags: uninsdeletesection
; L12: the fully resolved data folder of the user who started Setup, for the uninstaller only (the
; uninstaller runs elevated and its own {localappdata} may be another account's). The program reads [Data] only.
Filename: "{app}\myrtana.ini"; Section: "Uninstall"; Key: "DataFolder"; String: "{code:GetDataDir}"; Flags: uninsdeletesection

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; IconFilename: "{app}\myrtana_tg.ico"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{app}"; IconFilename: "{app}\myrtana_tg.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallDelete]
Type: filesandordirs; Name: "{app}\_internal\tools\__pycache__"
Type: filesandordirs; Name: "{app}\_internal\crypto\v2\__pycache__"
Type: dirifempty; Name: "{app}"

[Code]
var
  DataPage: TInputDirWizardPage;
  UninstDataDir: String;
  OrigLocalAppData: String;
  OrigLocalAppDataDone: Boolean;

function IsAbsolutePath(S: String): Boolean;
begin
  Result := ((Length(S) >= 3) and (Copy(S, 2, 2) = ':\')) or (Copy(S, 1, 2) = '\\');
end;

{ ---------------- L12: the per-user default for the user who started Setup }

{ %LOCALAPPDATA% of the user who started Setup (not of the elevated account, which may be another
  administrator): cmd runs as the original user and writes the expanded value into %TEMP%, as in
  OriginalUserSid. '' if it cannot be determined. Computed once. }
function OriginalUserLocalAppData: String;
var
  F: String;
  S: AnsiString;
  Rc: Integer;
begin
  if OrigLocalAppDataDone then
  begin
    Result := OrigLocalAppData;
    Exit;
  end;
  OrigLocalAppDataDone := True;
  OrigLocalAppData := '';
  Result := '';
  F := AddBackslash(GetEnv('TEMP')) + 'myrt_setup_lad_' + IntToStr(Random(1000000000)) + '.txt';
  DeleteFile(F);
  if not ExecAsOriginalUser(ExpandConstant('{cmd}'),
      '/d /c echo %LOCALAPPDATA%> "' + F + '"', '', SW_HIDE, ewWaitUntilTerminated, Rc) then
    Exit;
  if (Rc <> 0) or (not LoadStringFromFile(F, S)) then
  begin
    DeleteFile(F);
    Exit;
  end;
  DeleteFile(F);
  S := Trim(S);
  { An unexpanded variable, a relative value or a folder that does not exist (for example a
    non-ASCII profile path garbled by the OEM code page of cmd) is not used. }
  if (Pos('%', S) > 0) or (not IsAbsolutePath(String(S))) or
     (not DirExists(RemoveBackslashUnlessRoot(String(S)))) then
    Exit;
  OrigLocalAppData := RemoveBackslashUnlessRoot(String(S));
  Result := OrigLocalAppData;
end;

function DefaultDataDir: String;
var
  Base: String;
begin
  Base := OriginalUserLocalAppData;
  if Base = '' then
  begin
    { Fallback (logged): the value of the account Setup runs as. }
    Log('Original user LOCALAPPDATA unknown; using the Setup account value');
    Base := ExpandConstant('{localappdata}');
  end;
  Result := AddBackslash(Base) + '{#DataDirName}';
end;

function NormDataDir(S: String): String;
begin
  S := RemoveBackslashUnlessRoot(Trim(S));
  if CompareText(ExtractFileName(S), '{#DataDirName}') <> 0 then
    S := AddBackslash(S) + '{#DataDirName}';
  Result := S;
end;

procedure InitializeWizard;
begin
  DataPage := CreateInputDirPage(wpSelectDir,
    'Select Data Folder',
    'Where should Myrtana keep its data?',
    'Myrtana keeps the list of your nodes and the default node (its keys) in this folder. ' +
    'You can choose another place, for example a USB drive. The folder is always named "Myrtana".' + #13#10#13#10 +
    'The data folder is not removed when Myrtana is uninstalled, unless you confirm it.',
    False, '{#DataDirName}');
  DataPage.Add('Data folder:');
  DataPage.Values[0] := GetPreviousData('DataDir', DefaultDataDir);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = DataPage.ID then
  begin
    DataPage.Values[0] := NormDataDir(DataPage.Values[0]);
    if not IsAbsolutePath(DataPage.Values[0]) then
    begin
      MsgBox('Please enter a full folder path, for example C:\Users\Name\AppData\Local\Myrtana or E:\Myrtana.',
        mbError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure RegisterPreviousData(PreviousDataKey: Integer);
begin
  SetPreviousData(PreviousDataKey, 'DataDir', DataPage.Values[0]);
end;

function GetDataDir(Param: String): String;
begin
  Result := DataPage.Values[0];
end;

{ Written to myrtana.ini. The default stays per-user (%LOCALAPPDATA% is expanded by the program). }
function GetDataDirIni(Param: String): String;
begin
  if CompareText(DataPage.Values[0], DefaultDataDir) = 0 then
    Result := '%LOCALAPPDATA%\{#DataDirName}'
  else
    Result := DataPage.Values[0];
end;

{ ---------------- M5: the program folder only in Program Files }

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  AppDir, Pf: String;
begin
  Result := '';
  AppDir := AddBackslash(ExpandConstant('{app}'));
  Pf := AddBackslash(ExpandConstant('{autopf}'));
  if (CompareText(Copy(AppDir, 1, Length(Pf)), Pf) <> 0) or (Pos('..', AppDir) > 0) then
    Result := 'Myrtana can only be installed in the Program Files folder (' + Pf + '{#AppName}).' + #13#10 +
      'If an older copy is installed in another folder, uninstall it first.';
end;

{ ---------------- M5: the data folder only for the user who started Setup }

{ The SID of the user who started Setup (not the elevated account): whoami runs as the original user
  and writes into %TEMP%. '' if it cannot be determined (for example, another account was used
  for elevation and the original user cannot write there) - then the ACL of the data folder is left
  as it is, so that the user is not locked out of the folder. }
function OriginalUserSid: String;
var
  F: String;
  S: AnsiString;
  Rc, I: Integer;
begin
  Result := '';
  F := AddBackslash(GetEnv('TEMP')) + 'myrt_setup_sid_' + IntToStr(Random(1000000000)) + '.txt';
  DeleteFile(F);
  if not ExecAsOriginalUser(ExpandConstant('{cmd}'),
      '/d /c whoami /user /fo csv /nh > "' + F + '"', '', SW_HIDE, ewWaitUntilTerminated, Rc) then
    Exit;
  if (Rc <> 0) or (not LoadStringFromFile(F, S)) then
  begin
    DeleteFile(F);
    Exit;
  end;
  DeleteFile(F);
  { "domain\name","S-1-5-21-..." : the SID is the last quoted field }
  S := Trim(S);
  I := Length(S);
  if (I < 2) or (S[I] <> '"') then
    Exit;
  S := Copy(S, 1, I - 1);
  I := Length(S);
  while (I > 0) and (S[I] <> '"') do
    I := I - 1;
  S := Copy(S, I + 1, Length(S) - I);
  if (Length(S) < 8) or (Copy(S, 1, 4) <> 'S-1-') then
    Exit;
  for I := 1 to Length(S) do
    if not (((S[I] >= '0') and (S[I] <= '9')) or (S[I] = '-') or (S[I] = 'S')) then
      Exit;
  Result := String(S);
end;

procedure RestrictDataDir;
var
  Dir, Sid: String;
  Rc: Integer;
begin
  Dir := RemoveBackslashUnlessRoot(DataPage.Values[0]);
  if not DirExists(Dir) then
    Exit;
  Sid := OriginalUserSid;
  if Sid = '' then
  begin
    Log('Data folder ACL not changed: the user SID is unknown');
    Exit;
  end;
  { Without inheritance: full control for the user, SYSTEM (S-1-5-18) and Administrators (S-1-5-32-544).
    On a drive without ACLs (FAT32/exFAT USB) icacls fails - logged, not an error. }
  if not Exec(ExpandConstant('{sys}\icacls.exe'),
      '"' + Dir + '" /inheritance:r /grant:r *' + Sid + ':(OI)(CI)F *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F',
      '', SW_HIDE, ewWaitUntilTerminated, Rc) or (Rc <> 0) then
    Log('Data folder ACL not changed: icacls failed (' + IntToStr(Rc) + ')');
end;

{ L12: create the data folder as the user who started Setup (so that user owns it), before [Dirs]
  runs; if that fails, [Dirs] creates it and RestrictDataDir grants the user access. }
procedure CreateDataDirAsOriginalUser;
var
  Dir: String;
  Rc: Integer;
begin
  Dir := RemoveBackslashUnlessRoot(DataPage.Values[0]);
  if DirExists(Dir) then
    Exit;
  if not ExecAsOriginalUser(ExpandConstant('{cmd}'), '/d /c mkdir "' + Dir + '"', '',
      SW_HIDE, ewWaitUntilTerminated, Rc) or (Rc <> 0) then
    Log('Data folder not created as the original user (' + IntToStr(Rc) + ')');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    CreateDataDirAsOriginalUser;
  if CurStep = ssPostInstall then
    RestrictDataDir;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo + NewLine + NewLine +
    'Data folder:' + NewLine + Space + DataPage.Values[0];
  if MemoTasksInfo <> '' then
    Result := Result + NewLine + NewLine + MemoTasksInfo;
end;

{ ---------------- uninstall: the data folder is kept unless the user confirms }

{ L12: the uninstaller runs elevated, so its own localappdata may belong to another account. The
  folder is taken from [Uninstall] DataFolder (resolved at install time for the user who started
  Setup); an older install without it: only an explicit [Data] Folder path is used, a per-user
  %LOCALAPPDATA% value is not expanded here and the folder is not offered for deletion. }
function InitializeUninstall: Boolean;
var
  Ini: String;
begin
  Result := True;
  Ini := ExpandConstant('{app}\myrtana.ini');
  UninstDataDir := Trim(GetIniString('Uninstall', 'DataFolder', '', Ini));
  if UninstDataDir = '' then
  begin
    UninstDataDir := Trim(GetIniString('Data', 'Folder', '', Ini));
    if Pos('%', UninstDataDir) > 0 then
      UninstDataDir := '';
  end;
  if (UninstDataDir <> '') and (not IsAbsolutePath(UninstDataDir)) then
    UninstDataDir := '';
  UninstDataDir := RemoveBackslashUnlessRoot(UninstDataDir);
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep <> usPostUninstall then
    Exit;
  if (UninstDataDir = '') or (not DirExists(UninstDataDir)) then
    Exit;
  if CompareText(ExtractFileName(UninstDataDir), '{#DataDirName}') <> 0 then
    Exit;
  if SuppressibleMsgBox('Myrtana has been removed. Your data folder was kept:' + #13#10#13#10 +
      UninstDataDir + #13#10#13#10 +
      'It holds the list of your nodes and may hold node keys (keys.sqlite). ' +
      'A node cannot be restored without its keys or its recovery phrase.' + #13#10#13#10 +
      'Do you also want to DELETE the data folder? This cannot be undone.' + #13#10 +
      'Nodes in other folders (for example on a USB drive) are not touched.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2, IDNO) = IDYES then
  begin
    if not DelTree(UninstDataDir, True, True, True) then
      MsgBox('The data folder could not be deleted completely:' + #13#10 + UninstDataDir,
        mbError, MB_OK);
  end;
end;
