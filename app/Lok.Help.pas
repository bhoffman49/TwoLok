/// <summary>
///   The user guide: plain HTML pages (help\*.html + style.css in the source tree; the
///   same pages work on a web site, so links between them are relative and they load
///   nothing from the internet).  They are built into TwoLok.exe as RCDATA resources
///   (TwoLok.rc), so the program stays one file: F1 unpacks them to
///   %TEMP%\TwoLok-Help and opens the page for the window in front.  F1 is caught in Application.OnMessage (VCL's own
///   help system is not used), so it works whichever control has focus.
///   Same approach as CryptLok's OPD.Help.
///
///   Testing aid: with TWOLOK_HELP_LOG=<file>, ShowHelp writes the page it would open
///   to that file instead of starting the browser.
/// </summary>
unit Lok.Help;

interface

uses
  Winapi.Windows, System.Classes, Vcl.Forms;

const
  { page names (help\<name>.html) }
  HELP_INDEX = 'index';
  HELP_LOCK = 'lock';
  HELP_UNLOCK = 'unlock';
  HELP_SECURITY = 'security';
  HELP_QUESTIONS = 'questions';

/// <summary> Where the built-in pages are unpacked (%TEMP%\TwoLok-Help). </summary>
function HelpFolder: string;
/// <summary> The file for a topic; the contents page when the topic has no page of its
///   own; '' when the guide is missing. </summary>
function HelpFileFor(const ATopic: string): string;
/// <summary> The page for a TwoLok window class ('' = none of its own). </summary>
function HelpTopicForForm(const AClassName: string): string;
/// <summary> Opens the page for ATopic ('' = contents) in the browser; says so when the
///   guide is not there. </summary>
procedure ShowHelp(const ATopic: string = '');
/// <summary> The page for the window in front. </summary>
function ActiveHelpTopic: string;

type
  /// <summary> Install as Application.OnMessage: F1 anywhere in TwoLok opens ActiveHelpTopic. </summary>
  THelpHandler = class
    class procedure AppMessage(var Msg: TMsg; var Handled: Boolean);
  end;

implementation

uses
  System.SysUtils, System.IOUtils, Winapi.Messages, Winapi.ShellAPI;

const
  { file name and resource name of every page, as listed in TwoLok.rc }
  HelpFiles: array[0..5, 0..1] of string = (
    ('index.html', 'HLP_INDEX'), ('lock.html', 'HLP_LOCK'), ('unlock.html', 'HLP_UNLOCK'),
    ('security.html', 'HLP_SECURITY'), ('questions.html', 'HLP_QUESTIONS'), ('style.css', 'HLP_STYLE'));

function HelpFolder: string;
begin
  Result := TPath.Combine(TPath.GetTempPath, 'TwoLok-Help');
end;

{ Writes the built-in pages to HelpFolder (every time, so they always match this exe). }
function UnpackHelp: Boolean;
var
  I: Integer;
  RS: TResourceStream;
begin
  Result := False;
  try
    ForceDirectories(HelpFolder);
    for I := 0 to High(HelpFiles) do
    begin
      RS := TResourceStream.Create(HInstance, HelpFiles[I, 1], RT_RCDATA);
      try
        RS.SaveToFile(TPath.Combine(HelpFolder, HelpFiles[I, 0]));
      finally
        RS.Free;
      end;
    end;
    Result := True;
  except
    { a missing resource or an unwritable temp folder: ShowHelp says so }
  end;
end;

function HelpFileFor(const ATopic: string): string;
var
  Name: string;
  C: Char;
begin
  Name := LowerCase(Trim(ATopic));
  { a topic is a plain page name: never a path }
  for C in Name do
    if not CharInSet(C, ['a'..'z', '0'..'9', '-']) then
    begin
      Name := '';
      Break;
    end;
  if Name = '' then
    Name := HELP_INDEX;
  if not UnpackHelp then
    Exit('');
  Result := TPath.Combine(HelpFolder, Name + '.html');
  if not FileExists(Result) then
    Result := TPath.Combine(HelpFolder, HELP_INDEX + '.html');
  if not FileExists(Result) then
    Result := '';
end;

function HelpTopicForForm(const AClassName: string): string;
begin
  { the main window and its re-enter-passphrase box both belong to "Locking a file" }
  if SameText(AClassName, 'TfrmMain') or SameText(AClassName, 'TfrmConfirm') then
    Result := HELP_LOCK
  else
    Result := '';
end;

procedure ShowHelp(const ATopic: string);
var
  F, Log: string;
begin
  F := HelpFileFor(ATopic);
  Log := GetEnvironmentVariable('TWOLOK_HELP_LOG');
  if Log <> '' then
  begin
    TFile.AppendAllText(Log, ATopic + '=' + F + sLineBreak, TEncoding.UTF8);
    Exit;
  end;
  if F = '' then
  begin
    Application.MessageBox(PChar('Could not unpack the user guide to ' + HelpFolder + '.' + sLineBreak +
      sLineBreak + 'Check that the temp folder is writable and try again.'),
      'TwoLok Help', MB_OK or MB_ICONINFORMATION);
    Exit;
  end;
  ShellExecute(0, 'open', PChar(F), nil, nil, SW_SHOWNORMAL);
end;

function ActiveHelpTopic: string;
var
  I: Integer;
  F: TCustomForm;
begin
  { Screen.Forms lists the most recently active window first }
  for I := 0 to Screen.FormCount - 1 do
  begin
    F := Screen.Forms[I];
    if not F.Visible then
      Continue;
    Result := HelpTopicForForm(F.ClassName);
    if Result = '' then
      Result := F.HelpKeyword;
    if Result <> '' then
      Exit;
  end;
  Result := HELP_INDEX;
end;

class procedure THelpHandler.AppMessage(var Msg: TMsg; var Handled: Boolean);
begin
  if (Msg.message = WM_KEYDOWN) and (Msg.wParam = VK_F1) and (GetKeyState(VK_SHIFT) >= 0) and
     (GetKeyState(VK_CONTROL) >= 0) and (GetKeyState(VK_MENU) >= 0) then
  begin
    Handled := True;
    ShowHelp(ActiveHelpTopic);
  end;
end;

end.
