program TwoLok;

uses
  Vcl.Forms,
  MainForm in 'MainForm.pas' {frmMain},
  ConfirmForm in 'ConfirmForm.pas' {frmConfirm},
  Lok.Help in 'Lok.Help.pas',
  Ean.Crypto in '..\src\Ean.Crypto.pas',
  Ean.BCrypt in '..\src\Ean.BCrypt.pas',
  Ean.Suites in '..\src\Ean.Suites.pas',
  Lok.Argon2 in '..\src\Lok.Argon2.pas',
  Lok.Lzms in '..\src\Lok.Lzms.pas',
  Lok.Core in '..\src\Lok.Core.pas',
  Lok.Sfx in '..\src\Lok.Sfx.pas',
  Lok.Icon in '..\src\Lok.Icon.pas';

{$R 'TwoLok.res'}
{$R '..\assets\appicon.res'}

begin
  Application.Initialize;
  Application.MainFormOnTaskbar := True;
  Application.Title := 'TwoLok';
  { F1 anywhere opens the user guide page for the window in front }
  Application.OnMessage := THelpHandler.AppMessage;
  Application.CreateForm(TfrmMain, frmMain);
  Application.Run;
end.
