program LokStub;

{ The shell of a 2lok self-extracting file.  The creator copies this exe and
  appends the encrypted payload; on its own it only shows an "empty" notice. }

uses
  Vcl.Forms,
  StubForm in 'StubForm.pas',
  Ean.Crypto in '..\src\Ean.Crypto.pas',
  Ean.BCrypt in '..\src\Ean.BCrypt.pas',
  Ean.Suites in '..\src\Ean.Suites.pas',
  Lok.Argon2 in '..\src\Lok.Argon2.pas',
  Lok.Lzms in '..\src\Lok.Lzms.pas',
  Lok.Core in '..\src\Lok.Core.pas',
  Lok.Sfx in '..\src\Lok.Sfx.pas';

{$R 'LokStub.res'}
{$R '..\assets\appicon.res'}

begin
  Application.Initialize;
  Application.MainFormOnTaskbar := True;
  Application.Title := '2lok';
  Application.CreateForm(TStubForm, StubWnd);
  Application.Run;
end.
