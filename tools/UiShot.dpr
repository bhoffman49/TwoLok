program UiShot;

{ Renders the main window to a PNG so the layout can be checked without a screen.
  UiShot <out.png> [source file or folder] }

uses
  Winapi.Windows,
  System.SysUtils,
  Vcl.Forms,
  Vcl.Graphics,
  Vcl.Imaging.pngimage,
  MainForm in '..\app\MainForm.pas' {frmMain},
  ConfirmForm in '..\app\ConfirmForm.pas' {frmConfirm},
  Lok.Help in '..\app\Lok.Help.pas',
  Ean.Crypto in '..\src\Ean.Crypto.pas',
  Ean.BCrypt in '..\src\Ean.BCrypt.pas',
  Ean.Suites in '..\src\Ean.Suites.pas',
  Lok.Argon2 in '..\src\Lok.Argon2.pas',
  Lok.Lzms in '..\src\Lok.Lzms.pas',
  Lok.Core in '..\src\Lok.Core.pas',
  Lok.Sfx in '..\src\Lok.Sfx.pas',
  Lok.Icon in '..\src\Lok.Icon.pas';

{$R '..\app\TwoLok.res'}
{$R '..\assets\appicon.res'}

var
  I: Integer;
  Bmp: TBitmap;
  Png: TPngImage;
begin
  Application.Initialize;
  Application.CreateForm(TfrmMain, frmMain);
  if ParamCount >= 2 then
    frmMain.LoadSourceForShot(ParamStr(2));
  if ParamCount >= 3 then
    frmMain.ShotState(ParamStr(3), ParamStr(4));
  if ParamCount >= 5 then
    frmMain.ClientHeight := frmMain.ClientHeight + StrToIntDef(ParamStr(5), 0);
  frmMain.Show;
  Application.ProcessMessages;
  if ParamCount >= 6 then
  begin
    { live mode: stay open so the real window can be screen-captured }
    for I := 1 to 80 do
    begin
      Application.ProcessMessages;
      Sleep(50);
    end;
    Exit;
  end;
  Bmp := frmMain.GetFormImage;
  try
    Png := TPngImage.Create;
    try
      Png.Assign(Bmp);
      Png.SaveToFile(ParamStr(1));
    finally
      Png.Free;
    end;
  finally
    Bmp.Free;
  end;
end.
