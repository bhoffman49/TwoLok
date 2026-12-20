/// <summary>
///   The window of a TwoLok self-extracting file: asks for both passphrases (or
///   both keyfiles), then extracts the payload appended to this very exe.
///   Built in code, no .dfm, so the stub stays one self-contained exe.
/// </summary>
unit StubForm;

interface

uses
  Winapi.Windows, Winapi.ShellAPI, System.SysUtils, System.Classes,
  Vcl.Graphics, Vcl.Forms, Vcl.Controls, Vcl.StdCtrls, Vcl.ComCtrls, Vcl.ExtCtrls,
  Vcl.Dialogs, Lok.Core, Lok.Sfx;

type
  TStubForm = class(TForm)
  private
    FOffset, FLen: Int64;
    FMode: TLokMode;
    FLblTitle, FLblInfo, FLblP1, FLblP2, FLblDest, FStatus, FOk1, FOk2: TLabel;
    FEdP1, FEdP2, FEdDest: TEdit;
    FBtnBrowseKey, FBtnBrowseKey2, FBtnBrowseDest, FBtnExtract, FBtnUnlock1, FBtnUnlock2: TButton;
    FEntered: array[1..2] of Boolean;
    FFailed: array[1..2] of Boolean;
    FChecked: Boolean;
    FFound, FBusy: Boolean;
    FProgress: TProgressBar;
    FPic: TImage;
    function Px(N: Integer): Integer;
    function AddLabel(const Text: string; X, Y, W: Integer): TLabel;
    function AddEdit(X, Y, W: Integer): TEdit;
    function AddButton(const Text: string; X, Y, W: Integer; Click: TNotifyEvent): TButton;
    procedure BrowseKeyClick(Sender: TObject);
    procedure BrowseDestClick(Sender: TObject);
    procedure ExtractClick(Sender: TObject);
    procedure UnlockClick(Sender: TObject);
    procedure PassEditChange(Sender: TObject);
    procedure CheckPair;
    procedure ApplyState;
    procedure StyleOk(L: TLabel);
    procedure LayoutKeyfile;
    procedure LayoutTwoKeyfiles;
    procedure LayoutPassphrase;
    procedure LoadLockPicture;
    procedure SetBusy(Busy: Boolean);
    procedure SetStatus(const S: string; IsError: Boolean = False);
  public
    constructor Create(AOwner: TComponent); override;
  end;

var
  StubWnd: TStubForm;

implementation

uses
  System.UITypes;

const
  { One passphrase cannot be checked on its own (that would let each be guessed
    separately), so a single one only shows "(Pending)". As soon as both are in,
    the pair is checked against the file: both turn "Accepted" or both "Failed". }
  OkText = '(Pending)';
  VerifiedText = 'Accepted ' + #$2713;
  FailText = 'Failed ' + #$2717;

function FormatBytes(N: Int64): string;
begin
  if N < 1024 then
    Result := Format('%d bytes', [N])
  else if N < 1024 * 1024 then
    Result := Format('%.1f KB', [N / 1024])
  else
    Result := Format('%.1f MB', [N / (1024 * 1024)]);
end;

function TStubForm.Px(N: Integer): Integer;
begin
  Result := MulDiv(N, Screen.PixelsPerInch, 96);
end;

function TStubForm.AddLabel(const Text: string; X, Y, W: Integer): TLabel;
begin
  Result := TLabel.Create(Self);
  Result.Parent := Self;
  Result.SetBounds(Px(X), Px(Y), Px(W), Px(19));
  Result.AutoSize := False;
  Result.WordWrap := True;
  Result.Caption := Text;
end;

procedure TStubForm.StyleOk(L: TLabel);
begin
  L.Alignment := taCenter;
  L.WordWrap := False;
  L.Font.Style := [fsBold];
  L.Font.Color := clGreen;
  L.Visible := False;
end;

function TStubForm.AddEdit(X, Y, W: Integer): TEdit;
begin
  Result := TEdit.Create(Self);
  Result.Parent := Self;
  Result.SetBounds(Px(X), Px(Y), Px(W), Px(27));
end;

function TStubForm.AddButton(const Text: string; X, Y, W: Integer;
  Click: TNotifyEvent): TButton;
begin
  Result := TButton.Create(Self);
  Result.Parent := Self;
  Result.SetBounds(Px(X), Px(Y), Px(W), Px(28));
  Result.Caption := Text;
  Result.OnClick := Click;
end;

constructor TStubForm.Create(AOwner: TComponent);
var
  Exe: string;
  Found: Boolean;
begin
  inherited CreateNew(AOwner);
  Exe := ParamStr(0);
  Caption := 'TwoLok - secure file';
  BorderStyle := bsSingle;
  BorderIcons := [biSystemMenu, biMinimize];
  Position := poScreenCenter;
  Font.Name := 'Segoe UI';
  Font.Size := 10;
  ClientWidth := Px(500);
  ClientHeight := Px(330);

  FLblTitle := AddLabel('Dual-Custody Access Control', 20, 12, 375);
  FLblTitle.Font.Style := [fsBold];
  FLblTitle.Font.Size := 15;
  FLblTitle.Font.Color := $005C4A3B;   { dark slate }
  FLblTitle.WordWrap := False;
  FLblTitle.Height := Px(30);
  FLblInfo := AddLabel('', 20, 44, 375);
  FLblInfo.Height := Px(40);
  LoadLockPicture;

  FLblP1 := AddLabel('', 20, 86, 460);
  FEdP1 := AddEdit(20, 106, 370);
  FEdP1.OnChange := PassEditChange;
  FBtnUnlock1 := AddButton('Unlock 1', 400, 105, 80, UnlockClick);
  FLblP2 := AddLabel('Second passphrase', 20, 140, 460);
  FEdP2 := AddEdit(20, 160, 370);
  FEdP2.OnChange := PassEditChange;
  FBtnUnlock2 := AddButton('Unlock 2', 400, 159, 80, UnlockClick);
  FBtnBrowseKey := AddButton('Browse...', 400, 105, 80, BrowseKeyClick);
  FBtnBrowseKey2 := AddButton('Browse...', 400, 159, 80, BrowseKeyClick);
  { Green mark that replaces an Unlock button once its passphrase is accepted. }
  FOk1 := AddLabel(OkText, 400, 110, 80);
  FOk2 := AddLabel(OkText, 400, 164, 80);
  StyleOk(FOk1);
  StyleOk(FOk2);

  FLblDest := AddLabel('Extract to folder', 20, 202, 460);
  FEdDest := AddEdit(20, 222, 370);
  FEdDest.Text := ExtractFilePath(Exe);
  FBtnBrowseDest := AddButton('Browse...', 400, 221, 80, BrowseDestClick);

  FBtnExtract := AddButton('Extract', 20, 262, 120, ExtractClick);
  FBtnExtract.Default := True;
  FProgress := TProgressBar.Create(Self);
  FProgress.Parent := Self;
  FProgress.SetBounds(Px(150), Px(266), Px(330), Px(18));
  FStatus := AddLabel('', 20, 296, 460);

  Found := False;
  FOffset := 0;
  FLen := 0;
  try
    Found := LokSfxFind(Exe, FOffset, FLen);
    if Found then
      FMode := LokSfxPeekMode(Exe, FOffset);
  except
    on E: Exception do
    begin
      Found := False;
      SetStatus(E.Message, True);
    end;
  end;

  if not Found then
  begin
    FLblTitle.Caption := 'TwoLok self-extracting stub';
    FLblInfo.Caption := 'There is nothing inside this file. It is only the empty shell that TwoLok builds locked files from.';
    FBtnBrowseKey2.Visible := False;
    FLblP1.Visible := False;
    FLblP2.Visible := False;
    FEdP1.Visible := False;
    FEdP2.Visible := False;
    FBtnBrowseKey.Visible := False;
    FBtnUnlock1.Visible := False;
    FBtnUnlock2.Visible := False;
    FLblDest.Visible := False;
    FEdDest.Visible := False;
    FBtnBrowseDest.Visible := False;
    FProgress.Visible := False;
    FFound := False;
    ApplyState;
    Exit;
  end;

  FFound := True;
  if FMode = lmPassphrases then
  begin
    FLblInfo.Caption := 'Both users need to enter their passphrases to decrypt this file.';
    FLblP1.Caption := 'First passphrase';
    FEdP1.PasswordChar := '*';
    FEdP2.PasswordChar := '*';
    FBtnBrowseKey.Visible := False;
    FBtnBrowseKey2.Visible := False;
    LayoutPassphrase;
  end
  else if FMode = lmTwoKeyFiles then
  begin
    FBtnUnlock1.Visible := False;
    FBtnUnlock2.Visible := False;
    FLblInfo.Caption := 'Use the pre-generated keys to unlock this file.';
    LayoutTwoKeyfiles;
  end
  else
  begin
    { single keyfile: only files made by TwoLok 1.0 build 01/02 }
    FBtnUnlock1.Visible := False;
    FBtnUnlock2.Visible := False;
    FBtnBrowseKey2.Visible := False;
    FLblInfo.Caption := 'This file opens with a keyfile.';
    FLblP1.Caption := 'Keyfile';
    FLblP2.Visible := False;
    FEdP2.Visible := False;
    FEdP1.Width := Px(370);
    LayoutKeyfile;
  end;
  SetStatus('Payload: ' + FormatBytes(FLen) + ' encrypted.');
  ApplyState;
end;

{ Two-passphrase mode: the hints inside the boxes replace the labels above them. }
procedure TStubForm.LayoutPassphrase;
begin
  FLblP1.Visible := False;
  FLblP2.Visible := False;
  FEdP1.TextHint := 'First passphrase';
  FEdP2.TextHint := 'Second passphrase';
  FEdP1.Top := Px(92);
  FBtnUnlock1.Top := Px(91);
  FOk1.Top := Px(96);
  FEdP2.Top := Px(126);
  FBtnUnlock2.Top := Px(125);
  FOk2.Top := Px(130);
  FLblDest.Top := Px(162);
  FEdDest.Top := Px(182);
  FBtnBrowseDest.Top := Px(181);
  FBtnExtract.Top := Px(222);
  FProgress.Top := Px(227);
  FStatus.Top := Px(260);
  ClientHeight := Px(288);
end;

{ Two-keyfile mode: same layout as the passphrases, with Browse buttons. }
procedure TStubForm.LayoutTwoKeyfiles;
begin
  LayoutPassphrase;
  FEdP1.TextHint := 'First key file (.2key)';
  FEdP2.TextHint := 'Second key file (.2key)';
  FBtnBrowseKey.Top := FBtnUnlock1.Top;
  FBtnBrowseKey2.Top := FBtnUnlock2.Top;
end;

{ Keyfile mode has only one field, so the lower half moves up to close the gap. }
procedure TStubForm.LayoutKeyfile;
begin
  FLblP1.Top := Px(90);
  FEdP1.Top := Px(112);
  FBtnBrowseKey.Top := Px(111);
  FLblDest.Top := Px(148);
  FEdDest.Top := Px(170);
  FBtnBrowseDest.Top := Px(169);
  FBtnExtract.Top := Px(210);
  FProgress.Top := Px(215);
  FStatus.Top := Px(248);
  ClientHeight := Px(276);
end;

{ The lock picture is embedded as a resource; WIC's cubic scaler keeps it smooth. }
procedure TStubForm.LoadLockPicture;
var
  RS: TResourceStream;
  Src, Scaled: TWICImage;
begin
  FPic := TImage.Create(Self);
  FPic.Parent := Self;
  FPic.SetBounds(Px(405), Px(6), Px(80), Px(80));
  FPic.Stretch := False;
  FPic.Center := True;
  try
    RS := TResourceStream.Create(HInstance, 'LOCKPIC', RT_RCDATA);
    try
      Src := TWICImage.Create;
      try
        Src.LoadFromStream(RS);
        Scaled := Src.CreateScaledCopy(Px(80), Px(80), wipmHighQualityCubic);
      finally
        Src.Free;
      end;
    finally
      RS.Free;
    end;
    FPic.Picture.Assign(Scaled);
    Scaled.Free;
  except
    FPic.Visible := False;
  end;
end;

procedure TStubForm.SetStatus(const S: string; IsError: Boolean);
begin
  FStatus.Caption := S;
  if IsError then
    FStatus.Font.Color := clMaroon
  else
    FStatus.Font.Color := clWindowText;
  FStatus.Update;
end;

procedure SetMark(L: TLabel; Failed, Checked: Boolean);
begin
  if Failed then
  begin
    L.Caption := FailText;
    L.Font.Color := clRed;
  end
  else
  begin
    if Checked then
    begin
      L.Caption := VerifiedText;
      L.Font.Color := clGreen;
    end
    else
    begin
      L.Caption := OkText;
      L.Font.Color := clGrayText;
    end;
  end;
end;

procedure TStubForm.ApplyState;
var
  Pass: Boolean;
begin
  Pass := FMode = lmPassphrases;
  FEdP1.Enabled := (not FBusy) and not (Pass and FEntered[1]);
  FEdP2.Enabled := (not FBusy) and not FEntered[2];
  FBtnUnlock1.Enabled := not FBusy;
  FBtnUnlock2.Enabled := not FBusy;
  if Pass then
  begin
    FBtnUnlock1.Visible := not (FEntered[1] or FFailed[1]);
    FBtnUnlock2.Visible := not (FEntered[2] or FFailed[2]);
  end;
  FOk1.Visible := Pass and (FEntered[1] or FFailed[1]);
  FOk2.Visible := Pass and (FEntered[2] or FFailed[2]);
  SetMark(FOk1, FFailed[1], FChecked);
  SetMark(FOk2, FFailed[2], FChecked);
  if Pass then
  begin
    if FEntered[1] then
    begin
      FLblP1.Caption := 'First passphrase - entered ' + Char($2713);
      FLblP1.Font.Color := clGreen;
    end
    else
    begin
      FLblP1.Caption := 'First passphrase';
      FLblP1.Font.Color := clWindowText;
    end;
    if FEntered[2] then
    begin
      FLblP2.Caption := 'Second passphrase - entered ' + Char($2713);
      FLblP2.Font.Color := clGreen;
    end
    else
    begin
      FLblP2.Caption := 'Second passphrase';
      FLblP2.Font.Color := clWindowText;
    end;
  end;
  FEdDest.Enabled := not FBusy;
  FBtnBrowseDest.Enabled := not FBusy;
  FBtnBrowseKey.Enabled := not FBusy;
  FBtnBrowseKey2.Enabled := not FBusy;
  FBtnExtract.Enabled := FFound and (not FBusy) and
    ((not Pass) or FChecked);
end;

procedure TStubForm.SetBusy(Busy: Boolean);
begin
  FBusy := Busy;
  if Busy then
    Screen.Cursor := crHourGlass
  else
    Screen.Cursor := crDefault;
  ApplyState;
end;

procedure TStubForm.UnlockClick(Sender: TObject);
var
  N: Integer;
  Ed: TEdit;
begin
  if Sender = FBtnUnlock1 then N := 1 else N := 2;
  if N = 1 then Ed := FEdP1 else Ed := FEdP2;
  if FEntered[N] then
    FEntered[N] := False
  else
  begin
    if Ed.Text = '' then
    begin
      SetStatus('Type the passphrase first, then press its Unlock button.', True);
      Exit;
    end;
    FEntered[N] := True;
    { a new attempt starts: clear both "Failed" marks so they cannot mix with this one }
    FFailed[1] := False;
    FFailed[2] := False;
  end;
  if FEntered[1] and FEntered[2] then
  begin
    CheckPair;
    Exit;
  end
  else if FEntered[1] then
    SetStatus('First passphrase entered. Waiting for the second person.')
  else if FEntered[2] then
    SetStatus('Second passphrase entered. Waiting for the first person.')
  else
    SetStatus('');
  ApplyState;
end;

{ Typing in a box that shows "Not accepted" brings its Unlock button back. }
procedure TStubForm.PassEditChange(Sender: TObject);
var
  N: Integer;
begin
  if Sender = FEdP1 then N := 1 else N := 2;
  if FFailed[N] and (TEdit(Sender).Text <> '') then
  begin
    FFailed[N] := False;
    ApplyState;
  end;
end;

{ Both passphrases are in: test the pair against the file now (header + first block,
  nothing is written), so the marks show the result before anyone presses Extract. }
procedure TStubForm.CheckPair;
var
  Ok: Boolean;
begin
  SetBusy(True);
  Ok := False;
  try
    SetStatus('Checking the passphrases...');
    Application.ProcessMessages;
    try
      LokCheckSfx(ParamStr(0), LokPassphraseKeys(FEdP1.Text, FEdP2.Text));
      Ok := True;
    except
      on E: ELokWrongKey do
        SetStatus('These two passphrases do not open this file. Both people enter theirs again.', True);
      on E: Exception do
        SetStatus(E.Message, True);
    end;
  finally
    if Ok then
    begin
      FChecked := True;
      SetStatus('Both passphrases are correct. Press Extract.');
    end
    else
    begin
      { The pair failed; there is no way (by design) to tell which one was wrong. }
      FEdP1.Clear;
      FEdP2.Clear;
      FEntered[1] := False;
      FEntered[2] := False;
      FFailed[1] := True;
      FFailed[2] := True;
      FChecked := False;
    end;
    SetBusy(False);
  end;
end;

procedure TStubForm.BrowseKeyClick(Sender: TObject);
var
  D: TOpenDialog;
begin
  D := TOpenDialog.Create(Self);
  try
    if FMode = lmTwoKeyFiles then
      if Sender = FBtnBrowseKey2 then
        D.Title := 'Choose the second key file'
      else
        D.Title := 'Choose the first key file'
    else
      D.Title := 'Choose the keyfile';
    D.Filter := 'Keyfiles (*.2key)|*.2key|All files (*.*)|*.*';
    if D.Execute then
      if Sender = FBtnBrowseKey2 then
        FEdP2.Text := D.FileName
      else
        FEdP1.Text := D.FileName;
  finally
    D.Free;
  end;
end;

procedure TStubForm.BrowseDestClick(Sender: TObject);
var
  D: TFileOpenDialog;
begin
  D := TFileOpenDialog.Create(Self);
  try
    D.Title := 'Extract to which folder?';
    D.Options := D.Options + [fdoPickFolders];
    if (FEdDest.Text <> '') and DirectoryExists(FEdDest.Text) then
      D.DefaultFolder := FEdDest.Text;
    if D.Execute then
      FEdDest.Text := D.FileName;
  finally
    D.Free;
  end;
end;

procedure TStubForm.ExtractClick(Sender: TObject);
var
  Keys: TLokKeys;
  Dest: string;
begin
  Dest := Trim(FEdDest.Text);
  if Dest = '' then
  begin
    SetStatus('Choose a folder to extract to.', True);
    Exit;
  end;

  try
    if FMode = lmPassphrases then
    begin
      if (FEdP1.Text = '') or (FEdP2.Text = '') then
      begin
        SetStatus('Both passphrases are needed.', True);
        Exit;
      end;
      Keys := LokPassphraseKeys(FEdP1.Text, FEdP2.Text);
    end
    else if FMode = lmTwoKeyFiles then
    begin
      if not (FileExists(FEdP1.Text) and FileExists(FEdP2.Text)) then
      begin
        SetStatus('Choose both key files.', True);
        Exit;
      end;
      Keys := LokTwoKeyFileKeys(LokReadKeyFile(FEdP1.Text), LokReadKeyFile(FEdP2.Text));
    end
    else
    begin
      if not FileExists(FEdP1.Text) then
      begin
        SetStatus('Choose the keyfile.', True);
        Exit;
      end;
      Keys := LokKeyFileKeys(LokReadKeyFile(FEdP1.Text));
    end;
  except
    on E: Exception do
    begin
      SetStatus(E.Message, True);
      Exit;
    end;
  end;

  SetBusy(True);
  try
    try
      SetStatus('Unlocking...');
      FProgress.Position := 0;
      FProgress.Style := pbstMarquee;
      Application.ProcessMessages;
      LokExtractSfx(ParamStr(0), Dest, Keys, False,
        procedure(Done, Total: Int64)
        begin
          SetStatus('Extracting... ' + FormatBytes(Done));
          Application.ProcessMessages;
        end);
      FProgress.Style := pbstNormal;
      FProgress.Position := FProgress.Max;
      FEdP1.Clear;
      FEdP2.Clear;
      FEntered[1] := False;
      FEntered[2] := False;
      FChecked := False;
      SetStatus('Done. Files extracted to ' + Dest);
      ShellExecute(0, 'open', PChar(Dest), nil, nil, SW_SHOWNORMAL);
    except
      on E: ELokWrongKey do
      begin
        FProgress.Style := pbstNormal;
        FProgress.Position := 0;
        if FMode = lmPassphrases then
        begin
          { Both people start again; the message never says which one was wrong. }
          FEdP1.Clear;
          FEdP2.Clear;
          FEntered[1] := False;
          FEntered[2] := False;
          FFailed[1] := True;
          FFailed[2] := True;
          FChecked := False;
          SetStatus('These two passphrases do not open this file. Both people enter theirs again.', True);
        end
        else if FMode = lmTwoKeyFiles then
          SetStatus('These two key files do not open this file.', True)
        else
          SetStatus('Wrong keyfile.', True);
      end;
      on E: Exception do
      begin
        FProgress.Style := pbstNormal;
        FProgress.Position := 0;
        SetStatus(E.Message, True);
      end;
    end;
  finally
    SetBusy(False);
  end;
end;

end.
