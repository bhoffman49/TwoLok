/// <summary>
///   The TwoLok main window: pick a file or folder, lock it with two passphrases
///   (or two generated keyfiles) and build a self-extracting exe.
///   Layout follows the Lazarus mockup.
/// </summary>
unit MainForm;

interface

uses
  Winapi.Windows, Winapi.Messages, Winapi.ShellAPI, System.SysUtils, System.Classes, System.IOUtils,
  Vcl.Graphics, Vcl.Forms, Vcl.Controls, Vcl.StdCtrls, Vcl.ComCtrls,
  Vcl.ExtCtrls, Vcl.Dialogs, Vcl.Imaging.pngimage, System.Generics.Collections,
  Lok.Core, Lok.Sfx, Lok.Icon, ConfirmForm;

type
  TfrmMain = class(TForm)
    gbPass: TGroupBox;
    lblState1: TLabel;
    imgState1: TImage;
    edPass1: TEdit;
    imgLock1: TImage;
    btnLock1: TButton;
    lblState2: TLabel;
    imgState2: TImage;
    edPass2: TEdit;
    imgLock2: TImage;
    btnLock2: TButton;
    chkIni: TCheckBox;
    lblFolder: TLabel;
    edSource: TEdit;
    btnFile: TButton;
    btnBrowse: TButton;
    lvFiles: TListView;
    pbMain: TProgressBar;
    lblInfo: TLabel;
    gbEnc: TGroupBox;
    lblAlgorithm: TLabel;
    cbAlgorithm: TComboBox;
    chkKeyFile: TCheckBox;
    btnGenerate: TButton;
    edKeyName: TEdit;
    btnGenerate2: TButton;
    edKeyName2: TEdit;
    gbSfx: TGroupBox;
    lblName: TLabel;
    edExeName: TEdit;
    lblExt: TLabel;
    imgIcon: TImage;
    lblIconName: TLabel;
    btnIcon: TButton;
    cbCompress: TComboBox;
    btnEncrypt: TButton;
    imgHero: TImage;
    lblTitle: TLabel;
    lblSubtitle: TLabel;
    procedure FormCreate(Sender: TObject);
    procedure FormDestroy(Sender: TObject);
    procedure PassChange(Sender: TObject);
    procedure LockClick(Sender: TObject);
    procedure SourceExit(Sender: TObject);
    procedure FileClick(Sender: TObject);
    procedure BrowseClick(Sender: TObject);
    procedure FilesData(Sender: TObject; Item: TListItem);
    procedure KeyFileClick(Sender: TObject);
    procedure KeyGenClick(Sender: TObject);
    procedure EncryptClick(Sender: TObject);
    procedure IconClick(Sender: TObject);
    procedure IconResetClick(Sender: TObject);
  private
    FLocked: array[1..2] of Boolean;
    FItems: TArray<TLokFileInfo>;
    FSourcePath: string;
    FIconFile: string;
    FKeyPaths: array[1..2] of string;
    FIcons: TObjectDictionary<string, TWICImage>;
    procedure SetPic(Img: TImage; const ResName: string);
    function PassEdit(N: Integer): TEdit;
    procedure RefreshLockUi;
    procedure SetSource(const Path: string);
    procedure ShowDefaultIcon;
    procedure WMDropFiles(var Msg: TWMDropFiles); message WM_DROPFILES;
    procedure SetBusy(Busy: Boolean);
    procedure Say(const Msg: string; Kind: TMsgDlgType = mtInformation);
  public
    { For the UI render tool: puts a source in without dialogs. }
    procedure LoadSourceForShot(const Path: string);
    { For screenshots: 'pass' shows both passphrases locked, 'key' shows a made key file. }
    procedure ShotState(const State, ExeName: string);
  end;

const
  MinPassphraseLength = 8;

var
  frmMain: TfrmMain;

implementation

{$R *.dfm}

function FormatBytes(N: Int64): string;
begin
  if N < 1024 then
    Result := Format('%d bytes', [N])
  else if N < 1024 * 1024 then
    Result := Format('%.1f KB', [N / 1024])
  else if N < Int64(1024) * 1024 * 1024 then
    Result := Format('%.1f MB', [N / (1024 * 1024)])
  else
    Result := Format('%.2f GB', [N / (1024.0 * 1024 * 1024)]);
end;

{ --- setup -------------------------------------------------------------- }

{ The status and padlock pictures are 48 px PNGs shown at about 22-26 px.  Letting the
  TImage stretch them uses GDI's coarse scaler (grainy); WIC's high-quality cubic scaler
  gives smooth edges.  Scaled copies are cached per picture and control size. }
procedure TfrmMain.SetPic(Img: TImage; const ResName: string);
var
  Key: string;
  Scaled, Src: TWICImage;
  RS: TResourceStream;
begin
  Img.Stretch := False;
  Img.Proportional := False;
  Img.Center := True;
  Key := Format('%s@%dx%d', [ResName, Img.Width, Img.Height]);
  if not FIcons.TryGetValue(Key, Scaled) then
  begin
    RS := TResourceStream.Create(HInstance, ResName, RT_RCDATA);
    try
      Src := TWICImage.Create;
      try
        Src.LoadFromStream(RS);
        Scaled := Src.CreateScaledCopy(Img.Width, Img.Height, wipmHighQualityCubic);
      finally
        Src.Free;
      end;
    finally
      RS.Free;
    end;
    FIcons.Add(Key, Scaled);
  end;
  Img.Picture.Assign(Scaled);
end;

procedure TfrmMain.FormCreate(Sender: TObject);
begin
  FIcons := TObjectDictionary<string, TWICImage>.Create([doOwnsValues]);
  cbAlgorithm.Items.Add('AES-256-GCM (recommended)');
  cbAlgorithm.Items.Add('ChaCha20-Poly1305');
  cbAlgorithm.ItemIndex := 0;
  cbCompress.Items.Add('Compression: Normal (fast)');
  cbCompress.Items.Add('Compression: Maximum (smaller, slower)');
  cbCompress.ItemIndex := 0;
  { help is F1 only (Lok.Help, installed in TwoLok.dpr) }
  lblSubtitle.Width := imgHero.Left - 8 - lblSubtitle.Left;
  { Smallest default size; the user can still drag it larger to see more files. }
  Constraints.MinWidth := Width;
  Constraints.MinHeight := Height;
  SetPic(imgHero, 'LOCKPIC');
  ShowDefaultIcon;
  RefreshLockUi;
  DragAcceptFiles(Handle, True);
end;

procedure TfrmMain.FormDestroy(Sender: TObject);
begin
  FIcons.Free;
end;

procedure TfrmMain.Say(const Msg: string; Kind: TMsgDlgType);
begin
  MessageDlg(Msg, Kind, [mbOK], 0);
end;

function TfrmMain.PassEdit(N: Integer): TEdit;
begin
  if N = 1 then Result := edPass1 else Result := edPass2;
end;

{ --- passphrase locks --------------------------------------------------- }

procedure TfrmMain.RefreshLockUi;
var
  N: Integer;
  Keyfile: Boolean;
  Ed: TEdit;
  Lbl: TLabel;
  ImgS, ImgL: TImage;
  Btn: TButton;
begin
  Keyfile := chkKeyFile.Checked;
  for N := 1 to 2 do
  begin
    Ed := PassEdit(N);
    if N = 1 then
    begin
      Lbl := lblState1; ImgS := imgState1; ImgL := imgLock1; Btn := btnLock1;
    end
    else
    begin
      Lbl := lblState2; ImgS := imgState2; ImgL := imgLock2; Btn := btnLock2;
    end;
    if FLocked[N] then
    begin
      Lbl.Caption := 'Validated';
      SetPic(ImgS, 'CHECK');
      SetPic(ImgL, 'LOCKED');
      Btn.Caption := 'Locked';
    end
    else
    begin
      Lbl.Caption := 'Not validated';
      SetPic(ImgS, 'CROSS');
      SetPic(ImgL, 'UNLOCKED');
      Btn.Caption := 'Lock ' + IntToStr(N);
    end;
    Ed.Enabled := (not FLocked[N]) and (not Keyfile);
    { once locked, the passphrase stays until the program is made (or the window closes) }
    Btn.Enabled := (not Keyfile) and (not FLocked[N]);
  end;
end;

procedure TfrmMain.PassChange(Sender: TObject);
begin
  { A locked passphrase cannot be edited (its box is disabled), so nothing to do;
    kept as a hook for strength hints later. }
end;

procedure TfrmMain.LockClick(Sender: TObject);
var
  N, Other: Integer;
  Pass, Typed, Ord_: string;
begin
  if Sender = btnLock1 then N := 1 else N := 2;
  Other := 3 - N;
  if N = 1 then Ord_ := 'first' else Ord_ := 'second';

  if FLocked[N] then
  begin
    FLocked[N] := False;
    RefreshLockUi;
    PassEdit(N).SetFocus;
    Exit;
  end;

  Pass := PassEdit(N).Text;
  if Length(Pass) < MinPassphraseLength then
  begin
    Say(Format('The %s passphrase needs at least %d characters.', [Ord_, MinPassphraseLength]), mtWarning);
    Exit;
  end;
  if (PassEdit(Other).Text <> '') and (PassEdit(Other).Text = Pass) then
  begin
    Say('The two passphrases must be different - otherwise one person could open it alone.', mtWarning);
    Exit;
  end;

  if not AskReenter(Self, 'Re-enter ' + Ord_ + ' passphrase',
    'Re-enter the ' + Ord_ + ' passphrase to validate it.', Typed) then
    Exit;
  if Typed <> Pass then
  begin
    Say('That did not match what is in the ' + Ord_ + ' passphrase box.', mtWarning);
    Exit;
  end;
  FLocked[N] := True;
  RefreshLockUi;
end;

procedure TfrmMain.KeyFileClick(Sender: TObject);
begin
  edKeyName.Enabled := chkKeyFile.Checked;
  btnGenerate.Enabled := chkKeyFile.Checked;
  edKeyName2.Enabled := chkKeyFile.Checked;
  btnGenerate2.Enabled := chkKeyFile.Checked;
  RefreshLockUi;
end;

{ --- source ------------------------------------------------------------- }

procedure TfrmMain.SetSource(const Path: string);
var
  Total: Int64;
  Files, I: Integer;
  Base: string;
begin
  FSourcePath := '';
  FItems := nil;
  try
    FItems := LokEnumerate(Path, Total);
  except
    on E: Exception do
    begin
      lvFiles.Items.Count := 0;
      lblInfo.Caption := E.Message;
      Say('Could not read that ' + 'location:' + sLineBreak + Path + sLineBreak + sLineBreak + E.Message, mtWarning);
      Exit;
    end;
  end;
  FSourcePath := Path;
  edSource.Text := Path;
  lvFiles.Items.Count := Length(FItems);
  lvFiles.Invalidate;
  Files := 0;
  for I := 0 to High(FItems) do
    if not FItems[I].IsDir then
      Inc(Files);
  lblInfo.Caption := Format('%d file(s), %s in total.', [Files, FormatBytes(Total)]);
  if Files = 0 then
    lblInfo.Caption := 'That folder has no files in it (or none Windows would let TwoLok see).';
  pbMain.Position := 0;
  if Trim(edExeName.Text) = '' then
  begin
    Base := TPath.GetFileNameWithoutExtension(ExcludeTrailingPathDelimiter(Path));
    if Base = '' then
      Base := 'locked'
    else
      Base := Base + '-locked';
    edExeName.Text := Base;
  end;
end;

procedure TfrmMain.WMDropFiles(var Msg: TWMDropFiles);
var
  Buf: array[0..MAX_PATH * 4] of Char;
begin
  try
    if DragQueryFile(Msg.Drop, 0, Buf, Length(Buf)) > 0 then
      SetSource(ExcludeTrailingPathDelimiter(string(Buf)));
  finally
    DragFinish(Msg.Drop);
  end;
  Msg.Result := 0;
end;

procedure TfrmMain.LoadSourceForShot(const Path: string);
begin
  SetSource(Path);
end;

procedure TfrmMain.ShotState(const State, ExeName: string);
begin
  if ExeName <> '' then
    edExeName.Text := ExeName;
  if State = 'pass' then
  begin
    edPass1.Text := 'demo passphrase one';
    edPass2.Text := 'demo passphrase two';
    FLocked[1] := True;
    FLocked[2] := True;
  end
  else if State = 'key' then
  begin
    chkKeyFile.Checked := True;
    FKeyPaths[1] := 'G:\Demo\' + ExeName + '-key1.2key';
    FKeyPaths[2] := 'G:\Demo\' + ExeName + '-key2.2key';
    edKeyName.Text := FKeyPaths[1];
    edKeyName2.Text := FKeyPaths[2];
    KeyFileClick(nil);
  end;
  RefreshLockUi;
end;

procedure TfrmMain.SourceExit(Sender: TObject);
var
  P: string;
begin
  P := ExcludeTrailingPathDelimiter(Trim(edSource.Text));
  if (P <> '') and (not SameText(P, FSourcePath)) and (DirectoryExists(P) or FileExists(P)) then
    SetSource(P);
end;

procedure TfrmMain.FileClick(Sender: TObject);
var
  D: TOpenDialog;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Title := 'Choose the file to lock';
    D.Filter := 'All files (*.*)|*.*';
    if D.Execute then
      SetSource(D.FileName);
  finally
    D.Free;
  end;
end;

procedure TfrmMain.BrowseClick(Sender: TObject);
var
  D: TFileOpenDialog;
begin
  D := TFileOpenDialog.Create(Self);
  try
    D.Title := 'Choose the folder to lock';
    D.Options := D.Options + [fdoPickFolders, fdoPathMustExist];
    if (FSourcePath <> '') and DirectoryExists(ExtractFilePath(FSourcePath)) then
      D.DefaultFolder := ExtractFilePath(FSourcePath);
    if D.Execute then
      SetSource(ExcludeTrailingPathDelimiter(D.FileName));
  finally
    D.Free;
  end;
end;

procedure TfrmMain.FilesData(Sender: TObject; Item: TListItem);
var
  F: TLokFileInfo;
begin
  if (Item.Index < 0) or (Item.Index > High(FItems)) then
    Exit;
  F := FItems[Item.Index];
  if F.IsDir then
  begin
    Item.Caption := StringReplace(F.Rel, '/', '\', [rfReplaceAll]) + '\';
    Item.SubItems.Add('folder');
  end
  else
  begin
    Item.Caption := StringReplace(F.Rel, '/', '\', [rfReplaceAll]);
    Item.SubItems.Add(FormatBytes(F.Size));
  end;
end;

{ --- icon --------------------------------------------------------------- }

procedure TfrmMain.ShowDefaultIcon;
var
  H: HICON;
begin
  H := LoadImage(HInstance, 'MAINICON', IMAGE_ICON, 32, 32, 0);
  if H <> 0 then
    imgIcon.Picture.Icon.Handle := H;
  lblIconName.Caption := 'Default Icon';
end;

procedure TfrmMain.IconClick(Sender: TObject);
var
  D: TOpenDialog;
  Msg: string;
begin
  D := TOpenDialog.Create(Self);
  try
    D.Title := 'Choose an icon for the locked program';
    D.Filter := 'Icons (*.ico)|*.ico';
    if not D.Execute then
      Exit;
    if not LokIconFileOk(D.FileName, Msg) then
    begin
      Say(Msg, mtWarning);
      Exit;
    end;
    try
      imgIcon.Picture.Icon.LoadFromFile(D.FileName);
    except
      on E: Exception do
      begin
        Say('Windows could not read that icon: ' + E.Message, mtWarning);
        Exit;
      end;
    end;
    FIconFile := D.FileName;
    lblIconName.Caption := ExtractFileName(D.FileName);
  finally
    D.Free;
  end;
end;

procedure TfrmMain.IconResetClick(Sender: TObject);
begin
  FIconFile := '';
  ShowDefaultIcon;
end;

{ --- generate ----------------------------------------------------------- }

procedure TfrmMain.SetBusy(Busy: Boolean);
begin
  Enabled := not Busy;
  if Busy then
    Screen.Cursor := crHourGlass
  else
    Screen.Cursor := crDefault;
end;

procedure TfrmMain.KeyGenClick(Sender: TObject);
var
  Dlg: TSaveDialog;
  Path, Base: string;
  N: Integer;
begin
  if Sender = btnGenerate2 then N := 2 else N := 1;
  Base := Trim(edExeName.Text);
  if Base = '' then
    Base := 'locked';
  Dlg := TSaveDialog.Create(Self);
  try
    Dlg.Title := Format('Save key file %d as', [N]);
    Dlg.DefaultExt := '2key';
    Dlg.Filter := 'TwoLok key file (*.2key)|*.2key';
    { No overwrite prompt: replacing a key file would make anything locked with it unopenable. }
    Dlg.Options := [ofPathMustExist, ofHideReadOnly];
    Dlg.FileName := Format('%s-key%d.2key', [Base, N]);
    if FSourcePath <> '' then
      Dlg.InitialDir := ExtractFilePath(FSourcePath);
    if not Dlg.Execute then
      Exit;
    Path := Dlg.FileName;
  finally
    Dlg.Free;
  end;
  if ExtractFileExt(Path) = '' then
    Path := Path + '.2key';
  if FileExists(Path) then
  begin
    Say('That key file already exists and will not be overwritten. Choose a new name.', mtWarning);
    Exit;
  end;
  try
    LokMakeKeyFile(Path);
  except
    on E: Exception do
    begin
      Say(E.Message, mtError);
      Exit;
    end;
  end;
  FKeyPaths[N] := Path;
  if N = 1 then edKeyName.Text := Path else edKeyName2.Text := Path;
  if (FKeyPaths[3 - N] <> '') and FileExists(FKeyPaths[3 - N]) then
    Say(Format('Key file %d created:', [N]) + sLineBreak + Path + sLineBreak + sLineBreak +
      'Both key files are ready. Now press "Encrypt and create the locked program". ' +
      'Afterwards, give one key file to the other person (a USB stick works) and keep the two apart.')
  else
    Say(Format('Key file %d created:', [N]) + sLineBreak + Path + sLineBreak + sLineBreak +
      Format('Now press Key %d to make the other one.', [3 - N]));
end;

{ The self-extracting shell lives inside this exe as a resource; LokBuildSfx needs it
  as a file, so it is written to a throw-away temp file for the duration of the build. }
function ExtractStubToTemp: string;
var
  RS: TResourceStream;
  FS: TFileStream;
begin
  Result := TPath.Combine(TPath.GetTempPath, 'lokstub_' + TGUID.NewGuid.ToString.Replace('{', '').Replace('}', '') + '.exe');
  RS := TResourceStream.Create(HInstance, 'LOKSTUB', RT_RCDATA);
  try
    FS := TFileStream.Create(Result, fmCreate);
    try
      FS.CopyFrom(RS, 0);
    finally
      FS.Free;
    end;
  finally
    RS.Free;
  end;
end;

procedure TfrmMain.EncryptClick(Sender: TObject);
var
  Src, ExeName, OutFile, OutDir, KeyPath, KeyPath2, StubExe, AutoPath, Cipher, Msg: string;
  SrcFull, OutFull: string;
  Keys: TLokKeys;
  KeyBytes, KeyBytes2: TBytes;
  WantAuto, AutoWritten: Boolean;
  TempStub: string;
  Dlg: TSaveDialog;
  Report: string;
  Compression: TLokCompression;
begin
  Src := ExcludeTrailingPathDelimiter(Trim(edSource.Text));
  if (Src = '') or not (DirectoryExists(Src) or FileExists(Src)) then
  begin
    Say('Choose the file or folder to lock first.', mtWarning);
    Exit;
  end;
  if not SameText(Src, FSourcePath) then
    SetSource(Src);

  if chkKeyFile.Checked then
  begin
    if (FKeyPaths[1] = '') or not FileExists(FKeyPaths[1]) or
       (FKeyPaths[2] = '') or not FileExists(FKeyPaths[2]) then
    begin
      Say('Press Key 1 and Key 2 first to create both key files.', mtWarning);
      Exit;
    end;
  end
  else
    if not (FLocked[1] and FLocked[2]) then
    begin
      Say('Both passphrases must be validated first: type each one, press its Lock button, and re-enter it.', mtWarning);
      Exit;
    end;

  ExeName := Trim(edExeName.Text);
  if SameText(ExtractFileExt(ExeName), '.exe') then
    ExeName := ChangeFileExt(ExeName, '');
  if ExeName = '' then
    ExeName := 'locked';
  if not TPath.HasValidFileNameChars(ExeName, False) then
  begin
    Say('That name has characters Windows does not allow in a file name.', mtWarning);
    Exit;
  end;

  TempStub := '';
  if (FIconFile <> '') and not LokIconFileOk(FIconFile, Msg) then
  begin
    Say(Msg, mtWarning);
    Exit;
  end;

  Dlg := TSaveDialog.Create(Self);
  try
    Dlg.Title := 'Save the locked program as';
    Dlg.DefaultExt := 'exe';
    Dlg.Filter := 'Locked program (*.exe)|*.exe';
    Dlg.Options := [ofOverwritePrompt, ofPathMustExist, ofHideReadOnly];
    Dlg.FileName := ExeName + '.exe';
    Dlg.InitialDir := ExtractFilePath(Src);
    if not Dlg.Execute then
      Exit;
    OutFile := Dlg.FileName;
  finally
    Dlg.Free;
  end;
  if not SameText(ExtractFileExt(OutFile), '.exe') then
    OutFile := OutFile + '.exe';

  SrcFull := ExpandFileName(Src);
  OutFull := ExpandFileName(OutFile);
  if SameText(SrcFull, OutFull) or
     (DirectoryExists(Src) and SameText(Copy(OutFull, 1, Length(SrcFull) + 1), SrcFull + '\')) then
  begin
    Say('The locked program cannot be saved inside the folder it is locking. Pick another place.', mtWarning);
    Exit;
  end;
  OutDir := ExtractFilePath(OutFull);

  KeyPath := '';
  KeyPath2 := '';
  if chkKeyFile.Checked then
  begin
    KeyPath := FKeyPaths[1];
    KeyPath2 := FKeyPaths[2];
  end;

  AutoPath := OutDir + 'autorun.inf';
  WantAuto := chkIni.Checked;
  AutoWritten := False;

  Cipher := LokCipherAesGcm;
  if cbAlgorithm.ItemIndex = 1 then
    Cipher := LokCipherChaCha;
  Compression := lcNormal;
  if cbCompress.ItemIndex = 1 then
    Compression := lcMaximum;

  SetBusy(True);
  try
    try
      lblInfo.Caption := 'Locking... (deriving keys, this takes a moment)';
      pbMain.Max := 1000;
      pbMain.Position := 0;
      Application.ProcessMessages;

      TempStub := ExtractStubToTemp;
      StubExe := TempStub;

      if chkKeyFile.Checked then
      begin
        KeyBytes := LokReadKeyFile(KeyPath);
        KeyBytes2 := LokReadKeyFile(KeyPath2);
        Keys := LokTwoKeyFileKeys(KeyBytes, KeyBytes2);
      end
      else
        Keys := LokPassphraseKeys(edPass1.Text, edPass2.Text);

      LokBuildSfx(StubExe, Src, OutFull, Keys, Cipher, LokDefaultIterations,
        procedure(Done, Total: Int64)
        begin
          if Total > 0 then
            pbMain.Position := Integer((Done * 1000) div Total);
          Application.ProcessMessages;
        end,
        FIconFile, Compression);
      pbMain.Position := pbMain.Max;

      if WantAuto then
      begin
        if FileExists(AutoPath) then
          AutoWritten := False
        else
        begin
          TFile.WriteAllText(AutoPath,
            '[AutoRun]' + sLineBreak +
            'open=' + ExtractFileName(OutFull) + sLineBreak +
            'icon=' + ExtractFileName(OutFull) + sLineBreak +
            'label=' + ExeName + sLineBreak, TEncoding.ANSI);
          AutoWritten := True;
        end;
      end;

      Report := 'Locked program saved to:' + sLineBreak + OutFull;
      if KeyPath <> '' then
        Report := Report + sLineBreak + sLineBreak + 'Locked with key files:' + sLineBreak + KeyPath +
          sLineBreak + KeyPath2 + sLineBreak + sLineBreak +
          'Both key files are needed to open it. Give one to the other person (a USB stick works) ' +
          'and keep the two apart - anyone holding the program and both key files can open it.';
      if WantAuto then
      begin
        if AutoWritten then
          Report := Report + sLineBreak + sLineBreak +
            'autorun.inf written. Note: current Windows versions do not auto-run programs from USB drives; ' +
            'it only sets the drive''s icon and label.'
        else
          Report := Report + sLineBreak + sLineBreak +
            'An autorun.inf already exists in that folder, so it was left alone.';
      end;
      lblInfo.Caption := 'Done: ' + ExtractFileName(OutFull);
      Say(Report);

      { Do not leave the passphrases sitting in the boxes. }
      edPass1.Clear;
      edPass2.Clear;
      FLocked[1] := False;
      FLocked[2] := False;
      RefreshLockUi;
    except
      on E: Exception do
      begin
        lblInfo.Caption := 'Failed.';
        pbMain.Position := 0;
        Say(E.Message, mtError);
      end;
    end;
  finally
    if TempStub <> '' then
      DeleteFile(TempStub);
    SetBusy(False);
  end;
end;

end.
