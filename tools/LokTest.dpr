program LokTest;

{$APPTYPE CONSOLE}

uses
  Winapi.Windows, System.SysUtils, System.Classes, System.IOUtils,
  Ean.Crypto in '..\src\Ean.Crypto.pas',
  Ean.BCrypt in '..\src\Ean.BCrypt.pas',
  Ean.Suites in '..\src\Ean.Suites.pas',
  Lok.Argon2 in '..\src\Lok.Argon2.pas',
  Lok.Lzms in '..\src\Lok.Lzms.pas',
  Lok.Core in '..\src\Lok.Core.pas',
  Lok.Sfx in '..\src\Lok.Sfx.pas',
  Lok.Icon in '..\src\Lok.Icon.pas';

const
  HeaderSizeForTest = 58;

var
  Fails, Passes: Integer;
  Work: string;

procedure Check(Cond: Boolean; const Name: string);
begin
  if Cond then
  begin
    Inc(Passes);
    Writeln('  ok    ', Name);
  end
  else
  begin
    Inc(Fails);
    Writeln('  FAIL  ', Name);
  end;
end;

procedure WriteRandomFile(const FileName: string; Size: Integer);
var
  B: TBytes;
begin
  B := EanRandom(Size);
  TFile.WriteAllBytes(FileName, B);
end;

function SameFile(const A, B: string): Boolean;
var
  X, Y: TBytes;
begin
  X := TFile.ReadAllBytes(A);
  Y := TFile.ReadAllBytes(B);
  Result := (Length(X) = Length(Y)) and ((Length(X) = 0) or CompareMem(@X[0], @Y[0], Length(X)));
end;

function Encrypt(const Src: string; const Keys: TLokKeys; const Cipher: string): TBytes;
var
  MS: TBytesStream;
begin
  MS := TBytesStream.Create;
  try
    LokEncrypt(Src, MS, Keys, Cipher, EanMinIterations);
    Result := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
end;

{ Returns '' on success, else the exception class name. }
function HexOf(const B: TBytes): string;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to High(B) do
    Result := Result + LowerCase(IntToHex(B[I], 2));
end;

function Filled(N: Integer; V: Byte): TBytes;
begin
  SetLength(Result, N);
  FillChar(Result[0], N, V);
end;

function TryDecrypt(const Data: TBytes; const Dest: string; const Keys: TLokKeys): string;
var
  MS: TBytesStream;
begin
  Result := '';
  MS := TBytesStream.Create(Data);
  try
    try
      LokDecrypt(MS, Dest, Keys);
    except
      on E: Exception do
        Result := E.ClassName;
    end;
  finally
    MS.Free;
  end;
end;

procedure TestRoundTrip(const Cipher: string);
var
  Src, Out1, Sub: string;
  Data: TBytes;
  Keys: TLokKeys;
begin
  Writeln('Round trip, ', Cipher);
  Src := TPath.Combine(Work, 'src_' + Cipher);
  Sub := TPath.Combine(Src, 'sub dir');
  ForceDirectories(Sub);
  ForceDirectories(TPath.Combine(Src, 'emptydir'));
  WriteRandomFile(TPath.Combine(Src, 'small.bin'), 1000);
  WriteRandomFile(TPath.Combine(Src, 'empty.bin'), 0);
  WriteRandomFile(TPath.Combine(Sub, 'big.bin'), 300000);
  WriteRandomFile(TPath.Combine(Sub, 'exact.bin'), 65536);
  TFile.WriteAllText(TPath.Combine(Sub, 'unicode-' + #$00E9 + '.txt'), 'hello');

  Keys := LokPassphraseKeys('first passphrase', 'second passphrase');
  Data := Encrypt(Src, Keys, Cipher);
  Out1 := TPath.Combine(Work, 'out_' + Cipher);
  Check(TryDecrypt(Data, Out1, Keys) = '', 'decrypts with both passphrases');
  Out1 := TPath.Combine(Out1, ExtractFileName(Src));
  Check(SameFile(TPath.Combine(Src, 'small.bin'), TPath.Combine(Out1, 'small.bin')), 'small file identical');
  Check(SameFile(TPath.Combine(Src, 'empty.bin'), TPath.Combine(Out1, 'empty.bin')), 'empty file identical');
  Check(SameFile(TPath.Combine(Sub, 'big.bin'), TPath.Combine(Out1, 'sub dir\big.bin')), 'multi-chunk file identical');
  Check(SameFile(TPath.Combine(Sub, 'exact.bin'), TPath.Combine(Out1, 'sub dir\exact.bin')), 'exact-chunk-size file identical');
  Check(DirectoryExists(TPath.Combine(Out1, 'emptydir')), 'empty folder kept');
  Check(FileExists(TPath.Combine(Out1, 'sub dir\unicode-' + #$00E9 + '.txt')), 'unicode name kept');
end;

procedure TestWrongKeys;
var
  Src, Dest: string;
  Data: TBytes;
  Keys: TLokKeys;
begin
  Writeln('Wrong credentials');
  Src := TPath.Combine(Work, 'single.bin');
  WriteRandomFile(Src, 5000);
  Data := Encrypt(Src, LokPassphraseKeys('alpha one', 'bravo two'), LokCipherAesGcm);
  Dest := TPath.Combine(Work, 'wrong');

  Check(TryDecrypt(Data, Dest, LokPassphraseKeys('alpha one', 'bravo two')) = '', 'correct passphrases work (single file)');
  Check(FileExists(TPath.Combine(Dest, 'single.bin')), 'single file lands in target folder');
  Check(TryDecrypt(Data, Dest + '1', LokPassphraseKeys('alpha one', 'WRONG')) = 'ELokWrongKey', 'wrong second passphrase rejected');
  Check(TryDecrypt(Data, Dest + '2', LokPassphraseKeys('WRONG', 'bravo two')) = 'ELokWrongKey', 'wrong first passphrase rejected');
  Check(TryDecrypt(Data, Dest + '3', LokPassphraseKeys('bravo two', 'alpha one')) = 'ELokWrongKey', 'swapped passphrases rejected');
  Check(TryDecrypt(Data, Dest + '4', LokPassphraseKeys('alpha one', 'alpha one')) = 'ELokWrongKey', 'one passphrase twice rejected');
  Check(not DirectoryExists(Dest + '1') or (Length(TDirectory.GetFiles(Dest + '1', '*', TSearchOption.soAllDirectories)) = 0), 'nothing written on wrong key');

  Keys := LokKeyFileKeys(EanRandom(64));
  Check(TryDecrypt(Data, Dest + '5', Keys) = 'ELokError', 'keyfile cannot open a passphrase file');
end;

procedure TestSamePass;
var
  MS: TBytesStream;
  Res: string;
begin
  Writeln('Same passphrase twice is refused when encrypting');
  MS := TBytesStream.Create;
  try
    Res := '';
    try
      LokEncrypt(TPath.Combine(Work, 'single.bin'), MS, LokPassphraseKeys('same', 'same'),
        LokCipherAesGcm, EanMinIterations);
    except
      on E: ELokError do
        Res := 'ELokError';
    end;
    Check(Res = 'ELokError', 'encrypt refuses identical passphrases');
    Res := '';
    try
      LokEncrypt(TPath.Combine(Work, 'single.bin'), MS, LokPassphraseKeys('only one', ''),
        LokCipherAesGcm, EanMinIterations);
    except
      on E: ELokError do
        Res := 'ELokError';
    end;
    Check(Res = 'ELokError', 'encrypt refuses an empty passphrase');
  finally
    MS.Free;
  end;
end;

procedure TestKeyFile;
var
  Src, KF, Dest: string;
  Data, Key: TBytes;
begin
  Writeln('Keyfile mode');
  Src := TPath.Combine(Work, 'single.bin');
  KF := TPath.Combine(Work, 'test.2key');
  LokMakeKeyFile(KF);
  Key := LokReadKeyFile(KF);
  Check(Length(Key) = LokKeyFileBytes, 'keyfile has the expected size');
  Check(TryDecrypt(nil, Dest, LokKeyFileKeys(Key)) <> '', 'empty input rejected');
  Data := Encrypt(Src, LokKeyFileKeys(Key), LokCipherChaCha);
  Dest := TPath.Combine(Work, 'kf_out');
  Check(TryDecrypt(Data, Dest, LokKeyFileKeys(Key)) = '', 'keyfile opens it');
  Check(SameFile(Src, TPath.Combine(Dest, 'single.bin')), 'content identical');
  Check(TryDecrypt(Data, Dest + '1', LokKeyFileKeys(EanRandom(64))) = 'ELokWrongKey', 'a different keyfile is rejected');
  Check(TryDecrypt(Data, Dest + '2', LokPassphraseKeys('a', 'b')) = 'ELokError', 'passphrases cannot open a keyfile file');
end;

procedure TestTwoKeyFiles;
var
  Src, KF1, KF2, Dest: string;
  Data, K1, K2: TBytes;
begin
  Writeln('Two-keyfile mode');
  Src := TPath.Combine(Work, 'single.bin');
  KF1 := TPath.Combine(Work, 'two_a.2key');
  KF2 := TPath.Combine(Work, 'two_b.2key');
  LokMakeKeyFile(KF1);
  LokMakeKeyFile(KF2);
  K1 := LokReadKeyFile(KF1);
  K2 := LokReadKeyFile(KF2);
  Data := Encrypt(Src, LokTwoKeyFileKeys(K1, K2), LokCipherAesGcm);
  Dest := TPath.Combine(Work, 'two_out');
  Check(TryDecrypt(Data, Dest, LokTwoKeyFileKeys(K1, K2)) = '', 'both keyfiles open it');
  Check(SameFile(Src, TPath.Combine(Dest, 'single.bin')), 'content identical');
  Check(TryDecrypt(Data, Dest + '1', LokTwoKeyFileKeys(K2, K1)) = '', 'keyfiles in either order open it');
  Check(TryDecrypt(Data, Dest + '2', LokTwoKeyFileKeys(K1, EanRandom(64))) = 'ELokWrongKey', 'first keyfile with a stranger is rejected');
  Check(TryDecrypt(Data, Dest + '3', LokTwoKeyFileKeys(EanRandom(64), K2)) = 'ELokWrongKey', 'second keyfile with a stranger is rejected');
  Check(TryDecrypt(Data, Dest + '4', LokTwoKeyFileKeys(K1, K1)) = 'ELokError', 'same keyfile twice is refused');
  Check(TryDecrypt(Data, Dest + '5', LokKeyFileKeys(K1)) = 'ELokError', 'one keyfile alone cannot open it');
  Check(TryDecrypt(Data, Dest + '6', LokPassphraseKeys('a', 'b')) = 'ELokError', 'passphrases cannot open it');
end;

procedure TestArgon2;
var
  Src, Dest: string;
  Data: TBytes;
  Keys: TLokKeys;
  SaveMem, SavePasses, SaveLanes: Cardinal;
begin
  Writeln('Argon2id');
  Check(HexOf(Blake2b(TEncoding.ASCII.GetBytes('abc'), 64)) =
    'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
    'BLAKE2b-512("abc") matches RFC 7693');
  Check(HexOf(Argon2id(Filled(32, 1), Filled(16, 2), 3, 32, 4, 32, Filled(8, 3), Filled(12, 4))) =
    '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659',
    'Argon2id matches the RFC 9106 test vector');

  Src := TPath.Combine(Work, 'single.bin');
  Keys := LokPassphraseKeys('argon one', 'argon two');
  { once at the real cost (64 MiB, 3 passes, 4 lanes), the rest of the tests run cheap }
  SaveMem := LokArgonMemKiB; SavePasses := LokArgonPasses; SaveLanes := LokArgonLanes;
  LokArgonMemKiB := 65536; LokArgonPasses := 3; LokArgonLanes := 4;
  try
    Data := Encrypt(Src, Keys, LokCipherAesGcm);
  finally
    LokArgonMemKiB := SaveMem; LokArgonPasses := SavePasses; LokArgonLanes := SaveLanes;
  end;
  Check((Data[4] = 3) and (Data[52] = 1), 'passphrase files are marked Argon2id');
  Dest := TPath.Combine(Work, 'argon_out');
  Check(TryDecrypt(Data, Dest, Keys) = '', 'full-cost Argon2id file opens');
  Check(TryDecrypt(Data, Dest + '1', LokPassphraseKeys('argon one', 'nope')) = 'ELokWrongKey', 'full-cost Argon2id rejects a wrong passphrase');
  Data[53] := $FF; Data[54] := $FF; Data[55] := $FF; Data[56] := $7F;   { ask for ~2 TB of memory }
  Check(TryDecrypt(Data, Dest + '2', Keys) = 'ELokError', 'absurd Argon2id memory in the header is refused');

  LokUseArgon2 := False;
  try
    Data := Encrypt(Src, Keys, LokCipherChaCha);
  finally
    LokUseArgon2 := True;
  end;
  Check(Data[52] = 0, 'PBKDF2 can still be written (format 3, kdf 0)');
  Check(TryDecrypt(Data, Dest + '3', Keys) = '', 'PBKDF2 passphrase file opens');
end;

procedure TestTamper;
var
  Src: string;
  Data, Bad: TBytes;
  Keys: TLokKeys;
  Res: string;
begin
  Writeln('Tampering');
  Src := TPath.Combine(Work, 'big_for_tamper.bin');
  WriteRandomFile(Src, 200000);
  Keys := LokPassphraseKeys('tamper one', 'tamper two');
  Data := Encrypt(Src, Keys, LokCipherAesGcm);

  Bad := Copy(Data);
  Bad[10] := Bad[10] xor 1;
  Check(TryDecrypt(Bad, Work + '\t1', Keys) <> '', 'edited header detected');

  Bad := Copy(Data);
  Bad[HeaderSizeForTest + 20] := Bad[HeaderSizeForTest + 20] xor 1;
  Res := TryDecrypt(Bad, Work + '\t2', Keys);
  Check(Res <> '', 'edited first chunk detected: ' + Res);

  Bad := Copy(Data);
  Bad[High(Bad) - 5] := Bad[High(Bad) - 5] xor 1;
  Res := TryDecrypt(Bad, Work + '\t3', Keys);
  Check(Res <> '', 'edited last chunk detected: ' + Res);

  Bad := Copy(Data, 0, Length(Data) - 100);
  Res := TryDecrypt(Bad, Work + '\t4', Keys);
  Check(Res <> '', 'truncated file detected: ' + Res);

  Bad := Copy(Data, 0, HeaderSizeForTest + 5 + 65536 + 16);
  Res := TryDecrypt(Bad, Work + '\t5', Keys);
  Check(Res <> '', 'file cut at a chunk boundary detected: ' + Res);
end;

procedure TestCompression;
var
  Src, Dest: string;
  Zeros, Noise: TBytes;
  Keys: TLokKeys;
  Squeezed, Plain: TBytes;
  MS: TBytesStream;
  SB: TStringBuilder;
  Real, F: string;
begin
  Writeln('Compression');
  Src := TPath.Combine(Work, 'comp_src');
  ForceDirectories(Src);
  SetLength(Zeros, 2000000);                        // compresses to almost nothing
  TFile.WriteAllBytes(TPath.Combine(Src, 'zeros.bin'), Zeros);
  Noise := EanRandom(300000);                       // cannot be compressed
  TFile.WriteAllBytes(TPath.Combine(Src, 'noise.bin'), Noise);
  TFile.WriteAllText(TPath.Combine(Src, 'text.txt'), StringOfChar('a', 50000) + 'end');
  Keys := LokPassphraseKeys('comp one', 'comp two');

  MS := TBytesStream.Create;
  try
    LokEncrypt(Src, MS, Keys, LokCipherAesGcm, EanMinIterations, nil, lcNormal);
    Squeezed := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
  MS := TBytesStream.Create;
  try
    LokEncrypt(Src, MS, Keys, LokCipherAesGcm, EanMinIterations, nil, lcNone);
    Plain := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
  Writeln(Format('  (sizes: compressed %d bytes, uncompressed %d bytes)', [Length(Squeezed), Length(Plain)]));
  Check(Length(Squeezed) < Length(Plain) div 4, 'compressible data shrinks a lot');
  Check(Length(Plain) > 2300000, 'the uncompressed option really stores it as is');
  Check(Squeezed[4] = 3, 'new files use format version 3');

  Dest := TPath.Combine(Work, 'comp_out1');
  Check(TryDecrypt(Squeezed, Dest, Keys) = '', 'compressed file decrypts');
  Check(SameFile(TPath.Combine(Src, 'zeros.bin'), TPath.Combine(Dest, 'comp_src\zeros.bin')), 'zeros file identical');
  Check(SameFile(TPath.Combine(Src, 'noise.bin'), TPath.Combine(Dest, 'comp_src\noise.bin')), 'incompressible file identical');
  Check(SameFile(TPath.Combine(Src, 'text.txt'), TPath.Combine(Dest, 'comp_src\text.txt')), 'text file identical');

  Dest := TPath.Combine(Work, 'comp_out2');
  Check(TryDecrypt(Plain, Dest, Keys) = '', 'uncompressed file decrypts');
  Check(SameFile(TPath.Combine(Src, 'noise.bin'), TPath.Combine(Dest, 'comp_src\noise.bin')), 'uncompressed content identical');

  Check(TryDecrypt(Squeezed, Work + '\comp_bad', LokPassphraseKeys('comp one', 'nope')) = 'ELokWrongKey', 'wrong key still rejected');
  Check(TryDecrypt(Copy(Squeezed, 0, Length(Squeezed) div 2), Work + '\comp_cut', Keys) <> '', 'truncated compressed file detected');
  Plain := Copy(Squeezed);
  Plain[Length(Plain) div 2] := Plain[Length(Plain) div 2] xor 1;
  Check(TryDecrypt(Plain, Work + '\comp_flip', Keys) <> '', 'edited compressed file detected');

  { Maximum = LZMS blocks; a 9 MB text file spans three 4 MB blocks }
  SB := TStringBuilder.Create;
  try
    while SB.Length < 9 * 1024 * 1024 do
      SB.Append('line ').Append(SB.Length mod 977).Append(' of a log file that repeats a lot').AppendLine;
    TFile.WriteAllText(TPath.Combine(Src, 'big.log'), SB.ToString);
  finally
    SB.Free;
  end;
  MS := TBytesStream.Create;
  try
    LokEncrypt(Src, MS, Keys, LokCipherAesGcm, EanMinIterations, nil, lcNormal);
    Plain := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
  MS := TBytesStream.Create;
  try
    LokEncrypt(Src, MS, Keys, LokCipherChaCha, EanMinIterations, nil, lcMaximum);
    Squeezed := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
  Writeln(Format('  (Normal %d bytes, Maximum %d bytes)', [Length(Plain), Length(Squeezed)]));
  Check(Squeezed[51] = 3, 'Maximum is marked as LZMS in the header');
  Dest := TPath.Combine(Work, 'comp_out3');
  Check(TryDecrypt(Squeezed, Dest, Keys) = '', 'Maximum file decrypts');
  Check(SameFile(TPath.Combine(Src, 'big.log'), TPath.Combine(Dest, 'comp_src\big.log')), 'multi-block LZMS file identical');
  Check(SameFile(TPath.Combine(Src, 'noise.bin'), TPath.Combine(Dest, 'comp_src\noise.bin')), 'incompressible file identical (LZMS)');
  Check(TryDecrypt(Copy(Squeezed, 0, Length(Squeezed) - 100), Work + '\comp_cut2', Keys) <> '', 'truncated LZMS file detected');

  { size: real files (the stub exe and this project's source), not synthetic repeats }
  Real := TPath.Combine(Work, 'comp_real');
  ForceDirectories(Real);
  if FileExists(ExpandFileName(TPath.Combine(ExtractFilePath(ParamStr(0)), '..\stub\LokStub.exe'))) then
    TFile.Copy(ExpandFileName(TPath.Combine(ExtractFilePath(ParamStr(0)), '..\stub\LokStub.exe')), TPath.Combine(Real, 'LokStub.exe'));
  for F in TDirectory.GetFiles(ExpandFileName(TPath.Combine(ExtractFilePath(ParamStr(0)), '..\src')), '*.pas') do
    TFile.Copy(F, TPath.Combine(Real, ExtractFileName(F)));
  MS := TBytesStream.Create;
  try
    LokEncrypt(Real, MS, Keys, LokCipherAesGcm, EanMinIterations, nil, lcNormal);
    Plain := Copy(MS.Bytes, 0, MS.Size);
    MS.Clear;
    LokEncrypt(Real, MS, Keys, LokCipherAesGcm, EanMinIterations, nil, lcMaximum);
    Squeezed := Copy(MS.Bytes, 0, MS.Size);
  finally
    MS.Free;
  end;
  Writeln(Format('  (real files: Normal %d bytes, Maximum %d bytes)', [Length(Plain), Length(Squeezed)]));
  Check(Length(Squeezed) < Length(Plain), 'Maximum is smaller than Normal on real files');
  Check(TryDecrypt(Squeezed, TPath.Combine(Work, 'comp_out4'), Keys) = '', 'real files round-trip with Maximum');
end;

procedure TestPaths;
var
  C: string;
begin
  Writeln('Path safety');
  Check(LokSafeRelPath('folder/file.txt', C) and (C = 'folder\file.txt'), 'normal path accepted');
  Check(not LokSafeRelPath('../evil.txt', C), '.. refused');
  Check(not LokSafeRelPath('a/../../evil.txt', C), 'nested .. refused');
  Check(not LokSafeRelPath('/abs.txt', C), 'leading slash refused');
  Check(not LokSafeRelPath('\abs.txt', C), 'leading backslash refused');
  Check(not LokSafeRelPath('C:/Windows/x.dll', C), 'drive letter refused');
  Check(not LokSafeRelPath('a\b.txt', C), 'backslash refused');
  Check(not LokSafeRelPath('CON', C), 'device name refused');
  Check(not LokSafeRelPath('dir/nul.txt', C), 'device name with extension refused');
  Check(not LokSafeRelPath('file.', C), 'trailing dot refused');
  Check(not LokSafeRelPath('a//b', C), 'empty component refused');
  Check(not LokSafeRelPath('a/b:stream', C), 'alternate data stream refused');
  Check(LokSafeRelPath('console.txt', C), 'console.txt is fine');
end;

procedure TestSfx;
var
  Stub, Src, Out1, Out2, Sfx: string;
  Off, Len, O2, L2: Int64;
  Sub: string;
  MS: TFileStream;
  Keys: TLokKeys;
  Res: string;
  K1, K2: TBytes;
begin
  Writeln('Self-extracting file');
  Stub := ExpandFileName(TPath.Combine(ExtractFilePath(ParamStr(0)), '..\stub\LokStub.exe'));
  if not FileExists(Stub) then
  begin
    Writeln('  (skipped: stub\LokStub.exe not built)');
    Exit;
  end;
  Check(not LokSfxFind(Stub, Off, Len), 'plain stub has no payload');

  Src := TPath.Combine(Work, 'sfx_src');
  Sub := TPath.Combine(Src, 'inner');
  ForceDirectories(Sub);
  WriteRandomFile(TPath.Combine(Src, 'a.bin'), 70000);
  WriteRandomFile(TPath.Combine(Sub, 'b.bin'), 123);
  Sfx := TPath.Combine(Work, 'locked.exe');
  Keys := LokPassphraseKeys('sfx one', 'sfx two');
  LokBuildSfx(Stub, Src, Sfx, Keys, LokCipherAesGcm, EanMinIterations);

  Check(LokSfxFind(Sfx, Off, Len), 'payload found in built exe');
  Check(Off = TFile.GetSize(Stub), 'payload starts right after the stub');
  Check(LokSfxPeekMode(Sfx, Off) = lmPassphrases, 'mode read from header');

  { pair check without extracting (what the unlock window does as soon as both are in) }
  Res := '';
  try
    LokCheckSfx(Sfx, Keys);
  except
    on E: Exception do Res := E.ClassName;
  end;
  Check(Res = '', 'pair check accepts the right passphrases');
  Res := '';
  try
    LokCheckSfx(Sfx, LokPassphraseKeys('sfx one', 'wrong two'));
  except
    on E: Exception do Res := E.ClassName;
  end;
  Check(Res = 'ELokWrongKey', 'pair check rejects one wrong passphrase');
  Res := '';
  try
    LokCheckSfx(Sfx, LokPassphraseKeys('sfx two', 'sfx one'));
  except
    on E: Exception do Res := E.ClassName;
  end;
  Check(Res = 'ELokWrongKey', 'pair check rejects swapped passphrases');
  Res := '';
  try
    LokCheckSfx(Sfx, LokKeyFileKeys(EanRandom(LokKeyFileBytes)));
  except
    on E: Exception do Res := E.ClassName;
  end;
  Check(Res = 'ELokError', 'pair check refuses a keyfile for a passphrase file');
  Check(not DirectoryExists(TPath.Combine(Work, 'sfx_src_check')), 'pair check writes nothing');

  Out1 := TPath.Combine(Work, 'sfx_out');
  LokExtractSfx(Sfx, Out1, Keys);
  Check(SameFile(TPath.Combine(Src, 'a.bin'), TPath.Combine(Out1, 'sfx_src\a.bin')), 'extracted file a identical');
  Check(SameFile(TPath.Combine(Sub, 'b.bin'), TPath.Combine(Out1, 'sfx_src\inner\b.bin')), 'extracted file b identical');

  Res := '';
  try
    LokExtractSfx(Sfx, Work + '\sfx_bad', LokPassphraseKeys('sfx one', 'nope'));
  except
    on E: ELokWrongKey do Res := 'wrong';
  end;
  Check(Res = 'wrong', 'wrong passphrase rejected through the exe');

  Res := '';
  try
    LokBuildSfx(Sfx, Src, Work + '\again.exe', Keys, LokCipherAesGcm, EanMinIterations);
  except
    on E: ELokError do Res := 'refused';
  end;
  Check(Res = 'refused', 'a stub that already has a payload is refused');
  Check(not FileExists(Work + '\again.exe'), 'refused build leaves no output file');

  Res := '';
  try
    LokBuildSfx(Stub, Work + '\does-not-exist', Work + '\fail.exe', Keys, LokCipherAesGcm, EanMinIterations);
  except
    on E: ELokError do Res := 'failed';
  end;
  Check(Res = 'failed', 'building from a missing source fails');
  Check(not FileExists(Work + '\fail.exe'), 'failed build leaves no half-written exe');

  { A damaged trailer must not be mistaken for a payload. }
  MS := TFileStream.Create(Sfx, fmOpenReadWrite);
  try
    MS.Seek(-3, soEnd);
    MS.WriteBuffer(Res[1], 2);
  finally
    MS.Free;
  end;
  Check(not LokSfxFind(Sfx, O2, L2), 'damaged trailer is not accepted');

  { two key files, through the exe (what the unlock window does) }
  K1 := EanRandom(LokKeyFileBytes);
  K2 := EanRandom(LokKeyFileBytes);
  Sfx := TPath.Combine(Work, 'locked2key.exe');
  LokBuildSfx(Stub, Src, Sfx, LokTwoKeyFileKeys(K1, K2), LokCipherChaCha, EanMinIterations);
  Check(LokSfxFind(Sfx, Off, Len) and (LokSfxPeekMode(Sfx, Off) = lmTwoKeyFiles), 'two-keyfile mode read from header');
  Out2 := TPath.Combine(Work, 'sfx_out2');
  LokExtractSfx(Sfx, Out2, LokTwoKeyFileKeys(K2, K1));
  Check(SameFile(TPath.Combine(Src, 'a.bin'), TPath.Combine(Out2, 'sfx_src\a.bin')), 'two keyfiles extract through the exe');
  Res := '';
  try
    LokExtractSfx(Sfx, Work + '\sfx_bad2', LokTwoKeyFileKeys(K1, EanRandom(LokKeyFileBytes)));
  except
    on E: ELokWrongKey do Res := 'wrong';
  end;
  Check(Res = 'wrong', 'one right keyfile plus a stranger is rejected through the exe');
end;

function GroupIconCount(const ExeFile: string; out FirstSize: Integer): Integer;
var
  H: HMODULE;
  R: HRSRC;
  G: HGLOBAL;
  P: PByte;
begin
  Result := -1;
  FirstSize := -1;
  H := LoadLibraryEx(PChar(ExeFile), 0, LOAD_LIBRARY_AS_DATAFILE);
  if H = 0 then
    Exit;
  try
    R := FindResource(H, 'MAINICON', RT_GROUP_ICON);
    if R = 0 then
      Exit;
    G := LoadResource(H, R);
    P := LockResource(G);
    Result := PWord(P + 4)^;
    FirstSize := P[6];
  finally
    FreeLibrary(H);
  end;
end;

procedure TestIcon;
var
  Stub, Ico, Src, Sfx, Msg, Out1: string;
  Cnt, Sz, StubCnt, StubSz: Integer;
  O64, L64: Int64;
  Raw: TBytes;
  Keys: TLokKeys;
  Res: string;
begin
  Writeln('Custom icon');
  Stub := ExpandFileName(TPath.Combine(ExtractFilePath(ParamStr(0)), '..\stub\LokStub.exe'));
  Ico := 'G:\Claude\E.A.T\src\icons\app.ico';
  if (not FileExists(Stub)) or (not FileExists(Ico)) then
  begin
    Writeln('  (skipped: stub or sample icon missing)');
    Exit;
  end;
  Check(LokIconFileOk(Ico, Msg), 'sample .ico accepted');
  Check(not LokIconFileOk(Stub, Msg), 'an exe is not accepted as an icon');

  Raw := TFile.ReadAllBytes(Ico);
  Cnt := PWord(@Raw[4])^;
  StubCnt := GroupIconCount(Stub, StubSz);
  Check(StubCnt > 0, Format('stub has a default icon (%d images)', [StubCnt]));

  Src := TPath.Combine(Work, 'icon_src.txt');
  TFile.WriteAllText(Src, 'icon test');
  Sfx := TPath.Combine(Work, 'icon.exe');
  Keys := LokPassphraseKeys('icon one', 'icon two');
  LokBuildSfx(Stub, Src, Sfx, Keys, LokCipherAesGcm, EanMinIterations, nil, Ico);

  Check(GroupIconCount(Sfx, Sz) = Cnt, Format('exe now has the chosen icon (%d images)', [Cnt]));
  Check(LokSfxFind(Sfx, O64, L64), 'payload still found after the icon change');
  Out1 := TPath.Combine(Work, 'icon_out');
  LokExtractSfx(Sfx, Out1, Keys);
  Check(SameFile(Src, TPath.Combine(Out1, 'icon_src.txt')), 'content identical after icon change');

  Res := '';
  try
    LokBuildSfx(Stub, Src, TPath.Combine(Work, 'badicon.exe'), Keys, LokCipherAesGcm,
      EanMinIterations, nil, Stub);
  except
    on E: Exception do Res := 'refused';
  end;
  Check(Res = 'refused', 'a non-icon file is refused');
  Check(not FileExists(TPath.Combine(Work, 'badicon.exe')), 'no output left after a bad icon');
end;

begin
  Fails := 0;
  { cheap Argon2id for the bulk of the tests; TestArgon2 runs once at the real cost }
  LokArgonMemKiB := 256;
  LokArgonPasses := 1;
  LokArgonLanes := 1;
  Passes := 0;
  Work := TPath.Combine(TPath.GetTempPath, 'lok_test_' + FormatDateTime('hhnnss', Now));
  ForceDirectories(Work);
  try
    try
      TestRoundTrip(LokCipherAesGcm);
      TestRoundTrip(LokCipherChaCha);
      TestWrongKeys;
      TestSamePass;
      TestKeyFile;
      TestTwoKeyFiles;
      TestArgon2;
      TestTamper;
      TestCompression;
      TestPaths;
      TestSfx;
      TestIcon;
    except
      on E: Exception do
      begin
        Inc(Fails);
        Writeln('  EXCEPTION ', E.ClassName, ': ', E.Message);
      end;
    end;
  finally
    try TDirectory.Delete(Work, True); except end;
  end;
  Writeln;
  Writeln(Passes, ' passed, ', Fails, ' failed');
  if Fails > 0 then
    ExitCode := 1;
end.
