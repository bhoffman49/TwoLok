/// <summary>
///   Self-extracting files: a copy of the stub exe with the encrypted container
///   appended, followed by a 16-byte trailer
///        [container][container length (8, little-endian)]['2LOKSFX1']
///   The stub finds the container by reading its own last 16 bytes.
/// </summary>
unit Lok.Sfx;

interface

uses
  System.SysUtils, System.Classes, Lok.Core;

const
  SfxMagic = '2LOKSFX1';
  SfxTrailerBytes = 16;

/// <summary> True when ExeFile ends with a 2lok payload; Offset/Len locate the container. </summary>
function LokSfxFind(const ExeFile: string; out Offset, Len: Int64): Boolean;

/// <summary> Reads the mode (passphrases or keyfile) from the container header. </summary>
function LokSfxPeekMode(const ExeFile: string; Offset: Int64): TLokMode;

/// <summary>
///   Copies StubExe to OutExe and appends the encrypted SourcePath. StubExe must
///   not already carry a payload.  OutExe is deleted again if anything fails.
/// </summary>
procedure LokBuildSfx(const StubExe, SourcePath, OutExe: string; const Keys: TLokKeys;
  const Cipher: string = LokCipherAesGcm; Iterations: Integer = LokDefaultIterations;
  const Progress: TLokProgress = nil; const IconFile: string = '';
  Compression: TLokCompression = lcNormal);

/// <summary> Opens the payload of ExeFile into DestDir (what the stub does). </summary>
procedure LokExtractSfx(const ExeFile, DestDir: string; const Keys: TLokKeys;
  Overwrite: Boolean = False; const Progress: TLokProgress = nil);

/// <summary> Check that the keys open the payload of ExeFile without extracting.
/// Raises ELokWrongKey if they do not. </summary>
procedure LokCheckSfx(const ExeFile: string; const Keys: TLokKeys);

implementation

uses
  Lok.Icon;

const
  MinContainer = 51;

function LokSfxFind(const ExeFile: string; out Offset, Len: Int64): Boolean;
var
  FS: TFileStream;
  Magic: array[0..7] of AnsiChar;
  L: UInt64;
begin
  Result := False;
  Offset := 0;
  Len := 0;
  FS := TFileStream.Create(ExeFile, fmOpenRead or fmShareDenyNone);
  try
    if FS.Size < SfxTrailerBytes + MinContainer then
      Exit;
    FS.Position := FS.Size - SfxTrailerBytes;
    FS.ReadBuffer(L, 8);
    FS.ReadBuffer(Magic, 8);
    if not CompareMem(@Magic[0], PAnsiChar(AnsiString(SfxMagic)), 8) then
      Exit;
    if (L < MinContainer) or (L > UInt64(FS.Size - SfxTrailerBytes)) then
      Exit;
    Len := Int64(L);
    Offset := FS.Size - SfxTrailerBytes - Len;
    Result := True;
  finally
    FS.Free;
  end;
end;

function LokSfxPeekMode(const ExeFile: string; Offset: Int64): TLokMode;
var
  FS: TFileStream;
  Head: array[0..5] of Byte;
begin
  FS := TFileStream.Create(ExeFile, fmOpenRead or fmShareDenyNone);
  try
    FS.Position := Offset;
    FS.ReadBuffer(Head, SizeOf(Head));
  finally
    FS.Free;
  end;
  if (Head[0] <> Ord('2')) or (Head[1] <> Ord('L')) or (Head[2] <> Ord('O')) or (Head[3] <> Ord('K')) then
    raise ELokError.Create('This is not a 2lok file');
  case Head[5] of
    0: Result := lmPassphrases;
    1: Result := lmKeyFile;
    2: Result := lmTwoKeyFiles;
  else
    raise ELokError.Create('Damaged header (mode)');
  end;
end;

procedure LokBuildSfx(const StubExe, SourcePath, OutExe: string; const Keys: TLokKeys;
  const Cipher: string; Iterations: Integer; const Progress: TLokProgress;
  const IconFile: string; Compression: TLokCompression);
var
  Stub, Dest: TFileStream;
  Start, Len: Int64;
  L: UInt64;
  Magic: AnsiString;
  D1, D2: Int64;
  Ok: Boolean;
begin
  if SameText(ExpandFileName(StubExe), ExpandFileName(OutExe)) then
    raise ELokError.Create('The output file must not be the stub itself');
  if not FileExists(StubExe) then
    raise ELokError.Create('The stub program was not found: ' + StubExe);
  if LokSfxFind(StubExe, D1, D2) then
    raise ELokError.Create('The stub already carries a payload');

  Ok := False;
  Dest := TFileStream.Create(OutExe, fmCreate);
  try
    Stub := TFileStream.Create(StubExe, fmOpenRead or fmShareDenyNone);
    try
      Dest.CopyFrom(Stub, 0);
    finally
      Stub.Free;
    end;
    if IconFile <> '' then
    begin
      { Resources are rewritten in place, so the icon goes in before the payload. }
      Dest.Free;
      Dest := nil;
      LokSetExeIcon(OutExe, IconFile);
      Dest := TFileStream.Create(OutExe, fmOpenReadWrite);
      Dest.Seek(0, soEnd);
    end;
    Start := Dest.Position;
    LokEncrypt(SourcePath, Dest, Keys, Cipher, Iterations, Progress, Compression);
    Len := Dest.Position - Start;
    L := UInt64(Len);
    Magic := AnsiString(SfxMagic);
    Dest.WriteBuffer(L, 8);
    Dest.WriteBuffer(Magic[1], 8);
    Ok := True;
  finally
    Dest.Free;
    if not Ok then
      DeleteFile(OutExe);
  end;
end;

procedure LokCheckSfx(const ExeFile: string; const Keys: TLokKeys);
var
  FS: TFileStream;
  Offset, Len: Int64;
begin
  if not LokSfxFind(ExeFile, Offset, Len) then
    raise ELokError.Create('There is no TwoLok payload in this file');
  FS := TFileStream.Create(ExeFile, fmOpenRead or fmShareDenyNone);
  try
    FS.Position := Offset;
    LokCheckKeys(FS, Keys);
  finally
    FS.Free;
  end;
end;

procedure LokExtractSfx(const ExeFile, DestDir: string; const Keys: TLokKeys;
  Overwrite: Boolean; const Progress: TLokProgress);
var
  FS: TFileStream;
  Offset, Len: Int64;
begin
  if not LokSfxFind(ExeFile, Offset, Len) then
    raise ELokError.Create('There is no 2lok payload in this file');
  FS := TFileStream.Create(ExeFile, fmOpenRead or fmShareDenyNone);
  try
    FS.Position := Offset;
    LokDecrypt(FS, DestDir, Keys, Overwrite, Progress);
  finally
    FS.Free;
  end;
end;

end.
