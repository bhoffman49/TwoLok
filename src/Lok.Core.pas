/// <summary>
///   2lok engine: encrypts a file or folder so that TWO passphrases (or one
///   keyfile) are needed to open it, and extracts it again.
///
///   Container layout (all integers little-endian):
///     header (51 bytes): '2LOK', version, mode, cipher, iterations, chunk size,
///                        salt1 (16), salt2 (16), nonce prefix (4)
///     chunks:            flag (1: 1 = last), sealed length (4), sealed bytes
///   The plaintext inside the chunks is a simple archive:
///     entry: kind (1: 1 file, 2 folder), path length (4), UTF-8 path with '/',
///            size (8), then the file bytes.   End marker: kind 0.
///
///   Format version 3 (TwoLok 1.1) appends 6 bytes to the version 2 header:
///   kdf (1: 0 PBKDF2, 1 Argon2id), memory in KiB (4), lanes (1).  With Argon2id
///   the iterations field holds the number of passes.
///
///   Keys: each passphrase goes through Argon2id (version 3 files; PBKDF2-HMAC-SHA256
///   in version 1/2 files) with its own salt,
///   then master = HMAC-SHA256(key = K1, data = label || K2 || header).  Neither
///   passphrase alone gets anywhere.  In keyfile mode master =
///   HMAC-SHA256(key = keyfile bytes, data = label || header).  In two-keyfile
///   mode each keyfile gives A/B = HMAC-SHA256(key = keyfile, data = label || header)
///   and master = HMAC-SHA256(key = smaller of A/B, data = label || larger || header),
///   so it does not matter which keyfile goes in which box, and one alone is useless.
///   Every chunk is sealed with AES-256-GCM or ChaCha20-Poly1305.  The header,
///   the chunk number and the last-chunk flag are authenticated, so reordering,
///   truncating or editing anything is detected.
/// </summary>
unit Lok.Core;

interface

uses
  System.SysUtils, System.Classes;

type
  ELokError = class(Exception);
  /// <summary> Wrong passphrases/keyfile, or the header was altered. </summary>
  ELokWrongKey = class(ELokError);

  TLokMode = (lmPassphrases, lmKeyFile, lmTwoKeyFiles);
  /// <summary> lcNormal = zlib (fast), lcMaximum = LZMS from Windows (smaller, slower to make). </summary>
  TLokCompression = (lcNone, lcNormal, lcMaximum);

  TLokKeys = record
    Mode: TLokMode;
    Pass1, Pass2: string;
    KeyFile, KeyFile2: TBytes;
  end;

  TLokProgress = reference to procedure(Done, Total: Int64);

const
  LokCipherAesGcm = 'aes-256-gcm';
  LokCipherChaCha = 'chacha20-poly1305';
  LokDefaultIterations = 600000;
  LokKeyFileBytes = 64;

var
  { Argon2id cost for new passphrase files (RFC 9106 second recommended setting).
    Variables only so the tests can make them cheaper. }
  LokArgonMemKiB: Cardinal = 65536;
  LokArgonPasses: Cardinal = 3;
  LokArgonLanes: Cardinal = 4;
  { False = new passphrase files use PBKDF2 like TwoLok 1.0 (tests only). }
  LokUseArgon2: Boolean = True;

/// <summary> Convenience record builders. </summary>
function LokPassphraseKeys(const Pass1, Pass2: string): TLokKeys;
function LokKeyFileKeys(const KeyFile: TBytes): TLokKeys;
function LokTwoKeyFileKeys(const KeyFile1, KeyFile2: TBytes): TLokKeys;

type
  TLokFileInfo = record
    Rel: string;      // path inside the archive, '/' separated
    Size: Int64;
    IsDir: Boolean;
  end;

/// <summary> What LokEncrypt would include for SourcePath (file or folder), and the total bytes. </summary>
function LokEnumerate(const SourcePath: string; out Total: Int64): TArray<TLokFileInfo>;

/// <summary> Encrypt a file or a folder into Dest (written from its current position). </summary>
procedure LokEncrypt(const SourcePath: string; Dest: TStream; const Keys: TLokKeys;
  const Cipher: string = LokCipherAesGcm; Iterations: Integer = LokDefaultIterations;
  const Progress: TLokProgress = nil; Compression: TLokCompression = lcNormal);

/// <summary> Decrypt from Src (read from its current position) into DestDir. </summary>
procedure LokDecrypt(Src: TStream; const DestDir: string; const Keys: TLokKeys;
  Overwrite: Boolean = False; const Progress: TLokProgress = nil);

/// <summary> Create a new random keyfile. Refuses to overwrite an existing file. </summary>
procedure LokMakeKeyFile(const FileName: string);
function LokReadKeyFile(const FileName: string): TBytes;

/// <summary>
///   Checks a path taken from an archive. True and a Windows-style relative path
///   when it is safe (no drive, no leading slash, no '..', no reserved names).
/// </summary>
function LokSafeRelPath(const Raw: string; out Clean: string): Boolean;

/// <summary> Check that the keys open the container in Src, without extracting anything:
/// reads the header and opens the first block. Raises ELokWrongKey if they do not. </summary>
procedure LokCheckKeys(Src: TStream; const Keys: TLokKeys);

implementation

uses
  System.ZLib, Ean.Crypto, Ean.Suites, Lok.Argon2, Lok.Lzms;

const
  HeaderMagic: array[0..3] of Byte = (Ord('2'), Ord('L'), Ord('O'), Ord('K'));
  FormatVersion = 3;       // 2 = adds a flags byte (bit 0: deflate-compressed archive), 3 = adds the KDF block
  HeaderBytes = 51;        // version 1 header; version 2 is one byte longer
  HeaderBytesV2 = 52;
  HeaderBytesV3 = 58;
  KdfPbkdf2 = 0;
  KdfArgon2id = 1;
  MaxArgonMemKiB = 1048576;   // 1 GiB: refuse headers that would ask for more
  MaxArgonPasses = 64;
  MaxArgonLanes = 16;
  FlagCompressed = 1;
  FlagLzms = 2;            // with FlagCompressed: LZMS blocks (Lok.Lzms) instead of zlib
  SaltBytes = 16;
  PrefixBytes = 4;
  ChunkBytes = 65536;
  MaxChunkBytes = 1048576;
  KindEnd = 0;
  KindFile = 1;
  KindDir = 2;
  MaxPathBytes = 32768;

type
  THeader = record
    Mode: Byte;
    CipherIdx: Byte;
    Iterations: Cardinal;
    Chunk: Cardinal;
    Flags: Byte;
    Kdf: Byte;
    MemKiB: Cardinal;
    Lanes: Byte;
    Salt1, Salt2, Prefix: TBytes;
  end;

{ --- small helpers ------------------------------------------------------ }

function LokPassphraseKeys(const Pass1, Pass2: string): TLokKeys;
begin
  Result.Mode := lmPassphrases;
  Result.Pass1 := Pass1;
  Result.Pass2 := Pass2;
  Result.KeyFile := nil;
  Result.KeyFile2 := nil;
end;

function LokKeyFileKeys(const KeyFile: TBytes): TLokKeys;
begin
  Result.Mode := lmKeyFile;
  Result.Pass1 := '';
  Result.Pass2 := '';
  Result.KeyFile := KeyFile;
  Result.KeyFile2 := nil;
end;

function LokTwoKeyFileKeys(const KeyFile1, KeyFile2: TBytes): TLokKeys;
begin
  Result.Mode := lmTwoKeyFiles;
  Result.Pass1 := '';
  Result.Pass2 := '';
  Result.KeyFile := KeyFile1;
  Result.KeyFile2 := KeyFile2;
end;

{ Byte-wise order of two equal-length arrays: <0, 0, >0. }
function CompareBytes(const A, B: TBytes): Integer;
var
  I: Integer;
begin
  for I := 0 to High(A) do
    if A[I] <> B[I] then
      Exit(Integer(A[I]) - Integer(B[I]));
  Result := 0;
end;

function CipherIndexOf(const Cipher: string): Byte;
begin
  if SameText(Cipher, LokCipherAesGcm) then
    Result := 0
  else if SameText(Cipher, LokCipherChaCha) then
    Result := 1
  else
    raise ELokError.Create('Unknown cipher: ' + Cipher);
end;

function CipherIdOf(Index: Byte): string;
begin
  case Index of
    0: Result := LokCipherAesGcm;
    1: Result := LokCipherChaCha;
  else
    raise ELokError.Create('This file uses a cipher this version does not know');
  end;
end;

function AsciiBytes(const S: string): TBytes;
begin
  Result := TEncoding.ASCII.GetBytes(S);
end;

function BuildHeader(const H: THeader): TBytes;
var
  P: Integer;
  V: Cardinal;
begin
  SetLength(Result, HeaderBytesV3);
  Move(HeaderMagic[0], Result[0], 4);
  Result[4] := FormatVersion;
  Result[5] := H.Mode;
  Result[6] := H.CipherIdx;
  V := H.Iterations;
  Move(V, Result[7], 4);
  V := H.Chunk;
  Move(V, Result[11], 4);
  P := 15;
  Move(H.Salt1[0], Result[P], SaltBytes);
  Inc(P, SaltBytes);
  Move(H.Salt2[0], Result[P], SaltBytes);
  Inc(P, SaltBytes);
  Move(H.Prefix[0], Result[P], PrefixBytes);
  Result[HeaderBytes] := H.Flags;
  Result[HeaderBytesV2] := H.Kdf;
  V := H.MemKiB;
  Move(V, Result[HeaderBytesV2 + 1], 4);
  Result[HeaderBytesV2 + 5] := H.Lanes;
end;

procedure ParseHeader(const B: TBytes; out H: THeader);
var
  P: Integer;
begin
  if (Length(B) < HeaderBytes) or (not CompareMem(@B[0], @HeaderMagic[0], 4)) then
    raise ELokError.Create('This is not a 2lok file');
  if B[4] > FormatVersion then
    raise ELokError.Create('This file was made by a newer version of 2lok');
  if B[4] = 0 then
    raise ELokError.Create('Damaged header (version)');
  if B[4] = 1 then
  begin
    if Length(B) <> HeaderBytes then
      raise ELokError.Create('Damaged header (length)');
    H.Flags := 0;
  end
  else
  begin
    if ((B[4] = 2) and (Length(B) <> HeaderBytesV2)) or ((B[4] = 3) and (Length(B) <> HeaderBytesV3)) then
      raise ELokError.Create('Damaged header (length)');
    H.Flags := B[HeaderBytes];
    if ((H.Flags and not (FlagCompressed or FlagLzms)) <> 0) or
       ((H.Flags and (FlagCompressed or FlagLzms)) = FlagLzms) then
      raise ELokError.Create('This file uses a feature this version does not know');
  end;
  H.Kdf := KdfPbkdf2;
  H.MemKiB := 0;
  H.Lanes := 0;
  if B[4] >= 3 then
  begin
    H.Kdf := B[HeaderBytesV2];
    Move(B[HeaderBytesV2 + 1], H.MemKiB, 4);
    H.Lanes := B[HeaderBytesV2 + 5];
    if H.Kdf > KdfArgon2id then
      raise ELokError.Create('This file uses a key method this version does not know');
  end;
  H.Mode := B[5];
  H.CipherIdx := B[6];
  if H.Mode > Ord(High(TLokMode)) then
    raise ELokError.Create('Damaged header (mode)');
  CipherIdOf(H.CipherIdx);
  Move(B[7], H.Iterations, 4);
  Move(B[11], H.Chunk, 4);
  if H.Kdf = KdfArgon2id then
  begin
    if (H.Iterations < 1) or (H.Iterations > MaxArgonPasses) or (H.Lanes < 1) or
       (H.Lanes > MaxArgonLanes) or (H.MemKiB < 8 * Cardinal(H.Lanes)) or (H.MemKiB > MaxArgonMemKiB) then
      raise ELokError.Create('Damaged header (Argon2id settings)');
  end
  else if (H.Iterations < EanMinIterations) or (H.Iterations > EanMaxIterations) then
    raise ELokError.Create('Damaged header (iterations)');
  if (H.Chunk < 1024) or (H.Chunk > MaxChunkBytes) then
    raise ELokError.Create('Damaged header (chunk size)');
  P := 15;
  H.Salt1 := Copy(B, P, SaltBytes);
  Inc(P, SaltBytes);
  H.Salt2 := Copy(B, P, SaltBytes);
  Inc(P, SaltBytes);
  H.Prefix := Copy(B, P, PrefixBytes);
end;

function ArgonKey(const Pass: string; const Salt: TBytes; const H: THeader): TBytes;
var
  Pwd: TBytes;
begin
  Pwd := TEncoding.UTF8.GetBytes(Pass);
  try
    Result := Argon2id(Pwd, Salt, H.Iterations, H.MemKiB, H.Lanes, 32);
  finally
    EanWipe(Pwd);
  end;
end;

function DeriveMaster(const Keys: TLokKeys; const H: THeader;
  const HeaderRaw: TBytes): TBytes;
var
  K1, K2, Msg: TBytes;
begin
  if Keys.Mode = lmPassphrases then
  begin
    if H.Kdf = KdfArgon2id then
    begin
      K1 := ArgonKey(Keys.Pass1, H.Salt1, H);
      K2 := ArgonKey(Keys.Pass2, H.Salt2, H);
    end
    else
    begin
      K1 := EanDeriveKey(Keys.Pass1, H.Salt1, H.Iterations, 32);
      K2 := EanDeriveKey(Keys.Pass2, H.Salt2, H.Iterations, 32);
    end;
    try
      Msg := AsciiBytes('LOK1-master') + K2 + HeaderRaw;
      Result := EanHmacSha256(K1, Msg);
    finally
      EanWipe(K1);
      EanWipe(K2);
      EanWipe(Msg);
    end;
  end
  else if Keys.Mode = lmKeyFile then
  begin
    if Length(Keys.KeyFile) < 32 then
      raise ELokError.Create('The keyfile is too short');
    Msg := AsciiBytes('LOK1-keyfile') + HeaderRaw;
    try
      Result := EanHmacSha256(Keys.KeyFile, Msg);
    finally
      EanWipe(Msg);
    end;
  end
  else
  begin
    if (Length(Keys.KeyFile) < 32) or (Length(Keys.KeyFile2) < 32) then
      raise ELokError.Create('A keyfile is too short');
    Msg := AsciiBytes('LOK2-keyfile') + HeaderRaw;
    K1 := EanHmacSha256(Keys.KeyFile, Msg);
    K2 := EanHmacSha256(Keys.KeyFile2, Msg);
    EanWipe(Msg);
    try
      if CompareBytes(K1, K2) = 0 then
        raise ELokError.Create('Both boxes hold the same keyfile - the two keyfiles must be different');
      if CompareBytes(K1, K2) < 0 then
        Msg := AsciiBytes('LOK2-master') + K2 + HeaderRaw
      else
        Msg := AsciiBytes('LOK2-master') + K1 + HeaderRaw;
      if CompareBytes(K1, K2) < 0 then
        Result := EanHmacSha256(K1, Msg)
      else
        Result := EanHmacSha256(K2, Msg);
    finally
      EanWipe(K1);
      EanWipe(K2);
      EanWipe(Msg);
    end;
  end;
end;

function ChunkNonce(const Prefix: TBytes; Index: UInt64): TBytes;
begin
  SetLength(Result, 12);
  Move(Prefix[0], Result[0], PrefixBytes);
  Move(Index, Result[PrefixBytes], 8);
end;

function ChunkAad(const HeaderRaw: TBytes; Index: UInt64; Final: Boolean): TBytes;
begin
  SetLength(Result, Length(HeaderRaw) + 9);
  Move(HeaderRaw[0], Result[0], Length(HeaderRaw));
  Move(Index, Result[Length(HeaderRaw)], 8);
  if Final then
    Result[Length(HeaderRaw) + 8] := 1
  else
    Result[Length(HeaderRaw) + 8] := 0;
end;

{ --- chunk writer / reader ---------------------------------------------- }

type
  TSealWriter = class
  private
    FDest: TStream;
    FCipher: string;
    FKey, FHeader, FPrefix, FBuf: TBytes;
    FFill: Integer;
    FIndex: UInt64;
    procedure Flush(Final: Boolean);
  public
    constructor Create(ADest: TStream; const ACipher: string;
      const AKey, AHeader, APrefix: TBytes; AChunk: Integer);
    destructor Destroy; override;
    procedure Write(const Data; Count: Integer);
    procedure Finish;
  end;

constructor TSealWriter.Create(ADest: TStream; const ACipher: string;
  const AKey, AHeader, APrefix: TBytes; AChunk: Integer);
begin
  inherited Create;
  FDest := ADest;
  FCipher := ACipher;
  FKey := Copy(AKey);
  FHeader := AHeader;
  FPrefix := APrefix;
  SetLength(FBuf, AChunk);
end;

destructor TSealWriter.Destroy;
begin
  EanWipe(FKey);
  EanWipe(FBuf);
  inherited;
end;

procedure TSealWriter.Flush(Final: Boolean);
var
  Plain, Sealed: TBytes;
  Len: Cardinal;
  Flag: Byte;
begin
  Plain := Copy(FBuf, 0, FFill);
  try
    Sealed := EanSealWith(FCipher, Plain, FKey, ChunkNonce(FPrefix, FIndex),
      ChunkAad(FHeader, FIndex, Final));
  finally
    EanWipe(Plain);
  end;
  if Final then Flag := 1 else Flag := 0;
  Len := Length(Sealed);
  FDest.WriteBuffer(Flag, 1);
  FDest.WriteBuffer(Len, 4);
  FDest.WriteBuffer(Sealed[0], Len);
  Inc(FIndex);
  FFill := 0;
end;

procedure TSealWriter.Write(const Data; Count: Integer);
var
  Src: PByte;
  N: Integer;
begin
  Src := @Data;
  while Count > 0 do
  begin
    if FFill = Length(FBuf) then
      Flush(False);
    N := Length(FBuf) - FFill;
    if N > Count then
      N := Count;
    Move(Src^, FBuf[FFill], N);
    Inc(FFill, N);
    Inc(Src, N);
    Dec(Count, N);
  end;
end;

procedure TSealWriter.Finish;
begin
  { The archive always ends with an end marker, so the buffer is never empty here. }
  Flush(True);
end;

type
  TSealReader = class
  private
    FSrc: TStream;
    FCipher: string;
    FKey, FHeader, FPrefix, FPlain: TBytes;
    FPos: Integer;
    FIndex: UInt64;
    FFinalSeen: Boolean;
    FMaxSealed: Cardinal;
    procedure LoadNext;
  public
    constructor Create(ASrc: TStream; const ACipher: string;
      const AKey, AHeader, APrefix: TBytes; AChunk: Cardinal);
    destructor Destroy; override;
    procedure Read(var Buf; Count: Integer);
    function ReadSome(var Buf; Count: Integer): Integer;
  end;

constructor TSealReader.Create(ASrc: TStream; const ACipher: string;
  const AKey, AHeader, APrefix: TBytes; AChunk: Cardinal);
begin
  inherited Create;
  FSrc := ASrc;
  FCipher := ACipher;
  FKey := Copy(AKey);
  FHeader := AHeader;
  FPrefix := APrefix;
  FMaxSealed := AChunk + EanTagBytes;
end;

destructor TSealReader.Destroy;
begin
  EanWipe(FKey);
  EanWipe(FPlain);
  inherited;
end;

procedure TSealReader.LoadNext;
var
  Flag: Byte;
  Len: Cardinal;
  Sealed: TBytes;
begin
  if FFinalSeen then
    raise ELokError.Create('The file ended unexpectedly (damaged or tampered with)');
  FSrc.ReadBuffer(Flag, 1);
  FSrc.ReadBuffer(Len, 4);
  if (Flag > 1) or (Len < EanTagBytes) or (Len > FMaxSealed) then
    raise ELokError.Create('Damaged data');
  SetLength(Sealed, Len);
  FSrc.ReadBuffer(Sealed[0], Len);
  EanWipe(FPlain);
  try
    FPlain := EanOpenWith(FCipher, Sealed, FKey, ChunkNonce(FPrefix, FIndex),
      ChunkAad(FHeader, FIndex, Flag = 1));
  except
    on EEanAuth do
      if FIndex = 0 then
        raise ELokWrongKey.Create('Wrong passphrases or keyfile (or the file was altered)')
      else
        raise ELokError.Create('Damaged or tampered data');
  end;
  FFinalSeen := Flag = 1;
  Inc(FIndex);
  FPos := 0;
end;

procedure TSealReader.Read(var Buf; Count: Integer);
var
  Dst: PByte;
  N: Integer;
begin
  Dst := @Buf;
  while Count > 0 do
  begin
    if FPos >= Length(FPlain) then
      LoadNext;
    N := Length(FPlain) - FPos;
    if N > Count then
      N := Count;
    Move(FPlain[FPos], Dst^, N);
    Inc(FPos, N);
    Inc(Dst, N);
    Dec(Count, N);
  end;
end;

function TSealReader.ReadSome(var Buf; Count: Integer): Integer;
begin
  while (FPos >= Length(FPlain)) and (not FFinalSeen) do
    LoadNext;
  if FPos >= Length(FPlain) then
    Exit(0);
  Result := Length(FPlain) - FPos;
  if Result > Count then
    Result := Count;
  Move(FPlain[FPos], Buf, Result);
  Inc(FPos, Result);
end;

{ --- compression adapters ----------------------------------------------- }
{ The archive is deflated BEFORE it is sealed (encrypted data cannot be compressed).
  These two small streams connect zlib to the chunk writer / reader. }

type
  { zlib writes compressed bytes here; they go into the chunk sealer. }
  TSealOutStream = class(TStream)
  private
    FW: TSealWriter;
    FPos: Int64;
  public
    constructor Create(AW: TSealWriter);
    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

  { zlib reads compressed bytes from here; they come from the chunk opener.  Returns
    fewer bytes (0 at the end) instead of raising, which is what zlib expects. }
  TSealInStream = class(TStream)
  private
    FR: TSealReader;
    FPos: Int64;
  public
    constructor Create(AR: TSealReader);
    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

constructor TSealOutStream.Create(AW: TSealWriter);
begin
  inherited Create;
  FW := AW;
end;

function TSealOutStream.Read(var Buffer; Count: Longint): Longint;
begin
  raise ELokError.Create('Internal error: write-only stream');
end;

function TSealOutStream.Write(const Buffer; Count: Longint): Longint;
begin
  if Count > 0 then
    FW.Write(Buffer, Count);
  Inc(FPos, Count);
  Result := Count;
end;

function TSealOutStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  Result := FPos;
end;

constructor TSealInStream.Create(AR: TSealReader);
begin
  inherited Create;
  FR := AR;
end;

function TSealInStream.Read(var Buffer; Count: Longint): Longint;
var
  P: PByte;
  N: Integer;
begin
  { Fill the whole request unless the data really ends (ReadBuffer treats a short read as an error). }
  Result := 0;
  P := @Buffer;
  while Result < Count do
  begin
    N := FR.ReadSome(P^, Count - Result);
    if N = 0 then
      Break;
    Inc(P, N);
    Inc(Result, N);
  end;
  Inc(FPos, Result);
end;

function TSealInStream.Write(const Buffer; Count: Longint): Longint;
begin
  raise ELokError.Create('Internal error: read-only stream');
end;

function TSealInStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  { zlib may step back over input it read ahead; nothing follows the archive, so ignore. }
  Result := FPos;
end;

{ --- path safety -------------------------------------------------------- }

function IsReservedName(const Comp: string): Boolean;
var
  Base, U: string;
  P: Integer;
begin
  Base := Comp;
  P := Pos('.', Base);
  if P > 0 then
    Base := Copy(Base, 1, P - 1);
  U := UpperCase(Trim(Base));
  Result := (U = 'CON') or (U = 'PRN') or (U = 'AUX') or (U = 'NUL') or (U = 'CONIN$') or (U = 'CONOUT$');
  if (not Result) and (Length(U) = 4) and ((Copy(U, 1, 3) = 'COM') or (Copy(U, 1, 3) = 'LPT')) then
    Result := CharInSet(U[4], ['0'..'9']);
end;

function LokSafeRelPath(const Raw: string; out Clean: string): Boolean;
var
  Parts: TArray<string>;
  Part: string;
  I: Integer;
begin
  Result := False;
  Clean := '';
  if (Raw = '') or (Length(Raw) > 4000) then
    Exit;
  if (Raw[1] = '/') or (Raw[1] = '\') then
    Exit;
  for I := 1 to Length(Raw) do
    if (Raw[I] < ' ') or CharInSet(Raw[I], ['\', ':', '<', '>', '"', '|', '?', '*']) then
      Exit;
  Parts := Raw.Split(['/']);
  for Part in Parts do
  begin
    if (Part = '') or (Part = '.') or (Part = '..') then
      Exit;
    if (Part[Length(Part)] = '.') or (Part[Length(Part)] = ' ') then
      Exit;
    if IsReservedName(Part) then
      Exit;
    if Clean <> '' then
      Clean := Clean + '\';
    Clean := Clean + Part;
  end;
  Result := Clean <> '';
end;

{ --- keyfile ------------------------------------------------------------ }

procedure LokMakeKeyFile(const FileName: string);
var
  Data: TBytes;
  FS: TFileStream;
begin
  if FileExists(FileName) then
    raise ELokError.Create('That keyfile already exists - choose a new name');
  Data := EanRandom(LokKeyFileBytes);
  try
    FS := TFileStream.Create(FileName, fmCreate);
    try
      FS.WriteBuffer(Data[0], Length(Data));
    finally
      FS.Free;
    end;
  finally
    EanWipe(Data);
  end;
end;

function LokReadKeyFile(const FileName: string): TBytes;
var
  FS: TFileStream;
begin
  FS := TFileStream.Create(FileName, fmOpenRead or fmShareDenyWrite);
  try
    if (FS.Size < 32) or (FS.Size > 1048576) then
      raise ELokError.Create('That does not look like a 2lok keyfile');
    SetLength(Result, FS.Size);
    FS.ReadBuffer(Result[0], FS.Size);
  finally
    FS.Free;
  end;
end;

{ --- encrypt ------------------------------------------------------------ }

type
  TSrcEntry = record
    Rel: string;
    Full: string;
    IsDir: Boolean;
    Size: Int64;
  end;

procedure CollectDir(const Full, Rel: string; var List: TArray<TSrcEntry>;
  var Total: Int64);
var
  SR: TSearchRec;
  E: TSrcEntry;
  Base: string;
begin
  E.Rel := Rel;
  E.Full := Full;
  E.IsDir := True;
  E.Size := 0;
  List := List + [E];
  Base := IncludeTrailingPathDelimiter(Full);
  if FindFirst(Base + '*', faAnyFile, SR) = 0 then
  try
    repeat
      if (SR.Name = '.') or (SR.Name = '..') then
        Continue;
      if (SR.Attr and faSymLink) <> 0 then
        Continue;
      if (SR.Attr and faDirectory) <> 0 then
        CollectDir(Base + SR.Name, Rel + '/' + SR.Name, List, Total)
      else
      begin
        E.Rel := Rel + '/' + SR.Name;
        E.Full := Base + SR.Name;
        E.IsDir := False;
        E.Size := SR.Size;
        List := List + [E];
        Inc(Total, SR.Size);
      end;
    until FindNext(SR) <> 0;
  finally
    FindClose(SR);
  end;
end;

function LokEnumerate(const SourcePath: string; out Total: Int64): TArray<TLokFileInfo>;
var
  Src: string;
  Entries: TArray<TSrcEntry>;
  SR: TSearchRec;
  I: Integer;
begin
  Src := ExcludeTrailingPathDelimiter(SourcePath);
  Total := 0;
  Entries := nil;
  if DirectoryExists(Src) then
    CollectDir(Src, ExtractFileName(Src), Entries, Total)
  else if FindFirst(Src, faAnyFile, SR) = 0 then
  begin
    try
      SetLength(Entries, 1);
      Entries[0].Rel := ExtractFileName(Src);
      Entries[0].Full := Src;
      Entries[0].IsDir := False;
      Entries[0].Size := SR.Size;
      Total := SR.Size;
    finally
      FindClose(SR);
    end;
  end
  else
    raise ELokError.Create('Nothing to encrypt: ' + SourcePath);
  SetLength(Result, Length(Entries));
  for I := 0 to High(Entries) do
  begin
    Result[I].Rel := Entries[I].Rel;
    Result[I].Size := Entries[I].Size;
    Result[I].IsDir := Entries[I].IsDir;
  end;
end;

procedure PutEntryHeader(W: TStream; Kind: Byte; const Rel: string; Size: UInt64);
var
  PathBytes: TBytes;
  L: Cardinal;
begin
  PathBytes := TEncoding.UTF8.GetBytes(Rel);
  L := Length(PathBytes);
  W.WriteBuffer(Kind, 1);
  W.WriteBuffer(L, 4);
  if L > 0 then
    W.WriteBuffer(PathBytes[0], L);
  W.WriteBuffer(Size, 8);
end;

procedure LokEncrypt(const SourcePath: string; Dest: TStream; const Keys: TLokKeys;
  const Cipher: string; Iterations: Integer; const Progress: TLokProgress;
  Compression: TLokCompression);
var
  SW: TSealOutStream;
  Z: TStream;
  Arc: TStream;
  H: THeader;
  HeaderRaw, Master, Buf: TBytes;
  W: TSealWriter;
  Entries: TArray<TSrcEntry>;
  E: TSrcEntry;
  Total, Done, Left: Int64;
  FS: TFileStream;
  N: Integer;
  Src: string;
  Kind: Byte;
begin
  if (Iterations < EanMinIterations) or (Iterations > EanMaxIterations) then
    raise ELokError.Create('Iteration count out of range');
  if Keys.Mode = lmPassphrases then
  begin
    if (Keys.Pass1 = '') or (Keys.Pass2 = '') then
      raise ELokError.Create('Both passphrases are required');
    if Keys.Pass1 = Keys.Pass2 then
      raise ELokError.Create('The two passphrases must be different');
  end;

  Src := ExcludeTrailingPathDelimiter(SourcePath);
  Total := 0;
  Entries := nil;
  if DirectoryExists(Src) then
    CollectDir(Src, ExtractFileName(Src), Entries, Total)
  else if FileExists(Src) then
  begin
    E.Rel := ExtractFileName(Src);
    E.Full := Src;
    E.IsDir := False;
    FS := TFileStream.Create(Src, fmOpenRead or fmShareDenyWrite);
    try
      E.Size := FS.Size;
    finally
      FS.Free;
    end;
    Entries := [E];
    Total := E.Size;
  end
  else
    raise ELokError.Create('Nothing to encrypt: ' + SourcePath);

  H.Mode := Ord(Keys.Mode);
  H.CipherIdx := CipherIndexOf(Cipher);
  H.Iterations := Iterations;
  H.Kdf := KdfPbkdf2;
  H.MemKiB := 0;
  H.Lanes := 0;
  if (Keys.Mode = lmPassphrases) and LokUseArgon2 then
  begin
    H.Kdf := KdfArgon2id;
    H.Iterations := LokArgonPasses;
    H.MemKiB := LokArgonMemKiB;
    H.Lanes := LokArgonLanes;
  end;
  H.Chunk := ChunkBytes;
  case Compression of
    lcNormal: H.Flags := FlagCompressed;
    lcMaximum: H.Flags := FlagCompressed or FlagLzms;
  else
    H.Flags := 0;
  end;
  H.Salt1 := EanRandom(SaltBytes);
  H.Salt2 := EanRandom(SaltBytes);
  H.Prefix := EanRandom(PrefixBytes);
  HeaderRaw := BuildHeader(H);
  Master := DeriveMaster(Keys, H, HeaderRaw);
  try
    Dest.WriteBuffer(HeaderRaw[0], Length(HeaderRaw));
    W := TSealWriter.Create(Dest, CipherIdOf(H.CipherIdx), Master, HeaderRaw,
      H.Prefix, ChunkBytes);
    try
      SetLength(Buf, ChunkBytes);
      Done := 0;
      SW := TSealOutStream.Create(W);
      try
        Z := nil;
        if Compression = lcNormal then
          Z := TZCompressionStream.Create(SW, zcDefault, 15)
        else if Compression = lcMaximum then
          Z := TLzmsWriteStream.Create(SW);
        try
          if Z <> nil then Arc := Z else Arc := SW;
          for E in Entries do
          begin
            if E.IsDir then Kind := KindDir else Kind := KindFile;
            PutEntryHeader(Arc, Kind, E.Rel, UInt64(E.Size));
            if E.IsDir then
              Continue;
            FS := TFileStream.Create(E.Full, fmOpenRead or fmShareDenyWrite);
            try
              Left := E.Size;
              while Left > 0 do
              begin
                if Left > Length(Buf) then N := Length(Buf) else N := Left;
                N := FS.Read(Buf[0], N);
                if N <= 0 then
                  raise ELokError.Create('A file changed while it was being read: ' + E.Full);
                Arc.WriteBuffer(Buf[0], N);
                Dec(Left, N);
                Inc(Done, N);
                if Assigned(Progress) then
                  Progress(Done, Total);
              end;
            finally
              FS.Free;
            end;
          end;
          Kind := KindEnd;
          Arc.WriteBuffer(Kind, 1);
        finally
          Z.Free;   { flushes the compressed tail into the sealer }
        end;
        W.Finish;
      finally
        SW.Free;
      end;
    finally
      W.Free;
    end;
  finally
    EanWipe(Master);
  end;
end;

{ --- decrypt ------------------------------------------------------------ }

{ Reads the header from Src (version 1 or 2), checks the key mode and derives the master key. }
function OpenContainer(Src: TStream; const Keys: TLokKeys; out H: THeader;
  out HeaderRaw: TBytes): TBytes;
begin
  SetLength(HeaderRaw, HeaderBytes);
  Src.ReadBuffer(HeaderRaw[0], HeaderBytes);
  if HeaderRaw[4] = 2 then
  begin
    SetLength(HeaderRaw, HeaderBytesV2);
    Src.ReadBuffer(HeaderRaw[HeaderBytes], 1);
  end
  else if HeaderRaw[4] = 3 then
  begin
    SetLength(HeaderRaw, HeaderBytesV3);
    Src.ReadBuffer(HeaderRaw[HeaderBytes], HeaderBytesV3 - HeaderBytes);
  end;
  ParseHeader(HeaderRaw, H);
  if Ord(Keys.Mode) <> H.Mode then
  begin
    case TLokMode(H.Mode) of
      lmKeyFile: raise ELokError.Create('This file needs one keyfile');
      lmTwoKeyFiles: raise ELokError.Create('This file needs two keyfiles');
    else
      raise ELokError.Create('This file needs two passphrases, not a keyfile');
    end;
  end;
  Result := DeriveMaster(Keys, H, HeaderRaw);
end;

procedure LokCheckKeys(Src: TStream; const Keys: TLokKeys);
var
  H: THeader;
  HeaderRaw, Master: TBytes;
  R: TSealReader;
  B: Byte;
begin
  try
    Master := OpenContainer(Src, Keys, H, HeaderRaw);
    try
      R := TSealReader.Create(Src, CipherIdOf(H.CipherIdx), Master, HeaderRaw,
        H.Prefix, H.Chunk);
      try
        { Opening block 0 authenticates it; a wrong key fails here with ELokWrongKey. }
        R.ReadSome(B, 1);
      finally
        R.Free;
      end;
    finally
      EanWipe(Master);
    end;
  except
    on E: EReadError do
      raise ELokError.Create('The file is truncated or damaged');
  end;
end;

procedure LokDecrypt(Src: TStream; const DestDir: string; const Keys: TLokKeys;
  Overwrite: Boolean; const Progress: TLokProgress);
var
  SIn: TSealInStream;
  ZIn: TStream;
  Arc: TStream;
  H: THeader;
  HeaderRaw, Master, Buf, PathBytes: TBytes;
  R: TSealReader;
  Kind: Byte;
  PathLen: Cardinal;
  Size: UInt64;
  Raw, Clean, Target, Root, FullRoot: string;
  FS: TFileStream;
  Left: UInt64;
  N: Integer;
  Done: Int64;
begin
  try
    Master := OpenContainer(Src, Keys, H, HeaderRaw);
    try
      R := TSealReader.Create(Src, CipherIdOf(H.CipherIdx), Master, HeaderRaw,
        H.Prefix, H.Chunk);
      try
        SIn := TSealInStream.Create(R);
        ZIn := nil;
        try
        if (H.Flags and FlagLzms) <> 0 then
        begin
          ZIn := TLzmsReadStream.Create(SIn);
          Arc := ZIn;
        end
        else if (H.Flags and FlagCompressed) <> 0 then
        begin
          ZIn := TZDecompressionStream.Create(SIn);
          Arc := ZIn;
        end
        else
          Arc := SIn;
        Root := ExcludeTrailingPathDelimiter(DestDir);
        ForceDirectories(Root);
        FullRoot := IncludeTrailingPathDelimiter(ExpandFileName(Root));
        SetLength(Buf, ChunkBytes);
        Done := 0;
        repeat
          Arc.ReadBuffer(Kind, 1);
          if Kind = KindEnd then
            Break;
          if (Kind <> KindFile) and (Kind <> KindDir) then
            raise ELokError.Create('Damaged archive');
          Arc.ReadBuffer(PathLen, 4);
          if (PathLen = 0) or (PathLen > MaxPathBytes) then
            raise ELokError.Create('Damaged archive (path)');
          SetLength(PathBytes, PathLen);
          Arc.ReadBuffer(PathBytes[0], PathLen);
          Arc.ReadBuffer(Size, 8);
          Raw := TEncoding.UTF8.GetString(PathBytes);
          if not LokSafeRelPath(Raw, Clean) then
            raise ELokError.Create('Refusing an unsafe path inside the archive: ' + Raw);
          Target := ExpandFileName(FullRoot + Clean);
          if not SameText(Copy(Target, 1, Length(FullRoot)), FullRoot) then
            raise ELokError.Create('Refusing a path that escapes the target folder');

          if Kind = KindDir then
            ForceDirectories(Target)
          else
          begin
            if FileExists(Target) and not Overwrite then
              raise ELokError.Create('Already exists (not overwritten): ' + Target);
            ForceDirectories(ExtractFilePath(Target));
            FS := TFileStream.Create(Target, fmCreate);
            try
              Left := Size;
              while Left > 0 do
              begin
                if Left > UInt64(Length(Buf)) then N := Length(Buf) else N := Integer(Left);
                Arc.ReadBuffer(Buf[0], N);
                FS.WriteBuffer(Buf[0], N);
                Dec(Left, N);
                Inc(Done, N);
                if Assigned(Progress) then
                  Progress(Done, -1);
              end;
            finally
              FS.Free;
            end;
          end;
        until False;
        finally
          ZIn.Free;
          SIn.Free;
        end;
      finally
        R.Free;
      end;
    finally
      EanWipe(Master);
    end;
  except
    on E: EReadError do
      raise ELokError.Create('The file is truncated or damaged');
    on E: EZLibError do
      raise ELokError.Create('Damaged or tampered data');
    on E: ELokLzms do
      raise ELokError.Create(E.Message);
  end;
end;

end.
