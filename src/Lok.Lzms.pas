/// <summary>
///   "Maximum" compression: LZMS from the Windows Compression API (cabinet.dll,
///   Windows 8 and newer), so TwoLok stays a single exe.  The archive is cut into
///   blocks of up to 4 MB; each block is stored as
///     raw length (4) | compressed length (4) | compressed bytes
///   and a raw length of 0 ends the stream.  Measured on programs and DLLs this is
///   about 13% smaller than zlib, at roughly five times the locking time;
///   unpacking stays fast.
/// </summary>
unit Lok.Lzms;

interface

uses
  Winapi.Windows, System.SysUtils, System.Classes;

type
  ELokLzms = class(Exception);

  /// <summary> Write-only: compresses what is written into Dest, in blocks. Free it to finish. </summary>
  TLzmsWriteStream = class(TStream)
  private
    FDest: TStream;
    FHandle: THandle;
    FBuf, FOut: TBytes;
    FFill: Integer;
    FPos: Int64;
    procedure FlushBlock;
  public
    constructor Create(ADest: TStream);
    destructor Destroy; override;
    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

  /// <summary> Read-only: returns the bytes a TLzmsWriteStream compressed into Src. </summary>
  TLzmsReadStream = class(TStream)
  private
    FSrc: TStream;
    FHandle: THandle;
    FPlain, FPacked: TBytes;
    FLen, FPos: Integer;
    FDone: Boolean;
    FTotal: Int64;
    function NextBlock: Boolean;
  public
    constructor Create(ASrc: TStream);
    destructor Destroy; override;
    function Read(var Buffer; Count: Longint): Longint; override;
    function Write(const Buffer; Count: Longint): Longint; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

const
  LzmsBlockBytes = 4 * 1024 * 1024;

implementation

const
  COMPRESS_ALGORITHM_LZMS = 5;

{ delayed: on a Windows without the Compression API, only Maximum fails, not the whole program }
function CreateCompressor(Algorithm: DWORD; Routines: Pointer; out Handle: THandle): BOOL; stdcall;
  external 'cabinet.dll' delayed;
function Compress(Handle: THandle; Src: Pointer; SrcSize: NativeUInt; Dst: Pointer;
  DstSize: NativeUInt; out OutSize: NativeUInt): BOOL; stdcall; external 'cabinet.dll' delayed;
function CloseCompressor(Handle: THandle): BOOL; stdcall; external 'cabinet.dll' delayed;
function CreateDecompressor(Algorithm: DWORD; Routines: Pointer; out Handle: THandle): BOOL; stdcall;
  external 'cabinet.dll' delayed;
function Decompress(Handle: THandle; Src: Pointer; SrcSize: NativeUInt; Dst: Pointer;
  DstSize: NativeUInt; out OutSize: NativeUInt): BOOL; stdcall; external 'cabinet.dll' delayed;
function CloseDecompressor(Handle: THandle): BOOL; stdcall; external 'cabinet.dll' delayed;

const
  NeedWin8 = 'Maximum compression needs the Windows Compression API (Windows 8 or newer)';
  { compressed output can be a little larger than the input for random data }
  MaxPackedBytes = LzmsBlockBytes + LzmsBlockBytes div 2 + 65536;

{ --- writer --------------------------------------------------------------- }

constructor TLzmsWriteStream.Create(ADest: TStream);
var
  Ok: Boolean;
begin
  inherited Create;
  FDest := ADest;
  try
    Ok := CreateCompressor(COMPRESS_ALGORITHM_LZMS, nil, FHandle);
  except
    Ok := False;   // cabinet.dll or the function is missing (delayed load failed)
  end;
  if not Ok then
  begin
    FHandle := 0;
    raise ELokLzms.Create(NeedWin8);
  end;
  SetLength(FBuf, LzmsBlockBytes);
  SetLength(FOut, MaxPackedBytes);
end;

destructor TLzmsWriteStream.Destroy;
var
  Zero: Cardinal;
begin
  try
    if FHandle <> 0 then
    begin
      if FFill > 0 then
        FlushBlock;
      Zero := 0;
      FDest.WriteBuffer(Zero, 4);   // end of stream
    end;
  finally
    if FHandle <> 0 then
      CloseCompressor(FHandle);
    if Length(FBuf) > 0 then
      FillChar(FBuf[0], Length(FBuf), 0);
    inherited;
  end;
end;

procedure TLzmsWriteStream.FlushBlock;
var
  OutSize: NativeUInt;
  Raw, Packed_: Cardinal;
begin
  if not Compress(FHandle, @FBuf[0], FFill, @FOut[0], Length(FOut), OutSize) then
    raise ELokLzms.CreateFmt('Compression failed (%s)', [SysErrorMessage(GetLastError)]);
  Raw := FFill;
  Packed_ := OutSize;
  FDest.WriteBuffer(Raw, 4);
  FDest.WriteBuffer(Packed_, 4);
  FDest.WriteBuffer(FOut[0], Packed_);
  FFill := 0;
end;

function TLzmsWriteStream.Write(const Buffer; Count: Longint): Longint;
var
  P: PByte;
  N, Left: Integer;
begin
  P := @Buffer;
  Left := Count;
  while Left > 0 do
  begin
    if FFill = Length(FBuf) then
      FlushBlock;
    N := Length(FBuf) - FFill;
    if N > Left then
      N := Left;
    Move(P^, FBuf[FFill], N);
    Inc(FFill, N);
    Inc(P, N);
    Dec(Left, N);
  end;
  Inc(FPos, Count);
  Result := Count;
end;

function TLzmsWriteStream.Read(var Buffer; Count: Longint): Longint;
begin
  raise ELokLzms.Create('Internal error: write-only stream');
end;

function TLzmsWriteStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  Result := FPos;
end;

{ --- reader --------------------------------------------------------------- }

constructor TLzmsReadStream.Create(ASrc: TStream);
var
  Ok: Boolean;
begin
  inherited Create;
  FSrc := ASrc;
  try
    Ok := CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nil, FHandle);
  except
    Ok := False;
  end;
  if not Ok then
  begin
    FHandle := 0;
    raise ELokLzms.Create(NeedWin8);
  end;
  SetLength(FPlain, LzmsBlockBytes);
end;

destructor TLzmsReadStream.Destroy;
begin
  if FHandle <> 0 then
    CloseDecompressor(FHandle);
  if Length(FPlain) > 0 then
    FillChar(FPlain[0], Length(FPlain), 0);
  inherited;
end;

function TLzmsReadStream.NextBlock: Boolean;
var
  Raw, Packed_: Cardinal;
  OutSize: NativeUInt;
begin
  Result := False;
  if FDone then
    Exit;
  FSrc.ReadBuffer(Raw, 4);
  if Raw = 0 then
  begin
    FDone := True;
    Exit;
  end;
  FSrc.ReadBuffer(Packed_, 4);
  if (Raw > LzmsBlockBytes) or (Packed_ = 0) or (Packed_ > MaxPackedBytes) then
    raise ELokLzms.Create('Damaged data (compressed block size)');
  if Cardinal(Length(FPacked)) < Packed_ then
    SetLength(FPacked, Packed_);
  FSrc.ReadBuffer(FPacked[0], Packed_);
  if (not Decompress(FHandle, @FPacked[0], Packed_, @FPlain[0], Raw, OutSize)) or (OutSize <> Raw) then
    raise ELokLzms.Create('Damaged data (compressed block)');
  FLen := Raw;
  FPos := 0;
  Result := True;
end;

function TLzmsReadStream.Read(var Buffer; Count: Longint): Longint;
var
  P: PByte;
  N: Integer;
begin
  Result := 0;
  P := @Buffer;
  while Result < Count do
  begin
    if FPos >= FLen then
      if not NextBlock then
        Break;
    N := FLen - FPos;
    if N > Count - Result then
      N := Count - Result;
    Move(FPlain[FPos], P^, N);
    Inc(FPos, N);
    Inc(P, N);
    Inc(Result, N);
  end;
  Inc(FTotal, Result);
end;

function TLzmsReadStream.Write(const Buffer; Count: Longint): Longint;
begin
  raise ELokLzms.Create('Internal error: read-only stream');
end;

function TLzmsReadStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  Result := FTotal;
end;

end.
