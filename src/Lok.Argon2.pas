/// <summary>
///   Argon2id (RFC 9106, version 0x13) and the BLAKE2b hash it is built on, in plain
///   Pascal so TwoLok stays a single exe with no DLLs.  Lanes are computed one after
///   another (no threads); the result is the same as a multi-threaded implementation.
///   Checked against the RFC 9106 test vector in tools\LokTest.
/// </summary>
unit Lok.Argon2;

{$Q-}{$R-}

interface

uses
  System.SysUtils;

/// <summary> BLAKE2b with OutLen 1..64 bytes and an optional key (max 64 bytes). </summary>
function Blake2b(const Data: TBytes; OutLen: Integer; const Key: TBytes = nil): TBytes;

/// <summary>
///   Argon2id. MemKiB = memory in KiB (at least 8 * Lanes), Passes = time cost,
///   Lanes = parallelism (1..255), TagLen >= 4.
/// </summary>
function Argon2id(const Password, Salt: TBytes; Passes, MemKiB, Lanes, TagLen: Cardinal;
  const Secret: TBytes = nil; const AD: TBytes = nil): TBytes;

implementation

{ --- BLAKE2b -------------------------------------------------------------- }

const
  B2IV: array[0..7] of UInt64 = (
    $6A09E667F3BCC908, $BB67AE8584CAA73B, $3C6EF372FE94F82B, $A54FF53A5F1D36F1,
    $510E527FADE682D1, $9B05688C2B3E6C1F, $1F83D9ABFB41BD6B, $5BE0CD19137E2179);
  B2Sigma: array[0..11, 0..15] of Byte = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3),
    (11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4),
    (7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8),
    (9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13),
    (2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9),
    (12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11),
    (13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10),
    (6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5),
    (10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0),
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15),
    (14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3));

type
  TB2State = record
    H: array[0..7] of UInt64;
    Buf: array[0..127] of Byte;
    Fill: Integer;
    Count: UInt64;     // bytes compressed so far (messages here are far below 2^64)
    OutLen: Integer;
  end;

function RotR(X: UInt64; N: Integer): UInt64; inline;
begin
  Result := (X shr N) or (X shl (64 - N));
end;

procedure B2Compress(var S: TB2State; Last: Boolean);
var
  M: array[0..15] of UInt64;
  V: array[0..15] of UInt64;
  I, R: Integer;

  procedure G(A, B, C, D: Integer; X, Y: UInt64);
  begin
    V[A] := V[A] + V[B] + X;  V[D] := RotR(V[D] xor V[A], 32);
    V[C] := V[C] + V[D];      V[B] := RotR(V[B] xor V[C], 24);
    V[A] := V[A] + V[B] + Y;  V[D] := RotR(V[D] xor V[A], 16);
    V[C] := V[C] + V[D];      V[B] := RotR(V[B] xor V[C], 63);
  end;

begin
  Move(S.Buf[0], M[0], 128);
  for I := 0 to 7 do
  begin
    V[I] := S.H[I];
    V[I + 8] := B2IV[I];
  end;
  V[12] := V[12] xor S.Count;
  if Last then
    V[14] := not V[14];
  for R := 0 to 11 do
  begin
    G(0, 4, 8, 12, M[B2Sigma[R, 0]], M[B2Sigma[R, 1]]);
    G(1, 5, 9, 13, M[B2Sigma[R, 2]], M[B2Sigma[R, 3]]);
    G(2, 6, 10, 14, M[B2Sigma[R, 4]], M[B2Sigma[R, 5]]);
    G(3, 7, 11, 15, M[B2Sigma[R, 6]], M[B2Sigma[R, 7]]);
    G(0, 5, 10, 15, M[B2Sigma[R, 8]], M[B2Sigma[R, 9]]);
    G(1, 6, 11, 12, M[B2Sigma[R, 10]], M[B2Sigma[R, 11]]);
    G(2, 7, 8, 13, M[B2Sigma[R, 12]], M[B2Sigma[R, 13]]);
    G(3, 4, 9, 14, M[B2Sigma[R, 14]], M[B2Sigma[R, 15]]);
  end;
  for I := 0 to 7 do
    S.H[I] := S.H[I] xor V[I] xor V[I + 8];
end;

procedure B2Update(var S: TB2State; P: PByte; Len: Integer);
var
  N: Integer;
begin
  while Len > 0 do
  begin
    { keep the last block in the buffer: it must be compressed with the Last flag }
    if S.Fill = 128 then
    begin
      Inc(S.Count, 128);
      B2Compress(S, False);
      S.Fill := 0;
    end;
    N := 128 - S.Fill;
    if N > Len then
      N := Len;
    Move(P^, S.Buf[S.Fill], N);
    Inc(S.Fill, N);
    Inc(P, N);
    Dec(Len, N);
  end;
end;

procedure B2UpdateBytes(var S: TB2State; const B: TBytes);
begin
  if Length(B) > 0 then
    B2Update(S, @B[0], Length(B));
end;

procedure B2UpdateLE32(var S: TB2State; V: Cardinal);
begin
  B2Update(S, @V, 4);
end;

procedure B2Init(var S: TB2State; OutLen: Integer; const Key: TBytes);
var
  I: Integer;
begin
  if (OutLen < 1) or (OutLen > 64) or (Length(Key) > 64) then
    raise Exception.Create('BLAKE2b: bad parameters');
  for I := 0 to 7 do
    S.H[I] := B2IV[I];
  S.H[0] := S.H[0] xor UInt64($01010000) xor (UInt64(Length(Key)) shl 8) xor UInt64(OutLen);
  FillChar(S.Buf, SizeOf(S.Buf), 0);
  S.Fill := 0;
  S.Count := 0;
  S.OutLen := OutLen;
  if Length(Key) > 0 then
  begin
    Move(Key[0], S.Buf[0], Length(Key));
    S.Fill := 128;
  end;
end;

function B2Final(var S: TB2State): TBytes;
var
  Full: array[0..63] of Byte;
begin
  Inc(S.Count, S.Fill);
  FillChar(S.Buf[S.Fill], 128 - S.Fill, 0);
  B2Compress(S, True);
  Move(S.H[0], Full[0], 64);
  SetLength(Result, S.OutLen);
  Move(Full[0], Result[0], S.OutLen);
  FillChar(S, SizeOf(S), 0);
  FillChar(Full, SizeOf(Full), 0);
end;

function Blake2b(const Data: TBytes; OutLen: Integer; const Key: TBytes): TBytes;
var
  S: TB2State;
begin
  B2Init(S, OutLen, Key);
  B2UpdateBytes(S, Data);
  Result := B2Final(S);
end;

{ H' from RFC 9106 section 3.3: variable-length hash built from BLAKE2b. }
function HPrime(const X: TBytes; T: Cardinal): TBytes;
var
  S: TB2State;
  V: TBytes;
  R, I, P: Integer;
begin
  SetLength(Result, T);
  if T <= 64 then
  begin
    B2Init(S, T, nil);
    B2UpdateLE32(S, T);
    B2UpdateBytes(S, X);
    V := B2Final(S);
    Move(V[0], Result[0], T);
    Exit;
  end;
  R := (Integer(T) + 31) div 32 - 2;
  B2Init(S, 64, nil);
  B2UpdateLE32(S, T);
  B2UpdateBytes(S, X);
  V := B2Final(S);
  Move(V[0], Result[0], 32);
  P := 32;
  for I := 2 to R do
  begin
    V := Blake2b(V, 64);
    Move(V[0], Result[P], 32);
    Inc(P, 32);
  end;
  V := Blake2b(V, Integer(T) - 32 * R);
  Move(V[0], Result[P], Length(V));
end;

{ --- Argon2 --------------------------------------------------------------- }

type
  TBlock = array[0..127] of UInt64;
  PBlock = ^TBlock;

{ GB with the Argon2 multiplication: a + b + 2 * lo32(a) * lo32(b). }
procedure GB(var A, B, C, D: UInt64); inline;
begin
  A := A + B + 2 * (UInt64(Cardinal(A)) * Cardinal(B));
  D := RotR(D xor A, 32);
  C := C + D + 2 * (UInt64(Cardinal(C)) * Cardinal(D));
  B := RotR(B xor C, 24);
  A := A + B + 2 * (UInt64(Cardinal(A)) * Cardinal(B));
  D := RotR(D xor A, 16);
  C := C + D + 2 * (UInt64(Cardinal(C)) * Cardinal(D));
  B := RotR(B xor C, 63);
end;

{ Permutation P on 16 words given by their indices into the block. }
procedure Perm(var Q: TBlock; const Ix: array of Integer);
begin
  GB(Q[Ix[0]], Q[Ix[4]], Q[Ix[8]], Q[Ix[12]]);
  GB(Q[Ix[1]], Q[Ix[5]], Q[Ix[9]], Q[Ix[13]]);
  GB(Q[Ix[2]], Q[Ix[6]], Q[Ix[10]], Q[Ix[14]]);
  GB(Q[Ix[3]], Q[Ix[7]], Q[Ix[11]], Q[Ix[15]]);
  GB(Q[Ix[0]], Q[Ix[5]], Q[Ix[10]], Q[Ix[15]]);
  GB(Q[Ix[1]], Q[Ix[6]], Q[Ix[11]], Q[Ix[12]]);
  GB(Q[Ix[2]], Q[Ix[7]], Q[Ix[8]], Q[Ix[13]]);
  GB(Q[Ix[3]], Q[Ix[4]], Q[Ix[9]], Q[Ix[14]]);
end;

{ Next := G(Prev, Ref) [xor Next when WithXor]. }
procedure FillBlock(const Prev, Ref: TBlock; var Next: TBlock; WithXor: Boolean);
var
  R, Tmp: TBlock;
  I, J: Integer;
  Ix: array[0..15] of Integer;
begin
  for I := 0 to 127 do
    R[I] := Prev[I] xor Ref[I];
  Tmp := R;
  if WithXor then
    for I := 0 to 127 do
      Tmp[I] := Tmp[I] xor Next[I];
  { rows: 8 rows of 16 consecutive words }
  for I := 0 to 7 do
  begin
    for J := 0 to 15 do
      Ix[J] := 16 * I + J;
    Perm(R, Ix);
  end;
  { columns: column I = words 2I and 2I+1 of every row }
  for I := 0 to 7 do
  begin
    for J := 0 to 7 do
    begin
      Ix[2 * J] := 16 * J + 2 * I;
      Ix[2 * J + 1] := 16 * J + 2 * I + 1;
    end;
    Perm(R, Ix);
  end;
  for I := 0 to 127 do
    Next[I] := Tmp[I] xor R[I];
end;

function Argon2id(const Password, Salt: TBytes; Passes, MemKiB, Lanes, TagLen: Cardinal;
  const Secret, AD: TBytes): TBytes;
const
  SyncPoints = 4;
  Version = $13;
  TypeId = 2;   // Argon2id
var
  Mem: array of TBlock;
  S: TB2State;
  H0, Seed, Bytes1024, Final: TBytes;
  MBlocks, LaneLen, SegLen: Cardinal;
  Pass, Slice, Lane, I, StartIdx, Curr, Prev, RefLane, RefIdx: Cardinal;
  AreaSize, StartPos: Cardinal;
  Rel: UInt64;
  Pseudo: UInt64;
  DataIndep: Boolean;
  Zero, Input, Address: TBlock;
  C: TBlock;
  J: Integer;

  procedure NextAddresses;
  begin
    Inc(Input[6]);
    FillBlock(Zero, Input, Address, False);
    FillBlock(Zero, Address, Address, False);
  end;

begin
  if (Lanes < 1) or (Lanes > 255) or (Passes < 1) or (TagLen < 4) or (MemKiB < 8 * Lanes) or
     (Length(Salt) < 8) then
    raise Exception.Create('Argon2id: bad parameters');

  { H0 }
  B2Init(S, 64, nil);
  B2UpdateLE32(S, Lanes);
  B2UpdateLE32(S, TagLen);
  B2UpdateLE32(S, MemKiB);
  B2UpdateLE32(S, Passes);
  B2UpdateLE32(S, Version);
  B2UpdateLE32(S, TypeId);
  B2UpdateLE32(S, Length(Password));
  B2UpdateBytes(S, Password);
  B2UpdateLE32(S, Length(Salt));
  B2UpdateBytes(S, Salt);
  B2UpdateLE32(S, Length(Secret));
  B2UpdateBytes(S, Secret);
  B2UpdateLE32(S, Length(AD));
  B2UpdateBytes(S, AD);
  H0 := B2Final(S);

  MBlocks := 4 * Lanes * (MemKiB div (4 * Lanes));
  LaneLen := MBlocks div Lanes;
  SegLen := LaneLen div SyncPoints;
  SetLength(Mem, MBlocks);
  try
    { first two blocks of each lane }
    SetLength(Seed, 72);
    Move(H0[0], Seed[0], 64);
    for Lane := 0 to Lanes - 1 do
      for I := 0 to 1 do
      begin
        Move(I, Seed[64], 4);
        Move(Lane, Seed[68], 4);
        Bytes1024 := HPrime(Seed, 1024);
        Move(Bytes1024[0], Mem[Lane * LaneLen + I][0], 1024);
      end;
    FillChar(Seed[0], Length(Seed), 0);

    FillChar(Zero, SizeOf(Zero), 0);
    for Pass := 0 to Passes - 1 do
      for Slice := 0 to SyncPoints - 1 do
        for Lane := 0 to Lanes - 1 do
        begin
          DataIndep := (Pass = 0) and (Slice < 2);
          if DataIndep then
          begin
            FillChar(Input, SizeOf(Input), 0);
            Input[0] := Pass;
            Input[1] := Lane;
            Input[2] := Slice;
            Input[3] := MBlocks;
            Input[4] := Passes;
            Input[5] := TypeId;
          end;
          StartIdx := 0;
          if (Pass = 0) and (Slice = 0) then
          begin
            StartIdx := 2;
            if DataIndep then
              NextAddresses;
          end;
          Curr := Lane * LaneLen + Slice * SegLen + StartIdx;
          if Curr mod LaneLen = 0 then
            Prev := Curr + LaneLen - 1
          else
            Prev := Curr - 1;
          for I := StartIdx to SegLen - 1 do
          begin
            if Curr mod LaneLen = 1 then
              Prev := Curr - 1;
            if DataIndep then
            begin
              if I mod 128 = 0 then
                NextAddresses;
              Pseudo := Address[I mod 128];
            end
            else
              Pseudo := Mem[Prev][0];
            RefLane := Cardinal(Pseudo shr 32) mod Lanes;
            if (Pass = 0) and (Slice = 0) then
              RefLane := Lane;
            { reference area (RFC 9106 section 3.4.1.2) }
            if Pass = 0 then
            begin
              if Slice = 0 then
                AreaSize := I - 1
              else if RefLane = Lane then
                AreaSize := Slice * SegLen + I - 1
              else if I = 0 then
                AreaSize := Slice * SegLen - 1
              else
                AreaSize := Slice * SegLen;
            end
            else
            begin
              if RefLane = Lane then
                AreaSize := LaneLen - SegLen + I - 1
              else if I = 0 then
                AreaSize := LaneLen - SegLen - 1
              else
                AreaSize := LaneLen - SegLen;
            end;
            Rel := Pseudo and $FFFFFFFF;
            Rel := (Rel * Rel) shr 32;
            Rel := AreaSize - 1 - ((UInt64(AreaSize) * Rel) shr 32);
            StartPos := 0;
            if (Pass <> 0) and (Slice <> SyncPoints - 1) then
              StartPos := (Slice + 1) * SegLen;
            RefIdx := Cardinal((StartPos + Rel) mod LaneLen);
            FillBlock(Mem[Prev], Mem[RefLane * LaneLen + RefIdx], Mem[Curr], Pass <> 0);
            Inc(Curr);
            Inc(Prev);
          end;
        end;

    { final block: xor of the last block of every lane }
    C := Mem[LaneLen - 1];
    for Lane := 1 to Lanes - 1 do
      for J := 0 to 127 do
        C[J] := C[J] xor Mem[Lane * LaneLen + LaneLen - 1][J];
    SetLength(Final, 1024);
    Move(C[0], Final[0], 1024);
    Result := HPrime(Final, TagLen);
    FillChar(Final[0], 1024, 0);
    FillChar(C, SizeOf(C), 0);
  finally
    for I := 0 to High(Mem) do
      FillChar(Mem[I], SizeOf(TBlock), 0);
    Mem := nil;
    if Length(Bytes1024) > 0 then
      FillChar(Bytes1024[0], Length(Bytes1024), 0);
    FillChar(H0[0], Length(H0), 0);
  end;
end;

end.
