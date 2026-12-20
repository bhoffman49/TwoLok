/// <summary>
///   The cryptography of ENCRYPT-A-NOTE: key derivation plus the cipher
///   primitives, all through Windows CNG (bcrypt.dll).  No third-party code.
///
///   Three authenticated constructions are offered:
///     AES-256-GCM            one pass, hardware accelerated
///     AES-256-CBC + HMAC     encrypt-then-MAC, for systems without GCM
///     ChaCha20-Poly1305      AEAD for CPUs without AES acceleration
/// </summary>
unit Ean.Crypto;

interface

uses
  System.SysUtils,
  Ean.BCrypt;

type
  EEanCrypto = class(Exception);
  /// <summary> Wrong key, or the ciphertext/tag/header was altered. </summary>
  EEanAuth = class(EEanCrypto);

const
  EanDefaultIterations = 600000;
  EanMinIterations     = 100000;
  EanMaxIterations     = 10000000;
  EanKeyBits           = 256;
  EanCbcHmacKeyBits    = 512;      // 32-byte AES key + 32-byte HMAC key
  EanSaltBytes         = 16;
  EanGcmNonceBytes     = 12;
  EanCbcNonceBytes     = 16;
  EanTagBytes          = 16;
  EanHmacBytes         = 32;

  STATUS_AUTH_TAG_MISMATCH = NTSTATUS($C000A002);

/// <summary> Cryptographically strong random bytes from the OS. </summary>
function EanRandom(const Count: Integer): TBytes;

/// <summary> PBKDF2-HMAC-SHA256. Passphrase is taken as UTF-8. </summary>
function EanDeriveKey(const Passphrase: string; const Salt: TBytes;
  Iterations, KeyBytes: Integer): TBytes;

/// <summary> Any CNG AEAD algorithm (AES-GCM, ChaCha20-Poly1305). </summary>
function EanSealAead(const AlgId: string; const Plain, Key, Nonce, AAD: TBytes): TBytes;
function EanOpenAead(const AlgId: string; const Sealed, Key, Nonce, AAD: TBytes): TBytes;

/// <summary> AES-256-GCM, the default. </summary>
function EanSeal(const Plain, Key, Nonce, AAD: TBytes): TBytes;
function EanOpen(const Sealed, Key, Nonce, AAD: TBytes): TBytes;

/// <summary> AES-256-CBC + HMAC-SHA256, encrypt-then-MAC. </summary>
function EanSealCbcHmac(const Plain, Key, Nonce, AAD: TBytes): TBytes;
function EanOpenCbcHmac(const Sealed, Key, Nonce, AAD: TBytes): TBytes;

/// <summary> True when the algorithm provider opens on this machine. </summary>
function EanAlgorithmAvailable(const AlgId: string): Boolean;

/// <summary>
///   Overwrites a byte array before it is released. Windows does not export
///   RtlSecureZeroMemory as a linkable symbol on this machine (checked: it is
///   absent from both kernel32.dll and ntdll.dll), so a direct FillChar is used
///   instead, routed through a variable of procedural type rather than called
///   directly. Calling through a variable, not a fixed name, keeps the compiler
///   from treating the write as dead just because Data shrinks to nothing right
///   after -- the same reasoning SecureZeroMemory is built on. It is still a
///   best effort, not a guarantee: see docs\CRYPTO.md section 4.
/// </summary>
procedure EanWipe(var Data: TBytes);

/// <summary> HMAC-SHA256 (2lok: exposed so the key combiner can use it). </summary>
function EanHmacSha256(const Key, Data: TBytes): TBytes;

implementation

uses
  Winapi.Windows;

function EanRandom(const Count: Integer): TBytes;
var
  Status: NTSTATUS;
begin
  Result := nil;
  if Count <= 0 then
    Exit;
  SetLength(Result, Count);
  Status := BCryptGenRandom(0, @Result[0], Count, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if not EanNT_SUCCESS(Status) then
    raise EEanCrypto.CreateFmt('BCryptGenRandom failed (%d)', [Status]);
end;

function EanAlgorithmAvailable(const AlgId: string): Boolean;
var
  Alg: BCRYPT_ALG_HANDLE;
  Status: NTSTATUS;
begin
  Alg := 0;
  Status := BCryptOpenAlgorithmProvider(Alg, PWideChar(AlgId), nil, 0);
  Result := EanNT_SUCCESS(Status);
  if Result then
    BCryptCloseAlgorithmProvider(Alg, 0);
end;

function EanDeriveKey(const Passphrase: string; const Salt: TBytes;
  Iterations, KeyBytes: Integer): TBytes;
var
  Alg: BCRYPT_ALG_HANDLE;
  Status: NTSTATUS;
  Pwd: TBytes;
begin
  if Iterations <= 0 then
    raise EEanCrypto.Create('Invalid iteration count');
  if (KeyBytes <= 0) or (KeyBytes > 64) then
    raise EEanCrypto.Create('Invalid key length');

  Pwd := TEncoding.UTF8.GetBytes(Passphrase);
  try
    Alg := 0;
    Status := BCryptOpenAlgorithmProvider(Alg, BCRYPT_SHA256_ALGORITHM, nil,
      BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptOpenAlgorithmProvider(SHA256) failed (%d)', [Status]);
    try
      SetLength(Result, KeyBytes);
      Status := BCryptDeriveKeyPBKDF2(Alg, PByte(Pwd), Length(Pwd),
        PByte(Salt), Length(Salt), UInt64(Iterations), PByte(Result), KeyBytes, 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptDeriveKeyPBKDF2 failed (%d)', [Status]);
    finally
      BCryptCloseAlgorithmProvider(Alg, 0);
    end;
  finally
    EanWipe(Pwd);
  end;
end;

{ --- AEAD (AES-GCM, ChaCha20-Poly1305) ---------------------------------- }

function EanSealAead(const AlgId: string; const Plain, Key, Nonce, AAD: TBytes): TBytes;
var
  Alg: BCRYPT_ALG_HANDLE;
  KeyHandle: BCRYPT_KEY_HANDLE;
  Status: NTSTATUS;
  Written, Written2: ULONG;
  ObjLen: ULONG;
  KeyObj: TBytes;
  Info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO;
  CipherLen: Integer;
begin
  if (Length(Key) <> 32) and (Length(Key) <> 16) then
    raise EEanCrypto.Create('AEAD key must be 128 or 256 bits');
  if Length(Nonce) = 0 then
    raise EEanCrypto.Create('Nonce must not be empty');

  CipherLen := Length(Plain);
  SetLength(Result, CipherLen + EanTagBytes);

  Alg := 0;
  Status := BCryptOpenAlgorithmProvider(Alg, PWideChar(AlgId), nil, 0);
  if not EanNT_SUCCESS(Status) then
    raise EEanCrypto.CreateFmt('algorithm %s is not available (%d)', [AlgId, Status]);
  try
    if AlgId = BCRYPT_AES_ALGORITHM then
    begin
      Status := BCryptSetProperty(Alg, BCRYPT_CHAINING_MODE,
        PByte(PChar(BCRYPT_CHAIN_MODE_GCM)),
        (Length(BCRYPT_CHAIN_MODE_GCM) + 1) * SizeOf(Char), 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptSetProperty(GCM) failed (%d)', [Status]);
    end;

    Written2 := 0;
    Status := BCryptGetProperty(Alg, BCRYPT_OBJECT_LENGTH, @ObjLen,
      SizeOf(ObjLen), Written2, 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGetProperty(ObjectLength) failed (%d)', [Status]);
    SetLength(KeyObj, ObjLen);

    KeyHandle := 0;
    Status := BCryptGenerateSymmetricKey(Alg, KeyHandle, PByte(KeyObj), ObjLen,
      PByte(Key), Length(Key), 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGenerateSymmetricKey failed (%d)', [Status]);
    try
      FillChar(Info, SizeOf(Info), 0);
      Info.cbSize := SizeOf(Info);
      Info.dwInfoVersion := BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
      Info.pbNonce := PByte(Nonce);
      Info.cbNonce := Length(Nonce);
      if Length(AAD) > 0 then
        Info.pbAuthData := PByte(AAD);
      Info.cbAuthData := Length(AAD);
      Info.pbTag := @Result[CipherLen];
      Info.cbTag := EanTagBytes;
      Info.cbData := CipherLen;

      Written := 0;
      Status := BCryptEncrypt(KeyHandle, PByte(Plain), CipherLen, @Info,
        nil, 0, PByte(Result), CipherLen, Written, 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptEncrypt failed (%d)', [Status]);
      if Integer(Written) <> CipherLen then
        raise EEanCrypto.Create('BCryptEncrypt wrote an unexpected length');
    finally
      BCryptDestroyKey(KeyHandle);
    end;
  finally
    BCryptCloseAlgorithmProvider(Alg, 0);
    EanWipe(KeyObj);
  end;
end;

function EanOpenAead(const AlgId: string; const Sealed, Key, Nonce, AAD: TBytes): TBytes;
var
  Alg: BCRYPT_ALG_HANDLE;
  KeyHandle: BCRYPT_KEY_HANDLE;
  Status: NTSTATUS;
  Written, Written2: ULONG;
  ObjLen: ULONG;
  KeyObj: TBytes;
  Info: BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO;
  CipherLen: Integer;
begin
  if Length(Sealed) < EanTagBytes then
    raise EEanCrypto.Create('Ciphertext too short');
  if (Length(Key) <> 32) and (Length(Key) <> 16) then
    raise EEanCrypto.Create('AEAD key must be 128 or 256 bits');
  if Length(Nonce) = 0 then
    raise EEanCrypto.Create('Nonce must not be empty');

  CipherLen := Length(Sealed) - EanTagBytes;
  SetLength(Result, CipherLen);

  Alg := 0;
  Status := BCryptOpenAlgorithmProvider(Alg, PWideChar(AlgId), nil, 0);
  if not EanNT_SUCCESS(Status) then
    raise EEanCrypto.CreateFmt('algorithm %s is not available (%d)', [AlgId, Status]);
  try
    if AlgId = BCRYPT_AES_ALGORITHM then
    begin
      Status := BCryptSetProperty(Alg, BCRYPT_CHAINING_MODE,
        PByte(PChar(BCRYPT_CHAIN_MODE_GCM)),
        (Length(BCRYPT_CHAIN_MODE_GCM) + 1) * SizeOf(Char), 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptSetProperty(GCM) failed (%d)', [Status]);
    end;

    Written2 := 0;
    Status := BCryptGetProperty(Alg, BCRYPT_OBJECT_LENGTH, @ObjLen,
      SizeOf(ObjLen), Written2, 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGetProperty(ObjectLength) failed (%d)', [Status]);
    SetLength(KeyObj, ObjLen);

    KeyHandle := 0;
    Status := BCryptGenerateSymmetricKey(Alg, KeyHandle, PByte(KeyObj), ObjLen,
      PByte(Key), Length(Key), 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGenerateSymmetricKey failed (%d)', [Status]);
    try
      FillChar(Info, SizeOf(Info), 0);
      Info.cbSize := SizeOf(Info);
      Info.dwInfoVersion := BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION;
      Info.pbNonce := PByte(Nonce);
      Info.cbNonce := Length(Nonce);
      if Length(AAD) > 0 then
        Info.pbAuthData := PByte(AAD);
      Info.cbAuthData := Length(AAD);
      Info.pbTag := @Sealed[CipherLen];
      Info.cbTag := EanTagBytes;
      Info.cbData := CipherLen;

      Written := 0;
      Status := BCryptDecrypt(KeyHandle, PByte(Sealed), CipherLen, @Info,
        nil, 0, PByte(Result), CipherLen, Written, 0);
      if Status = STATUS_AUTH_TAG_MISMATCH then
        raise EEanAuth.Create('Authentication tag mismatch');
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptDecrypt failed (%d)', [Status]);
      if Integer(Written) <> CipherLen then
        raise EEanCrypto.Create('BCryptDecrypt produced an unexpected length');
    finally
      BCryptDestroyKey(KeyHandle);
    end;
  finally
    BCryptCloseAlgorithmProvider(Alg, 0);
    EanWipe(KeyObj);
  end;
end;

function EanSeal(const Plain, Key, Nonce, AAD: TBytes): TBytes;
begin
  Result := EanSealAead(BCRYPT_AES_ALGORITHM, Plain, Key, Nonce, AAD);
end;

function EanOpen(const Sealed, Key, Nonce, AAD: TBytes): TBytes;
begin
  Result := EanOpenAead(BCRYPT_AES_ALGORITHM, Sealed, Key, Nonce, AAD);
end;

{ --- AES-CBC + HMAC-SHA256 ---------------------------------------------- }

function EanHmacSha256(const Key, Data: TBytes): TBytes;
var
  Alg: BCRYPT_ALG_HANDLE;
  Hash: BCRYPT_HASH_HANDLE;
  Status: NTSTATUS;
  ObjLen, Written: ULONG;
  HashObj: TBytes;
begin
  Alg := 0;
  Status := BCryptOpenAlgorithmProvider(Alg, BCRYPT_SHA256_ALGORITHM, nil,
    BCRYPT_ALG_HANDLE_HMAC_FLAG);
  if not EanNT_SUCCESS(Status) then
    raise EEanCrypto.CreateFmt('BCryptOpenAlgorithmProvider(HMAC) failed (%d)', [Status]);
  try
    Written := 0;
    Status := BCryptGetProperty(Alg, BCRYPT_OBJECT_LENGTH, @ObjLen,
      SizeOf(ObjLen), Written, 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGetProperty(ObjectLength) failed (%d)', [Status]);
    SetLength(HashObj, ObjLen);

    Hash := 0;
    Status := BCryptCreateHash(Alg, Hash, PByte(HashObj), ObjLen,
      PByte(Key), Length(Key), 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptCreateHash failed (%d)', [Status]);
    try
      if Length(Data) > 0 then
      begin
        Status := BCryptHashData(Hash, PByte(Data), Length(Data), 0);
        if not EanNT_SUCCESS(Status) then
          raise EEanCrypto.CreateFmt('BCryptHashData failed (%d)', [Status]);
      end;
      SetLength(Result, EanHmacBytes);
      Status := BCryptFinishHash(Hash, PByte(Result), EanHmacBytes, 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('BCryptFinishHash failed (%d)', [Status]);
    finally
      BCryptDestroyHash(Hash);
    end;
  finally
    BCryptCloseAlgorithmProvider(Alg, 0);
    EanWipe(HashObj);
  end;
end;

function EanCbcRaw(AEncrypt: Boolean; const Key, IV, Data: TBytes): TBytes;
var
  Alg: BCRYPT_ALG_HANDLE;
  KeyHandle: BCRYPT_KEY_HANDLE;
  Status: NTSTATUS;
  ObjLen, Written: ULONG;
  KeyObj: TBytes;
  IVCopy: TBytes;
begin
  if Length(IV) <> 16 then
    raise EEanCrypto.Create('CBC IV must be 16 bytes');
  if (Length(Data) = 0) or (Length(Data) mod 16 <> 0) then
    raise EEanCrypto.Create('CBC data must be a non-empty multiple of 16 bytes');

  { CNG overwrites the IV buffer with the last cipher block as it chains.  Pass
    a copy, or the caller's nonce (and any MAC computed over it later) changes
    under our feet. }
  IVCopy := Copy(IV, 0, 16);

  Alg := 0;
  Status := BCryptOpenAlgorithmProvider(Alg, BCRYPT_AES_ALGORITHM, nil, 0);
  if not EanNT_SUCCESS(Status) then
    raise EEanCrypto.CreateFmt('BCryptOpenAlgorithmProvider(AES) failed (%d)', [Status]);
  try
    Status := BCryptSetProperty(Alg, BCRYPT_CHAINING_MODE,
      PByte(PChar(BCRYPT_CHAIN_MODE_CBC)),
      (Length(BCRYPT_CHAIN_MODE_CBC) + 1) * SizeOf(Char), 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptSetProperty(CBC) failed (%d)', [Status]);

    Written := 0;
    Status := BCryptGetProperty(Alg, BCRYPT_OBJECT_LENGTH, @ObjLen,
      SizeOf(ObjLen), Written, 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGetProperty(ObjectLength) failed (%d)', [Status]);
    SetLength(KeyObj, ObjLen);

    KeyHandle := 0;
    Status := BCryptGenerateSymmetricKey(Alg, KeyHandle, PByte(KeyObj), ObjLen,
      PByte(Key), Length(Key), 0);
    if not EanNT_SUCCESS(Status) then
      raise EEanCrypto.CreateFmt('BCryptGenerateSymmetricKey failed (%d)', [Status]);
    try
      SetLength(Result, Length(Data));
      Written := 0;
      if AEncrypt then
        Status := BCryptEncrypt(KeyHandle, PByte(Data), Length(Data), nil,
          PByte(IVCopy), 16, PByte(Result), Length(Data), Written, 0)
      else
        Status := BCryptDecrypt(KeyHandle, PByte(Data), Length(Data), nil,
          PByte(IVCopy), 16, PByte(Result), Length(Data), Written, 0);
      if not EanNT_SUCCESS(Status) then
        raise EEanCrypto.CreateFmt('CBC operation failed (%d)', [Status]);
      if Integer(Written) <> Length(Data) then
        raise EEanCrypto.Create('CBC operation produced an unexpected length');
    finally
      BCryptDestroyKey(KeyHandle);
    end;
  finally
    BCryptCloseAlgorithmProvider(Alg, 0);
    EanWipe(KeyObj);
    EanWipe(IVCopy);
  end;
end;

function Pkcs7Pad(const Data: TBytes): TBytes;
var
  Pad, N: Integer;
begin
  N := Length(Data);
  Pad := 16 - (N mod 16);
  SetLength(Result, N + Pad);
  if N > 0 then
    Move(Data[0], Result[0], N);
  FillChar(Result[N], Pad, Pad);
end;

function Pkcs7Unpad(const Data: TBytes): TBytes;
var
  Pad, N: Integer;
begin
  N := Length(Data);
  if (N = 0) or (N mod 16 <> 0) then
    raise EEanCrypto.Create('Bad CBC block length');
  Pad := Data[N - 1];
  if (Pad < 1) or (Pad > 16) then
    raise EEanCrypto.Create('Bad CBC padding');
  SetLength(Result, N - Pad);
  if N - Pad > 0 then
    Move(Data[0], Result[0], N - Pad);
end;

function EqualBytes(const A, B: TBytes): Boolean;
var
  I: Integer;
  Diff: Byte;
begin
  if Length(A) <> Length(B) then
    Exit(False);
  Diff := 0;
  for I := 0 to High(A) do
    Diff := Diff or (A[I] xor B[I]);
  Result := Diff = 0;
end;

function EanSealCbcHmac(const Plain, Key, Nonce, AAD: TBytes): TBytes;
var
  EncKey, MacKey, Padded, Cipher, Mac, MacInput: TBytes;
begin
  if Length(Key) <> EanCbcHmacKeyBits div 8 then
    raise EEanCrypto.Create('CBC-HMAC key must be 64 bytes');
  EncKey := Copy(Key, 0, 32);
  MacKey := Copy(Key, 32, 32);
  try
    Padded := Pkcs7Pad(Plain);
    Cipher := EanCbcRaw(True, EncKey, Nonce, Padded);

    SetLength(MacInput, Length(AAD) + Length(Nonce) + Length(Cipher));
    if Length(AAD) > 0 then
      Move(AAD[0], MacInput[0], Length(AAD));
    Move(Nonce[0], MacInput[Length(AAD)], Length(Nonce));
    Move(Cipher[0], MacInput[Length(AAD) + Length(Nonce)], Length(Cipher));
    Mac := EanHmacSha256(MacKey, MacInput);

    Result := Cipher + Mac;
  finally
    EanWipe(EncKey);
    EanWipe(MacKey);
    EanWipe(Padded);
  end;
end;

function EanOpenCbcHmac(const Sealed, Key, Nonce, AAD: TBytes): TBytes;
var
  EncKey, MacKey, Cipher, Mac, MacInput, Expected, Padded: TBytes;
  CipherLen: Integer;
begin
  if Length(Key) <> EanCbcHmacKeyBits div 8 then
    raise EEanCrypto.Create('CBC-HMAC key must be 64 bytes');
  if Length(Sealed) < EanHmacBytes + 16 then
    raise EEanCrypto.Create('Ciphertext too short');

  CipherLen := Length(Sealed) - EanHmacBytes;
  Cipher := Copy(Sealed, 0, CipherLen);
  Mac := Copy(Sealed, CipherLen, EanHmacBytes);
  EncKey := Copy(Key, 0, 32);
  MacKey := Copy(Key, 32, 32);
  try
    SetLength(MacInput, Length(AAD) + Length(Nonce) + Length(Cipher));
    if Length(AAD) > 0 then
      Move(AAD[0], MacInput[0], Length(AAD));
    Move(Nonce[0], MacInput[Length(AAD)], Length(Nonce));
    Move(Cipher[0], MacInput[Length(AAD) + Length(Nonce)], Length(Cipher));
    Expected := EanHmacSha256(MacKey, MacInput);
    if not EqualBytes(Mac, Expected) then
      raise EEanAuth.Create('Authentication tag mismatch');

    Padded := EanCbcRaw(False, EncKey, Nonce, Cipher);
    Result := Pkcs7Unpad(Padded);
  finally
    EanWipe(EncKey);
    EanWipe(MacKey);
    EanWipe(Padded);
  end;
end;

type
  TFillCharProc = procedure(var X; Count: Integer; Value: Byte);

{ A plain, unambiguous wrapper: System.FillChar is overloaded, so its own
  address cannot be taken directly for a procedural variable. }
procedure DirectFillZero(var X; Count: Integer; Value: Byte);
begin
  System.FillChar(X, Count, Value);
end;

var
  { Indirection only: see the EanWipe comment in the interface section. }
  WipeImpl: TFillCharProc = DirectFillZero;

procedure EanWipe(var Data: TBytes);
begin
  if Length(Data) > 0 then
  begin
    WipeImpl(Data[0], Length(Data), 0);
    SetLength(Data, 0);
  end;
end;

end.
