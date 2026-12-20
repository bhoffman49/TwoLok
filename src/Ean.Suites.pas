/// <summary>
///   The cipher menu: names, sizes and dispatch.  Adding a construction here
///   is what makes it appear in the toolbar drop-down and readable from the
///   envelope header — the format carries the name, so old notes keep working
///   when the list grows.
/// </summary>
unit Ean.Suites;

interface

uses
  System.SysUtils,
  Ean.Crypto;

const
  EanCipherAesGcm     = 'aes-256-gcm';
  EanCipherAesCbcHmac = 'aes-256-cbc-hmac';
  EanCipherChaCha     = 'chacha20-poly1305';

/// <summary> Every cipher this build knows, in menu order. </summary>
function EanCipherIds: TArray<string>;
function EanCipherIsKnown(const Id: string): Boolean;

/// <summary> False when the OS has no provider for it (ChaCha20 on old builds). </summary>
function EanCipherAvailable(const Id: string): Boolean;

/// <summary> Label for the drop-down. </summary>
function EanCipherDisplayName(const Id: string): string;

/// <summary> Size of the derived key, in bytes. </summary>
function EanCipherKeyBytes(const Id: string): Integer;

/// <summary> Size of the per-note nonce (12 for GCM/ChaCha, 16 for CBC). </summary>
function EanCipherNonceBytes(const Id: string): Integer;

/// <summary> Bytes the cipher appends as its authentication tag. </summary>
function EanCipherTagBytes(const Id: string): Integer;

function EanSealWith(const Cipher: string; const Plain, Key, Nonce, AAD: TBytes): TBytes;
function EanOpenWith(const Cipher: string; const Sealed, Key, Nonce, AAD: TBytes): TBytes;

implementation

uses
  Ean.BCrypt;

function EanCipherIds: TArray<string>;
begin
  Result := TArray<string>.Create(EanCipherAesGcm, EanCipherAesCbcHmac, EanCipherChaCha);
end;

function EanCipherIsKnown(const Id: string): Boolean;
var
  I: Integer;
  Ids: TArray<string>;
begin
  Result := False;
  Ids := EanCipherIds;
  for I := 0 to High(Ids) do
    if SameText(Id, Ids[I]) then
      Exit(True);
end;

function EanCipherAvailable(const Id: string): Boolean;
begin
  if SameText(Id, EanCipherAesGcm) or SameText(Id, EanCipherAesCbcHmac) then
    Result := EanAlgorithmAvailable(BCRYPT_AES_ALGORITHM)
  else if SameText(Id, EanCipherChaCha) then
    Result := EanAlgorithmAvailable(BCRYPT_CHACHA20_POLY1305_ALGORITHM)
  else
    Result := False;
end;

function EanCipherDisplayName(const Id: string): string;
begin
  if SameText(Id, EanCipherAesGcm) then
    Result := 'AES-256-GCM (recommended)'
  else if SameText(Id, EanCipherAesCbcHmac) then
    Result := 'AES-256-CBC + HMAC-SHA256'
  else if SameText(Id, EanCipherChaCha) then
    Result := 'ChaCha20-Poly1305'
  else
    Result := Id;
end;

function EanCipherKeyBytes(const Id: string): Integer;
begin
  if SameText(Id, EanCipherAesCbcHmac) then
    Result := EanCbcHmacKeyBits div 8
  else if SameText(Id, EanCipherAesGcm) or SameText(Id, EanCipherChaCha) then
    Result := EanKeyBits div 8
  else
    Result := 0;
end;

function EanCipherNonceBytes(const Id: string): Integer;
begin
  if SameText(Id, EanCipherAesCbcHmac) then
    Result := EanCbcNonceBytes
  else if SameText(Id, EanCipherAesGcm) or SameText(Id, EanCipherChaCha) then
    Result := EanGcmNonceBytes
  else
    Result := 0;
end;

function EanCipherTagBytes(const Id: string): Integer;
begin
  if SameText(Id, EanCipherAesCbcHmac) then
    Result := EanHmacBytes
  else if SameText(Id, EanCipherAesGcm) or SameText(Id, EanCipherChaCha) then
    Result := EanTagBytes
  else
    Result := 0;
end;

function EanSealWith(const Cipher: string; const Plain, Key, Nonce, AAD: TBytes): TBytes;
begin
  if SameText(Cipher, EanCipherAesGcm) then
    Result := EanSealAead(BCRYPT_AES_ALGORITHM, Plain, Key, Nonce, AAD)
  else if SameText(Cipher, EanCipherChaCha) then
    Result := EanSealAead(BCRYPT_CHACHA20_POLY1305_ALGORITHM, Plain, Key, Nonce, AAD)
  else if SameText(Cipher, EanCipherAesCbcHmac) then
    Result := EanSealCbcHmac(Plain, Key, Nonce, AAD)
  else
    raise EEanCrypto.Create('Unknown cipher: ' + Cipher);
end;

function EanOpenWith(const Cipher: string; const Sealed, Key, Nonce, AAD: TBytes): TBytes;
begin
  if SameText(Cipher, EanCipherAesGcm) then
    Result := EanOpenAead(BCRYPT_AES_ALGORITHM, Sealed, Key, Nonce, AAD)
  else if SameText(Cipher, EanCipherChaCha) then
    Result := EanOpenAead(BCRYPT_CHACHA20_POLY1305_ALGORITHM, Sealed, Key, Nonce, AAD)
  else if SameText(Cipher, EanCipherAesCbcHmac) then
    Result := EanOpenCbcHmac(Sealed, Key, Nonce, AAD)
  else
    raise EEanCrypto.Create('Unknown cipher: ' + Cipher);
end;

end.
