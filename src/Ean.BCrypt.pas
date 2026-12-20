/// <summary>
///   Minimal bcrypt.dll (Windows CNG) bindings used by ENCRYPT-A-NOTE.
///   Delphi 12 ships no Winapi.BCrypt unit, so the few entry points we need are
///   declared here.  Nothing in this unit is ENCRYPT-A-NOTE specific.
/// </summary>
unit Ean.BCrypt;

{$ALIGN 8}

interface

uses
  Winapi.Windows;

const
  BCRYPT_AES_ALGORITHM      = 'AES';
  BCRYPT_SHA256_ALGORITHM   = 'SHA256';
  BCRYPT_CHACHA20_POLY1305_ALGORITHM = 'CHACHA20_POLY1305';
  BCRYPT_CHAINING_MODE      = 'ChainingMode';
  BCRYPT_CHAIN_MODE_GCM     = 'ChainingModeGCM';
  BCRYPT_CHAIN_MODE_CBC     = 'ChainingModeCBC';
  BCRYPT_OBJECT_LENGTH      = 'ObjectLength';
  BCRYPT_AUTH_TAG_LENGTH    = 'AuthTagLength';
  BCRYPT_BLOCK_LENGTH       = 'BlockLength';
  BCRYPT_HASH_LENGTH        = 'HashLength';

  BCRYPT_ALG_HANDLE_HMAC_FLAG        = $00000008;
  BCRYPT_USE_SYSTEM_PREFERRED_RNG    = $00000002;
  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION = 1;

  BCRYPT_AUTH_MODE_CHAIN_CALLS_FLAG  = $00000001;
  BCRYPT_AUTH_MODE_IN_PROGRESS_FLAG  = $00000002;

type
  NTSTATUS = LongInt;
  BCRYPT_ALG_HANDLE = THandle;
  BCRYPT_KEY_HANDLE = THandle;
  BCRYPT_HASH_HANDLE = THandle;

  BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = record
    cbSize: ULONG;
    dwInfoVersion: ULONG;
    pbNonce: PByte;
    cbNonce: ULONG;
    pbAuthData: PByte;
    cbAuthData: ULONG;
    pbTag: PByte;
    cbTag: ULONG;
    pbMacContext: PByte;
    cbMacContext: ULONG;
    cbAAD: ULONG;
    cbData: UInt64;
    dwFlags: ULONG;
  end;
  PBCRYPT_AUTHENTICATED_CIPHER_MODE_INFO = ^BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO;

function BCryptOpenAlgorithmProvider(out phAlgorithm: BCRYPT_ALG_HANDLE;
  pszAlgId: LPCWSTR; pszImplementation: LPCWSTR; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptCloseAlgorithmProvider(hAlgorithm: BCRYPT_ALG_HANDLE;
  dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptGetProperty(hObject: THandle; pszProperty: LPCWSTR;
  pbOutput: PByte; cbOutput: ULONG; out pcbResult: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptSetProperty(hObject: THandle; pszProperty: LPCWSTR;
  pbInput: PByte; cbInput: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptGenerateSymmetricKey(hAlgorithm: BCRYPT_ALG_HANDLE;
  out phKey: BCRYPT_KEY_HANDLE; pbKeyObject: PByte; cbKeyObject: ULONG;
  pbSecret: PByte; cbSecret: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptDestroyKey(hKey: BCRYPT_KEY_HANDLE): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptEncrypt(hKey: BCRYPT_KEY_HANDLE; pbInput: PByte; cbInput: ULONG;
  pPaddingInfo: Pointer; pbIV: PByte; cbIV: ULONG; pbOutput: PByte;
  cbOutput: ULONG; out pcbResult: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptDecrypt(hKey: BCRYPT_KEY_HANDLE; pbInput: PByte; cbInput: ULONG;
  pPaddingInfo: Pointer; pbIV: PByte; cbIV: ULONG; pbOutput: PByte;
  cbOutput: ULONG; out pcbResult: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptDeriveKeyPBKDF2(hPrf: BCRYPT_ALG_HANDLE;
  pbPassword: PByte; cbPassword: ULONG; pbSalt: PByte; cbSalt: ULONG;
  cIterations: UInt64; pbDerivedKey: PByte; cbDerivedKey: ULONG;
  dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptGenRandom(hAlgorithm: BCRYPT_ALG_HANDLE; pbBuffer: PByte;
  cbBuffer: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptCreateHash(hAlgorithm: BCRYPT_ALG_HANDLE;
  out phHash: BCRYPT_HASH_HANDLE; pbHashObject: PByte; cbHashObject: ULONG;
  pbSecret: PByte; cbSecret: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptHashData(hHash: BCRYPT_HASH_HANDLE; pbInput: PByte;
  cbInput: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptFinishHash(hHash: BCRYPT_HASH_HANDLE; pbOutput: PByte;
  cbOutput: ULONG; dwFlags: ULONG): NTSTATUS;
  stdcall; external 'bcrypt.dll';

function BCryptDestroyHash(hHash: BCRYPT_HASH_HANDLE): NTSTATUS;
  stdcall; external 'bcrypt.dll';

/// <summary> True when an NTSTATUS carries success. </summary>
function EanNT_SUCCESS(Status: NTSTATUS): Boolean; inline;

implementation

function EanNT_SUCCESS(Status: NTSTATUS): Boolean;
begin
  Result := Status >= 0;
end;

end.
