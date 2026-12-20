/// <summary>
///   Puts an .ico file into an exe as its application icon (the MAINICON group),
///   using the Windows resource-update API.  Must be done BEFORE the payload is
///   appended: updating resources rewrites the exe and drops anything after the
///   last section.
/// </summary>
unit Lok.Icon;

interface

uses
  System.SysUtils, System.Classes;

/// <summary> True when IcoFile is a usable .ico; otherwise Msg says why. </summary>
function LokIconFileOk(const IcoFile: string; out Msg: string): Boolean;

/// <summary> Replaces the MAINICON icon group of ExeFile with the images of IcoFile. </summary>
procedure LokSetExeIcon(const ExeFile, IcoFile: string);

implementation

uses
  Winapi.Windows, System.IOUtils;

type
  TIcoEntry = packed record
    Width, Height, Colors, Reserved: Byte;
    Planes, BitCount: Word;
    BytesInRes: Cardinal;
    ImageOffset: Cardinal;
  end;

const
  MaxIcoBytes = 8 * 1024 * 1024;

function ParseIco(const IcoFile: string; out Raw: TBytes;
  out Entries: TArray<TIcoEntry>; out Msg: string): Boolean;
var
  Count, I: Integer;
  Typ: Word;
begin
  Result := False;
  Msg := '';
  Entries := nil;
  Raw := nil;
  if not FileExists(IcoFile) then
  begin
    Msg := 'The icon file was not found.';
    Exit;
  end;
  if TFile.GetSize(IcoFile) > MaxIcoBytes then
  begin
    Msg := 'That icon file is too large.';
    Exit;
  end;
  Raw := TFile.ReadAllBytes(IcoFile);
  if Length(Raw) < 22 then
  begin
    Msg := 'That is not an .ico file.';
    Exit;
  end;
  Typ := PWord(@Raw[2])^;
  Count := PWord(@Raw[4])^;
  if (PWord(@Raw[0])^ <> 0) or (Typ <> 1) or (Count < 1) or (Count > 64) then
  begin
    Msg := 'That is not an .ico file.';
    Exit;
  end;
  if Length(Raw) < 6 + Count * 16 then
  begin
    Msg := 'The icon file is damaged.';
    Exit;
  end;
  SetLength(Entries, Count);
  for I := 0 to Count - 1 do
  begin
    Move(Raw[6 + I * 16], Entries[I], 16);
    if (Entries[I].BytesInRes = 0) or
       (Int64(Entries[I].ImageOffset) + Entries[I].BytesInRes > Length(Raw)) then
    begin
      Msg := 'The icon file is damaged.';
      Exit;
    end;
  end;
  Result := True;
end;

function LokIconFileOk(const IcoFile: string; out Msg: string): Boolean;
var
  Raw: TBytes;
  Entries: TArray<TIcoEntry>;
begin
  Result := ParseIco(IcoFile, Raw, Entries, Msg);
end;

procedure LokSetExeIcon(const ExeFile, IcoFile: string);
var
  Raw, Group: TBytes;
  Entries: TArray<TIcoEntry>;
  Msg: string;
  H: THandle;
  I, P: Integer;
  Ok: Boolean;
  Id: Word;
begin
  if not ParseIco(IcoFile, Raw, Entries, Msg) then
    raise Exception.Create(Msg);

  { GRPICONDIR: 6 header bytes, then 14 bytes per image (the last field is the
    resource id instead of a file offset). }
  SetLength(Group, 6 + Length(Entries) * 14);
  PWord(@Group[0])^ := 0;
  PWord(@Group[2])^ := 1;
  PWord(@Group[4])^ := Length(Entries);
  for I := 0 to High(Entries) do
  begin
    P := 6 + I * 14;
    Group[P] := Entries[I].Width;
    Group[P + 1] := Entries[I].Height;
    Group[P + 2] := Entries[I].Colors;
    Group[P + 3] := 0;
    PWord(@Group[P + 4])^ := Entries[I].Planes;
    PWord(@Group[P + 6])^ := Entries[I].BitCount;
    PCardinal(@Group[P + 8])^ := Entries[I].BytesInRes;
    PWord(@Group[P + 12])^ := I + 1;
  end;

  H := BeginUpdateResource(PChar(ExeFile), False);
  if H = 0 then
    RaiseLastOSError;
  Ok := False;
  try
    for I := 0 to High(Entries) do
    begin
      Id := I + 1;
      if not UpdateResource(H, RT_ICON, MAKEINTRESOURCE(Id), 0,
        @Raw[Entries[I].ImageOffset], Entries[I].BytesInRes) then
        RaiseLastOSError;
    end;
    if not UpdateResource(H, RT_GROUP_ICON, 'MAINICON', 0, @Group[0], Length(Group)) then
      RaiseLastOSError;
    Ok := True;
  finally
    { False = write the changes, True = throw them away. }
    if not EndUpdateResource(H, not Ok) and Ok then
      RaiseLastOSError;
  end;
end;

end.
