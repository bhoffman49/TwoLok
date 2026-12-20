program SmokeSfx;
{$APPTYPE CONSOLE}
{ Test helper only: SmokeSfx stub source out pass1 pass2 -- builds a locked exe.
  Passphrases on a command line are fine for a smoke test, not for real use. }
uses
  System.SysUtils,
  Ean.Crypto in '..\src\Ean.Crypto.pas',
  Ean.BCrypt in '..\src\Ean.BCrypt.pas',
  Ean.Suites in '..\src\Ean.Suites.pas',
  Lok.Argon2 in '..\src\Lok.Argon2.pas',
  Lok.Lzms in '..\src\Lok.Lzms.pas',
  Lok.Core in '..\src\Lok.Core.pas',
  Lok.Sfx in '..\src\Lok.Sfx.pas';
begin
  if ParamStr(4) = 'twokey' then
    LokBuildSfx(ParamStr(1), ParamStr(2), ParamStr(3),
      LokTwoKeyFileKeys(LokReadKeyFile(ParamStr(5)), LokReadKeyFile(ParamStr(6))),
      LokCipherAesGcm, EanMinIterations)
  else if ParamStr(4) = 'keyfile' then
    LokBuildSfx(ParamStr(1), ParamStr(2), ParamStr(3), LokKeyFileKeys(LokReadKeyFile(ParamStr(5))),
      LokCipherAesGcm, EanMinIterations)
  else
    LokBuildSfx(ParamStr(1), ParamStr(2), ParamStr(3), LokPassphraseKeys(ParamStr(4), ParamStr(5)),
      LokCipherAesGcm, EanMinIterations);
  Writeln('built ', ParamStr(3));
end.
