@echo off
rem Package TwoLok for download: dist\TwoLok-<version>.zip = TwoLok.exe (user guide built in) + licence files.
rem Run build.bat release first.  Usage: package.cmd 1.1
setlocal
cd /d "%~dp0"
if "%~1"=="" ( echo usage: package.cmd ^<version^>  e.g. package.cmd 1.1 & exit /b 1 )
if not exist "dist\TwoLok.exe" ( echo dist\TwoLok.exe missing - run build.bat release first & exit /b 1 )
set "ZIP=%CD%\dist\TwoLok-%~1.zip"
set "STAGE=%CD%\build\package"
if exist "%ZIP%" del "%ZIP%"
if exist "%STAGE%" rmdir /s /q "%STAGE%"
mkdir "%STAGE%"
copy /y "dist\TwoLok.exe" "%STAGE%\" >nul
rem the licence terms and the Required Notice must travel with every copy
copy /y LICENSE "%STAGE%\LICENSE.txt" >nul
copy /y NOTICE.txt "%STAGE%\" >nul
copy /y ART-LICENSE.md "%STAGE%\ART-LICENSE.txt" >nul
rem Windows tar (bsdtar) writes standard "/" entry names; PowerShell 5.1 Compress-Archive writes "\"
pushd "%STAGE%"
tar -a -c -f "%ZIP%" TwoLok.exe LICENSE.txt NOTICE.txt ART-LICENSE.txt
if errorlevel 1 ( popd & echo PACKAGE FAILED & exit /b 1 )
popd
rmdir /s /q "%STAGE%"
echo Packaged %ZIP%
certutil -hashfile "dist\TwoLok.exe" SHA256 | findstr /v ":"
exit /b 0
