@echo off
rem Build TwoLok (Delphi 12, command line, no .dproj - same approach as Encrypt-A-Note).
rem   build.bat            debug build
rem   build.bat release    release build (-$D- -$L- -$O+)
rem Output: dist\TwoLok.exe (single file, the stub is embedded).
setlocal
set BDSBIN=C:\Program Files (x86)\Embarcadero\Studio\23.0\bin
set RELFLAGS=
if /i "%~1"=="release" set "RELFLAGS=-$D- -$L- -$O+"
cd /d "%~dp0"
if not exist build mkdir build
if not exist dist mkdir dist

echo [1/6] Stub resources
pushd stub
"%BDSBIN%\brcc32.exe" LokStub.rc >nul
if errorlevel 1 ( popd & echo BUILD FAILED: brcc32 LokStub.rc & exit /b 1 )
popd

echo [2/6] Self-extracting stub
"%BDSBIN%\dcc32.exe" -B -Q %RELFLAGS% -NUbuild -U"src" "stub\LokStub.dpr"
if errorlevel 1 ( echo BUILD FAILED: LokStub & exit /b 1 )

echo [3/6] TwoLok main program (stub embedded as a resource)
pushd app
"%BDSBIN%\brcc32.exe" TwoLok.rc >nul
if errorlevel 1 ( popd & echo BUILD FAILED: brcc32 TwoLok.rc & exit /b 1 )
popd
"%BDSBIN%\dcc32.exe" -B -Q %RELFLAGS% -NUbuild -U"src;app" "app\TwoLok.dpr"
if errorlevel 1 ( echo BUILD FAILED: TwoLok & exit /b 1 )

echo [4/6] Engine tests
"%BDSBIN%\dcc32.exe" -B -Q %RELFLAGS% -NUbuild -U"src" "tools\LokTest.dpr"
if errorlevel 1 ( echo BUILD FAILED: LokTest & exit /b 1 )

echo [5/6] UI render tool
"%BDSBIN%\dcc32.exe" -B -Q %RELFLAGS% -NUbuild -U"src;app" "tools\UiShot.dpr"
if errorlevel 1 ( echo BUILD FAILED: UiShot & exit /b 1 )

echo [6/6] dist folder
copy /y "app\TwoLok.exe" "dist\TwoLok.exe" >nul
rem the user guide is built into TwoLok.exe (TwoLok.rc); remove the old separate copies
if exist "dist\TwoLok-Help.html" del "dist\TwoLok-Help.html"
if exist "dist\help" rmdir /s /q "dist\help"
if exist "dist\LokStub.exe" del "dist\LokStub.exe"

echo.
echo Build OK.
echo   dist\TwoLok.exe   the program (one file: stub and user guide built in)
echo   tools\LokTest.exe                    engine tests
echo   tools\UiShot.exe                     renders the window to PNG
exit /b 0
