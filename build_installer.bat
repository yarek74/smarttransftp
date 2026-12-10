@echo off
cd /d "%~dp0"

set PY=python
where python >nul 2>nul || set PY=py

rem Inno Setup 7 lub 6 (https://jrsoftware.org/isdl.php)
set ISCC=
for %%V in (7 6) do for %%P in ("%ProgramFiles%" "%ProgramFiles(x86)%" "%LOCALAPPDATA%\Programs") do if not defined ISCC if exist "%%~P\Inno Setup %%V\ISCC.exe" set "ISCC=%%~P\Inno Setup %%V\ISCC.exe"
if not defined ISCC for /f "delims=" %%I in ('where ISCC 2^>nul') do if not defined ISCC set "ISCC=%%I"
if not defined ISCC (echo Nie znaleziono ISCC.exe ^(Inno Setup 7 lub 6^). Zainstaluj Inno Setup z https://jrsoftware.org/isdl.php & pause & exit /b 1)
echo Uzywam: %ISCC%

set NOPAUSE=1
call build_exe.bat
if not exist "dist\SmartTransFTP\SmartTransFTP.exe" (echo Budowanie programu nie powiodlo sie. & pause & exit /b 1)

for /f %%v in ('%PY% tools\get_version.py') do set VER=%%v
"%ISCC%" /DAppVersion=%VER% installer.iss || (echo BLAD budowania instalatora. & pause & exit /b 1)

echo.
echo Gotowe: %cd%\dist\SmartTransFTP-setup.exe  (wersja %VER%)
echo Wrzuc ten plik do wydania na GitHubie (Releases) z tagiem v%VER%.
pause
