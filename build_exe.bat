@echo off
cd /d "%~dp0"

set PY=python
where python >nul 2>nul || set PY=py
%PY% --version || (echo Nie znaleziono Pythona. Zainstaluj go z python.org i zaznacz "Add to PATH". & pause & exit /b 1)

if not exist smarttransftp.ico (echo Brak pliku smarttransftp.ico obok skryptu. & pause & exit /b 1)

%PY% -m pip install -r requirements.txt || (echo BLAD instalacji bibliotek. & pause & exit /b 1)
%PY% -m PyInstaller --noconfirm --clean --onedir --noconsole --hidden-import cryptography.fernet --name SmartTransFTP --icon smarttransftp.ico --add-data "smarttransftp.ico;." smarttransftp.py || (echo BLAD budowania EXE - zobacz komunikaty powyzej. & pause & exit /b 1)

if exist "dist\SmartTransFTP\SmartTransFTP.exe" (
  echo Gotowe: %cd%\dist\SmartTransFTP\SmartTransFTP.exe
  echo Instalator zbudujesz przez build_installer.bat
) else (
  echo Plik EXE nie powstal. Sprawdz, czy antywirus go nie usunal ^(dist\^).
)
if not defined NOPAUSE pause
