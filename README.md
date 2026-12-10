# SmartTransFTP

Aplikacja okienkowa na Windows do wysyłania (i kopiowania) całych katalogów ze stronami WWW
między dyskiem lokalnym a serwerami. Napisana w Pythonie (Tkinter + paramiko), dystrybuowana
jako instalator `SmartTransFTP-setup.exe` (Inno Setup + PyInstaller).

Interfejs jest po polsku.

## Możliwości

- Kierunki: **dysk → serwer**, **serwer → dysk**, **serwer → serwer**.
  Dysk → dysk to żart (komunikat: skopiuj w Eksploratorze).
- Protokoły serwera: **SFTP (SSH)**, **FTP**, **FTPS** (jawny TLS, także bez weryfikacji certyfikatu).
- Logowanie hasłem, keyboard-interactive albo kluczem prywatnym SSH (opcjonalnie z hasłem do klucza).
- Transfer SFTP: spakowanie → wysyłka archiwum → rozpakowanie na serwerze przez SSH → `chmod`
  (domyślnie pliki `660`, katalogi `770`).
- Serwery bez poleceń (np. home.pl: tylko SFTP) i FTP/FTPS: pliki wysyłane pojedynczo.
- Zapisane konfiguracje (źródło + cel + maski + pomijane katalogi + ustawienia zaawansowane):
  wybór, edycja, „Zapisz jako…”, usuwanie. Hasła w systemowym keyring.
- Pomijanie plików (maski, np. `.git`, `node_modules`, `*.log`) i katalogów (wybór z drzewa źródła).
- Ostrzeżenie, gdy katalog docelowy nie jest pusty (pliki mogą zostać nadpisane).
- Automatyczne sprawdzanie danych serwera i katalogu, ponowne łączenie po zerwaniu sesji.
- Tryb „tylko zmienione pliki” (porównanie rozmiaru i daty; niczego nie usuwa na serwerze).
- Postęp całości i bieżącego pliku (KB/MB, prędkość) na przycisku.
- Przycisk „Przerwij” w trakcie transferu (zamyka połączenie i usuwa pliki tymczasowe; przy wysyłaniu pojedynczych plików najpierw kończy bieżący).
- Hasło programu (chroni wczytywanie/nadpisywanie konfiguracji i transfer).
- Aktualizacje: program sam sprawdza GitHub Releases i proponuje instalację nowej wersji.
- Motyw jasny i ciemny, wbudowana pomoc.

## Uruchomienie z kodu

```
pip install -r requirements.txt
python smarttransftp.py
```

Wymagany Python 3.9+ (Tkinter jest w standardowej instalacji z python.org).

## Budowanie

```
build_exe.bat          # PyInstaller (onedir) -> dist\SmartTransFTP\SmartTransFTP.exe
build_installer.bat    # exe + instalator Inno Setup -> dist\SmartTransFTP-setup.exe
```

`build_installer.bat` wymaga zainstalowanego [Inno Setup 7 lub 6](https://jrsoftware.org/isdl.php)
i sam odczytuje numer wersji z `APP_VERSION` (`tools\get_version.py`). Instalator działa bez uprawnień
administratora (instalacja do `%LOCALAPPDATA%\Programs\SmartTransFTP`), tworzy skrót w menu Start
i wpis do odinstalowania. Identyfikator instalatora (`AppId` w `installer.iss`) nie może się zmieniać —
dzięki niemu nowa wersja nadpisuje starą.

## Wydawanie nowej wersji

1. Podnieś `APP_VERSION` w `smarttransftp.py` (np. `1.13` → `1.14`), zacommituj i wypchnij na GitHuba.
2. Uruchom `build_installer.bat` → `dist\SmartTransFTP-setup.exe`.
3. Na GitHubie: *Releases → Draft a new release*, tag **`v1.14`** (tag = numer wersji z `v` z przodu),
   opis zmian (wyświetla się w oknie aktualizacji), dołącz plik `SmartTransFTP-setup.exe` i opublikuj.
   Nazwa pliku musi zawierać `setup` i kończyć się na `.exe`.

Repozytorium musi być **publiczne** — program pyta o `releases/latest` bez logowania.

## Aktualizacje w programie

Po starcie (jeśli nie wyłączono w oknie *Aktualizacje*) program w tle pyta GitHub o najnowsze wydanie.
Gdy numer jest wyższy niż zainstalowany, pokazuje okno z opisem zmian: **Pobierz i zainstaluj**,
**Pomiń tę wersję** albo zamknięcie okna. Instalator jest pobierany tylko z
`github.com/yarek74/smarttransftp/releases/download/`, sprawdzany (rozmiar i SHA-256 z API GitHuba) i
uruchamiany w trybie cichym; program zamyka się na czas instalacji i startuje ponownie. Konfiguracje i hasła
zostają (leżą w `%APPDATA%` i Menedżerze poświadczeń). Instalator nie jest podpisany cyfrowo, więc Windows
SmartScreen może pokazać ostrzeżenie. Uruchomiony z kodu źródłowego program tylko otwiera stronę wydania.

## Gdzie są dane użytkownika

- Konfiguracje: `%APPDATA%\SmartTransFTP\configs.json`
- Motyw: `%APPDATA%\SmartTransFTP\settings.json`
- Hasła: Menedżer poświadczeń Windows (keyring, usługa `SmartTransFTP:<konfiguracja>:<rola>`)
- Przy pierwszym uruchomieniu dane są jednorazowo przenoszone ze starej nazwy aplikacji `transFTP`.

## Numeracja wersji

`A.BB` (np. `1.13`) — `A`: wersja główna (podnoszona tylko na życzenie właściciela), `BB`: kolejna zmiana
(dwie cyfry, podnoszona przy każdej zmianie kodu). Wersja jest w stałej `APP_VERSION`.

## Struktura repozytorium

| Plik | Opis |
|---|---|
| `smarttransftp.py` | cała aplikacja (logika + GUI) |
| `smarttransftp.ico` | ikona (okno i exe) |
| `build_exe.bat` | budowanie programu (PyInstaller, onedir) |
| `build_installer.bat` | budowanie instalatora (wywołuje `build_exe.bat` i Inno Setup) |
| `installer.iss` | skrypt Inno Setup |
| `tools/get_version.py` | wypisuje `APP_VERSION` (dla skryptów budowania) |
| `requirements.txt` | zależności |
| `tests/test_ftp_mock.py` | test klienta FTP na lokalnym, atrapowym serwerze |
| `tests/test_progress.py` | test postępu transferu |
| `tests/test_changed.py` | test trybu „tylko zmienione pliki” |
| `tests/test_cancel.py` | test przerywania transferu na każdym etapie |
| `tests/test_update.py` | test logiki aktualizacji (bez sieci) |
| `CLAUDE.md` | opis architektury i pułapek dla dalszego rozwoju w Claude Code |
