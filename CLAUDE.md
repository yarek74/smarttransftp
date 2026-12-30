# CLAUDE.md — SmartTransFTP

Windows desktop app (Python/Tkinter + paramiko), UI in Polish. One source file: `smarttransftp.py`
(~2400 lines). Packaged with PyInstaller (onedir) and distributed as an Inno Setup installer (`build_installer.bat`).
Previously named "transFTP".

## Zasady pracy z użytkownikiem

- Rozmowa i komunikaty UI po polsku.
- **Przed rozpoczęciem pracy** (przed pierwszą zmianą w kodzie) pobierz zmiany z GitHuba: `git pull`.
- **Wersja** (`APP_VERSION`, schemat `A.BB`, np. `1.10`): `A` tylko na wyraźną prośbę; `BB` (2 cyfry) —
  podnoś o 1 przy każdej zmianie kodu. Wersja jest w tytule
  okna i pierwszej linii logu.
- Użytkownik testuje GUI sam i zgłasza uwagi; zmiany wyglądu nie da się zweryfikować bez Tk.
- Nowych funkcji nie dodawaj bez prośby. Przy niejasnych zmianach UI trzymaj się ostatnich instrukcji
  (historia próśb o układ była długa — patrz „Decyzje UI”).

## Struktura kodu (`smarttransftp.py`)

Kolejność w pliku: stałe → konfiguracje → SSH/FTP → archiwa → `deploy` → ustawienia/motywy → `run_gui()`.

**Stałe/konfiguracja**
- `APP_NAME`, `OLD_APP_NAME`, `APP_VERSION`, `CONFIG_DIR/FILE`, `SETTINGS_FILE`; migracja katalogu starej nazwy (`shutil.copytree`).
- `EP_KEYS = (type, local_dir, host, port, user, key_file, remote_dir, proto)`; `PROTOS`, `PROTO_PORT`.
- `default_ep`, `normalize_cfg` (obsługuje też stary format jednego serwera), `load_configs/save_configs`.
- `get_password/set_password` — keyring, usługa `SmartTransFTP:<name>:<role>`, fallback do `transFTP:...`.
- Format konfiguracji w `configs.json`:
  `{"source": ep, "target": ep, "exclude": "maski, po, przecinku", "exclude_dirs": ["rel/path"],
  "advanced": {"file_mode": "660", "dir_mode": "770", "preserve": false, "pack": true, "changed": false}}`; `ep.type` ∈ `local|server`,
  `ep.proto` ∈ `sftp|ftp|ftps|ftps_nv`.

**Eksport/import konfiguracji** — `export_configs(path, configs, names=None)` i `read_import_file(path)` (poziom modułu);
plik `{"app", "version", "configs": {nazwa: cfg}, "passwords"?}`, import przyjmuje też zwykły `configs.json`.
Hasła do serwerów (z keyring) tylko na życzenie, w sekcji `passwords` **zaszyfrowane hasłem do pliku**
(PBKDF2-SHA256 `PW_KDF_ITER` + Fernet z `cryptography`; `import_has_passwords`, `read_import_passwords`); nigdy jawnym tekstem
(ustalenie z użytkownikiem). Hasło do pliku zapomniane = brak odzysku; Anuluj przy pytaniu = import bez haseł.
GUI: przyciski „Eksportuj...” / „Importuj...” w sekcji Konfiguracje; eksport i nadpisanie przy imporcie wymagają hasła programu;
przy powtórzonych nazwach pytanie Tak (nadpisz) / Nie (pomiń) / Anuluj. `cryptography.fernet` jest w `hiddenimports` w .spec.

**Połączenia**
- `open_ssh(ep, password, timeout)` — dla `is_ftp(ep)` zwraca `FtpClient`, inaczej `paramiko.SSHClient`
  (hasło, potem fallback keyboard-interactive `_connect_interactive`; `banner_timeout/auth_timeout` ≥ 60 s).
- `FtpClient` + `FtpSftp` — adapter FTP/FTPS (ftplib) z interfejsem zbliżonym do paramiko (`open_sftp()`,
  `listdir_attr`, `stat`, `put`, `get`, `mkdir`, `remove`, `chmod`=`SITE CHMOD`, `normalize`); `exec_command`
  rzuca `FtpNoExec` z tekstem „Administratively prohibited”, więc cały kod ścieżki „bez exec” działa bez zmian.
  Atrybut `no_exec = True` — `deploy` wysyła wtedy pliki od razu pojedynczo.
- `Conn` — połączenie z automatycznym ponownym łączeniem (`_call`), jednym buforowanym kanałem SFTP (`sftp()`),
  `can_exec()`, `is_dir()`, `run_long()`. `_KeepSftp` — nakładka z pustym `close()` (patrz pułapki).
- `describe_ssh_error(e)` — tłumaczy wyjątki na polskie komunikaty. `exec_blocked(e)`, `is_session_dead(e)`.

**Archiwa i transfer**
- `make_zip` (źródło lokalne), `pull_remote_archive` (tar przez SSH; bez exec → `pull_sftp_archive`),
  `archive_listing`, `extract_local`, `upload_via_sftp` (tryb awaryjny: pliki pojedynczo + chmod),
  `confirm_overwrite` + `Cancelled`, `ExtractError`.
- `deploy(cfg, passwords, log, progress, ask)` — główny przepływ. `ask(text, **kw)` łączy wątek roboczy z GUI
  (kolejka `msgs` + `threading.Event`); kw `danger=True` pokazuje głośne okno nadpisania.
  Przepływ celu SSH: sprawdź katalog → `confirm_overwrite` → wyślij archiwum → rozpakuj (`unzip`/`python3 -m zipfile`/`tar`)
  → `chmod` przez `xargs`; przy `ExtractError`/`exec_blocked` dwa pytania (wysłać pojedynczo? zostawić archiwum?).

**Tylko zmienione pliki** (`advanced.changed`, tylko cel = serwer) — `scan_target` + `find_changes`: wysyłane gdy brak na celu,
inny rozmiar lub data różna o > 2 s (albo nieznana); zawsze pojedynczo (`upload_via_sftp`, zachowuje daty). Pliki tylko
na celu: **nigdy nie kasować**, tylko log (ustalenie z użytkownikiem). W tym trybie zamiast `confirm_overwrite` jest
`confirm_changed` po porównaniu: okno z listą nadpisywanych plików, a gdy nic nie będzie nadpisane — brak pytania.

**Postęp** — `progress` w `deploy` dostaje słownik z `Meter` (etap, całość, plik, bajty); `ProgressModel` (bez Tk,
testowalny) robi z niego napisy, prędkość i „brak postępu od N s”; `ProgressButton` odświeża się co 100 ms.

**Przerywanie** — `CancelToken` (`deploy(..., cancel=)`), `Cancelled`, `interruptible()` (blokujące operacje sieciowe
w wątku pomocniczym), `Conn.abort()`, `Conn.run_long()` (zapamiętuje PID), `Conn.temps/pids` + `cleanup_cancelled()`
(świeże połączenie: `kill`, usunięcie plików tymczasowych). Nowa długa operacja musi sprawdzać `check_cancel`.
Plików już wysłanych do celu (także urwanego) program nie kasuje — tylko je zgłasza w logu.
Przy wysyłaniu pojedynczych plików na serwer przerwanie jest dwustopniowe (`request_stop`, `begin_file`/`end_file`):
1. klik kończy bieżący plik, 2. klik („Przerwij natychmiast”) urywa go — ustalenie z użytkownikiem.

**Aktualizacje (GitHub Releases)** — funkcje na poziomie modułu, testowalne bez GUI (`tests/test_update.py`):
- `parse_version`, `fetch_latest_release` (API `releases/latest`; asset pasujący do `INSTALLER_RE` = `setup*.exe`),
  `check_update` (zwraca wydanie tylko gdy nowsze niż `APP_VERSION`), `describe_update_error`.
- `download_installer` — pobiera do `%TEMP%`, tylko z `UPDATE_DL_PREFIX`, sprawdza rozmiar i SHA-256 (`digest` z API);
  `launch_installer` — `/SILENT /NORESTART /CLOSEAPPLICATIONS`, odłączony proces; `can_self_install()` — tylko exe (frozen) na Windows.
- GUI: przycisk „⬆ Aktualizacje” w nagłówku → `show_updates()`; `startup_update_check()` 1,5 s po starcie
  (wątek, ciche błędy, kolejka `msgs` → `"update"`); `settings["check_updates"]`, `settings["skip_version"]`.
- Instalator (`installer.iss`): stały `AppId` (NIE ZMIENIAĆ), wpis `[Run]` z `Check: WizardSilent` uruchamia program po cichej aktualizacji.

**GUI (`run_gui()`)** — wszystko w jednej funkcji z domknięciami.
- Zmienne: `V[role][key]` (`tk.StringVar`) dla `role` ∈ `source|target`.
- `build_panel(parent, role, title)` — ramka serwera/dysku; po prawej od źródła slot „Pomiń” (`holders["skip"]`).
  Protokół: Combobox → `v["proto"]`; `proto_changed` zmienia port domyślny (21/22), `refresh_proto` chowa pole klucza dla FTP.
- Sprawdzanie danych: `schedule_check` → `run_check` (wątek) → kolejka `msgs` (`"check"`); kolorowa ramka `paint_cred`
  widoczna tylko dla stanu `bad`/`checking`.
- Przeglądanie katalogów: `browse_remote`, `pick_exclude_dirs` (Treeview), `pick_excludes` (maski),
  `make_chip_group` (przyciski z ✕ + „Dodaj”).
- `pump()` — odbiera `msgs` (`log`, `progress`, `ask`, `check`, `done`). `ProgressButton` ma stan `done` („✔ ZAKOŃCZONO TRANSFER”).
- Motywy: `PALETTES` (jasny/ciemny), `apply_theme`, `settings.json`.
- Minimalny rozmiar okna liczony przed `mainloop` (log ≥ 3 wiersze): `root.minsize(min(max(1100, reqwidth), screenwidth-40), reqheight)`.
- Pomoc: `show_help()` — dopisuj tu opis nowych funkcji.

## Pułapki / wiedza o serwerach

- **home.pl (HomeSSH-v1.2, port 22222):** SFTP tak, kanał `exec` nie („Administratively prohibited”), tylko jeden kanał SFTP
  na połączenie (stąd `_KeepSftp` i `Conn.sftp()` z cache), sesje bywają zrywane (auto-reconnect w `Conn._call`).
- **iqhs.pl:** port 22 przyjmuje TCP, ale uzgadnianie SSH bywało wolne → limity 60 s; plan B: FTP/FTPS.
- FTPS to tylko **jawny TLS** (AUTH TLS, port 21); niejawny (990) nie jest zaimplementowany. Certyfikaty
  hostingów współdzielonych często nie pasują do nazwy hosta → wariant `ftps_nv`.
- Katalog docelowy musi istnieć (program go nie zakłada).
- `EP_KEYS + ("password",)` to krotka + krotka; `list(EP_KEYS) + ["password"]` — uważaj na typy.
- Treeview: iid nie może zawierać NUL (dummy węzły mają sufiks `"\x1fd"`).
- Style dla dynamicznych etykiet statusu muszą być wstępnie skonfigurowane (`f"{tag}.{sty}"`).

## Decyzje UI (historia próśb użytkownika)

- Sekcja „Pomiń” (pliki + katalogi, w osobnych ramkach) jest po prawej od źródła, w jednej ramce ze źródłem, rozdzielona linią.
- Źródło i cel mają to samo tło (bez kolorowych odcieni); kolorowa ramka sprawdzania jest tylko dla stanów błąd/sprawdzanie.
- Znacznik „ŹRÓDŁO” i pełnoszerokościowa ramka „Pomiń” zostały odrzucone.
- Sekcja „Konfiguracje” w jednym wierszu (lista, nazwa, Zapisz / Zapisz jako… / Usuń).
- Pole Logi nie może zniknąć przy zwężaniu okna.
- Po udanym transferze przycisk = „ZAKOŃCZONO TRANSFER”; pierwsze kliknięcie tylko przywraca napis „TRANSFERUJ”, dopiero kolejne rusza transfer.
- Niepusty katalog docelowy: głośne, rzucające się w oczy ostrzeżenie z potwierdzeniem.

## Testowanie

- W środowisku bez Tk/paramiko sprawdzano tylko składnię (`python -c "import ast; ast.parse(open('smarttransftp.py', encoding='utf-8').read())"`).
- Logikę testowano atrapami; `tests/test_ftp_mock.py` stawia lokalny serwer FTP i sprawdza `FtpClient`/`deploy`
  (atrapuje `paramiko` i `tkinter`, więc działa bez nich): `python tests/test_ftp_mock.py`.
- `tests/test_progress.py` — `Meter`/`ProgressModel`.
- `tests/test_changed.py` — tylko zmienione pliki (lokalny serwer FTP + atrapa SFTP).
- `tests/test_cancel.py` — przerywanie na każdym etapie (atrapy): `python tests/test_cancel.py`.
- `tests/test_update.py` — logika aktualizacji (atrapuje `urlopen`): `python tests/test_update.py`.
- `tests/test_configs_io.py` — eksport/import konfiguracji: `python tests/test_configs_io.py`.
- `tests/test_changed.py` na Windowsie bez uprawnień do symlinków kończy się błędem `os.symlink` (WinError 1314) — to środowisko, nie kod.
- Na Windowsie: `python smarttransftp.py`, a po zmianach `build_exe.bat` i test programu.

## Wydawanie wersji

1. Podnieś `APP_VERSION`, commit + push. 2. `build_installer.bat` (wymaga Inno Setup 7 lub 6) → `dist\SmartTransFTP-setup.exe`.
3. GitHub → Releases → nowe wydanie z tagiem `v<wersja>` (np. `v1.14`), opis zmian i plik `SmartTransFTP-setup.exe`.
Repozytorium musi być publiczne (program pyta API bez logowania). Instalator nie jest podpisany (SmartScreen ostrzega).
Pliki `.bat` trzymaj z CRLF; `README.md` zapisuj jako UTF-8 (nie UTF-16 z PowerShella: `echo ... >>`).

## Stan projektu

Wersja **1.21** (1.21: ponowne łączenie po zerwaniu sesji przy wysyłaniu pojedynczych plików, niesprawdzone na prawdziwym serwerze; 1.20: eksport/import konfiguracji z opcjonalnymi zaszyfrowanymi hasłami, niesprawdzony w GUI; 1.18: postęp plików na przycisku, niesprawdzony w GUI; tryb „tylko zmienione pliki”, niesprawdzony na prawdziwym serwerze). Przerywanie transferu sprawdzone przez użytkownika. Działa: SFTP/FTP/FTPS, klucz SSH, konfiguracje, instalator Inno Setup, aktualizacje z GitHub Releases,
okno „O programie” (ⓘ) z linkami (ironhawk.pl, buycoffee.to/ironhawk), przycisk kawy w oknach O programie/Pomoc/Aktualizacje,
dwuetapowe kliknięcie po zakończonym transferze (1. klik = powrót do „TRANSFERUJ”, bez hasła; 2. klik = transfer).
Niesprawdzone (brak Tk/Windowsa w środowisku Claude): wygląd okien, build instalatora, realna aktualizacja, FTPS na prawdziwym serwerze, iqhs.pl.
Wydanie `v1.21` opublikowane na GitHubie. Skrócone podsumowanie: `PODSUMOWANIE.md`.

## Lista do zrobienia (następny: punkt 3)

1. ~~Anulowanie trwającego transferu~~ — zrobione w 1.15.
2. ~~Tryb „tylko zmienione pliki”~~ — zrobione w 1.17.
3. **Niejawny FTPS (port 990)** — rozszerzenie `FtpClient`. Nakład mały/średni, tylko gdy pojawi się taki serwer.
4. **Logowanie agentem SSH** (Pageant/OpenSSH) — opcja w oknie + komunikaty. Nakład mały.
5. **Podział pliku na moduły (`core`, `ftp`, `gui`) i testy jednostkowe `deploy`** — porządki, na końcu.

(Podpis cyfrowy instalatora — poza zakresem, na razie nie planowany.)
