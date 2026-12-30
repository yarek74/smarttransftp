# SmartTransFTP — podsumowanie (stan na 2026-12-30)

## Stan

- Wersja **1.21**, gałąź `main` zgodna z GitHubem (commit `eb847c6`).
- Wydanie `v1.21` opublikowane na GitHubie z plikiem `SmartTransFTP-setup.exe`; program widzi je jako najnowsze.
- GitHub CLI zainstalowany i zalogowany (konto `yarek74`), można dodawać wydania z terminala.

Poprawka `EOFError` (1.21) sprawdzona przez użytkownika: po zerwaniu połączenia program łączy się ponownie i wysyła dalej.

## Zrobione

| Wersja | Zmiana |
|---|---|
| 1.10 | Podgląd zawartości katalogu lokalnego pod polem źródła; numeracja `A.BB` |
| 1.11 | Zachowywanie dat plików przy wysyłaniu pojedynczym |
| 1.12 | Hasło programu: wczytanie i nadpisanie konfiguracji, transfer |
| 1.21 | Ponowne łączenie po zerwaniu sesji przy wysyłaniu pojedynczych plików (błąd `EOFError`) |

Wersje 1.13–1.20 przyszły z GitHuba: instalator i aktualizacje, okno „O programie”, przerywanie transferu,
tryb „tylko zmienione pliki”, postęp na przycisku, eksport i import konfiguracji.

Ustalona zasada pracy: przed pierwszą zmianą w kodzie `git pull` (zapisana w `CLAUDE.md`).

## Do sprawdzenia

- Pobranie i instalacja aktualizacji z poziomu programu do 1.21.
- Wygląd okien po zmianach (GUI testuje użytkownik).
- `tests/test_changed.py` na tym komputerze zatrzymuje się na `os.symlink` (brak uprawnień Windows),
  więc dalsza część tego testu się nie wykonuje.

## Następne z listy

Niejawny FTPS (port 990, tylko gdy pojawi się taki serwer), logowanie agentem SSH, podział pliku na moduły
i testy `deploy`.

## Nowe wydanie

1. Podnieść `APP_VERSION`, commit i push.
2. Uruchomić `build_installer.bat`.
3. Dodać wydanie `v<wersja>` z plikiem `dist\SmartTransFTP-setup.exe`.
