"""SmartTransFTP - kopiowanie katalogu: dysk lokalny / serwer (SSH) -> dysk lokalny / serwer (SSH).

Wymaga: Python 3.9+, paramiko. Opcjonalnie keyring (zapis haseł w Windows Credential Manager).
Katalogi docelowe muszą istnieć - aplikacja ich nie zakłada.
"""
import calendar
import fnmatch
import ftplib
import hashlib
import hmac
import json
import os
import posixpath
import queue
import re
import secrets
import shutil
import shlex
import socket
import ssl
import sys
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
import zipfile
from pathlib import Path, PurePosixPath

APP_NAME = "SmartTransFTP"
OLD_APP_NAME = "transFTP"  # poprzednia nazwa - do przeniesienia konfiguracji i haseł
APP_VERSION = "1.21"  # A.BB: A - główna (tylko na życzenie), BB - kolejna zmiana (dwie cyfry)
CONFIG_DIR = Path(os.environ.get("APPDATA", Path.home() / ".config")) / APP_NAME
CONFIG_FILE = CONFIG_DIR / "configs.json"
SETTINGS_FILE = CONFIG_DIR / "settings.json"
_OLD_DIR = CONFIG_DIR.parent / OLD_APP_NAME
if not CONFIG_DIR.exists() and _OLD_DIR.is_dir():  # jednorazowe przeniesienie konfiguracji ze starej nazwy
    try:
        shutil.copytree(_OLD_DIR, CONFIG_DIR)
    except Exception:
        pass
FILE_MODE = "660"  # pliki na serwerze docelowym
DIR_MODE = "770"   # katalogi na serwerze docelowym
DEFAULT_ADV = {"file_mode": FILE_MODE, "dir_mode": DIR_MODE, "preserve": False, "pack": True, "changed": False}
DEFAULT_EXCLUDE = ".git, .gitignore, .DS_Store, Thumbs.db, node_modules"
ROLES = ("source", "target")
OKC, BADC, CHKC = "#22c55e", "#ef4444", "#f59e0b"  # stan sprawdzania serwera
EP_KEYS = ("type", "local_dir", "host", "port", "user", "key_file", "remote_dir", "proto")
# protokół połączenia z serwerem (klucz zapisywany w konfiguracji -> etykieta w GUI)
PROTOS = {"sftp": "SFTP (SSH)", "ftp": "FTP", "ftps": "FTPS (TLS)",
          "ftps_nv": "FTPS (bez weryfikacji certyfikatu)"}
PROTO_PORT = {"sftp": "22", "ftp": "21", "ftps": "21", "ftps_nv": "21"}

try:
    import keyring
except ImportError:  # hasła wtedy nie są zapisywane
    keyring = None


# ---------- atrybuty (chmod) ----------
def valid_mode(m):
    return bool(re.fullmatch(r"[0-7]{3,4}", m or ""))


def mode_to_flags(m):
    """'0660' -> {('u',4): True, ..., ('u','s'): False, ...} (4=odczyt, 2=zapis, 1=wykonanie)."""
    n = int(m, 8)
    flags = {}
    for grp, shift in (("u", 6), ("g", 3), ("o", 0)):
        for bit in (4, 2, 1):
            flags[(grp, bit)] = bool((n >> shift) & bit)
    flags[("u", "s")] = bool(n & 0o4000)  # setuid
    flags[("g", "s")] = bool(n & 0o2000)  # setgid
    flags[("o", "s")] = bool(n & 0o1000)  # sticky
    return flags


def flags_to_mode(flags):
    n = 0
    for grp, shift in (("u", 6), ("g", 3), ("o", 0)):
        for bit in (4, 2, 1):
            if flags.get((grp, bit)):
                n |= bit << shift
    for grp, bit in (("u", 0o4000), ("g", 0o2000), ("o", 0o1000)):
        if flags.get((grp, "s")):
            n |= bit
    return f"{n:04o}" if n & 0o7000 else f"{n:03o}"


# ---------- konfiguracje ----------
def default_ep(kind="local"):
    return {"type": kind, "local_dir": "", "host": "", "port": "22",
            "user": "", "key_file": "", "remote_dir": "", "proto": "sftp"}


def normalize_cfg(cfg):
    """Zwraca konfigurację w nowym formacie (obsługuje też stary: lokalny -> serwer)."""
    if "source" in cfg and "target" in cfg:
        out = {r: {**default_ep(), **cfg[r]} for r in ROLES}
        out["exclude"] = cfg.get("exclude", DEFAULT_EXCLUDE)
        out["exclude_dirs"] = list(cfg.get("exclude_dirs", []))
        out["advanced"] = {**DEFAULT_ADV, **cfg.get("advanced", {})}
        return out
    src = default_ep("local")
    src["local_dir"] = cfg.get("local_dir", "")
    dst = default_ep("server")
    for k in ("host", "port", "user", "key_file", "remote_dir"):
        dst[k] = cfg.get(k, dst[k])
    return {"source": src, "target": dst, "exclude": cfg.get("exclude", DEFAULT_EXCLUDE),
            "exclude_dirs": [], "advanced": dict(DEFAULT_ADV)}


def load_configs():
    try:
        raw = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}
    return {name: normalize_cfg(c) for name, c in raw.items()}


def save_configs(configs):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(configs, indent=2, ensure_ascii=False), encoding="utf-8")
    tmp.replace(CONFIG_FILE)


PW_KDF_ITER = 390_000  # PBKDF2-HMAC-SHA256 przy szyfrowaniu haseł w pliku eksportu


def _pw_fernet(passphrase, salt, iterations):
    import base64
    from cryptography.fernet import Fernet
    key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, iterations, dklen=32)
    return Fernet(base64.urlsafe_b64encode(key))


def export_configs(path, configs, names=None, passwords=None, passphrase=None):
    """Zapisuje konfiguracje do pliku JSON.

    Hasła do serwerów ({nazwa: {rola: hasło}}) trafiają do pliku tylko razem z `passphrase`
    i są szyfrowane (PBKDF2 + Fernet); bez `passphrase` plik nie zawiera żadnych haseł."""
    chosen = {n: configs[n] for n in (names if names is not None else configs) if n in configs}
    data = {"app": APP_NAME, "version": APP_VERSION, "configs": chosen}
    pw = {n: {r: v for r, v in roles.items() if v} for n, roles in (passwords or {}).items() if n in chosen}
    pw = {n: roles for n, roles in pw.items() if roles}
    if pw and passphrase:
        salt = secrets.token_bytes(16)
        token = _pw_fernet(passphrase, salt, PW_KDF_ITER).encrypt(json.dumps(pw, ensure_ascii=False).encode("utf-8"))
        import base64
        data["passwords"] = {"kdf": "pbkdf2-sha256", "iter": PW_KDF_ITER,
                             "salt": base64.b64encode(salt).decode("ascii"), "data": token.decode("ascii")}
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    return len(chosen)


def _load_export_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as e:
        raise ValueError(f"Nie można odczytać pliku: {e}") from e


def import_has_passwords(path):
    """True, jeśli plik eksportu zawiera zaszyfrowane hasła."""
    try:
        raw = _load_export_json(path)
    except ValueError:
        return False
    return isinstance(raw, dict) and isinstance(raw.get("passwords"), dict)


def read_import_passwords(path, passphrase):
    """Odszyfrowuje hasła z pliku eksportu: {nazwa: {rola: hasło}}. ValueError przy złym haśle/pliku."""
    raw = _load_export_json(path)
    blk = raw.get("passwords") if isinstance(raw, dict) else None
    if not isinstance(blk, dict):
        return {}
    try:
        import base64
        from cryptography.fernet import InvalidToken
        salt = base64.b64decode(blk["salt"])
        iterations = int(blk["iter"])
        if not 1 <= iterations <= 5_000_000:
            raise ValueError("zła liczba iteracji")
        plain = _pw_fernet(passphrase, salt, iterations).decrypt(blk["data"].encode("ascii"))
        data = json.loads(plain.decode("utf-8"))
    except InvalidToken:
        raise ValueError("Nieprawidłowe hasło do pliku.") from None
    except ImportError:
        raise ValueError("Brak modułu cryptography - nie można odszyfrować haseł.") from None
    except (KeyError, TypeError, ValueError, UnicodeError) as e:
        raise ValueError(f"Uszkodzona sekcja haseł w pliku: {e}") from e
    return {n: {r: v for r, v in roles.items() if r in ROLES and isinstance(v, str) and v}
            for n, roles in data.items() if isinstance(n, str) and isinstance(roles, dict)}


def read_import_file(path):
    """Wczytuje plik eksportu (albo zwykły configs.json). Zwraca {nazwa: cfg}; ValueError przy złym pliku."""
    raw = _load_export_json(path)
    if isinstance(raw, dict) and isinstance(raw.get("configs"), dict):
        raw = raw["configs"]
    if not isinstance(raw, dict):
        raise ValueError("To nie jest plik konfiguracji SmartTransFTP.")
    out = {}
    for name, cfg in raw.items():
        if isinstance(name, str) and name.strip() and isinstance(cfg, dict) \
                and ("source" in cfg or "host" in cfg or "local_dir" in cfg):
            try:
                out[name.strip()] = normalize_cfg(cfg)
            except (TypeError, ValueError):
                pass
    if not out:
        raise ValueError("W pliku nie znaleziono żadnych konfiguracji.")
    return out


def get_password(name, role, user, host):
    if not (keyring and name):
        return ""
    services = [f"{APP_NAME}:{name}:{role}", f"{OLD_APP_NAME}:{name}:{role}"]
    if role == "target":
        services.append(f"{APP_NAME}:{name}")  # stary format
        services.append(f"{OLD_APP_NAME}:{name}")
    for svc in services:
        try:
            pw = keyring.get_password(svc, f"{user}@{host}")
        except Exception:
            pw = None
        if pw:
            return pw
    return ""


def set_password(name, role, user, host, password):
    if keyring and name and password:
        try:
            keyring.set_password(f"{APP_NAME}:{name}:{role}", f"{user}@{host}", password)
        except Exception:
            pass


# ---------- przerywanie transferu ----------
class Cancelled(RuntimeError):
    """Użytkownik anulował transfer."""


CANCEL_MSG = "Transfer przerwany przez użytkownika."


class CancelToken:
    """Sygnał „Przerwij”: ustawiany z okna, sprawdzany w wątku transferu."""

    def __init__(self):
        self._event, self._lock, self._hooks = threading.Event(), threading.Lock(), []
        self._in_file = False  # trwa wysyłanie pojedynczego pliku na serwer
        self.finishing = False  # przerwać po dokończeniu tego pliku

    def is_set(self):
        return self._event.is_set()

    def check(self):
        if self._event.is_set():
            raise Cancelled(CANCEL_MSG)

    def wait(self, seconds):
        return self._event.wait(seconds)

    def request_stop(self):
        """Kliknięcie „Przerwij”. W trakcie wysyłania pliku pierwsze tylko prosi o przerwanie po nim
        (zwraca False); w innym przypadku oraz drugie kliknięcie przerywa natychmiast (True)."""
        with self._lock:
            if self._in_file and not self.finishing:
                self.finishing = True
                return False
        self.cancel()
        return True

    def begin_file(self):
        with self._lock:
            self.check()
            self._in_file = True

    def end_file(self):
        """Zwraca True, gdy w trakcie tego pliku poproszono o przerwanie."""
        with self._lock:
            self._in_file = False
            return self.finishing

    def add_hook(self, fn):
        """fn zostanie wywołane przy przerwaniu (od razu, jeśli już przerwano)."""
        with self._lock:
            if not self._event.is_set():
                self._hooks.append(fn)
                return
        fn()

    def cancel(self):
        with self._lock:
            self._event.set()
            hooks, self._hooks = self._hooks, []
        for fn in hooks:
            try:
                fn()
            except Exception:
                pass


def check_cancel(cancel):
    if cancel is not None:
        cancel.check()


def interruptible(fn, cancel, discard=None):
    """Wykonuje blokującą operację sieciową w osobnym wątku, żeby „Przerwij” działało od razu.
    discard(wynik) sprząta wynik, który przyszedł już po przerwaniu (np. spóźnione połączenie)."""
    if cancel is None:
        return fn()
    cancel.check()
    done, lock, box = threading.Event(), threading.Lock(), {"abandoned": False}

    def work():
        try:
            value = fn()
            with lock:
                box["value"] = value
                late = box["abandoned"]
            if late and discard:
                discard(value)
        except BaseException as e:
            box["error"] = e
        finally:
            done.set()

    threading.Thread(target=work, daemon=True).start()
    while not done.wait(0.1):
        if cancel.is_set():
            with lock:
                box["abandoned"] = True
                arrived = "value" in box
            if arrived and discard:
                discard(box["value"])
            raise Cancelled(CANCEL_MSG)
    if "error" in box:
        cancel.check()  # błąd wywołany zerwaniem połączenia to też przerwanie
        raise box["error"]
    return box["value"]


# ---------- postęp ----------
STALL_AFTER = 15  # s bez nowych bajtów - pokazujemy ostrzeżenie


class Meter:
    """Postęp transferu: do emit() trafia migawka (etap, całość, bieżący plik)."""

    def __init__(self, emit, clock=time.monotonic):
        self.emit, self.clock = emit or (lambda info: None), clock
        self._reset("")

    def _reset(self, stage, count=0, size=None):
        self.s = {"stage": stage, "overall": None, "name": "", "done": 0, "total": 0,
                  "index": 0, "count": count}
        self._before, self._all, self._sent_at = 0, size, None

    def _send(self, force=False):
        now = self.clock()
        if force or self._sent_at is None or now - self._sent_at >= 0.1:
            self._sent_at = now
            self.emit(dict(self.s))

    def _overall(self):
        s = self.s
        if self._all:
            s["overall"] = min(100.0, (self._before + s["done"]) / self._all * 100)
        elif s["count"] == 1 and s["total"]:
            s["overall"] = min(100.0, s["done"] / s["total"] * 100)

    def stage(self, text):
        """Etap bez mierzalnego postępu (albo początek takiego z listą plików o nieznanej długości)."""
        self._reset(text)
        self._send(True)

    def batch(self, text, count, size=None):
        """Etap o znanej liczbie plików i - jeśli znana - łącznej liczbie bajtów."""
        self._reset(text, count, size)
        self.s["overall"] = 0.0
        self._send(True)

    def file(self, name, size=0):
        self.s.update(name=name, done=0, total=size or 0, index=self.s["index"] + 1)
        self._send((size or 0) > 100_000)  # większy plik pokaż od razu, nawet gdy zaraz stanie

    def bytes(self, done, total=0):
        if total:
            self.s["total"] = total
        self.s["done"] = done
        self._overall()
        self._send(bool(self.s["total"]) and done >= self.s["total"])

    def file_done(self):
        s = self.s
        s["done"] = s["total"]
        self._overall()
        if s["count"] and not self._all:
            s["overall"] = s["index"] / s["count"] * 100
        self._before, last = self._before + s["total"], s["index"] == s["count"]
        if last:
            s["overall"] = 100.0
        self._send(last)

    def finish(self):
        self._reset("Gotowe")
        self.s["overall"] = 100.0
        self._send(True)


def as_meter(progress):
    return progress if isinstance(progress, Meter) else Meter(progress)


def format_size(n):
    if n < 1024 * 1024:
        return f"{n / 1024:.0f} KB"
    unit, div = ("GB", 1024 ** 3) if n >= 1024 ** 3 else ("MB", 1024 ** 2)
    return f"{n / div:.1f}".replace(".", ",") + " " + unit


class ProgressModel:
    """Zamienia migawki z Meter na napisy i paski przycisku (czas, prędkość, brak postępu)."""

    def __init__(self):
        self.info, self.stage_start, self.changed_at, self.samples = None, 0.0, 0.0, []

    def update(self, info, now):
        old = self.info or {}
        if info["stage"] != old.get("stage"):
            self.stage_start = now
        if (info["stage"], info["index"]) != (old.get("stage"), old.get("index")):
            self.samples, self.changed_at = [(now, info["done"])], now
        elif info["done"] != old.get("done"):
            self.changed_at = now
            self.samples.append((now, info["done"]))
            while len(self.samples) > 2 and now - self.samples[0][0] > 3:
                self.samples.pop(0)
        self.info = info

    def view(self, now):
        """(linia 1, linia 2, ułamek całości albo None, ułamek pliku albo None)."""
        i = self.info
        if not i:
            return "TRWA TRANSFER PLIKÓW", "", None, None
        overall = None if i["overall"] is None else i["overall"] / 100
        parts = [i["stage"]]
        if overall is not None:
            parts.append(f"CAŁOŚĆ {i['overall']:.0f}%")
        if i["count"] > 1:
            parts.append(f"plik {max(1, i['index'])} z {i['count']}")
        elif not i["count"] and i["index"]:
            parts.append(f"plik {i['index']}")
        if overall is None:
            secs = int(now - self.stage_start)
            parts.append(f"{secs // 60}:{secs % 60:02d}")
        line1 = "  ·  ".join(parts)
        if not i["name"]:
            return line1, "", overall, None
        name = i["name"] if len(i["name"]) <= 55 else "…" + i["name"][-54:]
        size = format_size(i["done"])
        if i["total"]:
            size += " / " + format_size(i["total"])
        line2 = f"{name}  —  {size}"
        idle = now - self.changed_at
        if idle >= STALL_AFTER:
            line2 += f"  ·  brak postępu od {int(idle)} s"
        elif len(self.samples) > 1:
            (t0, b0), (t1, b1) = self.samples[0], self.samples[-1]
            if t1 - t0 >= 0.5 and b1 > b0:
                line2 += f"  ·  {format_size((b1 - b0) / (t1 - t0))}/s"
        part = min(1.0, i["done"] / i["total"]) if i["total"] else None
        return line1, line2, overall, part


# ---------- SSH ----------
def _connect_interactive(ep, password, timeout):
    """Logowanie metodą keyboard-interactive (niektóre serwery nie przyjmują zwykłego hasła)."""
    import paramiko

    sock = socket.create_connection((ep["host"], int(ep.get("port") or 22)), timeout=timeout)
    transport = paramiko.Transport(sock)
    try:
        transport.banner_timeout = max(60, timeout)
        transport.start_client(timeout=max(60, timeout))
        transport.auth_interactive(ep["user"], lambda title, instr, prompts: [password] * len(prompts))
        if not transport.is_authenticated():
            raise paramiko.AuthenticationException("Authentication failed.")
    except Exception:
        transport.close()
        raise
    client = paramiko.SSHClient()
    client._transport = transport
    client._transfp_method = "keyboard-interactive"
    return client


# ---------- FTP / FTPS (adapter z interfejsem zbliżonym do paramiko) ----------
def is_ftp(ep):
    return ep.get("proto") in ("ftp", "ftps", "ftps_nv")


class FtpNoExec(Exception):
    """FTP nie pozwala uruchamiać poleceń - program działa wtedy jak przy serwerze tylko-SFTP."""


class _Attr:
    def __init__(self, name, is_dir, size=0, mtime=None):
        self.filename, self.st_size, self.st_mtime = name, size, mtime
        self.st_mode = (stat.S_IFDIR | 0o755) if is_dir else (stat.S_IFREG | 0o644)


_LIST_RE = re.compile(r"^([\-dl])\S{9}\S*\s+\d+\s+\S+\s+\S+\s+(\d+)\s+\S+\s+\S+\s+\S+\s+(.+)$")


def _ftp_time(text):
    """Czas z MLSD/MDTM (RRRRMMDDggmmss[.ułamek], UTC) -> sekundy od epoki albo None."""
    try:
        return calendar.timegm(time.strptime(text.strip()[:14], "%Y%m%d%H%M%S"))
    except ValueError:
        return None


class FtpSftp:
    """Podzbiór interfejsu SFTPClient zaimplementowany na ftplib."""

    def __init__(self, ftp):
        self.ftp = ftp

    def listdir_attr(self, path):
        out = []
        try:
            for name, f in self.ftp.mlsd(path, facts=["type", "size", "modify"]):
                t = f.get("type", "").lower()
                if t in ("cdir", "pdir") or name in (".", ".."):
                    continue
                out.append(_Attr(name, t == "dir", int(f.get("size") or 0),
                                 _ftp_time(f.get("modify", ""))))
            return out
        except ftplib.error_perm:
            pass  # serwer nie zna MLSD - użyj LIST
        cur = self.ftp.pwd()
        try:
            self.ftp.cwd(path)
        except ftplib.error_perm as e:
            raise IOError(f"{path}: {e}")
        lines = []
        self.ftp.retrlines("LIST", lines.append)
        self.ftp.cwd(cur)
        for ln in lines:
            m = _LIST_RE.match(ln.strip())
            if not m or m.group(1) == "l" or m.group(3) in (".", ".."):
                continue
            out.append(_Attr(m.group(3), m.group(1) == "d", int(m.group(2))))
        return out

    def listdir(self, path):
        return [a.filename for a in self.listdir_attr(path)]

    def stat(self, path):
        if path in (".", ""):
            self.ftp.voidcmd("NOOP")  # sprawdzenie, czy połączenie żyje
            return _Attr(".", True)
        cur = self.ftp.pwd()
        try:
            self.ftp.cwd(path)
            self.ftp.cwd(cur)
            return _Attr(path, True)
        except ftplib.error_perm:
            pass
        try:
            self.ftp.voidcmd("TYPE I")
            size = self.ftp.size(path)
        except ftplib.error_perm:
            size = None
        if size is None:
            raise IOError(f"Brak pliku lub katalogu: {path}")
        return _Attr(path, False, size)

    def mtime(self, path):
        """Data modyfikacji przez MDTM; None, gdy serwer tego nie obsługuje."""
        try:
            return _ftp_time(self.ftp.sendcmd("MDTM " + path)[4:])
        except ftplib.error_perm:
            return None

    def utime(self, path, times):
        stamp = time.strftime("%Y%m%d%H%M%S", time.gmtime(times[1]))
        self.ftp.voidcmd(f"MFMT {stamp} {path}")

    def normalize(self, path):
        return self.ftp.pwd() if path in (".", "") else path

    def mkdir(self, path):
        self.ftp.mkd(path)

    def remove(self, path):
        self.ftp.delete(path)

    def chmod(self, path, mode):
        self.ftp.voidcmd(f"SITE CHMOD {mode:o} {path}")

    def put(self, local, remote, callback=None):
        total, sent = os.path.getsize(local), [0]

        def cb(block):
            sent[0] += len(block)
            callback(sent[0], total)
        with open(local, "rb") as f:
            self.ftp.storbinary("STOR " + remote, f, callback=cb if callback else None)

    def get(self, remote, local, callback=None):
        total, got = 0, [0]
        if callback:
            try:
                self.ftp.voidcmd("TYPE I")
                total = self.ftp.size(remote) or 0
            except ftplib.Error:
                total = 0
        with open(local, "wb") as f:
            def cb(block):
                f.write(block)
                got[0] += len(block)
                if callback:
                    callback(got[0], total)
            self.ftp.retrbinary("RETR " + remote, cb)

    def close(self):
        pass


class FtpClient:
    """Zastępuje paramiko.SSHClient dla FTP/FTPS: bez poleceń (exec), z SFTP-podobnym interfejsem plików."""
    no_exec = True

    def __init__(self, ep, password, timeout):
        proto = ep.get("proto")
        if proto == "ftp":
            ftp = ftplib.FTP()
        else:
            ctx = ssl.create_default_context()
            if proto == "ftps_nv":
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            ftp = ftplib.FTP_TLS(context=ctx)
        ftp.encoding = "utf-8"
        ftp.connect(ep["host"], int(ep.get("port") or 21), timeout=timeout)
        try:
            ftp.login(ep["user"], password or "")
            if proto != "ftp":
                ftp.prot_p()  # szyfrowanie także kanału danych
        except Exception:
            try:
                ftp.close()
            except Exception:
                pass
            raise
        ftp.timeout = 120
        if ftp.sock:
            ftp.sock.settimeout(120)
        self.ftp, self._sftp, self._data = ftp, None, None
        open_data = ftp.ntransfercmd

        def ntransfercmd(cmd, rest=None):
            self._data, size = open_data(cmd, rest)
            return self._data, size
        ftp.ntransfercmd = ntransfercmd
        self._transfp_method = PROTOS.get(proto, "FTP")

    def open_sftp(self):
        if self._sftp is None:
            self._sftp = FtpSftp(self.ftp)
        return self._sftp

    def exec_command(self, *a, **k):
        raise FtpNoExec("Administratively prohibited: FTP nie pozwala uruchamiać poleceń")

    def get_transport(self):
        return None

    def abort(self):
        """Natychmiast zrywa połączenie (bez QUIT - serwer może być w środku transferu)."""
        for sock in (self._data, self.ftp.sock):
            if sock is None:
                continue
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass

    def close(self):
        try:
            self.ftp.quit()
        except Exception:
            try:
                self.ftp.close()
            except Exception:
                pass


def open_ssh(ep, password, timeout=20):
    if is_ftp(ep):
        return FtpClient(ep, password, timeout)
    import paramiko

    client = paramiko.SSHClient()
    client.load_system_host_keys()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            ep["host"], port=int(ep.get("port") or 22), username=ep["user"],
            password=password or None, key_filename=ep.get("key_file") or None,
            timeout=timeout, banner_timeout=max(60, timeout), auth_timeout=max(60, timeout),
            # przy logowaniu hasłem nie próbujemy kluczy z agenta ani z ~/.ssh - wyczerpałyby limit prób
            allow_agent=not password, look_for_keys=not password,
        )
        client._transfp_method = "hasło" if password else "klucz"
        return client
    except paramiko.AuthenticationException as first:
        client.close()
        if not password or ep.get("key_file"):
            raise
        try:  # drugie podejście: keyboard-interactive
            return _connect_interactive(ep, password, timeout)
        except Exception:
            raise first


def describe_ssh_error(e):
    if isinstance(e, EOFError):
        return "serwer zerwał połączenie"
    if isinstance(e, ssl.SSLCertVerificationError):
        return ("nie udało się zweryfikować certyfikatu serwera FTPS - jeśli ufasz temu serwerowi, "
                "wybierz protokół „FTPS (bez weryfikacji certyfikatu)”")
    if isinstance(e, ftplib.error_perm) and str(e).startswith("530"):
        return "serwer odrzucił login lub hasło (FTP: " + str(e) + ")"
    if isinstance(e, ftplib.Error):
        return f"serwer FTP zgłosił błąd: {e}"
    if type(e).__name__ == "PasswordRequiredException":
        return "klucz jest zaszyfrowany - wpisz w polu „Hasło” hasło do klucza"
    if "not a valid" in str(e) and "key" in str(e).lower():
        return "nie można odczytać klucza (zły plik albo błędne hasło do klucza)"
    allowed = getattr(e, "allowed_types", None)
    if allowed:
        return (f"serwer nie przyjmuje takiej metody logowania (dozwolone: {', '.join(allowed)})"
                + (" - użyj klucza SSH" if "password" not in allowed
                   and "keyboard-interactive" not in allowed else ""))
    if "Authentication" in type(e).__name__:
        return ("serwer odrzucił login lub hasło (u niektórych dostawców login do SSH ma inną "
                "postać niż do FTP, np. konto.serwer lub konto@domena.pl)")
    if isinstance(e, socket.gaierror):
        return "nie znaleziono hosta"
    if isinstance(e, (socket.timeout, TimeoutError)):
        return ("przekroczono czas oczekiwania - serwer przyjął połączenie, ale nie dokończył "
                "uzgadniania SSH lub logowania (wolny serwer, ograniczenie IP albo wymagany klucz)")
    if isinstance(e, ConnectionRefusedError):
        return "połączenie odrzucone (sprawdź host i port)"
    msg = str(e) or type(e).__name__
    if "banner" in msg.lower():
        return ("serwer nie odpowiada protokołem SSH - to prawdopodobnie nie jest port SSH/SFTP "
                "(port 21 to zwykły FTP). Sprawdź w panelu hostingu numer portu SSH/SFTP")
    return msg


def ssh_run(client, cmd):
    _, out, err = client.exec_command(cmd)
    code = out.channel.recv_exit_status()
    return code, out.read().decode(errors="replace"), err.read().decode(errors="replace")


def exec_blocked(e):
    """Serwer (np. home.pl - HomeSSH) odrzuca polecenia: dozwolony tylko SFTP."""
    return "administratively prohibited" in str(e).lower()


def remote_isdir(client, path):
    try:
        code, _, _ = ssh_run(client, f"test -d {shlex.quote(path)}")
        return code == 0
    except Exception as e:
        if not exec_blocked(e):
            raise
    sftp = client.open_sftp()  # serwer tylko-SFTP: sprawdź przez stat
    try:
        return stat.S_ISDIR(sftp.stat(path).st_mode)
    except IOError:
        return False
    finally:
        sftp.close()


# ---------- archiwa ----------
def make_zip(local_dir, exclude_patterns, log, exclude_dirs=(), mtimes=None, cancel=None, meter=None):
    root = Path(local_dir)
    if not root.is_dir():
        raise ValueError(f"Katalog źródłowy nie istnieje: {local_dir}")
    fd, zip_path = tempfile.mkstemp(suffix=".zip", prefix="smarttransftp_")
    os.close(fd)
    count = 0
    try:
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for dirpath, dirnames, filenames in os.walk(root):
                check_cancel(cancel)
                rel = Path(dirpath).relative_to(root).as_posix()
                base = "" if rel == "." else rel + "/"
                dirnames[:] = [d for d in dirnames
                               if not any(fnmatch.fnmatch(d, p) for p in exclude_patterns)
                               and (base + d) not in exclude_dirs]
                for fn in filenames:
                    if any(fnmatch.fnmatch(fn, p) for p in exclude_patterns):
                        continue
                    full = Path(dirpath) / fn
                    name = full.relative_to(root).as_posix()
                    zip_add(zf, full, name, cancel, meter)
                    if mtimes is not None:
                        mtimes[name] = full.stat().st_mtime
                    count += 1
    except BaseException:
        _remove(zip_path)
        raise
    log(f"Spakowano {count} plików ({os.path.getsize(zip_path) / 1024:.0f} KB).")
    return zip_path


def zip_add(zf, path, name, cancel, meter=None):
    """Jak zf.write, ale kawałkami - duży plik też da się przerwać."""
    check_cancel(cancel)
    info = zipfile.ZipInfo.from_file(path, name)
    info.compress_type = zipfile.ZIP_DEFLATED
    if meter:
        meter.file(name, info.file_size)
    done = 0
    with open(path, "rb") as src, zf.open(info, "w") as dst:
        while True:
            block = src.read(1 << 20)
            if not block:
                break
            dst.write(block)
            check_cancel(cancel)
            done += len(block)
            if meter:
                meter.bytes(done)


def is_session_dead(e):
    msg = str(e).lower()
    return (isinstance(e, (EOFError, ConnectionError, ftplib.error_temp)) or "not active" in msg
            or "socket is closed" in msg or "connection dropped" in msg or "channel closed" in msg)


class _KeepSftp:
    """Opakowanie SFTP: close() nic nie robi - część serwerów (home.pl) pozwala otworzyć kanał SFTP tylko raz."""

    def __init__(self, real, cancel=None):
        self._real, self._cancel = real, cancel

    def __getattr__(self, name):
        attr = getattr(self._real, name)
        if self._cancel is None or not callable(attr):
            return attr
        return lambda *a, **k: interruptible(lambda: attr(*a, **k), self._cancel)

    def close(self):
        pass

    def really_close(self):
        try:
            self._real.close()
        except Exception:
            pass


class Conn:
    """Połączenie SSH, które samo łączy się ponownie, gdy serwer zerwie sesję."""

    def __init__(self, ep, password, log, cancel=None):
        self.ep, self.pw, self.log, self.client = ep, password, log, None
        self.cancel = cancel
        self.temps, self.pids = set(), set()  # do posprzątania po przerwaniu
        self._open()
        if cancel is not None:
            cancel.add_hook(self.abort)

    def _open(self):
        self._sftp = None
        self.client = interruptible(lambda: open_ssh(self.ep, self.pw), self.cancel,
                                    discard=lambda client: client.close())
        get_t = getattr(self.client, "get_transport", None)
        t = get_t() if get_t else None
        info = getattr(self.client, "_transfp_method", "")
        if t:
            try:
                t.set_keepalive(30)
                info += f", serwer: {getattr(t, 'remote_version', '?')}"
            except Exception:
                pass
        self.log(f"Połączono z {self.ep['host']} ({info}).")

    def abort(self):
        """Zrywa połączenie z innego wątku („Przerwij”)."""
        client = self.client
        if isinstance(client, FtpClient):
            client.abort()
            return
        try:
            client.get_transport().sock.shutdown(socket.SHUT_RDWR)
        except Exception:
            pass

    def _call(self, fn):
        try:
            return interruptible(fn, self.cancel)
        except Exception as e:
            check_cancel(self.cancel)  # po przerwaniu nie łączymy się ponownie
            if not is_session_dead(e):
                raise
            self.log("Serwer zerwał sesję SSH - łączę ponownie...")
            self.close()
            self._open()
            return interruptible(fn, self.cancel)

    def run(self, cmd):
        return self._call(lambda: ssh_run(self.client, cmd))

    def run_long(self, cmd, prefix="", data=None):
        """Jak run, ale dla długich poleceń: zapamiętuje PID, żeby po przerwaniu zatrzymać
        proces na serwerze. Zwraca (kod, stdout, stderr)."""
        def go():
            stdin, out, err = self.client.exec_command(f"{prefix}echo $$; exec {cmd}")
            first = out.readline()
            pid = first.strip()
            if pid.isdigit():
                self.pids.add(pid)
                first = ""
            if data is not None:
                stdin.write(data)
                stdin.channel.shutdown_write()
            text = first + out.read().decode(errors="replace")
            code = out.channel.recv_exit_status()
            if code != -1 and not (self.cancel and self.cancel.is_set()):
                self.pids.discard(pid)
            return code, text, err.read().decode(errors="replace")
        return self._call(go)

    def sftp(self):
        if getattr(self, "_sftp", None) is not None:
            try:
                self._sftp.stat(".")
                return self._sftp
            except Exception:
                self._sftp = None
        self._sftp = _KeepSftp(self._call(lambda: self.client.open_sftp()), self.cancel)
        return self._sftp

    def can_exec(self):
        """Czy serwer pozwala uruchamiać polecenia (poza SFTP)? Wynik jest zapamiętany."""
        if getattr(self, "_exec_ok", None) is None:
            try:
                self._exec_ok = self.run("true")[0] == 0
            except Exception as e:
                if not exec_blocked(e):
                    raise
                self._exec_ok = False
        return self._exec_ok

    def is_dir(self, path):
        return self._call(lambda: remote_isdir(self.client, path))

    def reconnect(self):
        self.close()
        self._open()

    def close(self):
        if getattr(self, "_sftp", None) is not None:
            self._sftp.really_close()
            self._sftp = None
        try:
            if self.cancel and self.cancel.is_set() and isinstance(self.client, FtpClient):
                self.client.abort()  # QUIT mógłby zawisnąć na przerwanym transferze
            else:
                self.client.close()
        except Exception:
            pass


def cleanup_cancelled(conns, log):
    """Po przerwaniu: na świeżym połączeniu zatrzymuje polecenia i usuwa pliki tymczasowe."""
    for old in conns:
        if not (old.temps or old.pids):
            continue
        host = old.ep["host"]
        log(f"Sprzątanie na serwerze {host}...")
        conn = None
        try:
            conn = Conn(old.ep, old.pw, lambda t: None)
            can_exec = conn.can_exec()
            if can_exec:
                for pid in sorted(old.pids):
                    conn.run(f"kill {pid}")
            for path in sorted(old.temps):
                if can_exec:
                    code, _, err = conn.run(f"rm -f {shlex.quote(path)}")
                    if code:
                        raise RuntimeError(err.strip())
                else:
                    sftp = conn.sftp()
                    try:
                        sftp.remove(path)
                    except Exception:
                        try:
                            sftp.stat(path)
                        except IOError:
                            continue  # pliku nie ma - nie było czego usuwać
                        raise
                log(f"Usunięto plik tymczasowy: {path}")
        except Exception as e:
            left = ", ".join(sorted(old.temps)) or "brak plików, mogło zostać uruchomione polecenie"
            log(f"Uwaga - nie udało się posprzątać na {host}: {describe_ssh_error(e)}. "
                f"Sprawdź ręcznie: {left}")
        finally:
            if conn:
                conn.close()


def pull_remote_archive(conn, remote_dir, exclude_patterns, log, progress, exclude_dirs=(), mtimes=None):
    """Pakuje katalog na serwerze (tar.gz) i pobiera archiwum na dysk lokalny."""
    q = shlex.quote
    if not conn.is_dir(remote_dir):
        raise RuntimeError(f"Katalog źródłowy na serwerze nie istnieje: {remote_dir}")
    if not conn.can_exec():
        log("Serwer źródłowy nie pozwala na polecenia (tylko SFTP/FTP) - pobieram pliki pojedynczo...")
        return pull_sftp_archive(conn, remote_dir, exclude_patterns, log, progress, exclude_dirs, mtimes)
    cancel, meter = conn.cancel, as_meter(progress)
    meter.stage("Pakowanie na serwerze źródłowym")
    code, out, err = conn.run("mktemp /tmp/smarttransftp_XXXXXX.tgz")
    if code or not out.strip():
        raise RuntimeError(f"Nie można utworzyć pliku tymczasowego na serwerze: {err.strip()}")
    rtmp = out.strip()
    conn.temps.add(rtmp)
    ex = " ".join([f"--exclude={q(p)}" for p in exclude_patterns]
                  + [f"--exclude={q('./' + d)}" for d in exclude_dirs])
    fd, local = tempfile.mkstemp(suffix=".tgz", prefix="smarttransftp_")
    os.close(fd)
    try:
        log("Pakowanie katalogu na serwerze źródłowym...")
        code, _, err = conn.run_long(f"tar -czf {q(rtmp)} {ex} -C {q(remote_dir)} .")
        if code not in (0, 1):  # 1 = pliki zmieniły się w trakcie
            raise RuntimeError(f"tar nie powiódł się: {err.strip()}")
        log("Pobieranie archiwum z serwera źródłowego...")
        sftp = conn.sftp()
        meter.batch("Pobieranie archiwum", 1)
        meter.file("archiwum")

        def got(done, total):
            check_cancel(cancel)
            meter.bytes(done, total)
        sftp.get(rtmp, local, callback=got)
        sftp.close()
    except Exception:
        _remove(local)
        raise
    finally:
        try:
            conn.run(f"rm -f {q(rtmp)}")
            conn.temps.discard(rtmp)
        except Exception:
            pass
    return local


UPLOAD_TRIES = 5      # tyle prób na jeden plik, gdy serwer zrywa sesję
RETRY_PAUSE = 2.0     # sekundy; rośnie z każdą kolejną próbą


def upload_via_sftp(conn, archive, remote_dir, files, dirs, dir_mode, file_mode, log, progress,
                    mtimes=None):
    """Wysyła pliki pojedynczo; ustawia uprawnienia i daty modyfikacji ze źródła (mtimes)."""
    tmp = tempfile.mkdtemp(prefix="smarttransftp_x_")
    warned = {"v": False}
    mtimes = mtimes or {}
    cancel, meter = conn.cancel, as_meter(progress)
    sent, current = 0, None
    dated, undated, date_error = 0, 0, None

    def chmod(sftp, path, mode):
        try:
            sftp.chmod(path, int(mode, 8))
        except Exception as e:
            if is_session_dead(e):
                raise
            if not warned["v"]:
                warned["v"] = True
                log(f"Uwaga - serwer nie pozwolił ustawić uprawnień: {e}")
    link = {"sftp": None, "lost": False}

    def resilient(step):
        """Wykonuje step(sftp); po zerwaniu sesji łączy się od nowa i powtarza całą operację."""
        for attempt in range(1, UPLOAD_TRIES + 1):
            try:
                if link["lost"]:
                    conn.reconnect()
                    link["lost"] = False
                if link["sftp"] is None:
                    link["sftp"] = conn.sftp()
                return step(link["sftp"])
            except Exception as e:
                check_cancel(cancel)
                # po zerwaniu także nieudane ponowne łączenie jest kolejną próbą
                if not (link["lost"] or is_session_dead(e)) or attempt == UPLOAD_TRIES:
                    raise
                link.update(sftp=None, lost=True)
                log(f"Uwaga - serwer zerwał połączenie, łączę ponownie "
                    f"(próba {attempt + 1} z {UPLOAD_TRIES})...")
                pause = RETRY_PAUSE * attempt
                if cancel:
                    cancel.wait(pause)
                    cancel.check()
                else:
                    time.sleep(pause)

    def make_dir(sftp, rp):
        try:
            sftp.stat(rp)
        except IOError as e:
            if is_session_dead(e):
                raise
            sftp.mkdir(rp)
        else:
            return
        chmod(sftp, rp, dir_mode)

    try:
        meter.stage("Przygotowanie plików")
        extract_local(archive, tmp, cancel)
        for d in dirs:
            check_cancel(cancel)
            resilient(lambda sftp: make_dir(sftp, posixpath.join(remote_dir, d)))
        sizes = {f: os.path.getsize(os.path.join(tmp, *f.split("/"))) for f in files}
        meter.batch("Wysyłanie plików", len(files), sum(sizes.values()))

        def put_progress(done, total):
            check_cancel(cancel)
            meter.bytes(done, total)

        for i, f in enumerate(files, 1):
            rp = posixpath.join(remote_dir, f)
            if cancel:
                cancel.begin_file()
            current = rp
            meter.file(f, sizes[f])

            def send_one(sftp):
                sftp.put(os.path.join(tmp, *f.split("/")), rp, callback=put_progress)
                chmod(sftp, rp, file_mode)
                if f not in mtimes:
                    return None
                try:
                    sftp.utime(rp, (int(mtimes[f]), int(mtimes[f])))
                except Exception as e:
                    if is_session_dead(e):
                        raise
                    return e
                return True
            result = resilient(send_one)
            sent, current = sent + 1, None
            if result is True:
                dated += 1
            else:
                undated, date_error = undated + 1, date_error or result
            meter.file_done()
            # plik (z uprawnieniami i datą) jest kompletny - teraz można spełnić prośbę o przerwanie
            if cancel and cancel.end_file() and i < len(files):
                cancel.cancel()
                cancel.check()
        check_cancel(cancel)  # chmod/utime ostatniego pliku mógł zostać przerwany
        if link["sftp"] is not None:
            link["sftp"].close()
        log(f"Próba ustawienia uprawnień zakończona (pliki {file_mode}, katalogi {dir_mode}).")
        if dated:
            log(f"Zachowano daty modyfikacji plików źródłowych: {dated}.")
        if undated:
            why = f": {date_error}" if date_error else " (brak daty ze źródła)"
            log(f"Uwaga - nie zachowano daty {undated} plików{why}")
            log("Uwaga - w trybie „tylko zmienione pliki” takie pliki będą wysyłane ponownie.")
    except Exception:
        if cancel and cancel.is_set():
            log(f"Wysłano w całości {sent} z {len(files)} plików.")
            if current:
                log(f"Uwaga - ten plik mógł zostać wysłany tylko częściowo: {current}")
        elif current:
            log(f"Uwaga - wysłano w całości {sent} z {len(files)} plików; przerwało na: {current}. "
                "Tryb „tylko zmienione pliki” dośle resztę.")
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def pull_sftp_archive(conn, remote_dir, exclude_patterns, log, progress, exclude_dirs=(), mtimes=None):
    """Źródło tylko-SFTP: pobiera pliki pojedynczo i pakuje je lokalnie do zip."""
    meter = as_meter(progress)
    meter.stage("Pobieranie plików")
    sftp = conn.sftp()
    tmp = tempfile.mkdtemp(prefix="smarttransftp_p_")
    fd, zip_path = tempfile.mkstemp(suffix=".zip", prefix="smarttransftp_")
    os.close(fd)
    count = 0
    try:
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            def walk(rdir, rel):
                nonlocal count
                for a in sftp.listdir_attr(rdir):
                    check_cancel(conn.cancel)
                    if any(fnmatch.fnmatch(a.filename, p) for p in exclude_patterns):
                        continue
                    rp = posixpath.join(rdir, a.filename)
                    rr = f"{rel}/{a.filename}" if rel else a.filename
                    if stat.S_ISDIR(a.st_mode):
                        if rr in exclude_dirs:
                            continue
                        zf.writestr(rr + "/", "")
                        walk(rp, rr)
                    elif stat.S_ISREG(a.st_mode):
                        lp = os.path.join(tmp, "f")
                        meter.file(rr, a.st_size)

                        def got(done, total):
                            check_cancel(conn.cancel)
                            meter.bytes(done, total)
                        sftp.get(rp, lp, callback=got)
                        zip_add(zf, lp, rr, conn.cancel)
                        os.remove(lp)
                        if mtimes is not None:
                            mt = a.st_mtime
                            if mt is None and hasattr(sftp, "mtime"):  # FTP bez MLSD
                                mt = sftp.mtime(rp)
                            if mt is not None:
                                mtimes[rr] = mt
                        count += 1
                        if count % 20 == 0:
                            log(f"Pobrano {count} plików...")
            walk(remote_dir, "")
        sftp.close()
    except Exception:
        _remove(zip_path)
        raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    log(f"Pobrano {count} plików ze źródła (SFTP).")
    return zip_path


def archive_listing(path):
    """Zwraca (pliki, katalogi) z archiwum zip lub tar.gz - ścieżki względne, z '/'."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            names = [(n.rstrip("/"), n.endswith("/")) for n in zf.namelist()]
    else:
        with tarfile.open(path) as tf:
            names = [(m.name, m.isdir()) for m in tf.getmembers() if m.isdir() or m.isfile()]
    files, dirs = [], set()
    for n, is_dir in names:
        n = posixpath.normpath(n)
        if n in (".", ""):
            continue
        if is_dir:
            dirs.add(n)
        else:
            files.append(n)
        dirs.update(str(p) for p in PurePosixPath(n).parents if str(p) != ".")
    return files, sorted(dirs)


def tar_mtimes(path):
    """Daty modyfikacji plików zapisane w archiwum tar.gz (czas bezwzględny, jak na źródle)."""
    with tarfile.open(path) as tf:
        return {posixpath.normpath(m.name): m.mtime for m in tf.getmembers() if m.isfile()}


def extract_local(archive, dest, cancel=None):
    def watched(members):  # przerwanie między plikami - bez urwanych plików
        for member in members:
            check_cancel(cancel)
            yield member

    if zipfile.is_zipfile(archive):
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(dest, members=watched(zf.infolist()))
    else:
        with tarfile.open(archive) as tf:
            kw = {"filter": "data"} if hasattr(tarfile, "data_filter") else {}
            tf.extractall(dest, members=watched(tf.getmembers()), **kw)


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


# ---------- tylko zmienione pliki ----------
MTIME_TOLERANCE = 2  # s - ZIP i część serwerów zaokrągla daty


def archive_sizes(path):
    """Rozmiary plików w archiwum zip lub tar.gz (klucze jak w archive_listing)."""
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as zf:
            return {posixpath.normpath(i.filename): i.file_size for i in zf.infolist() if not i.is_dir()}
    with tarfile.open(path) as tf:
        return {posixpath.normpath(m.name): m.size for m in tf.getmembers() if m.isfile()}


def scan_target(conn, remote_dir, files, dirs, exclude_patterns, exclude_dirs, log):
    """Drzewo katalogu docelowego: ({plik: atrybuty}, {katalogi}); pomijane wzorce nie są liczone."""
    sftp = conn.sftp()
    ours = set(files) | set(dirs)
    found, found_dirs, todo = {}, set(), [""]
    while todo:
        check_cancel(conn.cancel)
        rel = todo.pop()
        path = posixpath.join(remote_dir, rel) if rel else remote_dir
        try:
            entries = sftp.listdir_attr(path)
        except IOError as e:
            if not rel:
                raise
            log(f"Uwaga - nie można odczytać katalogu {path}: {e}")
            continue
        for a in entries:
            if any(fnmatch.fnmatch(a.filename, p) for p in exclude_patterns):
                continue
            rr = f"{rel}/{a.filename}" if rel else a.filename
            if stat.S_ISLNK(a.st_mode) and rr in ours:  # dowiązanie: liczy się to, na co wskazuje
                try:
                    a = sftp.stat(posixpath.join(remote_dir, rr))
                except IOError:
                    continue
            if stat.S_ISDIR(a.st_mode):
                if rr not in exclude_dirs:
                    found_dirs.add(rr)
                    todo.append(rr)
            elif stat.S_ISREG(a.st_mode):
                found[rr] = a
    return found, found_dirs


def find_changes(conn, archive, remote_dir, files, dirs, mtimes, exclude_patterns, exclude_dirs, log):
    """Porównuje źródło (archiwum) z celem po rozmiarze i dacie.
    Zwraca (nowe pliki, zmienione pliki, brakujące katalogi). Niczego na celu nie usuwa."""
    found, found_dirs = scan_target(conn, remote_dir, files, dirs, exclude_patterns, exclude_dirs, log)
    sizes = archive_sizes(archive)
    sftp = conn.sftp()
    new, changed = [], []
    for f in files:
        check_cancel(conn.cancel)
        there = found.get(f)
        if there is None:
            new.append(f)
            continue
        if there.st_size != sizes.get(f):
            changed.append(f)
            continue
        theirs = there.st_mtime
        if theirs is None and hasattr(sftp, "mtime"):  # FTP bez MLSD
            theirs = sftp.mtime(posixpath.join(remote_dir, f))
        ours = mtimes.get(f)
        if ours is None or theirs is None or abs(int(ours) - int(theirs)) > MTIME_TOLERANCE:
            changed.append(f)
    missing = [d for d in dirs if d not in found_dirs]
    log(f"Porównanie: nowe {len(new)}, zmienione {len(changed)}, bez zmian {len(files) - len(new) - len(changed)}.")
    extra = sorted(set(found) - set(files))
    if extra:
        log(f"Uwaga - pliki tylko na serwerze docelowym ({len(extra)}) - zostają bez zmian:")
        for f in extra[:20]:
            log(f"    {f}")
        if len(extra) > 20:
            log(f"    … i {len(extra) - 20} więcej")
    return new, changed, missing


# ---------- transfer ----------
def confirm_overwrite(ask, log, where, names):
    """Pyta o zgodę, gdy katalog docelowy nie jest pusty."""
    if not names:
        return
    names = sorted(names)
    log(f"UWAGA - katalog docelowy nie jest pusty ({len(names)} elementów)! Pliki mogą zostać nadpisane.")
    if ask and not ask("Katalog docelowy nie jest pusty - pliki mogą zostać nadpisane.", danger=True,
                       where=where, names=names):
        raise Cancelled("Transfer anulowany - katalog docelowy nie jest pusty.")


def confirm_changed(ask, log, where, names):
    """Tryb „tylko zmienione”: pyta o zgodę tylko wtedy, gdy istniejące pliki będą nadpisane."""
    if not names:
        return
    names = sorted(names)
    log(f"UWAGA - zostanie nadpisanych plików: {len(names)}.")
    if ask and not ask("Pliki na serwerze docelowym zostaną nadpisane.", danger=True,
                       where=where, names=names, changed=True):
        raise Cancelled("Transfer anulowany - nie potwierdzono nadpisania plików.")


class ExtractError(Exception):
    """Archiwum wysłano, ale rozpakowanie na serwerze się nie powiodło."""


def deploy(cfg, passwords, log, progress, ask=None, cancel=None):
    """cfg: {'source': ep, 'target': ep, 'exclude': str}; passwords: {'source': .., 'target': ..}."""
    src, dst = cfg["source"], cfg["target"]
    exclude = [p.strip() for p in cfg.get("exclude", "").split(",") if p.strip()]
    exdirs = sorted({d.strip().strip("/") for d in cfg.get("exclude_dirs", []) if d.strip().strip("/")})
    adv = {**DEFAULT_ADV, **cfg.get("advanced", {})}
    file_mode = adv["file_mode"] if valid_mode(adv["file_mode"]) else FILE_MODE
    dir_mode = adv["dir_mode"] if valid_mode(adv["dir_mode"]) else DIR_MODE
    preserve = bool(adv.get("preserve")) and src["type"] == "server" and dst["type"] == "server"
    pack = bool(adv.get("pack", True))  # False: pliki na serwer docelowy idą pojedynczo
    changed_only = bool(adv.get("changed")) and dst["type"] == "server"
    if src["type"] == "local" and dst["type"] == "local" and \
            os.path.abspath(src["local_dir"]) == os.path.abspath(dst["local_dir"]):
        raise ValueError("Nie można skopiować w to samo miejsce: źródło i cel są identyczne.")
    if src["type"] == "server" and dst["type"] == "server" and \
            (src["host"], src["port"], src["user"], src["remote_dir"].rstrip("/")) == \
            (dst["host"], dst["port"], dst["user"], dst["remote_dir"].rstrip("/")):
        raise ValueError("Nie można skopiować w to samo miejsce: źródło i cel są identyczne.")

    conns, archive = [], None
    mtimes = {}  # ścieżka względna -> data modyfikacji pliku na źródle
    stage = {"v": "start"}
    touched = False  # czy zaczęliśmy zmieniać pliki w katalogu docelowym
    cancel = cancel or CancelToken()
    meter = as_meter(progress)
    try:
        # 1) źródło -> archiwum lokalne
        if src["type"] == "local":
            stage["v"] = "pakowanie plików"
            log("Pakowanie plików...")
            if exdirs:
                log("Pomijane katalogi: " + ", ".join(exdirs))
            meter.stage("Pakowanie plików")
            archive = make_zip(src["local_dir"], exclude, log, exdirs, mtimes, cancel, meter)
        else:
            stage["v"] = "łączenie ze źródłem"
            log(f"Łączenie ze źródłem {src['host']}...")
            meter.stage("Łączenie ze źródłem")
            c = Conn(src, passwords.get("source"), log, cancel)
            conns.append(c)
            stage["v"] = "pobieranie archiwum ze źródła"
            if exdirs:
                log("Pomijane katalogi: " + ", ".join(exdirs))
            archive = pull_remote_archive(c, src["remote_dir"].rstrip("/") or "/", exclude, log,
                                          meter, exdirs, mtimes)
            if tarfile.is_tarfile(archive) and not zipfile.is_zipfile(archive):
                mtimes.update(tar_mtimes(archive))
        cancel.check()
        files, dirs = archive_listing(archive)
        log(f"Do przeniesienia: {len(files)} plików.")

        # 2) archiwum -> cel
        if dst["type"] == "local":
            if not os.path.isdir(dst["local_dir"]):
                raise RuntimeError(f"Katalog docelowy nie istnieje: {dst['local_dir']}")
            stage["v"] = "rozpakowywanie lokalne"
            stage["v"] = "sprawdzanie katalogu docelowego"
            confirm_overwrite(ask, log, dst["local_dir"], os.listdir(dst["local_dir"]))
            stage["v"] = "rozpakowywanie lokalne"
            log("Rozpakowywanie do katalogu lokalnego...")
            cancel.check()
            touched = True
            meter.stage("Rozpakowywanie")
            extract_local(archive, dst["local_dir"], cancel)
        else:
            q = shlex.quote
            remote_dir = dst["remote_dir"].rstrip("/") or "/"
            stage["v"] = "łączenie z celem"
            log(f"Łączenie z celem {dst['host']}...")
            meter.stage("Łączenie z celem")
            conn = Conn(dst, passwords.get("target"), log, cancel)
            conns.append(conn)
            stage["v"] = "sprawdzanie katalogu docelowego"
            if not conn.is_dir(remote_dir):
                raise RuntimeError(
                    f"Katalog na serwerze nie istnieje: {remote_dir}. "
                    "Utwórz go najpierw na serwerze lub popraw ścieżkę.")
            if not changed_only:  # w trybie „tylko zmienione” pytamy po porównaniu, o konkretne pliki
                confirm_overwrite(ask, log, f"{dst['host']}:{remote_dir}", conn.sftp().listdir(remote_dir))
            if changed_only:
                stage["v"] = "porównywanie plików"
                log("Porównuję pliki ze stanem na serwerze docelowym...")
                meter.stage("Porównywanie plików")
                new, changed, send_dirs = find_changes(conn, archive, remote_dir, files, dirs, mtimes,
                                                       exclude, exdirs, log)
                confirm_changed(ask, log, f"{dst['host']}:{remote_dir}", changed)
                send_files = new + changed
                if send_files or send_dirs:
                    stage["v"] = "wysyłanie zmienionych plików"
                    log(f"Wysyłam pojedynczo: {len(send_files)} plików...")
                    if preserve:
                        log("Uwaga: w tym trybie nie zachowuję uprawnień ze źródła - "
                            f"ustawiam pliki {file_mode}, katalogi {dir_mode}.")
                    cancel.check()
                    touched = True
                    upload_via_sftp(conn, archive, remote_dir, send_files, send_dirs, dir_mode, file_mode,
                                    log, meter, mtimes)
                else:
                    log("Brak zmian - nic nie trzeba wysyłać.")
            elif getattr(conn.client, "no_exec", False) or not pack:
                if getattr(conn.client, "no_exec", False):
                    stage["v"] = "wysyłanie plików (FTP)"
                    log("FTP nie pozwala rozpakować archiwum na serwerze - wysyłam pliki pojedynczo...")
                else:
                    stage["v"] = "wysyłanie plików (SFTP)"
                    log("Wysyłam pliki pojedynczo (bez pakowania na serwer)...")
                    if preserve:
                        log("Uwaga: przy wysyłaniu pojedynczym nie zachowuję uprawnień ze źródła - "
                            f"ustawiam pliki {file_mode}, katalogi {dir_mode}.")
                cancel.check()
                touched = True
                upload_via_sftp(conn, archive, remote_dir, files, dirs, dir_mode, file_mode, log, meter,
                                mtimes)
            else:
                remote_arc = None
                try:
                    is_zip = zipfile.is_zipfile(archive)
                    remote_arc = f"{remote_dir}/_smarttransftp_upload" + (".zip" if is_zip else ".tgz")
                    stage["v"] = "wysyłanie archiwum (SFTP)"
                    log("Wysyłanie archiwum...")
                    sftp = conn.sftp()

                    meter.batch("Wysyłanie archiwum", 1)
                    meter.file(posixpath.basename(remote_arc), os.path.getsize(archive))

                    def sent(done, total):
                        cancel.check()
                        meter.bytes(done, total)
                    conn.temps.add(remote_arc)
                    sftp.put(archive, remote_arc, callback=sent)
                    sftp.close()

                    stage["v"] = "rozpakowywanie na serwerze"
                    log("Rozpakowywanie na serwerze...")
                    meter.stage("Rozpakowywanie na serwerze")
                    cancel.check()
                    touched = True
                    if is_zip:
                        code, _, e = conn.run_long(f"unzip -oq {q(remote_arc)} -d {q(remote_dir)}")
                        if code not in (0, 1):  # 1 = ostrzeżenia unzip
                            log("unzip niedostępne/nieudane, próbuję python3...")
                            code, _, e = conn.run_long(f"python3 -m zipfile -e {q(remote_arc)} {q(remote_dir)}")
                    else:
                        # -p: zachowaj atrybuty ze źródła; --no-overwrite-dir: nie zmieniaj istniejących katalogów
                        flags = "-xzpf" if preserve else "-xzf"
                        extra = " --no-overwrite-dir" if preserve else ""
                        code, _, e = conn.run_long(f"tar {flags} {q(remote_arc)} -C {q(remote_dir)}{extra}")
                    conn.run(f"rm -f {q(remote_arc)}")
                    conn.temps.discard(remote_arc)
                    if code not in (0, 1):
                        raise ExtractError(f"Rozpakowanie nie powiodło się: {e.strip()}")

                    stage["v"] = "ustawianie uprawnień"
                    meter.stage("Ustawianie uprawnień")
                    if preserve:
                        log("Zachowano atrybuty plików i katalogów takie jak na serwerze źródłowym.")
                    else:
                        log(f"Ustawianie uprawnień (pliki {file_mode}, katalogi {dir_mode})...")
                    for mode, paths in (() if preserve else ((dir_mode, dirs), (file_mode, files))):
                        if not paths:
                            continue
                        rc, msg, _ = conn.run_long(f"xargs -0 chmod {mode} 2>&1",
                                                   prefix=f"cd {q(remote_dir)} && ",
                                                   data="".join(p + "\0" for p in paths))
                        cancel.check()
                        msg = msg.strip()
                        if rc:
                            log(f"Uwaga - nie wszystkie uprawnienia {mode} ustawiono: {msg[:300]}")
                except Exception as ex:
                    if not (isinstance(ex, ExtractError) or exec_blocked(ex)):
                        raise
                    stage["v"] = "rozpakowywanie na serwerze"
                    log(f"Serwer nie pozwala rozpakować archiwum ({ex}).")

                    def drop_archive():
                        try:
                            sf = conn.sftp()
                            sf.remove(remote_arc)
                            sf.close()
                            conn.temps.discard(remote_arc)
                            log("Usunięto archiwum z serwera.")
                        except Exception as e2:
                            log(f"Uwaga - nie udało się usunąć archiwum {remote_arc}: {e2}")

                    yes = ask("Archiwum zostało wysłane na serwer, ale serwer nie pozwala go rozpakować.\n\n"
                              f"Archiwum: {remote_arc}\n\n"
                              "Czy wysłać pliki pojedynczo?\n"
                              "(Archiwum zostanie wtedy usunięte z serwera.)") if ask else True
                    if yes:
                        drop_archive()
                        stage["v"] = "wysyłanie plików (SFTP)"
                        log("Wysyłam pliki pojedynczo przez SFTP...")
                        upload_via_sftp(conn, archive, remote_dir, files, dirs,
                                        dir_mode, file_mode, log, meter, mtimes)
                    else:
                        keep = ask("Czy pozostawić archiwum na serwerze docelowym?\n\n"
                                   f"{remote_arc}\n\n"
                                   "Tak - archiwum zostaje (możesz je rozpakować ręcznie).\n"
                                   "Nie - archiwum zostanie usunięte z serwera.") if ask else True
                        if keep:
                            raise RuntimeError(
                                f"Przerwano. Archiwum pozostawiono na serwerze: {remote_arc} "
                                "(serwer nie pozwala go rozpakować).")
                        drop_archive()
                        raise RuntimeError("Przerwano. Archiwum usunięto z serwera, pliki nie zostały wysłane.")
        meter.finish()
        log("Gotowe. Transfer zakończony.")
    except Exception as e:
        if cancel.is_set():
            log(f"Przerywanie na etapie „{stage['v']}”...")
            for c in conns:
                c.close()
            cleanup_cancelled(conns, log)
            log("Uwaga - katalog docelowy mógł zostać zaktualizowany tylko częściowo. "
                "Uruchom transfer ponownie." if touched else "Pliki w katalogu docelowym nie zostały zmienione.")
            raise Cancelled(CANCEL_MSG) from e
        if isinstance(e, (ValueError, RuntimeError)):
            raise
        raise RuntimeError(
            f"podczas „{stage['v']}”: {describe_ssh_error(e)} [{type(e).__name__}]") from e
    finally:
        for c in conns:
            c.close()
        if archive:
            _remove(archive)


def load_settings():
    try:
        return json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (FileNotFoundError, json.JSONDecodeError):
        return {}


# ---------- hasło programu (blokada wczytywania/zapisu konfiguracji i transferu) ----------
MIN_PASSWORD = 4


def make_pw_record(password):
    """Zapisuje hasło wyłącznie jako skrót (PBKDF2-SHA256 z solą) - jawnego hasła nigdzie nie ma."""
    salt = secrets.token_bytes(16)
    h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return {"salt": salt.hex(), "hash": h.hex()}


def check_pw(record, password):
    try:
        h = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(record["salt"]), 200_000)
        return hmac.compare_digest(h.hex(), record["hash"])
    except (KeyError, TypeError, ValueError):
        return False


def save_settings(settings):
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(settings), encoding="utf-8")
    except OSError:
        pass


# ---------- aktualizacje (GitHub Releases) ----------
GITHUB_REPO = "yarek74/smarttransftp"
UPDATE_API = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
UPDATE_DL_PREFIX = f"https://github.com/{GITHUB_REPO}/releases/download/"  # instalator tylko stąd
INSTALLER_RE = re.compile(r"setup.*\.exe$", re.I)


def parse_version(text):
    """'v1.13' / '1.13' -> (1, 13); None, gdy nie da się odczytać."""
    m = re.fullmatch(r"\s*v?(\d+(?:\.\d+)*)\s*", text or "", re.I)
    return tuple(int(x) for x in m.group(1).split(".")) if m else None


def fetch_latest_release(timeout=8):
    """Najnowsze wydanie z GitHuba jako słownik albo None (brak wydań / nieczytelny numer)."""
    req = urllib.request.Request(UPDATE_API, headers={
        "Accept": "application/vnd.github+json", "User-Agent": f"{APP_NAME}/{APP_VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode("utf-8"))
    ver = parse_version(data.get("tag_name"))
    if not ver or data.get("draft") or data.get("prerelease"):
        return None
    asset = next((a for a in data.get("assets", []) if INSTALLER_RE.search(a.get("name", ""))), None)
    digest = (asset or {}).get("digest") or ""
    return {"version": ".".join(str(x) for x in ver), "tuple": ver, "page": data.get("html_url") or "",
            "notes": data.get("body") or "",
            "url": (asset or {}).get("browser_download_url") or "", "name": (asset or {}).get("name") or "",
            "size": int((asset or {}).get("size") or 0),
            "sha256": digest.split(":", 1)[1].lower() if digest.lower().startswith("sha256:") else ""}


def check_update(timeout=8):
    """Zwraca informacje o nowszym wydaniu albo None, gdy zainstalowana wersja jest aktualna."""
    info = fetch_latest_release(timeout)
    cur = parse_version(APP_VERSION)
    return info if info and cur and info["tuple"] > cur else None


def describe_update_error(e):
    if isinstance(e, urllib.error.HTTPError):
        if e.code == 404:
            return "nie znaleziono wydań w repozytorium (brak wydania albo repozytorium jest prywatne)"
        if e.code in (403, 429):
            return "GitHub chwilowo odmawia odpowiedzi (limit zapytań) - spróbuj za godzinę"
        return f"GitHub zwrócił błąd HTTP {e.code}"
    if isinstance(e, (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError)):
        return "brak połączenia z internetem albo z GitHubem"
    return str(e) or type(e).__name__


def download_installer(info, progress=lambda pct: None):
    """Pobiera instalator do katalogu tymczasowego i sprawdza go; zwraca ścieżkę pliku."""
    url = info.get("url") or ""
    if not url.startswith(UPDATE_DL_PREFIX):
        raise RuntimeError("nieprawidłowy adres instalatora - odmawiam pobrania")
    dest = os.path.join(tempfile.gettempdir(), f"SmartTransFTP-setup-{info['version']}.exe")
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"})
    h, got = hashlib.sha256(), 0
    try:
        with urllib.request.urlopen(req, timeout=30) as r, open(dest, "wb") as f:
            total = int(r.headers.get("Content-Length") or info.get("size") or 0)
            while True:
                block = r.read(65536)
                if not block:
                    break
                f.write(block)
                h.update(block)
                got += len(block)
                if total:
                    progress(min(100.0, got / total * 100))
        if info.get("size") and got != info["size"]:
            raise RuntimeError(f"pobrano {got} B zamiast {info['size']} B - plik jest niekompletny")
        if info.get("sha256") and h.hexdigest() != info["sha256"]:
            raise RuntimeError("suma kontrolna SHA-256 instalatora się nie zgadza - plik odrzucony")
    except Exception:
        _remove(dest)
        raise
    return dest


def launch_installer(path):
    """Uruchamia instalator (Inno Setup) w tle i bez pytań; program ma się zaraz potem zamknąć."""
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([path, "/SILENT", "/NORESTART", "/CLOSEAPPLICATIONS"], creationflags=flags,
                     close_fds=True)


def can_self_install():
    """Samoinstalacja tylko w zbudowanym exe na Windows (z kodu źródłowego otwieramy stronę wydania)."""
    return bool(getattr(sys, "frozen", False)) and sys.platform == "win32"


PALETTES = {
    "light": dict(BG="#f3f5f9", CARD="#ffffff", FG="#1f2937", MUTED="#6b7280",
                  ACCENT="#2563eb", ACCENT_DARK="#1d4ed8", BORDER="#d1d5db",
                  BTN="#e5e7eb", BTN_H="#d1d5db", BTN_D="#eef0f3", HEAD="#2563eb",
                  HB_BG="#ffffff", HB_FG="#1d4ed8", HB_ACTIVE="#dbeafe", SRC_BG="#f3f5f9", TGT_BG="#f3f5f9",
                  BUSY_BASE="#1e40af", BUSY_FILL="#3b82f6", LOGBG="#111827", LOGFG="#d1d5db"),
    "dark": dict(BG="#111827", CARD="#1f2937", FG="#e5e7eb", MUTED="#9ca3af",
                 ACCENT="#3b82f6", ACCENT_DARK="#2563eb", BORDER="#374151",
                 BTN="#374151", BTN_H="#4b5563", BTN_D="#1f2937", HEAD="#1e3a8a",
                 HB_BG="#dbeafe", HB_FG="#1e3a8a", HB_ACTIVE="#bfdbfe", SRC_BG="#111827", TGT_BG="#111827",
                 BUSY_BASE="#1e3a8a", BUSY_FILL="#2563eb", LOGBG="#0b0f19", LOGFG="#d1d5db"),
}

def resource_path(name):
    """Ścieżka do pliku dołączonego do aplikacji (także wewnątrz .exe z PyInstallera)."""
    base = getattr(sys, "_MEIPASS", None) or os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, name)

def load_logo_png(prefer=128):
    """Wyciąga z pliku .ico klatkę PNG (najbliższą rozmiarowi `prefer`) jako bajty PNG albo None.
    Dzięki temu logo można pokazać w Tk bez dodatkowych plików i bez Pillow."""
    try:
        with open(resource_path("smarttransftp.ico"), "rb") as f:
            data = f.read()
        count = int.from_bytes(data[4:6], "little")
        best = None
        for i in range(count):
            e = data[6 + 16 * i: 22 + 16 * i]
            size = e[0] or 256
            length = int.from_bytes(e[8:12], "little")
            offset = int.from_bytes(e[12:16], "little")
            blob = data[offset:offset + length]
            if blob[:8] != b"\x89PNG\r\n\x1a\n":
                continue
            if best is None or abs(size - prefer) < abs(best[0] - prefer):
                best = (size, blob)
        return best[1] if best else None
    except Exception:
        return None


# ---------- GUI ----------
def run_gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog, ttk

    configs = load_configs()
    settings = load_settings()
    root = tk.Tk()
    root.title(f"{APP_NAME} {APP_VERSION}")
    try:
        root.iconbitmap(default=resource_path("smarttransftp.ico"))  # ikona okna i wszystkich okien dialogowych
    except Exception:
        pass
    try:
        ww, wh = 1380, 700
        sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
        ww, wh = min(ww, sw - 40), min(wh, sh - 80)
        root.geometry(f"{ww}x{wh}+{(sw - ww) // 2}+{max(0, (sh - wh) // 2 - 20)}")
    except Exception:
        root.geometry("1380x700")
    root.minsize(1100, 600)
    msgs = queue.Queue()

    V = {r: {k: tk.StringVar() for k in EP_KEYS + ("password",)} for r in ROLES}
    for _r in ROLES:
        V[_r]["proto"].set("sftp")
    V["source"]["type"].set("local")
    V["target"]["type"].set("server")
    for r in ROLES:
        V[r]["port"].set("22")
    name_var = tk.StringVar()
    excl_var = tk.StringVar(value=DEFAULT_EXCLUDE)
    dirs_var = tk.StringVar(value="")  # katalogi do pominięcia - ścieżki względne rozdzielone znakiem nowej linii
    adv = {"file_mode": tk.StringVar(value=FILE_MODE), "dir_mode": tk.StringVar(value=DIR_MODE),
           "preserve": tk.StringVar(value="0"), "pack": tk.StringVar(value="1")}

    # ----- motyw (jasny / ciemny) -----
    P = {}
    ui = {"mode": settings.get("theme") if settings.get("theme") in PALETTES else "light"}
    themed = []  # funkcje odświeżające widgety tk (nie-ttk) po zmianie motywu
    style = ttk.Style()
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    def apply_theme(mode):
        ui["mode"] = mode
        P.clear()
        P.update(PALETTES[mode])
        root.configure(bg=P["BG"])
        style.configure(".", background=P["BG"], foreground=P["FG"], font=("Segoe UI", 10))
        style.configure("TLabelframe", background=P["BG"], bordercolor=P["BORDER"],
                        relief="solid", borderwidth=1)
        style.configure("TLabelframe.Label", background=P["BG"], foreground=P["ACCENT"],
                        font=("Segoe UI", 10, "bold"))
        style.configure("TEntry", fieldbackground=P["CARD"], foreground=P["FG"],
                        insertcolor=P["FG"], bordercolor=P["BORDER"], padding=5)
        style.map("TEntry", bordercolor=[("focus", P["ACCENT"])])
        style.configure("TCombobox", fieldbackground=P["CARD"], foreground=P["FG"],
                        background=P["BTN"], arrowcolor=P["FG"], bordercolor=P["BORDER"],
                        padding=4, arrowsize=14, selectbackground=P["CARD"],
                        selectforeground=P["FG"])
        style.map("TCombobox", fieldbackground=[("readonly", P["CARD"])],
                  foreground=[("readonly", P["FG"])], bordercolor=[("focus", P["ACCENT"])])
        root.option_add("*TCombobox*Listbox.background", P["CARD"])
        root.option_add("*TCombobox*Listbox.foreground", P["FG"])
        root.option_add("*TCombobox*Listbox.selectBackground", P["ACCENT"])
        root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        style.configure("TButton", background=P["BTN"], foreground=P["FG"], padding=(10, 5),
                        borderwidth=0, focusthickness=0, relief="flat")
        style.map("TButton", background=[("active", P["BTN_H"]), ("disabled", P["BTN_D"])],
                  foreground=[("disabled", P["MUTED"])])
        style.configure("Danger.TButton", foreground="#ef4444")
        for name in ("TRadiobutton", "TCheckbutton"):
            style.configure(name, background=P["BG"], foreground=P["FG"])
            style.map(name, background=[("active", P["BG"])])
        style.configure("TRadiobutton", font=("Segoe UI", 10, "bold"))
        style.configure("TSeparator", background=P["BORDER"])
        style.configure("TScrollbar", background=P["BTN"], troughcolor=P["BG"],
                        arrowcolor=P["FG"], bordercolor=P["BG"])
        style.configure("Treeview", background=P["CARD"], fieldbackground=P["CARD"],
                        foreground=P["FG"], rowheight=22, bordercolor=P["BORDER"])
        style.configure("Muted.TLabel", foreground=P["MUTED"])
        style.configure("Small.TButton", padding=(7, 1), font=("Segoe UI", 9))
        style.configure("Icon.TButton", font=("Segoe UI Symbol", 13), padding=(8, 1))
        bold = ("Segoe UI", 10, "bold")
        style.configure("Ok.TLabel", foreground=OKC, font=bold)
        style.configure("Bad.TLabel", foreground=BADC, font=bold)
        style.configure("Chk.TLabel", foreground=CHKC, font=bold)
        tint = "#fee2e2" if mode == "light" else "#3b1d22"
        style.configure("Bad.TEntry", fieldbackground=tint, bordercolor=BADC,
                        lightcolor=BADC, darkcolor=BADC, foreground=P["FG"], padding=5)
        style.map("Bad.TEntry", bordercolor=[("focus", BADC)], lightcolor=[("focus", BADC)],
                  darkcolor=[("focus", BADC)])
        for fn in themed:
            fn()

    apply_theme(ui["mode"])

    def center(win, w=None, h=None):
        """Wyśrodkowuje okno dialogowe względem okna aplikacji.
        Bez podanego rozmiaru ustawia tylko pozycję - okno może wtedy rosnąć razem z zawartością."""
        try:
            fixed = bool(w or h)
            win.update_idletasks()
            w = w or win.winfo_reqwidth()
            h = h or win.winfo_reqheight()
            root.update_idletasks()
            x = root.winfo_rootx() + (root.winfo_width() - w) // 2
            y = root.winfo_rooty() + (root.winfo_height() - h) // 2
            x = max(0, min(x, win.winfo_screenwidth() - w))
            y = max(0, min(y, win.winfo_screenheight() - h - 40))
            win.geometry(f"{w}x{h}+{x}+{y}" if fixed else f"+{x}+{y}")
        except Exception:
            pass

    def coffee_button(parent):
        """Przycisk wsparcia autora (jednakowy w oknach: O programie, Pomoc, Aktualizacje)."""
        return tk.Button(parent, text="☕  Postaw mi kawę", font=("Segoe UI", 10, "bold"), relief="flat", bd=0,
                         padx=16, pady=7, cursor="hand2", bg=P["HB_BG"], fg=P["HB_FG"],
                         activebackground=P["HB_ACTIVE"], activeforeground=P["HB_FG"],
                         command=lambda: webbrowser.open("https://buycoffee.to/ironhawk"))

    # ----- nagłówek: tytuł, przełącznik motywu, pomoc -----
    header = tk.Frame(root)
    header.pack(fill="x")
    title_lbl = tk.Label(header, text="SmartTransFTP", fg="#ffffff", font=("Segoe UI", 18, "bold"))
    title_lbl.pack(side="left", padx=(16, 10), pady=10)
    sub_lbl = tk.Label(header, text="Kopiowanie katalogu: dysk lokalny / serwer SSH",
                       fg="#dbeafe", font=("Segoe UI", 10))
    sub_lbl.pack(side="left", pady=10)
    help_btn = tk.Button(header, text="?", font=("Segoe UI", 13, "bold"), relief="flat", bd=0,
                         width=3, pady=3, cursor="hand2", command=lambda: show_help())
    help_btn.pack(side="right", padx=(6, 16), pady=10)
    about_btn = tk.Button(header, text="ⓘ", font=("Segoe UI", 13, "bold"), relief="flat", bd=0,
                          width=3, pady=3, cursor="hand2", command=lambda: show_about())
    about_btn.pack(side="right", padx=6, pady=10)
    theme_btn = tk.Button(header, text="", font=("Segoe UI", 10, "bold"), relief="flat", bd=0,
                          padx=14, pady=6, cursor="hand2", command=lambda: toggle_theme())
    theme_btn.pack(side="right", padx=6, pady=10)
    pw_btn = tk.Button(header, text="", font=("Segoe UI", 10, "bold"), relief="flat", bd=0,
                       padx=14, pady=6, cursor="hand2", command=lambda: set_program_password())
    pw_btn.pack(side="right", padx=6, pady=10)
    upd_btn = tk.Button(header, text="⬆  Aktualizacje", font=("Segoe UI", 10, "bold"), relief="flat", bd=0,
                        padx=14, pady=6, cursor="hand2", command=lambda: show_updates(check_now=True))
    upd_btn.pack(side="right", padx=6, pady=10)

    def paint_header():
        for w in (header, title_lbl, sub_lbl):
            w.configure(bg=P["HEAD"])
        for b in (help_btn, about_btn, theme_btn, pw_btn, upd_btn):
            b.configure(bg=P["HB_BG"], fg=P["HB_FG"], activebackground=P["HB_ACTIVE"],
                        activeforeground=P["HB_FG"], highlightthickness=0)
        theme_btn.configure(text="☾  Ciemny" if ui["mode"] == "light" else "☀  Jasny")
        pw_btn.configure(text="🔒  Hasło" if settings.get("pw") else "🔓  Hasło")

    themed.append(paint_header)

    def require_password(reason):
        """True, gdy hasło programu nie jest ustawione albo użytkownik wpisał poprawne."""
        rec = settings.get("pw")
        if not rec:
            return True
        pw = simpledialog.askstring(APP_NAME, f"{reason}\n\nPodaj hasło:", show="*", parent=root)
        if pw is None:
            return False
        if check_pw(rec, pw):
            return True
        messagebox.showwarning(APP_NAME, "Nieprawidłowe hasło.", parent=root)
        return False

    def set_program_password():
        had = bool(settings.get("pw"))
        if not require_password("Zmiana hasła programu."):
            return
        new = simpledialog.askstring(
            APP_NAME, f"Nowe hasło (min. {MIN_PASSWORD} znaki).\n"
            + ("Zostaw puste, aby usunąć zabezpieczenie." if had else ""), show="*", parent=root)
        if new is None:
            return
        if new == "":
            if had and messagebox.askyesno(APP_NAME, "Usunąć hasło? Program przestanie pytać o hasło.",
                                           icon="warning", default="no", parent=root):
                settings.pop("pw", None)
                save_settings(settings)
                paint_header()
                log("Usunięto hasło programu.")
            return
        if len(new) < MIN_PASSWORD:
            messagebox.showwarning(APP_NAME, f"Hasło musi mieć co najmniej {MIN_PASSWORD} znaki.", parent=root)
            return
        if simpledialog.askstring(APP_NAME, "Powtórz hasło:", show="*", parent=root) != new:
            messagebox.showwarning(APP_NAME, "Hasła się różnią - hasło nie zostało zmienione.", parent=root)
            return
        settings["pw"] = make_pw_record(new)
        save_settings(settings)
        paint_header()
        log("Ustawiono hasło programu." if not had else "Zmieniono hasło programu.")

    def toggle_theme():
        apply_theme("dark" if ui["mode"] == "light" else "light")
        settings["theme"] = ui["mode"]
        save_settings(settings)

    # ----- aktualizacje: sprawdzanie na GitHubie, pobranie i uruchomienie instalatora -----
    upd = {"win": None}

    def show_updates(info=None, check_now=False):
        """Okno aktualizacji. info - już znalezione wydanie (z automatycznego sprawdzenia)."""
        if upd["win"] is not None:
            try:
                upd["win"].lift()
                upd["win"].focus_force()
                return
            except tk.TclError:
                upd["win"] = None
        win = tk.Toplevel(root)
        upd["win"] = win
        win.title("Aktualizacje - SmartTransFTP")
        win.configure(bg=P["BG"])
        win.transient(root)
        win.resizable(False, False)
        body = ttk.Frame(win, padding=16)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text=f"Zainstalowana wersja: {APP_VERSION}",
                  font=("Segoe UI", 11, "bold")).pack(anchor="w")
        status = tk.StringVar()
        ttk.Label(body, textvariable=status, wraplength=520, justify="left").pack(anchor="w", pady=(6, 8))
        notes = tk.Text(body, width=66, height=9, wrap="word", relief="solid", bd=1,
                        font=("Segoe UI", 9), state="disabled", bg=P["CARD"], fg=P["FG"])
        bar = ttk.Progressbar(body, mode="determinate", maximum=100)
        auto_var = tk.BooleanVar(value=settings.get("check_updates", True))

        def toggle_auto():
            settings["check_updates"] = auto_var.get()
            save_settings(settings)
        ttk.Checkbutton(body, text="Sprawdzaj aktualizacje przy starcie programu", variable=auto_var,
                        command=toggle_auto).pack(anchor="w", pady=(10, 10), side="bottom")
        coffee_button(body).pack(side="bottom", pady=(14, 4))   # pod rzędem przycisków
        btns = ttk.Frame(body)
        btns.pack(side="bottom", fill="x")
        st = {"info": None, "busy": False}
        q = queue.Queue()
        check_btn = ttk.Button(btns, text="Sprawdź ponownie")
        install_btn = ttk.Button(btns, text="Pobierz i zainstaluj")
        skip_btn = ttk.Button(btns, text="Pomiń tę wersję")
        close_btn = ttk.Button(btns, text="Zamknij", command=lambda: win.destroy())
        for b in (close_btn, skip_btn, install_btn, check_btn):
            b.pack(side="right", padx=(6, 0))

        def set_notes(text):
            notes.configure(state="normal")
            notes.delete("1.0", "end")
            notes.insert("end", text.strip()[:3000] or "(brak opisu zmian)")
            notes.configure(state="disabled")

        def show_result(res):
            st["busy"] = False
            bar.pack_forget()
            notes.pack_forget()
            check_btn.state(["!disabled"])
            install_btn.state(["disabled"])
            skip_btn.state(["disabled"])
            if res.get("error"):
                status.set(f"Nie udało się sprawdzić aktualizacji: {res['error']}.")
                return
            inf = res.get("info")
            st["info"] = inf
            if not inf:
                status.set("Masz najnowszą wersję programu.")
                return
            status.set(f"Dostępna nowa wersja {inf['version']} (masz {APP_VERSION}).")
            set_notes("Co nowego:\n\n" + inf["notes"])
            notes.pack(fill="x", pady=(0, 6), before=btns)
            skip_btn.state(["!disabled"])
            if can_self_install() and inf["url"]:
                install_btn.configure(text="Pobierz i zainstaluj")
            else:
                install_btn.configure(text="Otwórz stronę wydania")
            install_btn.state(["!disabled"] if (inf["url"] or inf["page"]) else ["disabled"])

        def do_check():
            st["busy"] = True
            status.set("Sprawdzam dostępność nowej wersji...")
            check_btn.state(["disabled"])
            install_btn.state(["disabled"])
            skip_btn.state(["disabled"])

            def work():
                try:
                    q.put(("check", {"info": check_update()}))
                except Exception as e:
                    q.put(("check", {"error": describe_update_error(e)}))
            threading.Thread(target=work, daemon=True).start()

        def do_install():
            inf = st["info"]
            if not inf:
                return
            if not (can_self_install() and inf["url"]):
                webbrowser.open(inf["page"] or f"https://github.com/{GITHUB_REPO}/releases/latest")
                return
            if send_btn.busy:
                messagebox.showwarning(APP_NAME, "Trwa transfer - poczekaj na jego zakończenie, "
                                       "a potem zainstaluj aktualizację.", parent=win)
                return
            if not messagebox.askyesno(
                    APP_NAME, f"Program pobierze wersję {inf['version']}, zamknie się i uruchomi "
                    "instalator. Po instalacji uruchomi się sam.\n\nKontynuować?", parent=win):
                return
            st["busy"] = True
            for b in (check_btn, install_btn, skip_btn):
                b.state(["disabled"])
            status.set("Pobieram instalator...")
            bar.configure(value=0)
            bar.pack(fill="x", pady=(0, 6), before=btns)

            def work():
                try:
                    path = download_installer(inf, lambda pct: q.put(("pct", pct)))
                    q.put(("downloaded", path))
                except Exception as e:
                    q.put(("dl_error", describe_update_error(e)))
            threading.Thread(target=work, daemon=True).start()

        def do_skip():
            if st["info"]:
                settings["skip_version"] = st["info"]["version"]
                save_settings(settings)
            win.destroy()

        def poll():
            try:
                while True:
                    kind, val = q.get_nowait()
                    if kind == "check":
                        show_result(val)
                    elif kind == "pct":
                        bar.configure(value=val)
                        status.set(f"Pobieram instalator... {val:.0f}%")
                    elif kind == "dl_error":
                        show_result({"info": st["info"]})
                        status.set(f"Pobieranie nie powiodło się: {val}.")
                    elif kind == "downloaded":
                        status.set("Uruchamiam instalator...")
                        try:
                            launch_installer(val)
                        except Exception as e:
                            show_result({"info": st["info"]})
                            status.set(f"Nie udało się uruchomić instalatora: {e}")
                            continue
                        root.after(300, root.destroy)  # instalator musi móc podmienić pliki programu
                        return
            except queue.Empty:
                pass
            try:
                if win.winfo_exists():
                    win.after(100, poll)
            except tk.TclError:
                pass

        def closed(_=None):
            if upd["win"] is win:
                upd["win"] = None
        win.bind("<Destroy>", lambda e: closed() if e.widget is win else None)
        check_btn.configure(command=do_check)
        install_btn.configure(command=do_install)
        skip_btn.configure(command=do_skip)
        poll()
        if info is not None:
            show_result({"info": info})
        elif check_now:
            do_check()
        else:
            show_result({"info": None})
        center(win)

    def startup_update_check():
        if not settings.get("check_updates", True):
            return

        def work():
            try:
                info = check_update()
            except Exception:
                return  # sprawdzanie w tle jest ciche
            if info and info["version"] != settings.get("skip_version"):
                msgs.put(("update", info))
        threading.Thread(target=work, daemon=True).start()

    def show_about():
        """Okno „O programie”: logo, autor (link), krótki opis i link do wsparcia."""
        win = tk.Toplevel(root)
        win.title("O programie - SmartTransFTP")
        win.configure(bg=P["CARD"])
        win.transient(root)
        win.resizable(False, False)
        png = load_logo_png(128)
        if png:
            try:
                import base64
                win._logo = tk.PhotoImage(data=base64.b64encode(png))  # referencja chroni przed usunięciem
                tk.Label(win, image=win._logo, bg=P["CARD"]).pack(padx=50, pady=(26, 10))
            except Exception:
                win._logo = None

        def link(parent, text, url, font):
            lb = tk.Label(parent, text=text, bg=P["CARD"], fg=P["ACCENT"], font=font, cursor="hand2")
            lb.bind("<Button-1>", lambda e: webbrowser.open(url))
            lb.bind("<Enter>", lambda e: lb.configure(font=font + ("underline",)))
            lb.bind("<Leave>", lambda e: lb.configure(font=font))
            return lb

        link(win, "© IronHawk", "https://ironhawk.pl", ("Segoe UI", 12, "bold")).pack(pady=(4, 10))
        tk.Label(win, text="Kopiowanie katalogów:\ndysk → serwer,  serwer → dysk,  serwer → serwer",
                 bg=P["CARD"], fg=P["FG"], font=("Segoe UI", 10), justify="center").pack(padx=40)
        coffee_button(win).pack(pady=(18, 8))
        ttk.Button(win, text="Zamknij", command=win.destroy).pack(pady=(4, 20))
        win.bind("<Escape>", lambda e: win.destroy())
        center(win)

    def show_help():
        win = tk.Toplevel(root)
        win.title("Pomoc - SmartTransFTP")
        win.configure(bg=P["BG"])
        win.transient(root)
        band = tk.Frame(win, bg=P["HEAD"])
        band.pack(fill="x")
        tk.Label(band, text="Pomoc", bg=P["HEAD"], fg="#ffffff",
                 font=("Segoe UI", 16, "bold")).pack(side="left", padx=(18, 8), pady=10)
        tk.Label(band, text="Jak używać SmartTransFTP", bg=P["HEAD"], fg="#dbeafe",
                 font=("Segoe UI", 10)).pack(side="left", pady=10)
        foot = tk.Frame(win, bg=P["BG"])
        foot.pack(side="bottom", pady=10)
        coffee_button(foot).pack(side="left", padx=(0, 10))
        ttk.Button(foot, text="Zamknij", command=win.destroy).pack(side="left")
        body = ttk.Frame(win)
        body.pack(fill="both", expand=True)
        txt = tk.Text(body, wrap="word", relief="flat", bd=0, highlightthickness=0, cursor="arrow",
                      bg=P["CARD"], fg=P["FG"], padx=26, pady=18, font=("Segoe UI", 10))
        sb = ttk.Scrollbar(body, command=txt.yview)
        txt.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        txt.pack(side="left", fill="both", expand=True)

        sans, bold = "Segoe UI", ("Segoe UI", 10, "bold")
        txt.tag_config("h1", font=(sans, 18, "bold"), foreground=P["ACCENT"])
        txt.tag_config("lead", foreground=P["MUTED"], spacing3=6)
        txt.tag_config("h2", font=(sans, 12, "bold"), foreground=P["FG"], spacing1=16, spacing3=3)
        txt.tag_config("num", foreground=P["ACCENT"])
        txt.tag_config("p", lmargin1=24, lmargin2=24, spacing3=3)
        txt.tag_config("li", lmargin1=24, lmargin2=42, spacing3=2)
        txt.tag_config("b", font=bold)
        txt.tag_config("code", font=("Consolas", 10), background=P["BTN"])
        txt.tag_config("green", foreground=OKC, font=bold)
        txt.tag_config("red", foreground=BADC, font=bold)
        txt.tag_config("orange", foreground=CHKC, font=bold)
        txt.tag_config("muted", foreground=P["MUTED"])

        def add(parts, base):
            for part in ([parts] if isinstance(parts, (str, tuple)) else parts):
                text, tag = part if isinstance(part, tuple) else (part, None)
                txt.insert("end", text, (base, tag) if tag else (base,))
            txt.insert("end", "\n", (base,))

        def section(num, title):
            txt.insert("end", f"{num}  ", ("h2", "num"))
            txt.insert("end", title + "\n", ("h2",))

        def para(*parts):
            add(list(parts), "p")

        def li(*parts):
            add(["•  "] + list(parts), "li")

        txt.insert("end", "Jak używać SmartTransFTP\n", ("h1",))
        txt.insert("end", "Kopiowanie katalogu między dyskiem a serwerem SSH. "
                          "Pliki zawsze idą od lewej do prawej.\n", ("lead",))

        section("1", "Źródło i cel")
        para("Każdy koniec przełączasz na ", ("Dysk lokalny", "b"), " albo ", ("Serwer", "b"),
             ". Pliki są kopiowane ze ŹRÓDŁA (lewa strona) do CELU (prawa strona), "
             "a przycisk ", ("Zamień", "b"), " odwraca kierunek.")
        li("dysk → serwer")
        li("serwer → dysk")
        li("serwer → serwer")
        li(("dysk → dysk", "muted"), (" - skopiuj w Eksploratorze (Ctrl+C, Ctrl+V)", "muted"))

        section("2", "Dane serwera")
        para("Podaj host, port, login oraz hasło lub plik klucza SSH. Aplikacja sprawdza dane sama "
             "i koloruje ramkę:")
        li(("Dane OK", "green"), " - połączenie udane")
        li(("ZŁE dane", "red"), " - błędny host, port, login, hasło lub klucz")
        li(("Weryfikacja...", "orange"), " - trwa sprawdzanie")
        para(("Protokół", "b"), ": SFTP (SSH) pozwala spakować pliki i rozpakować je na serwerze. "
             "FTP i FTPS (szyfrowany) nie pozwalają uruchamiać poleceń, więc pliki idą pojedynczo "
             "(wolniej, a uprawnienia ustawia się przez SITE CHMOD, o ile serwer na to pozwala). "
             "Przy FTPS „bez weryfikacji certyfikatu” wybierz tylko, gdy ufasz serwerowi - dostawcy "
             "hostingu często mają certyfikat wystawiony na inną nazwę.")
        para(("Klucz SSH", "b"), ": wskaż plik klucza prywatnego (tylko SFTP). Jeśli klucz jest "
             "zaszyfrowany, wpisz jego hasło w polu ", ("Hasło", "b"), ".")
        para("Katalog wybierzesz przyciskiem ", ("Wybierz...", "b"), " (lista katalogów z serwera). "
             "Musi już istnieć - aplikacja go nie zakłada. Brak katalogu podświetla pole na czerwono.")

        section("3", "Pomiń pliki i katalogi")
        para("Nazwy plików i katalogów, które nie zostaną skopiowane, np. ", (".git", "code"), ", ",
             ("node_modules", "code"), ", ", ("*.log", "code"),
             ". Obecne maski widać jako przyciski - kliknij ✕, aby usunąć maskę z listy.")
        para("Przycisk ", ("Dodaj", "b"), " otwiera listę zdefiniowanych masek i pozwala wpisać własną.")
        para(("Pomiń katalogi", "b"), " - przycisk ", ("Dodaj", "b"), " otwiera drzewo katalogów ze źródła. "
             "Zaznacz katalogi (wraz z podkatalogami), które mają zostać pominięte w transferze.")

        section("4", "Atrybuty ⚙")
        para("Ikona ⚙ w panelu CELU otwiera ustawienia uprawnień na serwerze docelowym "
             "(domyślnie ", ("660", "code"), " dla plików i ", ("770", "code"),
             " dla katalogów), w układzie jak w chmod: Właściciel, Grupa, Inni.")
        para("Przy transferze serwer → serwer możesz zachować atrybuty takie jak na źródle. "
             "Istniejące katalogi celu zachowują wtedy swoje atrybuty.")

        section("5", "Transfer")
        para(("TRANSFERUJ", "b"), " jest aktywny, gdy dane źródła i celu są poprawne i nie wskazują "
             "tego samego miejsca. Katalog jest pakowany, archiwum przesyłane i rozpakowywane na miejscu. "
             "Postęp widać na przycisku, szczegóły w logach.")
        para("Na przycisku widać etap i postęp całości, a niżej bieżący plik: przesłane KB/MB, prędkość "
             "i cienki pasek. Gdy postępu nie da się zmierzyć (np. rozpakowywanie na serwerze), pasek "
             "się przesuwa i liczony jest czas. Po 15 s bez nowych danych pojawia się „brak postępu”.")
        para("W trakcie transferu obok pojawia się ", ("Przerwij", "b"), ". Program zrywa połączenie, "
             "zatrzymuje polecenia na serwerze i usuwa swoje pliki tymczasowe. Pliki już skopiowane "
             "do celu zostają - katalog może być zaktualizowany częściowo, więc uruchom transfer ponownie.")
        para("Przy wysyłaniu pojedynczych plików pierwsze kliknięcie czeka, aż bieżący plik wyśle się "
             "w całości. ", ("Przerwij natychmiast", "b"), " (drugie kliknięcie) urywa go od razu - "
             "przydatne przy dużym pliku lub zawieszonym połączeniu.")
        para("Nad przyciskiem wybierasz sposób wysyłania na serwer docelowy: ", ("pakowane", "b"),
             " (archiwum rozpakowywane na serwerze, szybciej) albo ", ("pojedyncze pliki", "b"),
             " (bez rozpakowywania na serwerze - przydatne, gdy serwer na to nie pozwala). "
             "FTP zawsze wysyła pliki pojedynczo. Wybór jest zapisywany w konfiguracji.")
        para(("Tylko zmienione pliki", "b"), ": program porównuje rozmiar i datę modyfikacji z tym, co jest "
             "na serwerze docelowym, i wysyła pojedynczo tylko nowe i różniące się pliki (wersja ze źródła "
             "nadpisuje tę na serwerze). Niczego nie usuwa - pliki będące tylko na serwerze wypisuje w logu. "
             "Pierwszy transfer w tym trybie po wysyłce pakowanej może wysłać więcej plików, niż się "
             "zmieniło, bo daty na serwerze mogą być inne. Ostrzeżenie pojawia się po porównaniu i tylko "
             "wtedy, gdy jakieś pliki mają być nadpisane - z ich listą.")
        para("Przy wysyłaniu pojedynczych plików na serwer zachowywane są daty modyfikacji plików "
             "źródłowych (nie katalogów). Jeśli serwer na to nie pozwala (np. FTP bez polecenia MFMT), "
             "pliki są wysyłane normalnie, a w logach pojawia się ostrzeżenie.")

        section("6", "Konfiguracje")
        para(("Hasło programu", "b"), " (przycisk 🔒 w nagłówku, min. 4 znaki) chroni przed cudzym użyciem: "
             "hasło jest wymagane przy wczytaniu zapisanej konfiguracji, nadpisaniu lub usunięciu jej "
             "oraz przed każdym transferem. Hasło jest zapisane tylko jako skrót w ustawieniach programu. "
             "To proste zabezpieczenie - nie chroni przed kimś, kto może edytować pliki programu na dysku.")
        para("Zestaw (źródło, cel, maski, atrybuty) zapisujesz pod nazwą przyciskiem ", ("Zapisz", "b"),
             ". ", ("Zapisz jako...", "b"), " tworzy kopię pod nową nazwą. Hasła trafiają do "
             "Menedżera poświadczeń Windows (moduł keyring).")
        para(("Eksportuj...", "b"), " zapisuje wszystkie zapisane konfiguracje do pliku JSON (np. na inny komputer), ",
             ("Importuj...", "b"), " wczytuje taki plik; przy powtórzonych nazwach pytasz, czy je nadpisać. "
             "Przy eksporcie możesz dołączyć hasła do serwerów - są szyfrowane hasłem do pliku, które podajesz "
             "i które jest potrzebne przy imporcie (bez niego hasła nie do odczytania; zapomnianego hasła "
             "nie da się odzyskać). Plik bez haseł wymaga ich ponownego wpisania po imporcie.")

        section("7", "Aktualizacje")
        para("Przy starcie program w tle sprawdza na GitHubie, czy jest nowsza wersja, i proponuje ją "
             "zainstalować. Przycisk ", ("Aktualizacje", "b"), " w nagłówku sprawdza ręcznie i pozwala "
             "wyłączyć sprawdzanie przy starcie albo pominąć daną wersję.")
        para(("Pobierz i zainstaluj", "b"), " pobiera instalator, sprawdza jego sumę kontrolną, zamyka program "
             "i uruchamia instalację; po niej program startuje ponownie. Zapisane konfiguracje i hasła zostają. "
             "Aktualizacja nie rusza się w trakcie trwającego transferu. Uruchomiony z kodu źródłowego program "
             "tylko otwiera stronę wydania.")

        txt.insert("end", "\nMotyw jasny / ciemny przełączysz przyciskiem w nagłówku okna.\n", ("muted",))
        txt.configure(state="disabled")
        center(win, 700, 680)

    frm = ttk.Frame(root, padding=(14, 12))
    frm.pack(fill="both", expand=True)
    frm.columnconfigure(0, weight=1)
    frm.rowconfigure(5, weight=1)

    # ----- górna część: konfiguracje (nazwy pól nad polami) -----
    cfgbox = ttk.LabelFrame(frm, text=" Konfiguracje ", padding=8)
    cfgbox.grid(row=0, column=0, sticky="ew")
    cfgbox.columnconfigure(0, weight=1, uniform="cfg")
    cfgbox.columnconfigure(1, weight=1, uniform="cfg")
    ttk.Label(cfgbox, text="Zapisane konfiguracje").grid(row=0, column=0, sticky="w")
    ttk.Label(cfgbox, text="Nazwa wybranej").grid(row=0, column=1, sticky="w", padx=(12, 0))
    combo = ttk.Combobox(cfgbox, state="readonly", values=sorted(configs))
    combo.grid(row=1, column=0, sticky="ew", pady=(2, 0))
    ttk.Entry(cfgbox, textvariable=name_var).grid(row=1, column=1, sticky="ew", padx=(12, 0), pady=(2, 0))
    cbtns = ttk.Frame(cfgbox)
    cbtns.grid(row=1, column=2, sticky="e", padx=(12, 0), pady=(2, 0))
    ttk.Button(cbtns, text="Zapisz", command=lambda: save()).pack(side="left", padx=(0, 4))
    ttk.Button(cbtns, text="Zapisz jako...", command=lambda: save_as()).pack(side="left", padx=4)
    ttk.Button(cbtns, text="Eksportuj...", command=lambda: export_cfgs()).pack(side="left", padx=4)
    ttk.Button(cbtns, text="Importuj...", command=lambda: import_cfgs()).pack(side="left", padx=4)
    ttk.Button(cbtns, text="Usuń", style="Danger.TButton", command=lambda: delete()).pack(side="left", padx=(4, 0))

    # ----- środek: ŹRÓDŁO  [strzałka / Zamień]  CEL -----
    chk = {r: {"state": "idle", "dir": "idle", "token": 0, "after": None} for r in ROLES}
    credboxes, status_lbls, dir_entries, dir_msgs, hint_lbls = {}, {}, {}, {}, {}
    holders = {}  # miejsce na sekcję „Pomiń” wewnątrz ramki ŹRÓDŁO

    key_widgets, pw_labels_store = {}, {}

    class _Group:
        """Kilka widżetów gridu pokazywanych/chowanych razem."""
        def __init__(self, *w):
            self.w = w

        def grid(self):
            for x in self.w:
                x.grid()

        def grid_remove(self):
            for x in self.w:
                x.grid_remove()

    def build_panel(parent, role, title):
        v = V[role]
        box = ttk.LabelFrame(parent, text=f" {title} ", padding=8)
        box.columnconfigure(0, weight=1)
        box.rowconfigure(2, weight=1)
        head = ttk.Frame(box)
        head.grid(row=0, column=0, sticky="ew")
        ttk.Radiobutton(head, text="Dysk lokalny", value="local", variable=v["type"]).pack(side="left", padx=(0, 16))
        ttk.Radiobutton(head, text="Serwer", value="server", variable=v["type"]).pack(side="left")
        if role == "source":  # po prawej, w tej samej ramce: sekcja „Pomiń w transferze”
            ttk.Separator(box, orient="vertical").grid(row=0, column=1, rowspan=3, sticky="ns", padx=12)
            slot = ttk.Frame(box)
            slot.grid(row=0, column=2, rowspan=3, sticky="nsew")
            box.columnconfigure(0, weight=3)
            box.columnconfigure(2, weight=2, minsize=300)
            holders["skip"] = slot
        gear = None
        if role == "target":
            gear = ttk.Button(head, text="⚙", style="Icon.TButton", command=lambda: open_advanced())
        ttk.Separator(box).grid(row=1, column=0, sticky="ew", pady=6)
        body = ttk.Frame(box)
        body.grid(row=2, column=0, sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)

        loc =ttk.Frame(body)
        loc.columnconfigure(1, weight=1)
        ttk.Label(loc, text="Katalog").grid(row=0, column=0, sticky="w", padx=(0, 6))
        ttk.Entry(loc, textvariable=v["local_dir"]).grid(row=0, column=1, sticky="ew")
        ttk.Button(loc, text="Wybierz...", command=lambda: browse_local(role)).grid(row=0, column=2, padx=(4, 0))

        # podgląd zawartości wybranego katalogu (tylko do odczytu)
        pv = ttk.Frame(loc)
        pv.grid(row=1, column=0, columnspan=3, sticky="nsew", pady=(6, 0))
        loc.rowconfigure(1, weight=1)
        pv_sb = ttk.Scrollbar(pv)
        pv_sb.pack(side="right", fill="y")
        pv_tree = ttk.Treeview(pv, show="tree", selectmode="none", height=5, yscrollcommand=pv_sb.set)
        pv_tree.pack(side="left", fill="both", expand=True)
        pv_sb.config(command=pv_tree.yview)

        def refresh_preview(*_):
            pv_tree.delete(*pv_tree.get_children())
            d = v["local_dir"].get().strip()
            if not d:
                return
            try:
                with os.scandir(d) as it:
                    items = sorted(it, key=lambda e: (not e.is_dir(), e.name.lower()))
            except OSError:
                pv_tree.insert("", "end", text="(katalog niedostępny)")
                return
            if not items:
                pv_tree.insert("", "end", text="(katalog pusty)")
            for e in items[:1000]:
                pv_tree.insert("", "end", text=("📁  " if e.is_dir() else "📄  ") + e.name)
            if len(items) > 1000:
                pv_tree.insert("", "end", text=f"… i {len(items) - 1000} więcej")

        pv_job = {}

        def schedule_preview(*_):
            if pv_job.get("id"):
                root.after_cancel(pv_job["id"])
            pv_job["id"] = root.after(400, refresh_preview)
        v["local_dir"].trace_add("write", schedule_preview)
        refresh_preview()

        srv = ttk.Frame(body)
        srv.columnconfigure(1, weight=1)
        credbox = tk.Frame(srv, padx=2, pady=2)  # kolorowa ramka stanu połączenia
        credbox.grid(row=0, column=0, columnspan=3, sticky="ew", pady=(0, 6))
        credboxes[role] = credbox
        cred = ttk.Frame(credbox, padding=6)
        cred.pack(fill="both", expand=True)
        cred.columnconfigure(1, weight=1)
        status_lbls[role] = ttk.Label(cred, text="Dane serwera", style="Muted.TLabel")
        status_lbls[role].grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 2))
        ttk.Label(cred, text="Protokół").grid(row=1, column=0, sticky="w", pady=2, padx=(0, 6))
        proto_cb = ttk.Combobox(cred, state="readonly", values=list(PROTOS.values()))
        proto_cb.grid(row=1, column=1, sticky="ew", pady=2)

        def proto_selected(_=None):
            for k, lab in PROTOS.items():
                if lab == proto_cb.get():
                    v["proto"].set(k)
        proto_cb.bind("<<ComboboxSelected>>", proto_selected)

        def proto_changed(*_):
            proto = v["proto"].get() or "sftp"
            proto_cb.set(PROTOS.get(proto, PROTOS["sftp"]))
            if v["port"].get().strip() in ("", "21", "22"):  # port domyślny zależy od protokołu
                v["port"].set(PROTO_PORT.get(proto, "22"))
            refresh_proto()

        def refresh_proto(*_):
            proto = v["proto"].get() or "sftp"
            if proto == "sftp":
                key_widgets[role].grid()
            else:
                key_widgets[role].grid_remove()
            pw_labels[role].config(text="Hasło" if proto != "sftp" or not v["key_file"].get().strip()
                                   else "Hasło (do klucza)")
        pw_labels = pw_labels_store
        for i, (label, key) in enumerate((("Host", "host"), ("Port", "port"),
                                          ("Login", "user"), ("Hasło", "password")), start=2):
            lb_ = ttk.Label(cred, text=label)
            lb_.grid(row=i, column=0, sticky="w", pady=2, padx=(0, 6))
            if key == "password":
                pw_labels[role] = lb_
            ttk.Entry(cred, textvariable=v[key], show="*" if key == "password" else "") \
                .grid(row=i, column=1, sticky="ew", pady=2)
        for i, (label, key, cmd) in enumerate((
                ("Klucz SSH", "key_file", lambda: browse_key(role)),
                ("Katalog", "remote_dir", lambda: browse_remote(role))), start=1):
            lbl = ttk.Label(srv, text=label)
            lbl.grid(row=i, column=0, sticky="w", pady=2, padx=(0, 6))
            ent = ttk.Entry(srv, textvariable=v[key])
            ent.grid(row=i, column=1, sticky="ew", pady=2)
            if key == "remote_dir":
                dir_entries[role] = ent
            btn = ttk.Button(srv, text="Wybierz...", command=cmd)
            btn.grid(row=i, column=2, padx=(4, 0))
            if key == "key_file":  # klucz tylko dla SFTP - chowamy cały wiersz przy FTP/FTPS
                key_widgets[role] = _Group(lbl, ent, btn)
        v["proto"].trace_add("write", proto_changed)
        v["key_file"].trace_add("write", refresh_proto)
        dir_msgs[role] = ttk.Label(srv, text="Katalog nieznaleziony", style="Bad.TLabel")
        dir_msgs[role].grid(row=3, column=1, sticky="w")
        dir_msgs[role].grid_remove()
        hint_lbls[role] = tk.Label(srv, text="▲  Wybierz katalog na serwerze", bg="#fef3c7", fg="#92400e",
                                   font=("Segoe UI", 10, "bold"), relief="solid", bd=1, padx=8, pady=3)
        hint_lbls[role].grid(row=3, column=1, columnspan=2, sticky="w", pady=(2, 0))
        hint_lbls[role].grid_remove()

        def refresh(*_):
            if v["type"].get() == "local":
                srv.grid_remove()
                loc.grid(row=0, column=0, sticky="nsew")
                if gear:
                    gear.pack_forget()
            else:
                loc.grid_remove()
                srv.grid(row=0, column=0, sticky="new")
                if gear:
                    gear.pack(side="right")

        v["type"].trace_add("write", refresh)
        refresh()
        refresh_proto()
        return box

    cols = ttk.Frame(frm)
    cols.grid(row=1, column=0, sticky="ew", pady=10)
    cols.columnconfigure(0, weight=5)
    cols.columnconfigure(2, weight=3)
    src_box = build_panel(cols, "source", "ŹRÓDŁO")
    src_box.grid(row=0, column=0, sticky="nsew")
    tgt_box = build_panel(cols, "target", "CEL")
    tgt_box.grid(row=0, column=2, sticky="nsew")

    mid = ttk.Frame(cols)
    mid.grid(row=0, column=1, padx=12)
    arrow = tk.Canvas(mid, width=64, height=44, highlightthickness=0, bd=0)
    arrow.create_polygon(4, 16, 36, 16, 36, 4, 60, 22, 36, 40, 36, 28, 4, 28,
                         tags="arrow", outline="")
    arrow.pack(pady=(0, 8))

    class SwapButton(tk.Canvas):
        def __init__(self, master, command):
            super().__init__(master, width=80, height=68, highlightthickness=0, bd=0, cursor="hand2")
            self.command, self.hover = command, False
            self.bind("<Enter>", lambda e: self._hover(True))
            self.bind("<Leave>", lambda e: self._hover(False))
            self.bind("<Button-1>", lambda e: self.command())
            self.redraw()

        def _hover(self, on):
            self.hover = on
            self.redraw()

        def redraw(self):
            self.delete("all")
            self.configure(bg=P["BG"])
            self.create_rectangle(1, 1, 79, 67, fill=P["BTN_H"] if self.hover else P["BTN"], outline="")
            col = P["ACCENT_DARK"] if self.hover else P["ACCENT"]
            self.create_polygon(14, 14, 48, 14, 48, 9, 66, 17, 48, 25, 48, 20, 14, 20,
                                fill=col, outline="")
            self.create_polygon(66, 30, 32, 30, 32, 25, 14, 33, 32, 41, 32, 36, 66, 36,
                                fill=col, outline="")
            self.create_text(40, 55, text="Zamień", fill=P["FG"], font=("Segoe UI", 10, "bold"))

    swap_btn = SwapButton(mid, lambda: swap_sides())
    swap_btn.pack()
    themed.append(swap_btn.redraw)

    def paint_arrow():
        arrow.configure(bg=P["BG"])
        arrow.itemconfig("arrow", fill=P["ACCENT"])

    themed.append(paint_arrow)

    # ----- odcienie tła: ŹRÓDŁO + pomijanie (jeden odcień) oraz CEL (nieco inny) -----
    TINT_CLS = ("TFrame", "TLabel", "TRadiobutton", "TCheckbutton", "TLabelframe")

    def tint_widget(w, tag, bg):
        cls = w.winfo_class()
        if cls in TINT_CLS:
            orig = getattr(w, "_orig_style", None) or str(w.cget("style")) or cls
            w._orig_style = orig
            name = f"{tag}.{orig}"
            style.configure(name, background=bg)
            if cls in ("TRadiobutton", "TCheckbutton"):
                style.map(name, background=[("active", bg)])
            if cls == "TLabelframe":
                style.configure(name + ".Label", background=bg)
            w.configure(style=name)
        for ch in w.winfo_children():
            tint_widget(ch, tag, bg)

    def apply_tints():
        for tag, key in (("Src", "SRC_BG"), ("Tgt", "TGT_BG")):
            for _txt, sty in STATUS.values():  # style etykiet stanu (zmieniane dynamicznie)
                style.configure(f"{tag}.{sty}", background=P[key])
        for widget, tag, key in ((src_box, "Src", "SRC_BG"),
                                 (tgt_box, "Tgt", "TGT_BG")):
            tint_widget(widget, tag, P[key])
        for r in ROLES:
            paint_status(r)

    themed.append(apply_tints)

    def swap_sides():
        for k in EP_KEYS + ("password",):
            a, b = V["source"][k].get(), V["target"][k].get()
            V["source"][k].set(b)
            V["target"][k].set(a)

    # ----- sprawdzanie danych serwera i stan przycisku TRANSFERUJ -----
    def paint_cred(role):
        # ramka widoczna tylko przy błędzie (i w trakcie weryfikacji); po poprawnym sprawdzeniu zlewa się z tłem
        tint = P["SRC_BG"] if role == "source" else P["TGT_BG"]
        color = {"ok": tint, "bad": BADC, "checking": CHKC}.get(chk[role]["state"], tint)
        credboxes[role].configure(bg=color)

    themed.append(lambda: [paint_cred(r) for r in ROLES])

    def role_ready(role):
        ep = ep_of(role)
        if ep["type"] == "local":
            return bool(ep["local_dir"]) and os.path.isdir(ep["local_dir"])
        return bool(ep["remote_dir"]) and chk[role]["state"] == "ok" and chk[role]["dir"] == "ok"

    def same_place():
        sp, tp = ep_of("source"), ep_of("target")
        if sp["type"] != tp["type"]:
            return False
        if sp["type"] == "local":
            a, b = sp["local_dir"], tp["local_dir"]
            return bool(a and b) and os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))

        def key(e):
            d = posixpath.normpath(e["remote_dir"]) if e["remote_dir"] else ""
            return (e["host"].lower(), e["port"] or "22", e["user"], d)

        return bool(sp["host"] and sp["remote_dir"]) and key(sp) == key(tp)

    # --- dymek podpowiadający wybór katalogu na serwerze (pod polem "Katalog") ---
    def sync_hint(role):
        want = (V[role]["type"].get() == "server" and chk[role]["state"] == "ok"
                and not V[role]["remote_dir"].get().strip())
        if want:
            hint_lbls[role].grid()
        else:
            hint_lbls[role].grid_remove()

    def update_send_state():
        same = same_place()
        send_btn.set_enabled(all(role_ready(r) for r in ROLES) and not same)
        if same != same_state["v"]:
            same_state["v"] = same
            if same:
                same_lbl.pack(side="right")
                log("BŁĄD: Nie można skopiować w to samo miejsce - źródło i cel są identyczne.")
            else:
                same_lbl.pack_forget()
        for r in ROLES:
            sync_hint(r)

    STATUS = {"ok": ("Dane OK", "Ok.TLabel"), "bad": ("ZŁE dane", "Bad.TLabel"),
              "checking": ("Weryfikacja...", "Chk.TLabel"), "idle": ("Dane serwera", "Muted.TLabel")}

    def paint_status(role):
        text, sty = STATUS[chk[role]["state"]]
        tag = "Src" if role == "source" else "Tgt"
        status_lbls[role]._orig_style = sty
        status_lbls[role].configure(text=text, style=f"{tag}.{sty}")

    def paint_dir(role):
        if chk[role]["dir"] == "bad":
            dir_entries[role].configure(style="Bad.TEntry")
            dir_msgs[role].grid()
        else:
            dir_entries[role].configure(style="TEntry")
            dir_msgs[role].grid_remove()

    themed.append(lambda: [paint_cred(r) for r in ROLES])

    def set_state(role, state):
        chk[role]["state"] = state
        paint_cred(role)
        paint_status(role)
        update_send_state()

    def set_dir(role, state):
        chk[role]["dir"] = state
        paint_dir(role)
        update_send_state()

    def schedule_check(role, quiet=False):
        c = chk[role]
        c["token"] += 1
        if c["after"]:
            root.after_cancel(c["after"])
        set_dir(role, "idle")
        if not quiet:
            set_state(role, "idle")
        c["after"] = root.after(900, lambda: run_check(role, quiet))

    def run_check(role, quiet=False):
        c = chk[role]
        c["after"] = None
        quiet = quiet and c["state"] == "ok"  # cicho tylko, gdy połączenie było już potwierdzone
        ep, pw = ep_of(role), V[role]["password"].get()
        label = "ŹRÓDŁO" if role == "source" else "CEL"
        if ep["type"] != "server" or not (ep["host"] and ep["port"] and ep["user"]
                                          and (pw or (ep["key_file"] and not is_ftp(ep)))):
            set_state(role, "idle")
            set_dir(role, "idle")
            return
        if not ep["port"].isdigit() or not 1 <= int(ep["port"]) <= 65535:
            set_state(role, "bad")
            log(f"BŁĄD: {label} - nieprawidłowy port.")
            return
        token = c["token"]
        if not quiet:
            set_state(role, "checking")
        rdir = ep["remote_dir"].rstrip("/") or ("/" if ep["remote_dir"] else "")

        def work():
            try:
                client = open_ssh(ep, pw, timeout=10)
            except Exception as e:
                msgs.put(("check", (role, token, False, quiet,
                                    f"BŁĄD: {label} - {ep['host']}: {describe_ssh_error(e)}",
                                    None, "")))
                return
            dir_ok, dir_text = None, ""
            try:
                if rdir:
                    dir_ok = remote_isdir(client, rdir)
                    dir_text = (f"OK: {label} - katalog {rdir} istnieje." if dir_ok
                                else f"BŁĄD: {label} - katalog nieznaleziony: {rdir}")
            except Exception:
                dir_ok = None
            finally:
                client.close()
            msgs.put(("check", (role, token, True, quiet,
                                f"OK: {label} - połączono z {ep['host']} jako {ep['user']}.",
                                dir_ok, dir_text)))

        threading.Thread(target=work, daemon=True).start()

    # ----- pomijanie: maski plików i katalogi (grupy przycisków z ✕) -----
    # sekcja „Pomiń w transferze” leży w ramce ŹRÓDŁO (po prawej stronie pól źródła)
    skip_slot = holders["skip"]
    skip_slot.columnconfigure(0, weight=1)
    ttk.Label(skip_slot, text="Pomiń w transferze", font=("Segoe UI", 10, "bold")).grid(
        row=0, column=0, sticky="w")
    ga = ttk.LabelFrame(skip_slot, text=" Pliki (maski) ", padding=6)
    ga.grid(row=1, column=0, sticky="ew", pady=(8, 8))
    gb = ttk.LabelFrame(skip_slot, text=" Katalogi ", padding=6)
    gb.grid(row=2, column=0, sticky="ew")

    def masks_list():
        return [m.strip() for m in excl_var.get().split(",") if m.strip()]

    def remove_mask(mask):
        excl_var.set(", ".join(m for m in masks_list() if m != mask))

    def dirs_list():
        return [d for d in dirs_var.get().split("\n") if d]

    def remove_dir(d):
        dirs_var.set("\n".join(x for x in dirs_list() if x != d))

    def make_chip_group(parent, label, empty_text, get_items, on_remove, on_add, var):
        parent.columnconfigure(0, weight=1)
        frame = tk.Frame(parent, height=24, bd=0, highlightthickness=0)
        frame.grid(row=0, column=0, sticky="ew")
        ttk.Button(parent, text="Dodaj", style="Small.TButton", command=on_add).grid(
            row=0, column=1, sticky="ne", padx=(6, 0))
        widgets = []

        def relayout(_=None):
            """Układa chipy w wierszach (zawijanie, gdy brakuje miejsca)."""
            try:
                width = frame.winfo_width()
                width = width if width > 50 else 700
                x = y = rowh = 0
                for c in widgets:
                    c.update_idletasks()
                    cw, ch = c.winfo_reqwidth(), c.winfo_reqheight()
                    if x and x + cw > width:
                        x, y, rowh = 0, y + rowh + 6, 0
                    c.place(x=x, y=y)
                    x += cw + 6
                    rowh = max(rowh, ch)
                frame.configure(height=max(y + rowh, 24))
            except Exception:
                pass

        def rebuild(*_):
            for c in widgets:
                c.destroy()
            widgets.clear()
            frame.configure(bg=P["SRC_BG"])
            items = get_items()
            if not items:
                widgets.append(tk.Label(frame, text=empty_text, bg=P["SRC_BG"], fg=P["MUTED"],
                                        font=("Segoe UI", 9, "italic"), pady=2))
            for m in items:
                chip = tk.Frame(frame, bg=P["BTN"], highlightthickness=1,
                                highlightbackground=P["BORDER"])
                tk.Label(chip, text=m, bg=P["BTN"], fg=P["FG"], font=("Segoe UI", 9),
                         padx=6, pady=1).pack(side="left")
                cross = tk.Label(chip, text="✕", bg=P["BTN"], fg=P["MUTED"], cursor="hand2",
                                 font=("Segoe UI", 8, "bold"), padx=5, pady=1)
                cross.pack(side="left")
                cross.bind("<Button-1>", lambda e, mm=m: on_remove(mm))
                cross.bind("<Enter>", lambda e, w=cross: w.configure(fg=BADC))
                cross.bind("<Leave>", lambda e, w=cross: w.configure(fg=P["MUTED"]))
                widgets.append(chip)
            relayout()

        frame.bind("<Configure>", relayout)
        var.trace_add("write", rebuild)
        themed.append(rebuild)

    make_chip_group(ga, "Pliki (maski)", "brak masek",
                    masks_list, remove_mask, lambda: pick_excludes(), excl_var)
    make_chip_group(gb, "Katalogi", "brak - wszystkie katalogi",
                    dirs_list, remove_dir, lambda: pick_exclude_dirs(), dirs_var)

    # ----- przycisk TRANSFERUJ z paskiem postępu w tle -----
    class ProgressButton(tk.Canvas):
        def __init__(self, master, text, command):
            super().__init__(master, height=62, highlightthickness=0, bd=0, cursor="hand2")
            self.idle_text, self.command = text, command
            self.busy, self.hover, self.enabled = False, False, True
            self.model, self.ticking = ProgressModel(), False
            self.done = False
            self.bind("<Configure>", lambda e: self.redraw())
            self.bind("<Enter>", lambda e: self._hover(True))
            self.bind("<Leave>", lambda e: self._hover(False))
            self.bind("<Button-1>", lambda e: (not self.busy) and self.enabled and self.command())

        def _hover(self, on):
            self.hover = on
            self.redraw()

        def set_done(self, flag):
            if flag != self.done:
                self.done = flag
                self.redraw()

        def set_busy(self, busy):
            self.busy, self.model = busy, ProgressModel()
            self.done = False
            if busy and not self.ticking:
                self.ticking = True
                self.after(200, self._tick)
            self._cursor()
            self.redraw()

        def set_enabled(self, flag):
            if flag != self.enabled:
                self.enabled = flag
                self._cursor()
                self.redraw()

        def _cursor(self):
            self.configure(cursor="hand2" if (self.enabled and not self.busy) else "arrow")

        def set_progress(self, info):
            self.model.update(info, time.monotonic())

        def _tick(self):  # odświeża czas, prędkość i ruchomy pasek, także gdy nic nie przychodzi
            if not self.busy:
                self.ticking = False
                return
            self.redraw()
            self.after(100, self._tick)

        def _draw_progress(self, w, h):
            now = time.monotonic()
            line1, line2, overall, part = self.model.view(now)
            self.create_rectangle(0, 0, w, h, fill=P["BUSY_BASE"], outline="")
            if overall is not None:
                self.create_rectangle(0, 0, w * overall, h - 7, fill=P["BUSY_FILL"], outline="")
            self.create_rectangle(0, h - 7, w, h, fill="#0f172a", outline="")
            if part is not None:
                self.create_rectangle(0, h - 7, w * part, h, fill="#93c5fd", outline="")
            else:  # nieznany postęp - przesuwający się odcinek pokazuje, że program pracuje
                seg = w * 0.18
                x = (now * 0.6 % 1) * (w + seg) - seg
                self.create_rectangle(x, h - 7, x + seg, h, fill="#93c5fd", outline="")
            mid = (h - 7) / 2
            if line2:
                self.create_text(w / 2, mid - 11, text=line1, fill="#ffffff", font=("Segoe UI", 11, "bold"))
                self.create_text(w / 2, mid + 11, text=line2, fill="#ffffff", font=("Segoe UI", 10))
            else:
                self.create_text(w / 2, mid, text=line1, fill="#ffffff", font=("Segoe UI", 12, "bold"))

        def redraw(self):
            self.delete("all")
            w, h = self.winfo_width(), self.winfo_height()
            self.configure(bg=P["BG"])
            if self.busy:
                self._draw_progress(w, h)
                return
            if not self.enabled:
                self.create_rectangle(0, 0, w, h, fill=P["BTN"], outline="")
                text = self.idle_text
            elif self.done:
                fill = "#15803d" if self.hover else "#16a34a"
                self.create_rectangle(0, 0, w, h, fill=fill, outline="")
                text = "✔  ZAKOŃCZONO TRANSFER"
            else:
                fill = P["ACCENT_DARK"] if self.hover else P["ACCENT"]
                self.create_rectangle(0, 0, w, h, fill=fill, outline="")
                text = self.idle_text
            color = P["MUTED"] if not self.enabled else "#ffffff"
            self.create_text(w / 2, h / 2, text=text, fill=color, font=("Segoe UI", 13, "bold"))

    send_box = ttk.Frame(frm)
    send_box.grid(row=3, column=0, sticky="ew", pady=(10, 8))
    send_box.columnconfigure(0, weight=1)
    mode_row = ttk.Frame(send_box)
    mode_row.grid(row=0, column=0, sticky="w", pady=(0, 6))
    ttk.Label(mode_row, text="Sposób wysyłania na serwer docelowy:").pack(side="left")
    ttk.Radiobutton(mode_row, text="pakowane (szybciej)", value="1",
                    variable=adv["pack"]).pack(side="left", padx=(10, 0))
    ttk.Radiobutton(mode_row, text="pojedyncze pliki", value="0",
                    variable=adv["pack"]).pack(side="left", padx=(10, 0))
    ttk.Radiobutton(mode_row, text="tylko zmienione pliki", value="changed",
                    variable=adv["pack"]).pack(side="left", padx=(10, 0))
    send_btn = ProgressButton(send_box, "TRANSFERUJ", lambda: send())
    send_btn.grid(row=1, column=0, sticky="ew")
    themed.append(send_btn.redraw)
    running = {"cancel": None}  # CancelToken trwającego transferu
    stop_btn = tk.Button(send_box, text="✖  Przerwij", font=("Segoe UI", 12, "bold"), relief="flat", bd=0,
                         padx=22, cursor="hand2", bg="#dc2626", fg="#ffffff", activebackground="#7f1d1d",
                         activeforeground="#ffffff", disabledforeground="#fecaca",
                         command=lambda: stop())
    stop_btn.grid(row=1, column=1, sticky="ns", padx=(8, 0))
    stop_btn.grid_remove()  # widoczny tylko w trakcie transferu

    # ----- logi -----
    logrow = ttk.Frame(frm)
    logrow.grid(row=4, column=0, sticky="ew")
    ttk.Label(logrow, text="Logi", style="Muted.TLabel").pack(side="left")
    same_lbl = ttk.Label(logrow, style="Bad.TLabel",
                         text="Nie można skopiować w to samo miejsce - źródło i cel są identyczne.")
    same_state = {"v": False}
    log_frame = ttk.Frame(frm)
    log_frame.grid(row=5, column=0, sticky="nsew")
    log_frame.columnconfigure(0, weight=1)
    log_frame.rowconfigure(0, weight=1)
    logbox = tk.Text(log_frame, height=3, state="disabled", wrap="word",
                     font=("Consolas", 10), relief="flat", padx=10, pady=8)
    logbox.tag_config("err", foreground="#f87171")
    logbox.tag_config("ok", foreground="#4ade80")
    logbox.tag_config("warn", foreground="#fbbf24")
    logbox.tag_config("time", foreground="#6b7280")
    logbox.grid(row=0, column=0, sticky="nsew")
    log_sb = ttk.Scrollbar(log_frame, command=logbox.yview)
    log_sb.grid(row=0, column=1, sticky="ns")
    logbox.config(yscrollcommand=log_sb.set)

    def paint_log():
        logbox.configure(bg=P["LOGBG"], fg=P["LOGFG"], insertbackground=P["LOGFG"])

    themed.append(paint_log)

    # ----- dane formularza -----
    def ep_of(role):
        return {k: V[role][k].get().strip() for k in EP_KEYS}

    def current_cfg():
        return {"source": ep_of("source"), "target": ep_of("target"),
                "exclude": excl_var.get().strip(),
                "exclude_dirs": dirs_list(),
                "advanced": {"file_mode": adv["file_mode"].get().strip(),
                             "dir_mode": adv["dir_mode"].get().strip(),
                             "preserve": adv["preserve"].get() == "1",
                             "pack": adv["pack"].get() == "1",
                             "changed": adv["pack"].get() == "changed"}}

    def apply_cfg(name, cfg):
        name_var.set(name)
        for r in ROLES:
            for k in EP_KEYS:
                V[r][k].set(cfg[r].get(k) or ("sftp" if k == "proto" else ""))
            V[r]["password"].set(get_password(name, r, cfg[r].get("user", ""), cfg[r].get("host", "")))
        excl_var.set(cfg.get("exclude", DEFAULT_EXCLUDE))
        dirs_var.set("\n".join(cfg.get("exclude_dirs", [])))
        a = {**DEFAULT_ADV, **cfg.get("advanced", {})}
        adv["file_mode"].set(a["file_mode"])
        adv["dir_mode"].set(a["dir_mode"])
        adv["preserve"].set("1" if a["preserve"] else "0")
        adv["pack"].set("changed" if a["changed"] else "1" if a["pack"] else "0")

    def browse_local(role):
        d = filedialog.askdirectory(title="Wskaż katalog")
        if d:
            V[role]["local_dir"].set(d)

    def browse_key(role):
        f = filedialog.askopenfilename(title="Klucz prywatny SSH")
        if f:
            V[role]["key_file"].set(f)

    # ----- okno wyboru katalogu na serwerze -----
    def browse_remote(role):
        ep = ep_of(role)
        if not ep["host"] or not ep["user"]:
            messagebox.showwarning(APP_NAME, "Najpierw uzupełnij host i login (oraz hasło lub klucz).")
            return
        pw = V[role]["password"].get()
        win = tk.Toplevel(root)
        win.title("Wybierz katalog na serwerze")
        win.configure(bg=P["BG"])
        center(win, 440, 480)
        win.transient(root)
        win.grab_set()
        st = {"client": None, "sftp": None, "path": "/"}
        path_var = tk.StringVar()
        status = tk.StringVar(value="Łączenie z serwerem...")
        ttk.Entry(win, textvariable=path_var).pack(fill="x", padx=8, pady=(8, 2))
        lb_frame = ttk.Frame(win)
        lb_frame.pack(fill="both", expand=True, padx=8, pady=4)
        sb = ttk.Scrollbar(lb_frame)
        sb.pack(side="right", fill="y")
        lb = tk.Listbox(lb_frame, yscrollcommand=sb.set, activestyle="none", relief="flat",
                        highlightthickness=1, highlightbackground=P["BORDER"],
                        selectbackground=P["ACCENT"], bg=P["CARD"], fg=P["FG"],
                        font=("Segoe UI", 10))
        lb.pack(side="left", fill="both", expand=True)
        sb.config(command=lb.yview)
        ttk.Label(win, textvariable=status, style="Muted.TLabel").pack(fill="x", padx=8)
        bottom = ttk.Frame(win)
        bottom.pack(fill="x", padx=8, pady=8)
        choose_btn = ttk.Button(bottom, text="Wybierz ten katalog", state="disabled")
        choose_btn.pack(side="right")
        ttk.Button(bottom, text="Anuluj", command=lambda: close()).pack(side="right", padx=6)

        def close():
            c = st["client"]
            win.destroy()
            if c:
                threading.Thread(target=c.close, daemon=True).start()

        win.protocol("WM_DELETE_WINDOW", close)

        def bg(fn, on_ok):
            q = queue.Queue()

            def work():
                try:
                    q.put(("ok", fn()))
                except Exception as e:
                    q.put(("err", e))

            def poll():
                if not win.winfo_exists():
                    return
                try:
                    kind, val = q.get_nowait()
                except queue.Empty:
                    win.after(100, poll)
                    return
                if kind == "ok":
                    on_ok(val)
                else:
                    status.set(f"Błąd: {val}")
                    lb.config(state="normal")

            threading.Thread(target=work, daemon=True).start()
            poll()

        def is_dir(a, full):
            if stat.S_ISDIR(a.st_mode):
                return True
            if stat.S_ISLNK(a.st_mode):
                try:
                    return stat.S_ISDIR(st["sftp"].stat(full).st_mode)
                except OSError:
                    return False
            return False

        def read_dir(path):
            names = sorted(a.filename for a in st["sftp"].listdir_attr(path)
                           if is_dir(a, posixpath.join(path, a.filename)))
            return path, names

        def show(result):
            path, names = result
            st["path"] = path
            path_var.set(path)
            lb.config(state="normal")
            lb.delete(0, "end")
            if path != "/":
                lb.insert("end", "..")
            for n in names:
                lb.insert("end", n)
            status.set(f"{len(names)} podkatalogów. Dwuklik = wejdź.")
            choose_btn.config(state="normal")

        def go(path):
            path = posixpath.normpath(path) if path else "/"
            status.set("Wczytywanie...")
            lb.config(state="disabled")
            bg(lambda: read_dir(path), show)

        def connect():
            client = open_ssh(ep, pw)
            st["client"] = client
            st["sftp"] = client.open_sftp()
            start = ep["remote_dir"]
            try:
                if not start or not stat.S_ISDIR(st["sftp"].stat(start).st_mode):
                    raise OSError
            except OSError:
                start = st["sftp"].normalize(".")
            if not posixpath.isabs(start):
                start = st["sftp"].normalize(start)
            return start

        def on_double(_=None):
            sel = lb.curselection()
            if not sel:
                return
            name = lb.get(sel[0])
            go(posixpath.dirname(st["path"]) if name == ".." else posixpath.join(st["path"], name))

        def choose():
            V[role]["remote_dir"].set(path_var.get().strip() or st["path"])
            close()

        lb.bind("<Double-Button-1>", on_double)
        win.bind("<Return>", lambda e: go(path_var.get().strip()))
        choose_btn.config(command=choose)
        bg(connect, go)

    # ----- okno ustawień zaawansowanych (atrybuty na serwerze docelowym) -----
    def set_tree_state(w, state):
        for c in w.winfo_children():
            try:
                c.configure(state=state)
            except tk.TclError:
                pass
            set_tree_state(c, state)

    def attr_widget(parent, var):
        """Panel atrybutów: Właściciel / Grupa / Inni + bity specjalne + pole ósemkowe (jak chmod)."""
        outer = ttk.Frame(parent)
        flags, busy = {}, {"v": False}
        cols = ttk.Frame(outer)
        cols.pack()
        groups = (("u", "Właściciel", "Ustaw UID przy starcie"),
                  ("g", "Grupa", "Ustaw GID przy starcie"),
                  ("o", "Inni", "Sticky bit"))
        for ci, (grp, title, special) in enumerate(groups):
            lf = ttk.LabelFrame(cols, text=f" {title} ", padding=(10, 4))
            lf.grid(row=0, column=ci, sticky="nsew", padx=4)
            for bit, label in ((4, "Odczyt"), (2, "Zapis"), (1, "Wykonanie")):
                flags[(grp, bit)] = tk.BooleanVar()
                ttk.Checkbutton(lf, text=label, variable=flags[(grp, bit)]).pack(anchor="w")
            ttk.Separator(lf).pack(fill="x", pady=4)
            flags[(grp, "s")] = tk.BooleanVar()
            ttk.Checkbutton(lf, text=special, variable=flags[(grp, "s")]).pack(anchor="w")
        row = ttk.Frame(outer)
        row.pack(pady=(8, 0))
        ttk.Label(row, text="Prawa (ósemkowo):").pack(side="left", padx=(0, 6))
        ent = ttk.Entry(row, textvariable=var, width=7, justify="center")
        ent.pack(side="left")

        def from_flags(*_):
            if busy["v"]:
                return
            busy["v"] = True
            var.set(flags_to_mode({k: f.get() for k, f in flags.items()}))
            busy["v"] = False
            ent.configure(style="TEntry")

        def from_var(*_):
            if busy["v"]:
                return
            m = var.get().strip()
            if valid_mode(m):
                busy["v"] = True
                for k, val in mode_to_flags(m).items():
                    flags[k].set(val)
                busy["v"] = False
                ent.configure(style="TEntry")
            else:
                ent.configure(style="Bad.TEntry")

        for f in flags.values():
            f.trace_add("write", from_flags)
        var.trace_add("write", from_var)
        from_var()
        return outer

    def open_advanced():
        win = tk.Toplevel(root)
        win.title("Ustawienia zaawansowane - serwer docelowy")
        win.configure(bg=P["BG"])
        win.transient(root)
        win.grab_set()
        fm = tk.StringVar(value=adv["file_mode"].get())
        dm = tk.StringVar(value=adv["dir_mode"].get())
        pres = tk.BooleanVar(value=adv["preserve"].get() == "1")
        both_server = V["source"]["type"].get() == "server" and V["target"]["type"].get() == "server"
        body = ttk.Frame(win, padding=(14, 12))
        body.pack(fill="both", expand=True)

        pres_chk = ttk.Checkbutton(body, text="Zachowaj atrybuty takie jak na serwerze źródłowym",
                                   variable=pres, command=lambda: refresh_state())
        pres_chk.pack(anchor="w")
        note = "(tylko przy transferze serwer → serwer)"
        if not both_server:
            note += " - niedostępne dla wybranego kierunku"
            pres.set(False)
            pres_chk.configure(state="disabled")
        ttk.Label(body, text=note, style="Muted.TLabel").pack(anchor="w", padx=(24, 0), pady=(0, 8))

        files_box = ttk.LabelFrame(body, text=" Atrybuty plików wgrywanych na serwer docelowy ", padding=8)
        files_box.pack(fill="x", pady=6)
        attr_widget(files_box, fm).pack()
        dirs_box = ttk.LabelFrame(body, text=" Atrybuty katalogów wgrywanych na serwer docelowy ", padding=8)
        dirs_box.pack(fill="x", pady=6)
        attr_widget(dirs_box, dm).pack()

        def refresh_state():
            state = "disabled" if pres.get() else "normal"
            set_tree_state(files_box, state)
            set_tree_state(dirs_box, state)

        def defaults():
            fm.set(FILE_MODE)
            dm.set(DIR_MODE)
            if both_server:
                pres.set(False)
            refresh_state()

        def ok():
            if not pres.get() and not (valid_mode(fm.get().strip()) and valid_mode(dm.get().strip())):
                messagebox.showwarning(APP_NAME, "Prawa muszą być zapisane ósemkowo (3-4 cyfry 0-7), np. 660.")
                return
            adv["file_mode"].set(fm.get().strip() if valid_mode(fm.get().strip()) else FILE_MODE)
            adv["dir_mode"].set(dm.get().strip() if valid_mode(dm.get().strip()) else DIR_MODE)
            adv["preserve"].set("1" if pres.get() else "0")
            win.destroy()

        bottom = ttk.Frame(body)
        bottom.pack(fill="x", pady=(8, 0))
        ttk.Button(bottom, text="Domyślne (660 / 770)", command=defaults).pack(side="left")
        ttk.Button(bottom, text="OK", command=ok).pack(side="right")
        ttk.Button(bottom, text="Anuluj", command=win.destroy).pack(side="right", padx=6)
        refresh_state()
        center(win)

    # ----- okno dodawania masek (tylko nowe: zdefiniowane lub własne) -----
    def pick_excludes():
        defaults = [x.strip() for x in DEFAULT_EXCLUDE.split(",") if x.strip()]
        current = masks_list()
        available = [d for d in defaults if d not in current]
        checks = {}
        win = tk.Toplevel(root)
        win.title("Dodaj maski")
        win.configure(bg=P["BG"])
        win.transient(root)
        win.grab_set()
        ttk.Label(win, text="Zaznacz maski do dodania lub wpisz własną (np. *.log):").pack(
            anchor="w", padx=12, pady=(12, 4))
        box = ttk.Frame(win)
        box.pack(fill="both", expand=True, padx=12)
        if not available:
            ttk.Label(box, text="Wszystkie zdefiniowane maski są już dodane.",
                      style="Muted.TLabel").pack(anchor="w", pady=2)

        def add_item(name, checked):
            name = name.strip()
            if not name or name in checks or name in current:
                return
            checks[name] = tk.BooleanVar(value=checked)
            ttk.Checkbutton(box, text=name, variable=checks[name]).pack(anchor="w")

        for it in available:
            add_item(it, False)

        new_var = tk.StringVar()
        row = ttk.Frame(win)
        row.pack(fill="x", padx=12, pady=8)
        ent = ttk.Entry(row, textvariable=new_var)
        ent.pack(side="left", fill="x", expand=True)

        def add_new(_=None):
            add_item(new_var.get(), True)
            new_var.set("")
            ent.focus_set()
            center(win)  # okno rośnie razem z listą - ponownie wyśrodkuj

        ttk.Button(row, text="Dodaj", command=add_new).pack(side="left", padx=(6, 0))
        ent.bind("<Return>", add_new)

        def ok():
            add_new()  # niezatwierdzony tekst z pola też zostanie dodany
            added = [n for n, v in checks.items() if v.get()]
            excl_var.set(", ".join(current + added))
            win.destroy()

        bottom = ttk.Frame(win)
        bottom.pack(fill="x", padx=12, pady=(0, 12))
        ttk.Button(bottom, text="OK", command=ok).pack(side="right")
        ttk.Button(bottom, text="Anuluj", command=win.destroy).pack(side="right", padx=6)
        win.minsize(420, 0)
        center(win)
        ent.focus_set()

    # ----- okno wyboru katalogów źródła do pominięcia -----
    def pick_exclude_dirs():
        ep = ep_of("source")
        is_local = ep["type"] == "local"
        if is_local:
            if not ep["local_dir"] or not os.path.isdir(ep["local_dir"]):
                messagebox.showwarning(APP_NAME, "Najpierw wskaż istniejący katalog źródłowy.", parent=root)
                return
        elif not (ep["host"] and ep["user"] and ep["remote_dir"]):
            messagebox.showwarning(APP_NAME, "Najpierw uzupełnij dane serwera źródłowego i katalog.",
                                   parent=root)
            return
        pw = V["source"]["password"].get()
        checked = set(dirs_list())
        st = {"client": None, "sftp": None}
        win = tk.Toplevel(root)
        win.title("Pomiń katalogi - zaznacz katalogi źródła")
        win.configure(bg=P["BG"])
        center(win, 520, 560)
        win.minsize(380, 360)
        win.transient(root)
        win.grab_set()
        where = ep["local_dir"] if is_local else f"{ep['host']}:{ep['remote_dir']}"
        ttk.Label(win, text="Zaznacz katalogi, które mają zostać pominięte w transferze\n"
                            "(kliknij nazwę lub spację; strzałka rozwija podkatalogi):").pack(
            anchor="w", padx=10, pady=(10, 2))
        ttk.Label(win, text=where, style="Muted.TLabel").pack(anchor="w", padx=10)
        status = tk.StringVar(value="Wczytywanie...")
        bottom = ttk.Frame(win)
        bottom.pack(side="bottom", fill="x", padx=10, pady=10)
        ttk.Label(win, textvariable=status, style="Muted.TLabel").pack(side="bottom", fill="x", padx=10)
        tf = ttk.Frame(win)
        tf.pack(fill="both", expand=True, padx=10, pady=6)
        sb = ttk.Scrollbar(tf)
        sb.pack(side="right", fill="y")
        ttk.Style().configure("Treeview", background=P["CARD"], fieldbackground=P["CARD"],
                              foreground=P["FG"], rowheight=24)
        tree = ttk.Treeview(tf, show="tree", selectmode="browse", yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True)
        sb.config(command=tree.yview)

        def label(rel):
            return ("☑  " if rel in checked else "☐  ") + posixpath.basename(rel)

        def close():
            c = st["client"]
            win.destroy()
            if c:
                threading.Thread(target=c.close, daemon=True).start()

        win.protocol("WM_DELETE_WINDOW", close)

        def run_bg(fn, on_ok):
            q = queue.Queue()

            def work():
                try:
                    q.put(("ok", fn()))
                except Exception as e:
                    q.put(("err", e))

            def poll():
                if not win.winfo_exists():
                    return
                try:
                    kind, val = q.get_nowait()
                except queue.Empty:
                    win.after(80, poll)
                    return
                if kind == "ok":
                    on_ok(val)
                else:
                    status.set(f"Błąd: {describe_ssh_error(val) if not is_local else val}")

            threading.Thread(target=work, daemon=True).start()
            poll()

        def list_subdirs(rel):
            if is_local:
                base = os.path.join(ep["local_dir"], *rel.split("/")) if rel else ep["local_dir"]
                with os.scandir(base) as it:
                    return sorted(e.name for e in it if e.is_dir(follow_symlinks=False))
            if st["sftp"] is None:
                st["client"] = open_ssh(ep, pw)
                st["sftp"] = st["client"].open_sftp()
            base = posixpath.join(ep["remote_dir"], rel) if rel else ep["remote_dir"]
            return sorted(a.filename for a in st["sftp"].listdir_attr(base) if stat.S_ISDIR(a.st_mode))

        def add_nodes(parent, rel, names):
            for ch in tree.get_children(parent):
                if tree.item(ch, "tags") and "dummy" in tree.item(ch, "tags"):
                    tree.delete(ch)
            for n in names:
                r = f"{rel}/{n}" if rel else n
                if tree.exists(r):
                    continue
                tree.insert(parent, "end", iid=r, text=label(r), open=False)
                tree.insert(r, "end", iid=r + "\x1fd", text="…", tags=("dummy",))
            status.set(f"{len(checked)} zaznaczonych do pominięcia." if names or parent
                       else "Brak podkatalogów.")

        def load(parent, rel):
            status.set("Wczytywanie...")
            run_bg(lambda: list_subdirs(rel), lambda names: add_nodes(parent, rel, names))

        def on_open(_=None):
            iid = tree.focus()
            kids = tree.get_children(iid)
            if iid and len(kids) == 1 and "dummy" in (tree.item(kids[0], "tags") or ()):
                load(iid, iid)

        def toggle(iid):
            if not iid or iid.endswith("\x1fd"):
                return
            checked.symmetric_difference_update({iid})
            tree.item(iid, text=label(iid))
            status.set(f"{len(checked)} zaznaczonych do pominięcia.")

        def on_click(e):
            iid = tree.identify_row(e.y)
            if iid and "indicator" not in tree.identify_element(e.x, e.y):
                tree.selection_set(iid)
                tree.focus(iid)
                toggle(iid)
                return "break"

        tree.bind("<<TreeviewOpen>>", on_open)
        tree.bind("<Button-1>", on_click)
        tree.bind("<space>", lambda e: (toggle(tree.focus()), "break")[1])

        def ok():
            # ukryte (niezaładowane) zaznaczenia zostają; zbędne podkatalogi zaznaczonych katalogów odpadają
            keep = sorted(d for d in checked if not any(d.startswith(o + "/") for o in checked))
            dirs_var.set("\n".join(keep))
            close()

        def clear():
            checked.clear()
            for iid in tree.get_children(""):
                refresh(iid)
            status.set("0 zaznaczonych do pominięcia.")

        def refresh(iid):
            if not iid.endswith("\x1fd"):
                tree.item(iid, text=label(iid))
            for ch in tree.get_children(iid):
                refresh(ch)

        ttk.Button(bottom, text="OK", command=ok).pack(side="right")
        ttk.Button(bottom, text="Anuluj", command=close).pack(side="right", padx=6)
        ttk.Button(bottom, text="Odznacz wszystkie", command=clear).pack(side="left")
        load("", "")

    # ----- konfiguracje: wybór / zapis / usuwanie -----
    sel = {"v": ""}  # ostatnio wczytana konfiguracja (do cofnięcia wyboru po złym haśle)

    def on_select(_=None):
        name = combo.get()
        if name in configs:
            if not require_password(f"Wczytanie konfiguracji „{name}”."):
                combo.set(sel["v"])
                return
            sel["v"] = name
            apply_cfg(name, configs[name])

    combo.bind("<<ComboboxSelected>>", on_select)

    def save(new_name=None):
        name = (new_name or name_var.get()).strip()
        if not name:
            messagebox.showwarning(APP_NAME, "Podaj nazwę konfiguracji.")
            return
        if name in configs and not require_password(f"Nadpisanie konfiguracji „{name}”."):
            return
        cfg = current_cfg()
        configs[name] = cfg
        save_configs(configs)
        for r in ROLES:
            if cfg[r]["type"] == "server":
                set_password(name, r, cfg[r]["user"], cfg[r]["host"], V[r]["password"].get())
        name_var.set(name)
        combo["values"] = sorted(configs)
        combo.set(name)
        sel["v"] = name
        log(f"Zapisano konfigurację „{name}”."
            + ("" if keyring else " (hasła nie są zapisywane - brak modułu keyring)"))

    def save_as():
        name = simpledialog.askstring(APP_NAME, "Nowa nazwa konfiguracji:", initialvalue=name_var.get())
        if name:
            save(name)

    def delete():
        name = combo.get()
        if name in configs and messagebox.askyesno(APP_NAME, f"Usunąć „{name}”?") \
                and require_password(f"Usunięcie konfiguracji „{name}”."):
            del configs[name]
            save_configs(configs)
            combo["values"] = sorted(configs)
            combo.set("")
            sel["v"] = ""

    def export_cfgs():
        if not configs:
            messagebox.showinfo(APP_NAME, "Nie ma jeszcze zapisanych konfiguracji do wyeksportowania.")
            return
        if not require_password("Eksport konfiguracji."):
            return
        pws, phrase = {}, None
        for name, cfg in configs.items():
            for r in ROLES:
                if cfg[r]["type"] == "server":
                    pw = get_password(name, r, cfg[r]["user"], cfg[r]["host"])
                    if pw:
                        pws.setdefault(name, {})[r] = pw
        if pws and messagebox.askyesno(
                APP_NAME, "Dołączyć do pliku hasła do serwerów?\n\n"
                          "Zostaną zaszyfrowane hasłem, które teraz podasz - bez niego nie da się ich odczytać.\n"
                          "Nie - plik będzie bez haseł.", icon="question", default="no"):
            phrase = simpledialog.askstring(
                APP_NAME, f"Hasło do pliku (min. {MIN_PASSWORD} znaki).\nZapamiętaj je - będzie potrzebne przy imporcie:",
                show="*", parent=root)
            if phrase is None:
                return
            if len(phrase) < MIN_PASSWORD:
                messagebox.showwarning(APP_NAME, f"Hasło musi mieć co najmniej {MIN_PASSWORD} znaki.")
                return
            if simpledialog.askstring(APP_NAME, "Powtórz hasło do pliku:", show="*", parent=root) != phrase:
                messagebox.showwarning(APP_NAME, "Hasła się różnią - eksport przerwany.")
                return
        path = filedialog.asksaveasfilename(
            title="Eksportuj konfiguracje", defaultextension=".json", initialfile="smarttransftp-konfiguracje.json",
            filetypes=[("Konfiguracje SmartTransFTP", "*.json"), ("Wszystkie pliki", "*.*")])
        if not path:
            return
        try:
            n = export_configs(path, configs, passwords=pws if phrase else None, passphrase=phrase)
        except ImportError:
            messagebox.showerror(APP_NAME, "Brak modułu cryptography - nie można zaszyfrować haseł.")
            return
        except OSError as e:
            messagebox.showerror(APP_NAME, f"Nie udało się zapisać pliku:\n{e}")
            return
        log(f"Wyeksportowano konfiguracje ({n}) do: {path}. "
            + ("Hasła do serwerów są w pliku zaszyfrowane." if phrase else "Hasła do serwerów nie są w pliku."))

    def import_cfgs():
        path = filedialog.askopenfilename(
            title="Importuj konfiguracje",
            filetypes=[("Konfiguracje SmartTransFTP", "*.json"), ("Wszystkie pliki", "*.*")])
        if not path:
            return
        try:
            incoming = read_import_file(path)
        except ValueError as e:
            messagebox.showerror(APP_NAME, str(e))
            return
        clash = sorted(n for n in incoming if n in configs)
        overwrite = False
        if clash:
            shown = "\n".join(clash[:15]) + (f"\n… i {len(clash) - 15} więcej" if len(clash) > 15 else "")
            ans = messagebox.askyesnocancel(
                APP_NAME, f"Konfiguracje o tych nazwach już istnieją ({len(clash)}):\n\n{shown}\n\n"
                          "Tak - nadpisz je\nNie - pomiń je i dodaj tylko nowe\nAnuluj - przerwij import",
                icon="warning", default="no")
            if ans is None:
                return
            overwrite = ans
            if overwrite and not require_password("Nadpisanie konfiguracji przy imporcie."):
                return
        pws = {}
        if import_has_passwords(path):
            while True:
                phrase = simpledialog.askstring(
                    APP_NAME, "Plik zawiera zaszyfrowane hasła do serwerów.\n\n"
                              "Podaj hasło do pliku (Anuluj - importuj bez haseł):", show="*", parent=root)
                if phrase is None:
                    break
                try:
                    pws = read_import_passwords(path, phrase)
                    break
                except ValueError as e:
                    messagebox.showwarning(APP_NAME, str(e))
        added = skipped = saved_pw = 0
        for name, cfg in incoming.items():
            if name in configs and not overwrite:
                skipped += 1
                continue
            configs[name] = cfg
            added += 1
            for r in ROLES:
                if cfg[r]["type"] == "server" and pws.get(name, {}).get(r):
                    set_password(name, r, cfg[r]["user"], cfg[r]["host"], pws[name][r])
                    saved_pw += 1
        if added:
            save_configs(configs)
            combo["values"] = sorted(configs)
        log(f"Zaimportowano konfiguracje: {added}" + (f", pominięto istniejące: {skipped}" if skipped else "")
            + (f". Zapisano hasła do serwerów: {saved_pw}." if saved_pw
               else ". Hasła do serwerów trzeba wpisać ponownie i zapisać konfigurację."))

    # ----- logi i transfer -----
    def log(text):
        from datetime import datetime
        tag = ("err" if text.startswith("BŁĄD") else "ok" if text.startswith(("Gotowe", "OK"))
               else "warn" if text.startswith("Uwaga") else "")
        logbox.config(state="normal")
        logbox.insert("end", datetime.now().strftime("%H:%M:%S  "), "time")
        logbox.insert("end", text + "\n", tag)
        logbox.see("end")
        logbox.config(state="disabled")

    def show_overwrite(where, names, changed=False):
        """Krzykliwe ostrzeżenie o nadpisaniu plików. Zwraca True tylko po świadomym potwierdzeniu."""
        red, dark = "#dc2626", "#7f1d1d"
        win = tk.Toplevel(root)
        win.title(APP_NAME + " - UWAGA")
        win.transient(root)
        win.configure(bg="#fff1f2")
        win.minsize(520, 0)
        result = {"v": False}
        band = tk.Frame(win, bg=red)
        band.pack(fill="x")
        title = "PLIKI ZOSTANĄ NADPISANE" if changed else "KATALOG DOCELOWY NIE JEST PUSTY"
        tk.Label(band, text="⚠  UWAGA!  " + title, bg=red, fg="#ffffff",
                 font=("Segoe UI", 15, "bold"), padx=18, pady=14).pack(anchor="w")
        body = tk.Frame(win, bg="#fff1f2", padx=20, pady=14)
        body.pack(fill="both", expand=True)
        headline = "TE PLIKI RÓŻNIĄ SIĘ OD ŹRÓDŁA:" if changed else "PLIKI MOGĄ ZOSTAĆ NADPISANE!"
        tk.Label(body, text=headline, bg="#fff1f2", fg=red,
                 font=("Segoe UI", 14, "bold")).pack(anchor="w")
        tk.Label(body, text="Istniejące pliki o tych samych nazwach zostaną zastąpione\n"
                            "nowymi i nie będzie można ich odzyskać.",
                 bg="#fff1f2", fg=dark, font=("Segoe UI", 10, "bold"), justify="left").pack(anchor="w", pady=(2, 10))
        tk.Label(body, text=where, bg="#fff1f2", fg="#111827", font=("Consolas", 10, "bold"),
                 wraplength=480, justify="left").pack(anchor="w")
        count = "Plików do nadpisania" if changed else "Elementów w katalogu"
        tk.Label(body, text=f"{count}: {len(names)}", bg="#fff1f2", fg=dark,
                 font=("Segoe UI", 10)).pack(anchor="w", pady=(2, 4))
        lst = tk.Text(body, height=min(8, len(names)), width=60, bg="#ffffff", fg="#111827",
                      relief="solid", bd=1, font=("Consolas", 9))
        lst.insert("1.0", "\n".join(names[:200]) + (f"\n… i {len(names) - 200} więcej" if len(names) > 200 else ""))
        lst.configure(state="disabled")
        lst.pack(fill="x")
        btns = tk.Frame(win, bg="#fff1f2", padx=20)
        btns.pack(fill="x", pady=(0, 16))

        def close(val):
            result["v"] = val
            win.destroy()
        cancel = tk.Button(btns, text="ANULUJ", font=("Segoe UI", 11, "bold"),
                           bg="#16a34a", fg="#ffffff", activebackground="#15803d", activeforeground="#ffffff",
                           relief="flat", bd=0, padx=18, pady=10, cursor="hand2",
                           command=lambda: close(False))
        cancel.pack(side="right")
        tk.Button(btns, text="Nadpisz i kontynuuj", font=("Segoe UI", 10, "bold"),
                  bg=red, fg="#ffffff", activebackground=dark, activeforeground="#ffffff",
                  relief="flat", bd=0, padx=14, pady=10, cursor="hand2",
                  command=lambda: close(True)).pack(side="right", padx=(0, 10))
        win.protocol("WM_DELETE_WINDOW", lambda: close(False))
        win.bind("<Escape>", lambda e: close(False))
        center(win)
        win.grab_set()
        cancel.focus_set()
        try:
            win.bell()
        except Exception:
            pass
        win.wait_window()
        return result["v"]

    def pump():
        try:
            while True:
                kind, val = msgs.get_nowait()
                if kind == "log":
                    log(val)
                elif kind == "progress":
                    send_btn.set_progress(val)
                elif kind == "check":
                    role, token, ok, quiet, text, dir_ok, dir_text = val
                    if token == chk[role]["token"]:
                        set_state(role, "ok" if ok else "bad")
                        if not (quiet and ok):
                            log(text)
                        if ok:
                            set_dir(role, "idle" if dir_ok is None else "ok" if dir_ok else "bad")
                            if dir_text:
                                log(dir_text)
                elif kind == "ask":
                    text, kw, ev, res = val
                    if kw.get("danger"):
                        res["v"] = show_overwrite(kw["where"], kw["names"], kw.get("changed", False))
                        ev.set()
                        continue
                    res["v"] = messagebox.askyesno(APP_NAME, text, icon="warning", default="no", parent=root)
                    ev.set()
                elif kind == "update":
                    show_updates(info=val)
                elif kind == "done":
                    running["cancel"] = None
                    stop_btn.grid_remove()
                    send_btn.set_busy(False)
                    send_btn.set_done(bool(val))
        except queue.Empty:
            pass
        root.after(100, pump)

    def stop():
        token = running["cancel"]
        if not token or token.is_set():
            return
        if token.request_stop():
            stop_btn.configure(state="disabled", text="Przerywanie...", cursor="arrow")
            log("Uwaga: przerywam transfer...")
            return
        log("Uwaga: przerwę po wysłaniu bieżącego pliku. „Przerwij natychmiast” urwie go w połowie.")
        stop_btn.configure(state="disabled", text="Przerwij natychmiast", cursor="arrow")

        def arm():  # krótka blokada, żeby dwuklik nie urwał pliku
            if running["cancel"] is token and not token.is_set():
                stop_btn.configure(state="normal", cursor="hand2")
        root.after(700, arm)

    def send():
        if send_btn.done:
            # pierwsze kliknięcie po zakończeniu tylko przywraca napis TRANSFERUJ (bez hasła);
            # transfer rusza przy kolejnym kliknięciu
            send_btn.set_done(False)
            return
        if not require_password("Rozpoczęcie transferu."):
            return
        cfg = current_cfg()
        if cfg["source"]["type"] == "local" and cfg["target"]["type"] == "local":
            messagebox.showinfo(
                APP_NAME,
                "Dysk → dysk? Do tego SmartTransFTP nie jest potrzebny.\n\n"
                "Skopiuj katalog w Eksploratorze (Ctrl+C, Ctrl+V) i radź sobie sam ;)")
            return
        for role, label in (("source", "ŹRÓDŁO"), ("target", "CEL")):
            ep = cfg[role]
            need = ["local_dir"] if ep["type"] == "local" else ["host", "user", "remote_dir"]
            missing = [k for k in need if not ep[k]]
            if missing:
                messagebox.showwarning(APP_NAME, f"{label}: uzupełnij " + ", ".join(missing))
                return
        send_btn.set_busy(True)
        token = running["cancel"] = CancelToken()
        stop_btn.configure(state="normal", text="✖  Przerwij", cursor="hand2")
        stop_btn.grid()
        pws = {r: V[r]["password"].get() for r in ROLES}

        def ask(text, **kw):
            ev, res = threading.Event(), {"v": False}
            msgs.put(("ask", (text, kw, ev, res)))
            ev.wait()
            return res["v"]

        def work():
            success = False
            try:
                deploy(cfg, pws, lambda t: msgs.put(("log", t)),
                       lambda p: msgs.put(("progress", p)), ask, token)
                success = True
            except Cancelled as e:
                msgs.put(("log", f"Uwaga: {e}"))
            except Exception as e:
                msgs.put(("log", f"BŁĄD: {e}"))
            finally:
                msgs.put(("done", success))

        threading.Thread(target=work, daemon=True).start()

    for r in ROLES:
        for key in ("type", "host", "port", "user", "password", "key_file", "proto"):
            V[r][key].trace_add("write", lambda *a, role=r: schedule_check(role))
        V[r]["remote_dir"].trace_add("write", lambda *a, role=r: schedule_check(role, quiet=True))
        for key in ("type", "local_dir"):
            V[r][key].trace_add("write", lambda *a: update_send_state())

    for _v in (excl_var, dirs_var, name_var):
        _v.trace_add("write", lambda *a: send_btn.set_done(False))
    for r in ROLES:
        for key in list(EP_KEYS) + ["password"]:
            V[r][key].trace_add("write", lambda *a: send_btn.set_done(False))
    apply_theme(ui["mode"])
    update_send_state()
    pump()
    log(f"{APP_NAME} {APP_VERSION}")
    root.after(1500, startup_update_check)
    try:  # minimalny rozmiar okna: całość + co najmniej 3 wiersze logów
        root.update_idletasks()
        root.minsize(min(max(1100, root.winfo_reqwidth()), root.winfo_screenwidth() - 40), root.winfo_reqheight())
    except Exception:
        pass
    root.mainloop()


if __name__ == "__main__":
    run_gui()
