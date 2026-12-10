"""Testy logiki aktualizacji (bez sieci, bez paramiko i tkinter)."""
import hashlib
import importlib.util
import io
import json
import os
import sys
import types
import urllib.error

for name in ("paramiko", "keyring"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["paramiko"].AuthenticationException = Exception
sys.modules["paramiko"].SSHClient = object
sys.modules.setdefault("tkinter", types.ModuleType("tkinter"))
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("st", os.path.join(HERE, "..", "smarttransftp.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class Resp(io.BytesIO):
    def __init__(self, data, headers=None):
        super().__init__(data)
        self.headers = headers or {}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def fake_release(tag, payload=b"X" * 1000, name="SmartTransFTP-setup.exe", good_hash=True):
    digest = "sha256:" + (hashlib.sha256(payload).hexdigest() if good_hash else "0" * 64)
    return {"tag_name": tag, "html_url": "https://github.com/yarek74/smarttransftp/releases/tag/" + tag,
            "body": "Nowości", "draft": False, "prerelease": False,
            "assets": [{"name": "notes.txt", "browser_download_url": "x", "size": 1},
                       {"name": name, "size": len(payload), "digest": digest,
                        "browser_download_url": m.UPDATE_DL_PREFIX + tag + "/" + name}]}


def serve(release):
    m.urllib.request.urlopen = lambda req, timeout=None: Resp(json.dumps(release).encode())


# parse_version
assert m.parse_version("v1.13") == (1, 13) and m.parse_version("1.9") == (1, 9)
assert m.parse_version("1.13") > m.parse_version("1.9") and m.parse_version("v2.0") > m.parse_version("1.99")
assert m.parse_version("beta") is None and m.parse_version("") is None and m.parse_version(None) is None

# nowsza / ta sama / starsza
cur = m.parse_version(m.APP_VERSION)
newer = "v%d.%02d" % (cur[0], cur[1] + 1)
serve(fake_release(newer))
info = m.check_update()
assert info and info["version"] == f"{cur[0]}.{cur[1] + 1}" and info["name"] == "SmartTransFTP-setup.exe"
assert info["sha256"] and info["url"].startswith(m.UPDATE_DL_PREFIX)
serve(fake_release("v" + m.APP_VERSION))
assert m.check_update() is None
serve(fake_release("v0.01"))
assert m.check_update() is None
serve({"tag_name": "nie-wersja", "assets": []})
assert m.check_update() is None
rel = fake_release(newer)
rel["prerelease"] = True
serve(rel)
assert m.check_update() is None

# błędy -> komunikaty
assert "nie znaleziono wydań" in m.describe_update_error(urllib.error.HTTPError("u", 404, "nf", {}, None))
assert "limit" in m.describe_update_error(urllib.error.HTTPError("u", 403, "forbidden", {}, None))
assert "internet" in m.describe_update_error(urllib.error.URLError("brak"))

# pobieranie: poprawne
payload = b"INSTALATOR" * 500
serve(fake_release(newer, payload))
info = m.check_update()
m.urllib.request.urlopen = lambda req, timeout=None: Resp(payload, {"Content-Length": str(len(payload))})
pcts = []
path = m.download_installer(info, pcts.append)
assert open(path, "rb").read() == payload and pcts and pcts[-1] == 100.0
os.remove(path)

# pobieranie: zła suma kontrolna -> plik usunięty
serve(fake_release(newer, payload, good_hash=False))
info = m.check_update()
m.urllib.request.urlopen = lambda req, timeout=None: Resp(payload, {"Content-Length": str(len(payload))})
try:
    m.download_installer(info)
    raise SystemExit("BŁĄD: zła suma nie została wykryta")
except RuntimeError as e:
    assert "SHA-256" in str(e)
assert not os.path.exists(os.path.join(m.tempfile.gettempdir(), f"SmartTransFTP-setup-{info['version']}.exe"))

# pobieranie: niekompletny plik
serve(fake_release(newer, payload))
info = m.check_update()
m.urllib.request.urlopen = lambda req, timeout=None: Resp(payload[:100], {"Content-Length": "100"})
try:
    m.download_installer(info)
    raise SystemExit("BŁĄD: niekompletny plik przyjęty")
except RuntimeError as e:
    assert "niekompletny" in str(e)

# pobieranie: obcy adres odrzucony
try:
    m.download_installer({"url": "https://evil.example/setup.exe", "version": "9.99"})
    raise SystemExit("BŁĄD: obcy adres przyjęty")
except RuntimeError as e:
    assert "nieprawidłowy adres" in str(e)

print("OK: testy aktualizacji przeszły")
