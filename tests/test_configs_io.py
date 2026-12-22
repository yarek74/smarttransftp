"""Testy eksportu/importu konfiguracji (bez paramiko i tkinter)."""
import importlib.util
import json
import os
import sys
import tempfile
import types

for name in ("paramiko", "keyring"):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.modules["paramiko"].AuthenticationException = Exception
sys.modules["paramiko"].SSHClient = object
sys.modules.setdefault("tkinter", types.ModuleType("tkinter"))
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("st", os.path.join(HERE, "..", "smarttransftp.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

tmp = tempfile.mkdtemp()


def p(name):
    return os.path.join(tmp, name)


srv = {**m.default_ep("server"), "host": "ftp.example.pl", "user": "jan", "remote_dir": "/www"}
loc = {**m.default_ep("local"), "local_dir": "C:\\strona"}
cfgs = {"Strona żółć": m.normalize_cfg({"source": loc, "target": srv, "exclude": "*.log",
                                         "exclude_dirs": ["cache"], "advanced": {"pack": False}}),
        "Druga": m.normalize_cfg({"source": srv, "target": loc})}

# eksport -> import: te same dane, polskie znaki, bez haseł
assert m.export_configs(p("a.json"), cfgs) == 2
back = m.read_import_file(p("a.json"))
assert back == cfgs, back
assert "password" not in open(p("a.json"), encoding="utf-8").read()

# eksport wybranych nazw
assert m.export_configs(p("b.json"), cfgs, ["Druga", "nie ma"]) == 1
assert list(m.read_import_file(p("b.json"))) == ["Druga"]

# zwykły configs.json (bez opakowania) też się wczyta, także stary format jednego serwera
old = {"Stara": {"host": "h", "user": "u", "remote_dir": "/x", "local_dir": "D:\\a"}, "Nowa": cfgs["Druga"]}
json.dump(old, open(p("c.json"), "w", encoding="utf-8"))
got = m.read_import_file(p("c.json"))
assert got["Stara"]["target"]["host"] == "h" and got["Stara"]["source"]["local_dir"] == "D:\\a"
assert set(got) == {"Stara", "Nowa"}

# BOM jest tolerowany
open(p("d.json"), "w", encoding="utf-8-sig").write(json.dumps({"configs": {"X": cfgs["Druga"]}}))
assert list(m.read_import_file(p("d.json"))) == ["X"]

# zły plik: śmieci, zła struktura, pusta lista, brak pliku
for bad in ("to nie json", "[1, 2]", '{"configs": {}}', '{"A": 5, "B": {"foo": 1}}'):
    open(p("e.json"), "w", encoding="utf-8").write(bad)
    try:
        m.read_import_file(p("e.json"))
    except ValueError:
        pass
    else:
        raise AssertionError("powinien być ValueError dla: " + bad)
try:
    m.read_import_file(p("brak.json"))
except ValueError:
    pass
else:
    raise AssertionError("brak pliku powinien dać ValueError")

# hasła: szyfrowane hasłem do pliku, w pliku nie ma ich jawnie
pws = {"Strona żółć": {"target": "tajne-Hasło!1"}, "Druga": {"source": "inne", "target": ""}, "Obca": {"target": "x"}}
m.export_configs(p("f.json"), cfgs, passwords=pws, passphrase="klucz123")
txt = open(p("f.json"), encoding="utf-8").read()
assert "tajne" not in txt and "inne" not in txt and m.import_has_passwords(p("f.json"))
assert m.read_import_file(p("f.json")) == cfgs
assert m.read_import_passwords(p("f.json"), "klucz123") == {"Strona żółć": {"target": "tajne-Hasło!1"},
                                                            "Druga": {"source": "inne"}}
# złe hasło do pliku
try:
    m.read_import_passwords(p("f.json"), "zle-haslo")
except ValueError as e:
    assert "Nieprawidłowe" in str(e)
else:
    raise AssertionError("złe hasło powinno dać ValueError")
# bez passphrase hasła nie trafiają do pliku; plik bez haseł nie ma sekcji
m.export_configs(p("g.json"), cfgs, passwords=pws)
assert "passwords" not in open(p("g.json"), encoding="utf-8").read() and not m.import_has_passwords(p("g.json"))
assert m.read_import_passwords(p("g.json"), "cokolwiek") == {}
# uszkodzona sekcja haseł
raw = json.load(open(p("f.json"), encoding="utf-8"))
raw["passwords"]["data"] = "śmieci"
json.dump(raw, open(p("h.json"), "w", encoding="utf-8"))
try:
    m.read_import_passwords(p("h.json"), "klucz123")
except ValueError:
    pass
else:
    raise AssertionError("uszkodzone dane powinny dać ValueError")

print("OK")
