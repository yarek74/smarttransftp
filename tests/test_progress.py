"""Test postępu transferu: Meter i ProgressModel (bez paramiko i tkinter)."""
import importlib.util, io, os, socket, sys, tempfile, threading, time, types, zipfile

for name in ("paramiko", "keyring"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["paramiko"].AuthenticationException = Exception
sys.modules["paramiko"].SSHClient = object
sys.modules["tkinter"] = types.ModuleType("tkinter")
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("st", os.path.join(HERE, "..", "smarttransftp.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

clock = [0.0]
seen = []
meter = m.Meter(seen.append, clock=lambda: clock[0])
MB = 1024 * 1024
model = m.ProgressModel()


def view():
    model.update(seen[-1], clock[0])
    return model.view(clock[0])


# całość liczona w bajtach, osobno bieżący plik
meter.batch("Wysyłanie plików", 2, 100 * MB)
meter.file("maly.txt", 10 * MB)
meter.bytes(10 * MB, 10 * MB)
meter.file_done()
clock[0] = 1
meter.file("film.mp4", 90 * MB)
assert seen[-1]["name"] == "film.mp4"  # widoczny od razu, bez czekania na dane
view()
for second in (2, 3):
    clock[0] = second
    meter.bytes((second - 1) * 2 * MB, 90 * MB)
    line1, line2, overall, part = view()
assert line1 == "Wysyłanie plików  ·  CAŁOŚĆ 14%  ·  plik 2 z 2", line1
assert line2 == "film.mp4  —  4,0 MB / 90,0 MB  ·  2,0 MB/s", line2
assert abs(overall - 0.14) < 0.001 and abs(part - 4 / 90) < 0.001
# zawieszone połączenie
line2 = model.view(clock[0] + 20)[1]
assert line2.endswith("brak postępu od 20 s"), line2
meter.file_done()
assert seen[-1]["overall"] == 100.0
# etap bez mierzalnego postępu: czas trwania
meter.stage("Rozpakowywanie na serwerze")
view()
line1, line2, overall, part = model.view(clock[0] + 47)
assert line1 == "Rozpakowywanie na serwerze  ·  0:47" and not line2 and overall is None and part is None, line1
# częste wywołania nie zalewają okna
count = len(seen)
meter.batch("Wysyłanie archiwum", 1)
meter.file("a.zip", 1000)
for n in range(1, 1000):
    meter.bytes(n, 1000)
assert len(seen) - count <= 3, len(seen) - count
meter.bytes(1000, 1000)
assert seen[-1]["overall"] == 100.0
# pliki puste: całość według liczby plików
meter.batch("Wysyłanie plików", 4, 0)
meter.file("pusty", 0)
meter.file_done()
clock[0] += 1
meter.file("pusty2", 0)
assert seen[-1]["overall"] == 25.0, seen[-1]
print("postęp OK")

# cały transfer zgłasza etapy i bajty
src = tempfile.mkdtemp()
open(src + "/duzy.bin", "wb").write(os.urandom(3 * MB))
dst = tempfile.mkdtemp()
seen.clear()
m.deploy({"source": {**m.default_ep("local"), "local_dir": src},
          "target": {**m.default_ep("local"), "local_dir": dst}, "exclude": ""},
         {}, lambda t: None, seen.append)
stages = [i["stage"] for i in seen]
assert "Pakowanie plików" in stages and "Rozpakowywanie" in stages and stages[-1] == "Gotowe", stages
assert any(i["name"] == "duzy.bin" and i["done"] == 3 * MB for i in seen), seen
print("etapy OK")
