"""Zerwana sesja w trakcie wysyłania pojedynczych plików: program łączy się od nowa i kończy transfer."""
import importlib.util, os, sys, tempfile, types

for name in ("paramiko", "keyring"):
    sys.modules[name] = types.ModuleType(name)
sys.modules["paramiko"].AuthenticationException = Exception
sys.modules["paramiko"].SSHClient = object
sys.modules["tkinter"] = types.ModuleType("tkinter")
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("st", os.path.join(HERE, "..", "smarttransftp.py"))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.RETRY_PAUSE = 0

state = {"ops": 0, "drop_every": 7, "dead_connects": 0, "connects": 0}
done = {}


class Sftp:
    def __init__(self):
        self.dead = False

    def _op(self):
        state["ops"] += 1
        if self.dead or state["ops"] % state["drop_every"] == 0:
            self.dead = True
            raise EOFError()

    def stat(self, path):
        self._op()
        if path != ".":
            raise IOError("brak")

    def mkdir(self, path):
        self._op()

    def chmod(self, path, mode):
        self._op()

    def utime(self, path, times):
        self._op()

    def put(self, local, remote, callback=None):
        self._op()
        done[remote] = open(local).read()

    def close(self):
        pass


class Client:
    def open_sftp(self):
        return Sftp()

    def close(self):
        pass


def open_ssh(ep, password, timeout=15):
    state["connects"] += 1
    if state["connects"] == 2 and state["dead_connects"]:  # pierwsze ponowne łączenie też się nie udaje
        state["dead_connects"] = 0
        raise OSError("chwilowo niedostępny")
    return Client()


m.open_ssh = open_ssh
src = tempfile.mkdtemp()
os.makedirs(os.path.join(src, "d"))
names = [f"d/f{i}.txt" for i in range(20)]
for n in names:
    open(os.path.join(src, *n.split("/")), "w").write(n)
mtimes = {}
arc = m.make_zip(src, [], lambda t: None, (), mtimes)


def upload(logs):
    conn = m.Conn({**m.default_ep("server"), "host": "h"}, "p", logs.append)
    m.upload_via_sftp(conn, arc, "/dst", names, ["d"], "770", "660", logs.append, lambda p: None, mtimes)


state["dead_connects"] = 1
logs = []
upload(logs)
assert done == {f"/dst/{n}": n for n in names}, sorted(done)
assert any("łączę ponownie" in t for t in logs) and any("plików źródłowych: 20" in t for t in logs), logs
print("zerwane sesje OK, połączeń:", state["connects"])

# serwer nie wraca: po UPLOAD_TRIES próbach błąd, z informacją ile się udało
state.update(ops=0, drop_every=1, connects=0)
logs = []
try:
    upload(logs)
except EOFError:
    pass
else:
    raise AssertionError("brak błędu")
assert state["connects"] == m.UPLOAD_TRIES, state
print("limit prób OK")
os.remove(arc)
