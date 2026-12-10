"""Test przycisku „Przerwij” na każdym etapie (atrapy serwerów; bez paramiko i tkinter)."""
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

SRC = tempfile.mkdtemp()
for i in range(5):
    open(os.path.join(SRC, f"f{i}.txt"), "w").write("x" * 100000)
LOCAL = {**m.default_ep("local"), "local_dir": SRC}
SERVER = {**m.default_ep("server"), "host": "h", "user": "u", "remote_dir": "/dst"}


def run(cfg, token, trigger=None, expect_log=()):
    """Uruchamia deploy, przerywa (trigger w logu albo już ustawiony token) i zwraca logi."""
    logs = []

    def log(text):
        logs.append(text)
        if trigger and trigger in text:
            threading.Timer(0.3, token.cancel).start()
    started = time.time()
    try:
        m.deploy(cfg, {"source": "p", "target": "p"}, log, lambda p: None, lambda *a, **k: True, token)
    except m.Cancelled:
        pass
    else:
        raise AssertionError("brak przerwania:\n" + "\n".join(logs))
    assert time.time() - started < 5, "przerwanie trwało za długo"
    for text in expect_log:
        assert any(text in line for line in logs), (text, logs)
    return logs


def cfg(source=LOCAL, target=SERVER, pack=True):
    return {"source": source, "target": target, "exclude": "", "exclude_dirs": [],
            "advanced": {**m.DEFAULT_ADV, "pack": pack}}


# 1) pakowanie i rozpakowanie lokalne; pliki tymczasowe znikają
def temps():
    return {n for n in os.listdir(tempfile.gettempdir()) if n.startswith("smarttransftp_")}


before = temps()
token = m.CancelToken()
token.cancel()
dst = tempfile.mkdtemp()
run(cfg(target={**m.default_ep("local"), "local_dir": dst}), token, expect_log=["nie zostały zmienione"])
assert not os.listdir(dst) and temps() == before
arc = m.make_zip(SRC, [], lambda t: None)
with zipfile.ZipFile(arc) as zf:
    assert zf.testzip() is None and len(zf.namelist()) == 5
try:
    m.extract_local(arc, dst, token)
except m.Cancelled:
    pass
assert not os.listdir(dst)
os.remove(arc)
print("pakowanie/rozpakowanie lokalne OK")

# 2) łączenie z serwerem, który milczy (prawdziwe gniazdo, FTP)
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(5)
silent = {**SERVER, "host": "127.0.0.1", "port": str(srv.getsockname()[1]), "proto": "ftp"}
run(cfg(target=silent), m.CancelToken(), trigger="Łączenie z celem", expect_log=["łączenie z celem"])
print("łączenie OK")


# 3) atrapa serwera SSH: zawieszone polecenia i wysyłka
class Out(io.BytesIO):
    def __init__(self, data, hang):
        super().__init__(data)
        self.channel, self.hang = self, hang

    def readline(self):
        return super().readline().decode()

    def read(self):
        if self.hang:
            self.hang.wait(30)
        return super().read()

    def recv_exit_status(self):
        return 0

    def write(self, data):
        pass

    def shutdown_write(self):
        pass


class Fake:
    def __init__(self, hang_cmd=None, hang_put=False, exec_ok=True):
        self.hang_cmd, self.hang_put, self.exec_ok = hang_cmd, hang_put, exec_ok
        self.commands, self.removed, self.dead, self.puts = [], [], threading.Event(), 0

    def client(self):
        server = self

        class Sftp:
            def stat(self, path):
                return types.SimpleNamespace(st_mode=0o040755)

            def listdir(self, path):
                return []

            def put(self, local, remote, callback=None):
                server.puts += 1
                if server.hang_put and (server.puts > 1 or remote.endswith(".zip")):
                    for step in range(300):
                        time.sleep(0.05)
                        callback(step, 300)

            def remove(self, path):
                server.removed.append(path)

            def chmod(self, *a):
                pass

            utime = mkdir = chmod

            def close(self):
                pass

        class Client:
            def exec_command(self, cmd):
                if not server.exec_ok:
                    raise Exception("Administratively prohibited")
                server.commands.append(cmd)
                hang = server.dead if server.hang_cmd and server.hang_cmd in cmd else None
                data = b"4242\n" if "echo $$" in cmd else b"/tmp/smarttransftp_abc.tgz\n" if "mktemp" in cmd else b""
                return Out(b"", None), Out(data, hang), Out(b"", None)

            def open_sftp(self):
                return Sftp()

            def get_transport(self):
                return None

            def close(self):
                pass
        return Client()


def use(fake):
    m.open_ssh = lambda ep, password, timeout=20: fake.client()
    return fake


ARC = "/dst/_smarttransftp_upload.zip"
fake = use(Fake(hang_put=True))
run(cfg(), m.CancelToken(), trigger="Wysyłanie archiwum", expect_log=["nie zostały zmienione", "Usunięto plik"])
assert f"rm -f {ARC}" in fake.commands and not any("unzip" in c for c in fake.commands), fake.commands
print("wysyłka archiwum OK")

fake = use(Fake(hang_cmd="unzip"))
run(cfg(), m.CancelToken(), trigger="Rozpakowywanie na serwerze", expect_log=["tylko częściowo"])
assert "kill 4242" in fake.commands and f"rm -f {ARC}" in fake.commands, fake.commands
assert fake.commands.index("kill 4242") < fake.commands.index(f"rm -f {ARC}")
print("rozpakowanie na serwerze OK")

fake = use(Fake(hang_cmd="tar -czf"))
run(cfg(source={**SERVER, "remote_dir": "/src"}), m.CancelToken(), trigger="Pakowanie katalogu na serwerze")
assert "kill 4242" in fake.commands and "rm -f /tmp/smarttransftp_abc.tgz" in fake.commands, fake.commands
print("pakowanie na serwerze źródłowym OK")

fake = use(Fake(hang_put=True, exec_ok=False))
run(cfg(pack=False), m.CancelToken(), trigger="pojedynczo",
    expect_log=["Wysłano w całości 1 z 5", "tylko częściowo: /dst/f"])
assert not fake.removed  # plików strony nie kasujemy
print("pliki pojedynczo OK")


# 4) pierwsze kliknięcie czeka na koniec bieżącego pliku, drugie przerywa natychmiast
def two_step(clicks):
    token, results = m.CancelToken(), []

    class Slow(Fake):
        def client(self):
            client = super().client()
            sftp = client.open_sftp()

            def put(local, remote, callback=None):
                self.puts += 1
                if self.puts == 2:
                    results.extend(token.request_stop() for _ in range(clicks))
                    callback(1, 2)
                    self.done = remote
            sftp.put = put
            client.open_sftp = lambda: sftp
            return client

    fake = use(Slow(exec_ok=False))
    fake.done = None
    logs = run(cfg(pack=False), token)
    return fake, results, logs


fake, results, logs = two_step(1)
assert results == [False] and fake.done and fake.puts == 2, (results, fake.puts, logs)
assert any("Wysłano w całości 2 z 5" in t for t in logs) and not any("ten plik" in t for t in logs), logs
fake, results, logs = two_step(2)
assert results == [False, True] and fake.puts == 2, (results, logs)
assert any("Wysłano w całości 1 z 5" in t for t in logs) and any("ten plik" in t for t in logs), logs
assert m.CancelToken().request_stop() is True  # poza wysyłaniem pliku: od razu
print("dwustopniowe przerywanie OK")
