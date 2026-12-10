"""Test trybu „tylko zmienione pliki”: lokalny serwer FTP i atrapa SFTP (bez paramiko i tkinter)."""
import calendar, time, sys, types, threading, socketserver, os, tempfile, re, importlib.util
# atrapy brakujących modułów
for m in ("paramiko","keyring"):
    sys.modules[m]=types.ModuleType(m)
sys.modules["paramiko"].AuthenticationException=Exception
sys.modules["paramiko"].SSHClient=object
tk=types.ModuleType("tkinter"); sys.modules["tkinter"]=tk
HERE=os.path.dirname(os.path.abspath(__file__))
spec=importlib.util.spec_from_file_location("st",os.path.join(HERE,"..","smarttransftp.py"))
m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

# minimalny serwer FTP (pasywny), katalog root w tmp
ROOT=tempfile.mkdtemp()
os.makedirs(ROOT+"/site/sub"); open(ROOT+"/site/a.txt","w").write("A"); open(ROOT+"/site/sub/b.txt","w").write("BB")
class H(socketserver.StreamRequestHandler):
    def send(s,t): s.wfile.write((t+"\r\n").encode()); s.wfile.flush()
    def handle(s):
        cwd="/"; pasv=None; s.send("220 ok")
        def real(p): 
            p=p if p.startswith("/") else os.path.join(cwd,p)
            return os.path.normpath(ROOT+os.path.normpath(p))
        while True:
            l=s.rfile.readline().decode().strip()
            if not l: return
            c,_,a=l.partition(" "); c=c.upper()
            if c=="USER": s.send("331 pw")
            elif c=="PASS": s.send("230 ok" if a=="good" else "530 Login incorrect")
            elif c in("TYPE","NOOP"): s.send("200 ok")
            elif c=="PWD": s.send(f'257 "{cwd}"')
            elif c=="CWD":
                if os.path.isdir(real(a)): cwd=os.path.normpath(os.path.join(cwd,a)); s.send("250 ok")
                else: s.send("550 no")
            elif c=="SIZE":
                r=real(a); s.send(f"213 {os.path.getsize(r)}" if os.path.isfile(r) else "550 no")
            elif c=="MKD": os.mkdir(real(a)); s.send("257 ok")
            elif c=="DELE": os.remove(real(a)); s.send("250 ok")
            elif c=="SITE": s.send("200 chmod"); m.CHM.append(a)
            elif c=="MDTM":
                r=real(a); s.send("213 "+time.strftime("%Y%m%d%H%M%S",time.gmtime(os.path.getmtime(r))) if os.path.isfile(r) else "550 no")
            elif c=="MFMT":
                st_,_,pth=a.partition(" "); t=calendar.timegm(time.strptime(st_,"%Y%m%d%H%M%S"))
                os.utime(real(pth),(t,t)); s.send("213 Modify="+st_)
            elif c=="MLSD": s.send("500 no mlsd")
            elif c=="PASV":
                pasv=__import__("socket").socket(); pasv.bind(("127.0.0.1",0)); pasv.listen(1)
                pt=pasv.getsockname()[1]; s.send(f"227 Entering Passive Mode (127,0,0,1,{pt>>8},{pt&255})")
            elif c in("LIST","RETR","STOR"):
                s.send("150 go"); d,_=pasv.accept()
                if c=="LIST":
                    for n in sorted(os.listdir(real(cwd))):
                        p=os.path.join(real(cwd),n); isd=os.path.isdir(p)
                        d.sendall(f"{'d' if isd else '-'}rwxr-xr-x 1 u g {os.path.getsize(p)} Jan 01 12:00 {n}\r\n".encode())
                elif c=="RETR": d.sendall(open(real(a),"rb").read())
                else:
                    with open(real(a),"wb") as f:
                        while True:
                            b=d.recv(8192)
                            if not b: break
                            f.write(b)
                d.close(); pasv.close(); s.send("226 done")
            elif c=="QUIT": s.send("221 bye"); return
            else: s.send("502 no")
m.CHM=[]
srv=socketserver.ThreadingTCPServer(("127.0.0.1",0),H); srv.daemon_threads=True
port=srv.server_address[1]; threading.Thread(target=srv.serve_forever,daemon=True).start()

ep = {**m.default_ep("server"), "host": "127.0.0.1", "port": str(port), "user": "u", "proto": "ftp"}
src = tempfile.mkdtemp()
dst = ROOT + "/dst"
os.makedirs(dst)
OLD = 981173107


def write(base, rel, text, when=OLD):
    path = os.path.join(base, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.utime(path, (when, when))


for name in ("same.txt", "size.txt", "date.txt", "sub/deep.txt"):
    write(src, name, "abc")
write(dst, "extra.txt", "zostaje")
write(dst, "skip.log", "pomijany")


def transfer(remote="/dst"):
    cfg = {"source": {**m.default_ep("local"), "local_dir": src}, "target": {**ep, "remote_dir": remote},
           "exclude": "*.log", "exclude_dirs": [], "advanced": {**m.DEFAULT_ADV, "changed": True}}
    out, before = [], len(m.CHM)
    m.deploy(cfg, {"target": "good"}, out.append, lambda p: None, lambda *a, **k: True)
    sent = sorted(c.split("/dst/", 1)[1] for c in m.CHM[before:] if c.startswith("CHMOD 660"))
    return sent, out


sent, out = transfer()
assert sent == ["date.txt", "same.txt", "size.txt", "sub/deep.txt"], sent
sent, out = transfer()
assert sent == [] and any("Brak zmian" in t for t in out), (sent, out)
write(src, "size.txt", "dłuższa treść")
write(src, "date.txt", "xyz", OLD + 100)
write(src, "new.txt", "n")
sent, out = transfer()
assert sent == ["date.txt", "new.txt", "size.txt"], sent
assert any("nowe 1, zmienione 2, bez zmian 2" in t for t in out), out
assert open(dst + "/date.txt").read() == "xyz"
assert open(dst + "/extra.txt").read() == "zostaje" and any("extra.txt" in t for t in out)
assert not any("skip.log" in t for t in out)
print("FTP: tylko zmienione OK")

# pytanie tylko o nadpisywane pliki; odmowa niczego nie wysyła
asked = []


def ask(answer):
    def fn(text, **kw):
        asked.append(kw)
        return answer
    return fn


cfg = {"source": {**m.default_ep("local"), "local_dir": src}, "target": {**ep, "remote_dir": "/dst"},
       "exclude": "*.log", "exclude_dirs": [], "advanced": {**m.DEFAULT_ADV, "changed": True}}
write(src, "only_new.txt", "n")
m.deploy(cfg, {"target": "good"}, lambda t: None, lambda p: None, ask(False))
assert not asked and os.path.isfile(dst + "/only_new.txt"), asked  # same nowe pliki: bez pytania
write(src, "date.txt", "123", OLD + 200)
write(src, "later.txt", "n")
try:
    m.deploy(cfg, {"target": "good"}, lambda t: None, lambda p: None, ask(False))
    raise AssertionError("brak anulowania")
except m.Cancelled:
    pass
assert asked[-1]["names"] == ["date.txt"] and asked[-1]["changed"], asked
assert open(dst + "/date.txt").read() == "xyz" and not os.path.exists(dst + "/later.txt")
print("pytanie o nadpisanie OK")


# SFTP: daty w atrybutach listingu i dowiązanie do katalogu na celu
class Sftp:
    def _attr(self, path, name):
        s = os.lstat(path)
        return types.SimpleNamespace(filename=name, st_mode=s.st_mode, st_size=s.st_size, st_mtime=s.st_mtime)

    def listdir_attr(self, path):
        return [self._attr(os.path.join(path, n), n) for n in os.listdir(path)]

    def stat(self, path):
        return os.stat(path)


target, shared = tempfile.mkdtemp(), tempfile.mkdtemp()
write(shared, "deep.txt", "abc")
os.symlink(shared, target + "/sub")
write(target, "same.txt", "abc", OLD + 1)  # różnica w granicach tolerancji
write(target, "size.txt", "abc")
write(target, "date.txt", "abc")
mtimes = {}
arc = m.make_zip(src, [], lambda t: None, (), mtimes)
files, dirs = m.archive_listing(arc)
conn = types.SimpleNamespace(sftp=lambda: Sftp(), cancel=None)
new, changed, missing = m.find_changes(conn, arc, target, files, dirs, mtimes, [], [], lambda t: None)
assert sorted(new) == ["later.txt", "new.txt", "only_new.txt"] and sorted(changed) == ["date.txt", "size.txt"] and missing == [], (new, changed, missing)
os.remove(arc)
print("SFTP: dowiązanie i tolerancja dat OK")
