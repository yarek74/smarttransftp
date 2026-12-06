"""Test klienta FTP na lokalnym, atrapowym serwerze (bez paramiko i tkinter)."""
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

ep={**m.default_ep("server"),"host":"127.0.0.1","port":str(port),"user":"u","proto":"ftp","remote_dir":"/site"}
# zły login
try: m.open_ssh(ep,"bad"); print("BŁĄD: brak wyjątku")
except Exception as e: print("zły login ->", m.describe_ssh_error(e))
c=m.Conn(ep,"good",print)
print("can_exec:",c.can_exec(), "is_dir:",c.is_dir("/site"), c.is_dir("/nie"))
print("listdir:",c.sftp().listdir("/site"))
logs=[]
# źródło FTP -> zip -> listing
z=m.pull_remote_archive(c,"/site",[],logs.append,lambda p:None,[])
print("pull:",m.archive_listing(z)); 
# cel FTP: upload pojedynczy
src=tempfile.mkdtemp(); os.makedirs(src+"/d"); open(src+"/x.txt","w").write("X"); open(src+"/d/y.txt","w").write("YY")
arc=m.make_zip(src,[],logs.append,())
files,dirs=m.archive_listing(arc)
os.makedirs(ROOT+"/dst")
OLD=981173107  # 2001-02-03, nieparzysta sekunda (ZIP by ją zaokrąglił)
os.utime(src+"/x.txt",(OLD,OLD))
m.upload_via_sftp(c,arc,"/dst",files,dirs,"770","660",logs.append,lambda p:None)
print("dst:",sorted(os.path.relpath(os.path.join(r,f),ROOT+"/dst") for r,_,fs in os.walk(ROOT+"/dst") for f in fs), "chmod:",m.CHM[:2],len(m.CHM))
c.close()
# deploy pełny: dysk -> FTP
cfg={"source":{**m.default_ep("local"),"local_dir":src},"target":{**ep,"remote_dir":"/dst"},"exclude":"","exclude_dirs":[],"advanced":dict(m.DEFAULT_ADV)}
os.remove(ROOT+"/dst/x.txt")
out=[]
m.deploy(cfg,{"target":"good"},out.append,lambda p:None,lambda t,**k:True)
print("\n".join(out[-6:])); print(os.path.exists(ROOT+"/dst/x.txt"))
assert int(os.path.getmtime(ROOT+"/dst/x.txt"))==OLD, "dysk -> FTP: data nie zachowana"
# FTP (LIST + MDTM) -> FTP: data przechodzi też przez źródło bez exec
os.makedirs(ROOT+"/dst2")
cfg2={**cfg,"source":{**ep,"remote_dir":"/dst"},"target":{**ep,"remote_dir":"/dst2"}}
m.deploy(cfg2,{"source":"good","target":"good"},out.append,lambda p:None,lambda t,**k:True)
assert int(os.path.getmtime(ROOT+"/dst2/x.txt"))==OLD, "FTP -> FTP: data nie zachowana"
print("daty OK")
# hasło programu: tylko skrót, poprawne/niepoprawne
rec=m.make_pw_record("tajne")
assert "tajne" not in str(rec) and m.check_pw(rec,"tajne") and not m.check_pw(rec,"inne") and not m.check_pw({},"x")
print("hasło OK")
