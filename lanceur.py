"""Interface locale limitée au lancement de l'examen privé, sans accès aux résultats."""
import http.client
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ADDRESS = ("127.0.0.1", 8767)
HOME = "http://127.0.0.1:8765"
ORIGINS = {HOME, "http://localhost:8765"}
PERIODS = {"/examine/"+h:h for h in ("1","24","168")}
HIDDEN = getattr(subprocess,"CREATE_NO_WINDOW",0)


class Report:
    """Le canal privé ne transporte que les signaux ready et show."""
    ready=False

    def __init__(self,hours):
        self.child=subprocess.Popen(
        [sys.executable, "-B", str(ROOT/"mon_pc.py"), "--heures", hours],
        cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, creationflags=HIDDEN,
        env={**os.environ,"TRACE_WINDOW":"1"})
        threading.Thread(target=self.listen,daemon=True).start()

    def listen(self):
        with self.child.stdout as channel:
            for line in channel:
                if line.strip()==b"ready":
                    self.ready=True

    def poll(self):
        status=self.child.poll()
        if status is not None:
            self.child.stdin.close()
        return status

    def show(self):
        self.child.stdin.write(b"show\n")
        self.child.stdin.flush()


def launch(hours):
    return Report(hours)


class ExistingWindow:
    """Retrouver une fenêtre privée Windows après redémarrage du lanceur."""
    ready=True

    def __init__(self):
        import ctypes
        self.ui=ctypes.windll.user32
        self.handle=self.ui.FindWindowW("TkTopLevel","Trace | Examiner mon PC")

    def poll(self):
        if self.handle and self.ui.FindWindowW("TkTopLevel","Trace | Examiner mon PC")==self.handle:
            return None
        return 0

    def show(self):
        if self.poll() is None:
            self.ui.ShowWindow(self.handle,9)
            self.ui.BringWindowToTop(self.handle)
            self.ui.SetForegroundWindow(self.handle)


class LocalServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self,address=ADDRESS):
        super().__init__(address,Handler)
        self.token=secrets.token_hex(32)
        self.process=None
        self.last=time.monotonic()
        self.timeout=2

    def get_request(self):
        connection,peer=super().get_request()
        connection.settimeout(3)
        return connection,peer


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def allowed(self):
        return (self.headers.get("Host")==f"127.0.0.1:{self.server.server_port}"
                and self.headers.get("Origin") in ORIGINS)

    def reply(self,code):
        srv=self.server
        srv.last=time.monotonic()
        result=srv.process.poll() if srv.process is not None else 0
        ready=result is None and srv.process.ready is True
        body=json.dumps(dict(token=srv.token,busy=result is None,ready=ready,failed=bool(result))).encode()
        self.send_response(code)
        self.send_header("Access-Control-Allow-Origin",self.headers["Origin"])
        self.send_header("Access-Control-Allow-Methods","GET, POST")
        self.send_header("Access-Control-Allow-Headers","X-Trace-Session")
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if not self.allowed() or (self.path not in PERIODS and self.path!="/show"):
            return self.send_error(403)
        self.reply(200)

    def do_GET(self):
        if not self.allowed() or self.path!="/status":
            return self.send_error(403)
        self.reply(200)

    def do_POST(self):
        srv=self.server
        token=self.headers.get("X-Trace-Session","")
        if (not self.allowed() or (self.path not in PERIODS and self.path!="/show") or
            self.headers.get("Content-Length","0")!="0" or "Transfer-Encoding" in self.headers
            or not token.isascii() or not secrets.compare_digest(token,srv.token)):
            return self.send_error(403)
        busy=srv.process is not None and srv.process.poll() is None
        if self.path=="/show":
            if not busy or srv.process.ready is not True:
                return self.reply(409)
            srv.token=secrets.token_hex(32)
            try:
                srv.process.show()
            except (OSError,ValueError):
                return self.reply(409)
            return self.reply(200)
        if busy:
            return self.reply(409)
        srv.token=secrets.token_hex(32)
        try:
            srv.process=launch(PERIODS[self.path])
        except OSError:
            return self.send_error(503)
        self.reply(202)


def available(port,path):
    conn=http.client.HTTPConnection("127.0.0.1",port,timeout=2)
    try:
        conn.request("GET",path,headers={"Origin":HOME})
        resp=conn.getresponse()
        return resp.status==200 and (b"pc.js" if port==8765 else b'"token"') in resp.read()
    except (OSError,http.client.HTTPException):
        return False
    finally:
        conn.close()


def main(background=False):
    if not available(8765,"/"):
        if background:
            raise RuntimeError("Tableau de bord indisponible.")
        cmd=["docker"]
        if os.name=="nt":
            cmd.extend(["--host","npipe:////./pipe/docker_engine"])
        cmd.extend(["compose","up","-d","--build","dashboard","collecteur"])
        env={k:v for k,v in os.environ.items() if k not in ("DOCKER_CONTEXT","DOCKER_HOST")}
        subprocess.run(cmd,cwd=ROOT,check=True,timeout=240,env=env,
                       creationflags=HIDDEN,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for _ in range(30):
            if available(8765,"/"):
                break
            time.sleep(0.5)
        else:
            raise RuntimeError("Tableau de bord indisponible.")
    try:
        server=LocalServer()
    except OSError:
        if not available(8767,"/status"):
            raise
        server=None
    if not background:
        webbrowser.open(HOME)
    if server:
        with server:
            if os.name=="nt":
                server.process=ExistingWindow()
            while time.monotonic()-server.last < 900 or (
                server.process is not None and server.process.poll() is None):
                server.handle_request()


if __name__=="__main__":
    main(background=True)
