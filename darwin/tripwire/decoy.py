"""
The decoy server: a small Hercules for one machine.

It listens on a few ports that have no real service behind them. Nobody has a
reason to connect, so every connection is worth knowing about:

    touch     something connected to a decoy port, or opened the decoy page
    login     someone submitted the decoy sign-in form
    planted   the username submitted is one that exists only inside a decoy
              file, so whoever typed it has read that file

The sign-in page never lets anyone in. It answers "invalid username or
password" to everything.

Care for real people
  - Submitted passwords are never stored or sent anywhere. A member of staff
    who lands on the page and types a real password has not handed it to the
    tripwire's log. Only the username is kept, cleaned and shortened.
  - The page is marked noindex and uses an invented organisation name. Do not
    change the name to a real organisation's.
  - Addresses in the `ignore` list (your own vulnerability scanner, your
    monitoring) are written to the log but never ring the bell.

Limits
  - The source address in an alert is the machine the connection came from.
    If the intruder is working through another computer on your network, it
    is that computer's address, which is still the thing to go and look at.
  - The plain TCP ports only accept and close. A scanner that fingerprints
    services will see that nothing real is there.
  - Ports below 1024 need administrator rights on most systems.
"""
import hashlib
import hmac
import html
import ipaddress
import socket
import threading
import time
import urllib.parse
from http.server import ThreadingHTTPServer

from darwin.alerts import clean
from darwin.httpbase import QuietHandler

MAX_FORM_BYTES = 4096
MAX_TCP_CONNECTIONS = 50

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex,nofollow">
<title>{brand} - Sign in</title>
<style>body{{font-family:sans-serif;background:#f3f4f6;margin:0}}main{{max-width:22rem;margin:12vh auto;
background:#fff;padding:2rem;border-radius:8px;box-shadow:0 1px 4px #0002}}h1{{font-size:1.2rem}}
label{{display:block;margin-top:1rem;font-size:.9rem}}input{{width:100%;padding:.5rem;box-sizing:border-box}}
button{{margin-top:1.2rem;padding:.6rem 1rem}}.err{{color:#b00020;font-size:.9rem}}small{{color:#666}}</style>
</head><body><main><h1>{brand}</h1>{error}
<form method="post" action="/login"><label>Username<input name="username" autocomplete="off"></label>
<label>Password<input name="password" type="password" autocomplete="off"></label>
<button type="submit">Sign in</button></form><p><small>Authorised staff only.</small></p></main></body></html>
"""


def parse_ignore(items) -> list:
    """["10.0.0.5", "192.168.4.0/24"] -> networks. Raises ValueError on a bad entry."""
    return [ipaddress.ip_network(str(i), strict=False) for i in (items or [])]


class Decoy:
    """Runs the decoy listeners and reports what touches them through `report(event dict)`."""

    def __init__(self, bind, http_port, tcp_ports, brand, lookup, report, ignore=()):
        """`lookup(username)` returns the registry entry of the decoy file holding that username, or None."""
        self.bind, self.http_port, self.tcp_ports = bind, http_port, list(tcp_ports or [])
        self.brand, self.lookup, self.report = brand, lookup, report
        self.ignore = parse_ignore(ignore)
        self._http = None
        self._socks, self._threads = [], []
        self._slots = threading.BoundedSemaphore(MAX_TCP_CONNECTIONS)
        self._stop = threading.Event()
        self.ports = {}                         # what actually got bound: {"http": port, "tcp": [ports]}

    # -- reporting --

    def ignored(self, address) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        return any(ip.version == net.version and ip in net for net in self.ignore)

    def _emit(self, event, source, port, **more):
        self.report(dict(more, event=event, source=source, port=port, ignored=self.ignored(source)))

    # -- start / stop --

    def start(self):
        decoy = self

        class Handler(QuietHandler):
            def _page(self, code, error=""):
                body = PAGE.format(brand=html.escape(decoy.brand),
                                   error=f'<p class="err">{html.escape(error)}</p>' if error else "").encode()
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Robots-Tag", "noindex, nofollow")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def finish(self):
                if not getattr(self, "_reported", False):          # a port scan: connected, asked nothing valid
                    decoy._emit("touch", self.client_address[0], decoy.ports["http"],
                                what="connection without a valid request")
                super().finish()

            def do_GET(self):
                self._reported = True
                path = urllib.parse.urlsplit(self.path).path
                decoy._emit("touch", self.client_address[0], decoy.ports["http"],
                            what=f"{self.command} {clean(path, 80)}")
                if path in ("/", "/login"):
                    self._page(200)
                else:
                    self.send_error(404)

            do_HEAD = do_GET

            def do_POST(self):
                self._reported = True
                source = self.client_address[0]
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    length = -1
                if not 0 <= length <= MAX_FORM_BYTES:
                    self.close_connection = True
                    decoy._emit("touch", source, decoy.ports["http"], what="POST with an oversized body")
                    return self.send_error(413)
                form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
                if urllib.parse.urlsplit(self.path).path != "/login":
                    decoy._emit("touch", source, decoy.ports["http"], what=f"POST {clean(self.path, 80)}")
                    return self.send_error(404)
                username = form.get("username", [""])[0]
                password = form.get("password", [""])[0]
                entry = decoy.lookup(username)
                if entry:
                    same = hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(),
                                               entry["password_sha256"])
                    decoy._emit("planted", source, decoy.ports["http"], username=username,
                                file=entry["path"], password_matches=same)
                else:
                    decoy._emit("login", source, decoy.ports["http"], username=clean(username, 64))
                time.sleep(0.4)                                   # a real sign-in check is not instant
                self._page(200, "Invalid username or password.")

        if self.http_port is not None:
            self._http = ThreadingHTTPServer((self.bind, self.http_port), Handler)
            self._http.daemon_threads = True
            self.ports["http"] = self._http.server_address[1]
            t = threading.Thread(target=self._http.serve_forever, name="darwin-decoy-http", daemon=True)
            t.start()
            self._threads.append(t)
        self.ports["tcp"] = []
        for port in self.tcp_ports:
            s = socket.socket(socket.AF_INET6 if ":" in self.bind else socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.bind, port))
            s.listen(16)
            s.settimeout(0.5)
            self._socks.append(s)
            self.ports["tcp"].append(s.getsockname()[1])
            t = threading.Thread(target=self._accept, args=(s,), name=f"darwin-decoy-{port}", daemon=True)
            t.start()
            self._threads.append(t)
        return self

    def _accept(self, sock):
        port = sock.getsockname()[1]
        while not self._stop.is_set():
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            self._emit("touch", addr[0], port, what="TCP connection")
            if self._slots.acquire(blocking=False):
                threading.Thread(target=self._hold, args=(conn,), daemon=True).start()
            else:
                conn.close()

    def _hold(self, conn):
        """Read and discard a little, then hang up. Nothing the visitor sends is kept."""
        try:
            conn.settimeout(3)
            conn.recv(256)
        except OSError:
            pass
        finally:
            conn.close()
            self._slots.release()

    def stop(self):
        self._stop.set()
        if self._http:
            self._http.shutdown()
            self._http.server_close()
        for s in self._socks:
            s.close()
