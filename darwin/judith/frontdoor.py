"""
Judith's front door: Judith and the Spider in front of a website you already have.

The shop in shop.py is a demonstration site. This is the part meant for a real
one. It is a small reverse proxy: visitors connect to the front door, and it
passes every request to your real site (the "upstream") and every answer back,
unchanged. On the way through it does three things.

  Bait      A few paths that your site does not have (/backup/, /.env, ...)
            are answered by Judith with generated fakes: an endless maze of
            folders, files and keys that lead nowhere. No link on your site
            points there, so only something probing for secrets arrives.
  Spider    Every page view is entered in the Spider's ledger, per visitor
            address. One address reading far more of the site than a person
            does, walking pages number by number, or on a timer, is flagged.
  Alerts    Flags, deep bait exploration and any use of a fake key go to a
            person by email or webhook (darwin/alerts.py), with a summary
            every `alerts.summary_hours`.

It is ALERT-ONLY. It never blocks, slows, seals or changes a real page. The
worst it can do to a real visitor is fail to proxy something correctly, which
is why the limits below matter.

    python -m darwin.judith.frontdoor init  <folder> --upstream http://127.0.0.1:8000
    python -m darwin.judith.frontdoor check <folder>     can it reach the site? do bait paths clash?
    python -m darwin.judith.frontdoor test  <folder>     send a test alert
    python -m darwin.judith.frontdoor run   <folder>

Settings (<folder>/config.json)
    name                what this site is called in alerts
    listen.host, .port  where the front door listens (default 127.0.0.1:8080)
    upstream            your real site, http:// or https://
    preserve_host       pass the visitor's Host header on (default true)
    trusted_proxies     addresses of proxies in front of the front door (your
                        web server, a CDN). Only from these is X-Forwarded-For
                        believed. Default: none.
    bait.paths          paths answered by Judith. Each must be absent from the
                        real site; `check` and start-up refuse any that the
                        real site answers.
    bait.api            also serve Judith's fake key API under this path
                        (default off: many real sites have an API)
    bait.ai             paths answered as an exposed AI gateway: a liveness
                        check, a model list, and an MCP endpoint whose tools
                        hand out fake keys (darwin/judith/aibait.py). Default
                        off. A list of paths from aibait.PATHS, or "all" for
                        every one, including any a later version adds. Like
                        every bait path, one the real site answers is never
                        used. When it is on, the fake /.env points to it.

Every fake key served, and every use of one, is written to <folder>/trail.jsonl
(darwin/judith/trail.py): who was handed it, and where it turned up. A key used
from an address that was never handed it raises its own alert.
    spider              settings for the Spider, by their names in spider.py
                        ({"breadth": 150, "crowd_nets": "10.20.0.0/16"})
    spider.ignore       addresses or networks the Spider never records
    alerts              as in the tripwire kit, plus summary_hours
    comms               optional: listen for Hercules decoy sites and a peer
                        (the tripwire kit) over the phase 3 channel; see
                        darwin/comms_net.py and docs/PHASE3.md. With it, the
                        front door also tells you when two decoy sites report
                        a sweep, when a visitor that two witnesses reported
                        arrives here, and when the channel itself is being
                        blocked or lied on. A Spider flag counts as this site's
                        own sighting of a visitor: one decoy site plus the
                        Spider is two witnesses.

Limits, stated plainly
  - A threaded standard-library proxy for small sites. Run it BEHIND your
    normal web server or CDN, which should keep doing TLS, request limits and
    slow-client protection, and list that server in trusted_proxies.
  - No WebSockets, no HTTP/2, no request bodies without a Content-Length.
  - One new upstream connection per request.
  - What counts as a "page" is a successful GET that returns HTML. Sites that
    load everything through an API after the first page are mostly invisible
    to the Spider.
  - People who share one address (a school, an office, a mobile carrier)
    share one ledger. List such addresses in spider.crowd_nets, or expect a
    flag when together they read more than `breadth` pages in a day. A listed
    address rings only if one browser on it passes the limit alone, or the
    whole address passes `crowd_breadth` (600).
  - The Spider's site-wide rule needs two days of traffic before it can fire,
    and a patient copier spread over many addresses stays under every rule.
  - On the open internet, bait paths are probed all day by scanners. A single
    touch is therefore only logged and counted in the summary.
  - Tested against a simulated site and simulated visitors on one machine.
    Never run in front of a real website.
"""
import argparse
import collections
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import ssl
import sys
import threading
import time
import urllib.parse
import zlib
from http.server import ThreadingHTTPServer

from darwin import alerts, comms_net, crawlers
from darwin.httpbase import QuietHandler
from darwin.judith import aibait
from darwin.judith import pitcher as ts
from darwin.judith import spider as spider_mod
from darwin.judith import trail as trail_mod

CONFIG = "config.json"
HOP_BY_HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
              "transfer-encoding", "upgrade", "proxy-connection", "expect"}
BODY_CHUNK = 65536
MAX_BAIT_AT_ONCE = 32
TRACKING = ("utm_", "fbclid", "gclid", "mc_cid", "mc_eid")
ONLY_RESPONSE = "Nothing was blocked: the front door only watches and tells."


class ConfigError(ValueError):
    """The front door's settings are wrong."""


def default_config(upstream="http://127.0.0.1:8000", name="my-website", host="127.0.0.1", port=8080) -> dict:
    return {
        "name": name,
        "contact": "",
        "listen": {"host": host, "port": port},
        "upstream": upstream,
        "upstream_timeout": 30,
        "preserve_host": True,
        "trusted_proxies": [],
        "bait": {"paths": ["/backup/", "/internal/", "/.git/", "/.env"], "api": None, "ai": [], "deep": 2},
        "spider": {"ignore": []},
        "comms": None,
        "alerts": {"console": True, "email": None, "webhook": None,
                   "cooldown_seconds": 600, "hourly_cap": 30, "summary_hours": 24},
    }


def _merge(base, over):
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def _nets(items, what):
    try:
        return [ipaddress.ip_network(str(i), strict=False) for i in (items or [])]
    except ValueError as e:
        raise ConfigError(f"{what}: {e}")


def check_config(cfg) -> dict:
    cfg = _merge(default_config(), cfg)
    up = urllib.parse.urlsplit(cfg["upstream"])
    if up.scheme not in ("http", "https") or not up.hostname:
        raise ConfigError("upstream must be an http:// or https:// address")
    if up.path not in ("", "/") or up.query:
        raise ConfigError("upstream must be a site address without a path")
    if cfg["bait"]["ai"] != "all" and not isinstance(cfg["bait"]["ai"], list):
        raise ConfigError('bait.ai must be a list of paths, or "all" (see darwin/judith/aibait.py)')
    for path in cfg["bait"]["paths"] + ([cfg["bait"]["api"]] if cfg["bait"]["api"] else []):
        if not (isinstance(path, str) and path.startswith("/") and len(path) > 1):
            raise ConfigError(f"bait path {path!r} must start with / and name something")
    for path in ai_paths(cfg):
        if path not in aibait.PATHS:
            raise ConfigError(f"bait.ai path {path!r} is not one of {', '.join(aibait.PATHS)}")
    _nets(cfg["trusted_proxies"], "trusted_proxies")
    _nets(cfg["spider"].get("ignore"), "spider.ignore")
    try:
        _policy(cfg)
        alerts.sinks_from_config(cfg["alerts"])
    except (alerts.AlertError, KeyError, TypeError, ValueError) as e:
        raise ConfigError(f"spider or alerts settings: {e}")
    if cfg["comms"]:
        try:
            comms_net.check_settings(cfg["comms"])
        except (KeyError, TypeError, ValueError) as e:
            raise ConfigError(f"comms settings: {e}")
    return cfg


def ai_paths(cfg) -> list:
    """The AI gateway bait paths these settings ask for."""
    ai = cfg["bait"]["ai"]
    return list(aibait.PATHS) if ai == "all" else list(ai)


def load_config(folder) -> dict:
    path = os.path.join(folder, CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            given = json.load(f)
    except FileNotFoundError:
        raise ConfigError(f"no {CONFIG} in {folder}: run 'python -m darwin.judith.frontdoor init {folder}' first")
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path} is not valid JSON: {e}")
    if not isinstance(given, dict):
        raise ConfigError(f"{path} must hold one JSON object")
    return check_config(given)


def _policy(cfg):
    env = {"SPIDER_" + k.upper(): str(v) for k, v in cfg["spider"].items() if k != "ignore"}
    return spider_mod.Policy(env)


def page_key(target: str) -> int:
    """A number for a page address, for the Spider's ledger. Pages that differ only in their last number
    (/news/41 and /news/42, ?page=3 and ?page=4) get neighbouring numbers, so walking them in order shows
    up as enumeration. Tracking parameters are ignored."""
    parts = urllib.parse.urlsplit(target)
    query = "&".join(q for q in parts.query.split("&") if q and not q.lower().startswith(TRACKING))
    text = parts.path + ("?" + query if query else "")
    numbers = list(re.finditer(r"\d+", text))
    if numbers:
        last = numbers[-1]
        template, number = text[:last.start()] + "#" + text[last.end():], int(last.group()) % 10_000_000
    else:
        template, number = text, 0
    return (zlib.crc32(template.encode()) % 1_000_000) * 10_000_000 + number


def _in(address, nets) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return any(ip.version == n.version and ip in n for n in nets)


class Upstream:
    """Where the real site is, and how to open a connection to it."""

    def __init__(self, url, timeout):
        p = urllib.parse.urlsplit(url)
        self.https, self.host = p.scheme == "https", p.hostname
        self.port = p.port or (443 if self.https else 80)
        self.timeout = timeout
        default = self.port == (443 if self.https else 80)
        self.host_header = p.hostname if default else f"{p.hostname}:{self.port}"

    def connect(self):
        if self.https:
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout,
                                               context=ssl.create_default_context())
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def status_of(self, path):
        """Status code the real site gives for GET path, or None if it cannot be reached."""
        conn = self.connect()
        try:
            conn.request("GET", path, headers={"Host": self.host_header, "User-Agent": "darwin-frontdoor-check"})
            reply = conn.getresponse()
            reply.read(1024)
            return reply.status, reply.getheader("Server")
        except (OSError, http.client.HTTPException):
            return None, None
        finally:
            conn.close()


class FrontDoor:
    def __init__(self, cfg, folder=None, alerter=None, crawler_check=None, clock=time.time):
        self.cfg = check_config(cfg)
        self.folder, self.clock = folder, clock
        self.name = self.cfg["name"]
        self.upstream = Upstream(self.cfg["upstream"], self.cfg["upstream_timeout"])
        self.trusted = _nets(self.cfg["trusted_proxies"], "trusted_proxies")
        self.ignore = _nets(self.cfg["spider"].get("ignore"), "spider.ignore")
        self.bait_paths = list(self.cfg["bait"]["paths"])
        self.bait_api = self.cfg["bait"]["api"]
        self.bait_ai = ai_paths(self.cfg)
        self.trail = trail_mod.Trail(os.path.join(folder, "trail.jsonl") if folder else None, clock)
        self.crawlers = crawler_check or crawlers.CrawlerVerifier()
        log = os.path.join(folder, "alerts.jsonl") if folder else None
        self.alerter = alerter or alerts.from_config(self.cfg["alerts"], self.name, log, self.cfg.get("contact", ""))
        self.spider = spider_mod.Spider(_policy(self.cfg), on_flag=self._flag,
                                        flag_log=os.path.join(folder, "spider_flags.jsonl") if folder else None)
        self.node = None
        if self.cfg["comms"]:
            self.node = comms_net.ReceiverNode(self.name, folder, self.cfg["comms"], on_action=self._comms_action,
                                               on_flag=lambda f: comms_net.alert_flag(self.alerter, f, self.name),
                                               is_shared=self.spider.crowd_address, clock=clock)
        self._bait_slots = threading.BoundedSemaphore(MAX_BAIT_AT_ONCE)
        self._lock = threading.Lock()
        self._server = None
        self._server_header = None
        self._reset_counts()
        self._summary_at = clock()
        self.skipped_bait = []
        self.port = None

    def _reset_counts(self):
        self.counts = collections.Counter()
        self._pages_by = collections.defaultdict(set)       # address -> pages, this summary period
        self._bait_by = collections.Counter()

    # ---------- life cycle ----------

    def start(self, spider_thread=True):
        ts.SEED_SECRET = self._secret()
        self._check_bait()
        self._note_bait()
        door = self

        class Handler(QuietHandler):
            def _any(self):
                door.handle(self)

            do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _any

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            request_queue_size = 256

        listen = self.cfg["listen"]
        self._server = Server((listen["host"], listen["port"]), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, name="darwin-frontdoor", daemon=True).start()
        package = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.spider.watch_files(sorted(os.path.join(root, n) for root, _, names in os.walk(package)
                                       for n in names if n.endswith(".py")))
        if spider_thread:
            self.spider.start()
        details = {"Listening on": f"{listen['host']}:{self.port}", "Real site": self.cfg["upstream"],
                   "Bait paths": ", ".join(self.bait_paths + ([self.bait_api] if self.bait_api else [])) or "none",
                   "AI gateway bait": ", ".join(self.bait_ai) or "off"}
        if self.skipped_bait:
            details["Bait paths NOT used (the real site answers them)"] = self.skipped_bait
        if self.node:
            self.node.start()
            details["Listening for decoy sites on"] = f"{self.node.cfg['listen']['host']}:{self.node.port}"
            details["Decoy sites approved"] = ", ".join(sorted(self.node.cfg["senders"])) or "none"
            details["Peers"] = ", ".join(sorted(self.node.cfg["peers"])) or "none"
        self.alerter.alert("info", "started", f"Front door started for {self.name}", details, notify=True, force=True)
        return self

    def stop(self):
        self.spider.stop()
        if self.node:
            self.node.stop()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        self.alerter.close()

    def _secret(self) -> str:
        """A random secret kept in the folder, so the bait cannot be worked out from the public code."""
        if not self.folder:
            return secrets.token_hex(32)
        path = os.path.join(self.folder, "bait_secret")
        try:
            with open(path, encoding="utf-8") as f:
                value = f.read().strip()
            if len(value) >= 32:
                return value
        except FileNotFoundError:
            pass
        value = secrets.token_hex(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(value)
        return value

    def _check_bait(self):
        """Never hide a real page: drop any bait path that the real site itself answers."""
        usable = []
        for path in self.bait_paths + ([self.bait_api] if self.bait_api else []) + self.bait_ai:
            status, server = self.upstream.status_of(path)
            self._server_header = self._server_header or server
            if status is None:
                raise ConfigError(f"cannot reach the real site at {self.cfg['upstream']}")
            if status in (404, 410):
                usable.append(path)
            else:
                self.skipped_bait.append(f"{path} (the real site answered {status})")
        self.bait_paths = [p for p in self.bait_paths if p in usable]
        self.bait_ai = [p for p in self.bait_ai if p in usable]
        if self.bait_api not in usable:
            self.bait_api = None

    def _note_bait(self):
        """Leave the bait paths in use where the test server's report can read them."""
        if not self.folder:
            return
        try:
            with open(os.path.join(self.folder, "bait.json"), "w", encoding="utf-8") as f:
                json.dump({"paths": self.bait_paths, "api": self.bait_api, "ai": self.bait_ai}, f)
        except OSError as e:
            print(f"cannot write bait.json: {e}", file=sys.stderr)

    # ---------- one request ----------

    def client_address(self, handler) -> str:
        """The visitor's address. X-Forwarded-For is believed only when the connection came from a trusted
        proxy, and then the right-most address that is not itself a trusted proxy is the visitor."""
        peer = handler.client_address[0]
        if not _in(peer, self.trusted):
            return peer
        hops = [h.strip() for h in handler.headers.get("X-Forwarded-For", "").split(",") if h.strip()]
        for hop in reversed(hops):
            try:
                ipaddress.ip_address(hop)
            except ValueError:
                break
            if not _in(hop, self.trusted):
                return hop
        return peer

    def bait_for(self, path):
        if self.bait_ai and (path in self.bait_ai or path.rstrip("/") in self.bait_ai):
            return "ai"
        if self.bait_api and (path == self.bait_api.rstrip("/") or path.startswith(self.bait_api)):
            return "api"
        for p in self.bait_paths:
            if path == p or path == p.rstrip("/") or (p.endswith("/") and path.startswith(p)):
                return p
        return None

    def handle(self, h):
        if not h.path.startswith("/"):
            return self._plain(h, 400, "Bad Request")
        address = self.client_address(h)
        ua = h.headers.get("User-Agent", "")[:300]
        path = urllib.parse.urlsplit(h.path).path
        self._fake_key_check(h, address, path, ua)
        if self.node and self.node.is_sealed(f"{address}|{ua}"):
            self.counts["reported visitors seen"] += 1
            self.alerter.alert(
                "high", "reported_visitor", f"A visitor that two witnesses reported is on {self.name}",
                {"Source address": address, "Browser string": alerts.clean(ua, 120) or "(none)",
                 "Request": f"{h.command} {alerts.clean(path, 120)}"},
                "This visitor was caught on decoy sites that no real person has a reason to visit (or on one "
                "decoy site and by this site's own Spider), and is now here. Look the address up and consider "
                "blocking it at your firewall or host. " + ONLY_RESPONSE, key=f"reported|{address}|{ua}")
        bait = self.bait_for(path)
        if bait is not None:
            return self._serve_bait(h, bait, path, address, ua)
        self._proxy(h, address, ua)

    # ---------- bait ----------

    def _fake_key_check(self, h, address, path, ua=""):
        key = ts.key_from(h.headers)
        if not key:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
            key = next((v[0] for k, v in query.items() if k.lower() in ("key", "api_key", "apikey", "token")), "")
            key = ts.bare_key(key)
        if not key:
            return
        with ts.LOCK:
            info = ts.HONEYTOKENS.get(key)
        info = info or self.trail.lookup(key)               # handed out before a restart
        if not info and self.node and self.node.knows_token(key):
            info = {"issued_at": "a Hercules decoy site (reported over the channel)"}
        if info:
            self.counts["fake keys used"] += 1
            if self.node:
                self.node.local_evidence(f"{address}|{ua}")
            seen = self.trail.used(key, address, ua, path)
            if seen["carried"]:
                self.counts["fake keys carried"] += 1
                return self.alerter.alert(
                    "high", "fake_key_carried",
                    f"A fake key came back to {self.name} from {address}, which was never handed it",
                    {"Source address": address, "Request": f"{h.command} {alerts.clean(path, 120)}",
                     "Key was planted in": alerts.clean(info["issued_at"], 120),
                     "Key was handed to": ", ".join(seen["handed_to"]) or "(not recorded)",
                     "Browser string": alerts.clean(ua, 120) or "(none)"},
                    "This key was served only to the address or addresses above, and has now been used from a "
                    "different one. Either it was passed on, or one visitor is working from several addresses. "
                    "It opens nothing. Look both addresses up and consider blocking them at your firewall or "
                    "host. " + ONLY_RESPONSE, key=f"carried|{address}")
            self.alerter.alert(
                "high", "fake_key_used", f"A fake key from Judith's bait was used on {self.name} by {address}",
                {"Source address": address, "Request": f"{h.command} {alerts.clean(path, 120)}",
                 "Key was planted in": alerts.clean(info["issued_at"], 120)},
                "This key exists only inside the bait, so whoever sent it has been collecting secrets from "
                "your site and is now trying them. It opens nothing. Look the address up and consider "
                "blocking it at your firewall or host. " + ONLY_RESPONSE, key=f"fakekey|{address}")

    def _ai_body(self, h):
        """The body of a request to the AI bait, or None after refusing it. Small bodies only."""
        if h.command not in ("POST", "PUT", "PATCH"):
            return b""
        if h.headers.get("Transfer-Encoding"):
            return self._plain(h, 411, "Length Required")
        try:
            length = int(h.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if not 0 <= length <= aibait.MAX_BODY:
            return self._plain(h, 413 if length > 0 else 400, "Payload Too Large" if length > 0 else "Bad Request")
        return h.rfile.read(length)

    def _serve_ai_bait(self, h, path, address, ua):
        with self._lock:
            self.counts["bait requests"] += 1
            self.counts["AI bait requests"] += 1
            self._bait_by[address] += 1
        if not self._bait_slots.acquire(blocking=False):
            return self._plain(h, 404, "Not Found")
        try:
            if h.command not in ("GET", "HEAD", "POST"):
                return self._plain(h, 405, "Method Not Allowed")
            body = self._ai_body(h)
            if body is None:
                return
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
            sent = ts.key_from(h.headers)
            with ts.LOCK:
                planted = bool(sent) and sent in ts.HONEYTOKENS
            planted = planted or bool(sent and self.trail.lookup(sent))
            ts.ISSUING.keys = []
            try:
                code, obj, explored, extra = aibait.respond(h.command, path, query, h.headers, body,
                                                            visitor=address, planted=planted)
                self.trail.handed(ts.ISSUING.keys, address, ua)
            finally:
                ts.ISSUING.keys = None
            if explored:
                if self.node:
                    self.node.local_evidence(f"{address}|{ua}")
                self.alerter.alert(
                    "medium", "ai_bait_explored", f"{address} is working the AI gateway bait on {self.name}",
                    {"Source address": address, "Request": f"{h.command} {alerts.clean(path, 120)}",
                     "Browser string": alerts.clean(ua, 120) or "(none)"},
                    "No AI gateway is here; the visitor called a tool or sent a key on a fake one, and is being "
                    "handed generated keys that open nothing. A single probe of these paths is routine and is "
                    "not reported; this visitor went further. " + ONLY_RESPONSE, key=f"aibait|{address}")
            raw = isinstance(obj, bytes)
            data = obj if raw else b"" if obj is None else json.dumps(obj).encode()
            time.sleep(0.15)
            h.send_response_only(code)
            if self._server_header:
                h.send_header("Server", self._server_header)
            h.send_header("Date", h.date_time_string())
            if obj is not None and not raw:
                h.send_header("Content-Type", "application/json")
            for name, value in extra.items():
                h.send_header(name, value)
            h.send_header("Content-Length", str(len(data)))
            h.end_headers()
            if h.command != "HEAD":
                h.wfile.write(data)
        finally:
            self._bait_slots.release()

    def _serve_bait(self, h, bait, path, address, ua):
        if bait == "ai":
            return self._serve_ai_bait(h, path, address, ua)
        with self._lock:
            self.counts["bait requests"] += 1
            self._bait_by[address] += 1
        if not self._bait_slots.acquire(blocking=False):
            return self._plain(h, 404, "Not Found")
        try:
            if h.command not in ("GET", "HEAD"):
                return self._plain(h, 405, "Method Not Allowed")
            ts.ISSUING.keys = []
            try:
                if bait == "api":
                    rel = "/api/v1" + path[len(self.bait_api.rstrip("/")):]
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(h.path).query)
                    code, obj = ts.api(rel, query, h.headers, f"{address}|{ua}")
                    body, ctype = json.dumps(obj).encode(), "application/json"
                elif path == "/.env" or path.endswith("/.env"):
                    code, body, ctype = 200, (ts.dotenv() + aibait.env_lines(self.bait_ai)).encode(), "text/plain"
                elif path.endswith("/") or "." not in path.rsplit("/", 1)[-1]:
                    code, body, ctype = 200, ts.maze_listing(path).encode(), "text/html"
                else:
                    code, body, ctype = 200, ts.maze_file(path).encode(), "text/plain"
                self.trail.handed(ts.ISSUING.keys, address, ua)
            finally:
                ts.ISSUING.keys = None
            depth = len([s for s in path[len(bait.rstrip("/")) if bait != "api" else 0:].split("/") if s])
            if bait != "api" and depth >= self.cfg["bait"]["deep"]:
                if self.node:
                    self.node.local_evidence(f"{address}|{ua}")
                self.alerter.alert(
                    "medium", "bait_explored", f"{address} is exploring Judith's bait on {self.name}",
                    {"Source address": address, "Path": alerts.clean(path, 160),
                     "Browser string": alerts.clean(ua, 120) or "(none)"},
                    "Nothing real is at this path; the visitor is reading generated fakes. A single probe of a "
                    "bait path is routine on the internet and is not reported; this visitor went further in. "
                    + ONLY_RESPONSE, key=f"bait|{address}")
            time.sleep(0.15)                                # a little weight, without tying up many threads
            h.send_response_only(code)
            if self._server_header:
                h.send_header("Server", self._server_header)
            h.send_header("Date", h.date_time_string())
            h.send_header("Content-Type", ctype)
            h.send_header("Content-Length", str(len(body)))
            h.end_headers()
            if h.command != "HEAD":
                h.wfile.write(body)
        finally:
            self._bait_slots.release()

    # ---------- the proxy ----------

    def _plain(self, h, code, text):
        body = (text + "\n").encode()
        h.close_connection = True
        h.send_response_only(code, text)
        h.send_header("Content-Type", "text/plain")
        h.send_header("Content-Length", str(len(body)))
        h.send_header("Connection", "close")
        h.end_headers()
        if h.command != "HEAD":
            h.wfile.write(body)

    def _proxy(self, h, address, ua):
        if h.headers.get("Transfer-Encoding"):
            return self._plain(h, 411, "Length Required")          # also refuses length + chunked together
        lengths = h.headers.get_all("Content-Length") or []
        try:
            length = int(lengths[0]) if lengths else 0
            if length < 0 or len(set(lengths)) > 1:
                raise ValueError
        except ValueError:
            return self._plain(h, 400, "Bad Request")

        peer = h.client_address[0]
        named = {t.strip().lower() for t in h.headers.get("Connection", "").split(",")}
        drop = HOP_BY_HOP | named | {"host", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip"}
        out = [(k, v) for k, v in h.headers.items() if k.lower() not in drop]
        host = h.headers.get("Host") or self.upstream.host_header
        out.append(("Host", host if self.cfg["preserve_host"] else self.upstream.host_header))
        trusted = _in(peer, self.trusted)
        chain = h.headers.get("X-Forwarded-For", "") if trusted else ""
        out.append(("X-Forwarded-For", f"{chain}, {peer}" if chain else peer))
        out.append(("X-Forwarded-Host", host))
        out.append(("X-Forwarded-Proto", (trusted and h.headers.get("X-Forwarded-Proto")) or "http"))
        out.append(("Connection", "close"))

        conn = self.upstream.connect()
        try:
            try:
                conn.putrequest(h.command, h.path, skip_host=True, skip_accept_encoding=True)
                for k, v in out:
                    conn.putheader(k, v)
                conn.endheaders()
                left = length
                while left:
                    chunk = h.rfile.read(min(BODY_CHUNK, left))
                    if not chunk:
                        h.close_connection = True
                        return
                    conn.send(chunk)
                    left -= len(chunk)
                reply = conn.getresponse()
            except (OSError, http.client.HTTPException) as e:
                self.counts["upstream errors"] += 1
                self.alerter.alert("high", "upstream_down", f"The front door cannot reach the real site of {self.name}",
                                   {"Real site": self.cfg["upstream"], "Error": alerts.clean(f"{type(e).__name__}: {e}")},
                                   "Visitors are getting an error page. Check that the real site is running and "
                                   "that the upstream address in the settings is right.", key="upstream")
                return self._plain(h, 502, "Bad Gateway")

            no_body = h.command == "HEAD" or reply.status in (204, 304) or 100 <= reply.status < 200
            has_length = reply.getheader("Content-Length") is not None
            chunked = not no_body and not has_length and h.request_version == "HTTP/1.1"
            h.send_response_only(reply.status, reply.reason)
            for k, v in reply.getheaders():
                if k.lower() not in HOP_BY_HOP:
                    h.send_header(k, v)
            if chunked:
                h.send_header("Transfer-Encoding", "chunked")
            elif not no_body and not has_length:
                h.send_header("Connection", "close")
                h.close_connection = True
            h.end_headers()
            self._count_page(h, reply, address, ua)          # before the body, so the ledger never lags the visitor
            if not no_body:
                try:
                    while True:
                        chunk = reply.read(BODY_CHUNK)
                        if not chunk:
                            break
                        h.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk) if chunked else chunk)
                    if chunked:
                        h.wfile.write(b"0\r\n\r\n")
                except (http.client.HTTPException, OSError):
                    h.close_connection = True               # either side went away mid-body
        finally:
            conn.close()

    def _count_page(self, h, reply, address, ua):
        with self._lock:
            self.counts["requests passed through"] += 1
        if h.command != "GET" or reply.status != 200:
            return
        if not (reply.getheader("Content-Type") or "").lower().startswith("text/html"):
            return
        if _in(address, self.ignore) or self.crawlers.is_verified(address, ua):
            return
        key = page_key(h.path)
        with self._lock:
            self.counts["pages"] += 1
            pages = self._pages_by[address]
            if len(pages) < 5000:
                pages.add(key)
        self.spider.observe(address, ua, key, self.clock())

    # ---------- flags and the summary ----------

    def _flag(self, flag):
        with self._lock:
            self.counts["spider flags"] += 1
        subject = flag["subject"]
        if self.node and flag["rule"] in ("breadth", "crowd_breadth", "enumeration", "metronome"):
            if "|" in subject:                              # the Spider saw it itself: one witness
                self.node.local_evidence(subject)
            else:
                self.node.local_evidence_address(subject)
        if flag["rule"] in ("breadth", "many_identities") and "|" not in subject and self.spider.crowd_address(subject):
            # an address the owner listed as shared: many people reading many pages is what it is for.
            # One browser on it doing a copier's work, or the address passing crowd_breadth, still rings.
            self.alerter.alert("info", "spider_" + flag["rule"], f"Shared address over the single-visitor limit "
                               f"({self.name})", {"Subject": subject, "Rule": flag["rule"], "Evidence": flag["evidence"]})
            return
        spider_mod.alert_flag(self.alerter, flag, self.name, ONLY_RESPONSE)

    def _comms_action(self, action):
        what, support = action["action"], ", ".join(action["support"]) or "nobody"
        if what == "lockdown":
            self.alerter.alert(
                "high", "sweep_reported", f"Two decoy sites report that a swarm is sweeping ({self.name})",
                {"Reported by": support},
                "Automated visitors are working through the decoy sites in numbers, which usually comes just "
                "before or during a sweep of real sites. Watch this site's alerts closely for the next half "
                "hour. " + ONLY_RESPONSE, key="sweep")
        elif what == "seal":
            self.alerter.alert("info", "visitor_reported", f"A visitor was reported by two witnesses ({self.name})",
                               {"Visitor": alerts.clean(action["subject"], 200), "Witnesses": support})
        elif "withdrawn" in what:
            self.alerter.alert("medium", "report_withdrawn", f"An earlier report was withdrawn ({self.name})",
                               {"What": what, "About": alerts.clean(action["subject"], 200)},
                               "It rested on a decoy site that is no longer believed.",
                               key=f"withdrawn|{action['subject']}")
        else:                                               # watch, elevated: one voice only, not yet believed
            self.alerter.alert("info", "comms_note", f"{what} ({self.name})",
                               {"About": alerts.clean(action["subject"], 200), "Reported by": support})

    def tick(self):
        """Send the periodic summary when it is due. Called from the run loop."""
        hours = self.cfg["alerts"]["summary_hours"]
        now = self.clock()
        if not hours or now - self._summary_at < hours * 3600:
            return
        self._summary_at = now
        with self._lock:
            counts, pages_by, bait_by = self.counts, self._pages_by, self._bait_by
            self._reset_counts()
        busiest = sorted(((len(p), a) for a, p in pages_by.items()), reverse=True)[:5]
        limit = self.spider.policy.breadth
        self.alerter.alert(
            "info", "summary", f"Front door summary for {self.name}: last {hours:g} hours",
            {"Requests passed to the real site": counts["requests passed through"],
             "Page views": counts["pages"],
             "Visitor addresses": len(pages_by),
             "Busiest addresses (different pages; the Spider's limit is %d)" % limit:
                 [f"{a}: {n}" for n, a in busiest] or ["none"],
             "Requests to bait paths": f"{counts['bait requests']} from {len(bait_by)} addresses",
             "Requests to bait paths, to the AI gateway bait": counts["AI bait requests"],
             "Spider flags": counts["spider flags"],
             "Fake keys used": counts["fake keys used"],
             "Fake keys used, from an address never handed the key": counts["fake keys carried"],
             "Requests from visitors reported by two witnesses": counts["reported visitors seen"],
             "Errors reaching the real site": counts["upstream errors"]},
            "Nothing, unless a number surprises you. If the busiest ordinary addresses come close to the "
            "Spider's limit, raise spider.breadth or list shared addresses in spider.crowd_nets.",
            notify=True, force=True)


# ---------- command line ----------

def cmd_init(args):
    os.makedirs(args.folder, exist_ok=True)
    path = os.path.join(args.folder, CONFIG)
    if os.path.exists(path):
        sys.exit(f"{path} already exists; edit it, or choose another folder")
    cfg = check_config(default_config(args.upstream, args.name, args.host, args.port))
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    try:
        os.chmod(args.folder, 0o700)
    except OSError:
        pass
    print(f"Wrote {path}\n\nNext:\n"
          "  1. Fill in alerts.email or alerts.webhook, and trusted_proxies if a web server sits in front.\n"
          f"  2. python -m darwin.judith.frontdoor check {args.folder}\n"
          f"  3. python -m darwin.judith.frontdoor test  {args.folder}\n"
          f"  4. python -m darwin.judith.frontdoor run   {args.folder}\n"
          "  5. Point your web server at the front door instead of the site (see docs/FRONTDOOR.md).")


def cmd_check(args):
    cfg = load_config(args.folder)
    up = Upstream(cfg["upstream"], cfg["upstream_timeout"])
    status, _ = up.status_of("/")
    if status is None:
        sys.exit(f"cannot reach the real site at {cfg['upstream']}")
    print(f"real site {cfg['upstream']} answered {status} for /")
    for path in cfg["bait"]["paths"] + ([cfg["bait"]["api"]] if cfg["bait"]["api"] else []) + ai_paths(cfg):
        status, _ = up.status_of(path)
        print(f"bait {path:14} " + ("ok: the real site has nothing there" if status in (404, 410) else
                                    f"WILL NOT BE USED: the real site answered {status}"))
    if not cfg["trusted_proxies"]:
        print("\ntrusted_proxies is empty. If a web server or CDN sits in front of the front door, every "
              "visitor will\nappear to come from that server's address until you list it there.")


def cmd_test(args):
    cfg = load_config(args.folder)
    alerter = alerts.from_config(cfg["alerts"], cfg["name"], contact=cfg.get("contact", ""), background=False)
    now = time.time()
    alert = {"ts": now, "time": alerts.stamp(now), "host": cfg["name"], "severity": "info", "kind": "test",
             "summary": f"Test alert from the front door of {cfg['name']}",
             "details": {"Meaning": "If you can read this, alerts from the front door reach you."},
             "action": "Nothing. This was a test."}
    failed = False
    for name, err in alerter.deliver_now(alert).items():
        print(f"{name:8} {'ok' if err is None else 'FAILED: ' + err}")
        failed = failed or err is not None
    if len(alerter.sinks) <= 1 and cfg["alerts"]["console"]:
        print("\nOnly the terminal is set up. Nobody will be told anything unless alerts.email or\n"
              "alerts.webhook is filled in.")
    sys.exit(1 if failed else 0)


def cmd_run(args):
    cfg = load_config(args.folder)
    door = FrontDoor(cfg, args.folder)
    host = cfg["listen"]["host"]
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: listening on {host}. This is a research prototype; keep your normal web server "
              "in front of it.", file=sys.stderr)
    stop = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.append(1))
    try:
        door.start()
    except OSError as e:
        sys.exit(f"cannot listen on {host}:{cfg['listen']['port']}: {e}")
    end = time.time() + args.seconds if args.seconds else None
    try:
        while not stop and (end is None or time.time() < end):
            door.tick()
            time.sleep(1)
    finally:
        door.stop()


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m darwin.judith.frontdoor",
                                description="Judith and the Spider in front of an existing website (alert-only).")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="create a folder with default settings")
    s.add_argument("folder")
    s.add_argument("--upstream", required=True, help="your real site, e.g. http://127.0.0.1:8000")
    s.add_argument("--name", default="my-website")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=cmd_init)
    for name, fn, text in (("check", cmd_check, "check the real site and the bait paths"),
                           ("test", cmd_test, "send a test alert"),
                           ("run", cmd_run, "run the front door until stopped")):
        s = sub.add_parser(name, help=text)
        s.add_argument("folder")
        s.set_defaults(fn=fn)
        if name == "run":
            s.add_argument("--seconds", type=float, default=0, help="stop after this long (for testing)")
    args = p.parse_args(argv)
    try:
        args.fn(args)
    except ConfigError as e:
        sys.exit(f"settings problem: {e}")


if __name__ == "__main__":
    main()
