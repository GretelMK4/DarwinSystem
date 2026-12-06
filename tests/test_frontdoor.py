"""Judith's front door: a transparent proxy with bait, the Spider and alerts."""
import gzip
import http.client
import http.server
import json
import os
import threading

import pytest

from darwin import alerts
from darwin.judith import frontdoor
from darwin.judith import pitcher as ts

BINARY = bytes(range(256)) * 1200                     # 307,200 bytes, every byte value


class Site(http.server.BaseHTTPRequestHandler):
    """A small real site to stand in front of."""
    protocol_version = "HTTP/1.1"
    seen = []

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        Site.seen.append((self.command, self.path, dict(self.headers)))
        path = self.path.split("?")[0]
        if path.startswith("/page/") or path == "/":
            self._send(200, f"<html><body>page {self.path}</body></html>".encode())
        elif path == "/bin":
            self._send(200, BINARY, "application/octet-stream")
        elif path == "/gzip":
            self._send(200, gzip.compress(b"<html>squeezed</html>" * 50), extra=[("Content-Encoding", "gzip")])
        elif path == "/cookies":
            self._send(200, b"<html>c</html>", extra=[("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; HttpOnly")])
        elif path == "/redirect":
            self._send(302, b"", extra=[("Location", "/page/1")])
        elif path == "/chunked":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for part in (b"first,", b"second,", b"third"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\n\r\n")
        elif path == "/internal/":
            self._send(200, b"<html>a real internal page</html>")
        else:
            self._send(404, b"<html>real 404</html>")

    do_HEAD = do_GET

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        Site.seen.append((self.command, self.path, dict(self.headers)))
        self._send(200, json.dumps({"got": len(body), "sum": sum(body) % 65521,
                                    "host": self.headers.get("Host"), "xff": self.headers.get("X-Forwarded-For"),
                                    "ctype": self.headers.get("Content-Type")}).encode(), "application/json")


class Catch:
    name = "catch"

    def __init__(self):
        self.got = []

    def deliver(self, alert):
        self.got.append(alert)

    def kinds(self):
        return [a["kind"] for a in self.got if a["kind"] != "started"]


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def site():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    Site.seen = []
    yield server.server_address[1]
    server.shutdown()
    server.server_close()


def open_door(site_port, tmp_path=None, **over):
    cfg = frontdoor.default_config(f"http://127.0.0.1:{site_port}", "test-site", port=0)
    for k, v in over.items():
        cfg[k] = {**cfg[k], **v} if isinstance(cfg.get(k), dict) else v
    cfg["alerts"]["console"] = False
    catch, clock = Catch(), Clock()
    alerter = alerts.Alerter("test-site", [catch], background=False, clock=clock)
    door = frontdoor.FrontDoor(cfg, str(tmp_path) if tmp_path else None, alerter, clock=clock)
    door.start(spider_thread=False)
    return door, catch, clock


def fetch(port, path, method="GET", body=None, headers=None, source=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10,
                                      source_address=(source, 0) if source else None)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        r = conn.getresponse()
        return r.status, r.getheaders(), r.read()
    finally:
        conn.close()


# ---------- it must be invisible to real visitors ----------

@pytest.mark.parametrize("path", ["/", "/page/7?x=1&y=2", "/bin", "/gzip", "/cookies", "/redirect", "/missing",
                                  "/chunked"])
def test_answers_are_the_real_sites_answers(site, path):
    door, _, _ = open_door(site)
    try:
        for method in ("GET", "HEAD"):
            direct, via = fetch(site, path, method), fetch(door.port, path, method)
            assert via[0] == direct[0] and via[2] == direct[2]
            skip = {"date", "transfer-encoding", "connection"}
            assert sorted((k, v) for k, v in via[1] if k.lower() not in skip) == \
                sorted((k, v) for k, v in direct[1] if k.lower() not in skip)
    finally:
        door.stop()


def test_post_bodies_and_headers_arrive_intact(site):
    door, _, _ = open_door(site)
    try:
        _, _, body = fetch(door.port, "/form", "POST", BINARY, {"Content-Type": "application/x-test",
                                                                "Host": "www.school.example"})
        got = json.loads(body)
        assert got == {"got": len(BINARY), "sum": sum(BINARY) % 65521, "host": "www.school.example",
                       "xff": "127.0.0.1", "ctype": "application/x-test"}
    finally:
        door.stop()


def test_many_requests_on_one_connection(site):
    door, _, _ = open_door(site)
    conn = http.client.HTTPConnection("127.0.0.1", door.port, timeout=10)
    try:
        for path in ["/page/1", "/chunked", "/bin", "/missing", "/page/2"] * 3:
            conn.request("GET", path)
            r = conn.getresponse()
            assert r.read() == fetch(site, path)[2]
    finally:
        conn.close()
        door.stop()


def test_real_site_down_is_a_502_and_an_alert(site):
    door, catch, _ = open_door(site)
    try:
        door.upstream.port = 1                               # nothing listens there
        status, _, _ = fetch(door.port, "/page/1")
        assert status == 502 and catch.kinds() == ["upstream_down"]
    finally:
        door.stop()


def test_refuses_what_it_cannot_pass_on_safely(site):
    door, _, _ = open_door(site)
    try:
        assert fetch(door.port, "http://elsewhere.example/")[0] == 400         # not an open proxy
        assert fetch(door.port, "/form", "POST", headers={"Transfer-Encoding": "chunked"})[0] == 411
        conn = http.client.HTTPConnection("127.0.0.1", door.port, timeout=10)
        conn.putrequest("POST", "/form")
        conn.putheader("Content-Length", "3")
        conn.putheader("Content-Length", "5")
        conn.endheaders()
        assert conn.getresponse().status == 400
        conn.close()
        assert all(path != "http://elsewhere.example/" for _, path, _ in Site.seen)
    finally:
        door.stop()


# ---------- who the visitor is ----------

def test_forwarded_for_is_believed_only_from_a_trusted_proxy(site):
    door, _, _ = open_door(site)
    try:
        fetch(door.port, "/page/1", headers={"X-Forwarded-For": "203.0.113.9"})
        assert Site.seen[-1][2]["X-Forwarded-For"] == "127.0.0.1"             # the claim is dropped
        assert "127.0.0.1" in door._pages_by and "203.0.113.9" not in door._pages_by
    finally:
        door.stop()
    door, _, _ = open_door(site, trusted_proxies=["127.0.0.0/8"])
    try:
        fetch(door.port, "/page/1", headers={"X-Forwarded-For": "198.51.100.4, 203.0.113.9, 127.0.0.2"})
        assert Site.seen[-1][2]["X-Forwarded-For"] == "198.51.100.4, 203.0.113.9, 127.0.0.2, 127.0.0.1"
        assert list(door._pages_by) == ["203.0.113.9"]       # right-most address that is not ours
    finally:
        door.stop()


# ---------- bait ----------

def test_bait_is_judiths_and_never_reaches_the_real_site(site, tmp_path):
    door, catch, _ = open_door(site, tmp_path)
    try:
        status, headers, body = fetch(door.port, "/backup/")
        assert status == 200 and b"Index of /backup/" in body
        assert dict(headers)["Server"].startswith("BaseHTTP")               # same Server header as the real site
        assert fetch(door.port, "/.env")[2].startswith(b"APP_ENV=production")
        assert not any(p.startswith(("/backup", "/.env")) for m, p, _ in Site.seen if m != "GET" or
                       "darwin-frontdoor-check" not in _.get("User-Agent", ""))
        assert catch.kinds() == []                                           # a single touch is only counted
        assert door.counts["bait requests"] == 2
    finally:
        door.stop()


def test_a_bait_path_the_real_site_uses_is_left_alone(site):
    door, catch, _ = open_door(site)
    try:
        assert "/internal/" not in door.bait_paths and "/backup/" in door.bait_paths
        assert fetch(door.port, "/internal/")[2] == b"<html>a real internal page</html>"
        assert "/internal/" in " ".join(catch.got[0]["details"]["Bait paths NOT used (the real site answers them)"])
    finally:
        door.stop()


def test_bait_differs_between_installations(site, tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    bodies = []
    for folder in ("a", "b", "a"):
        door, _, _ = open_door(site, tmp_path / folder)
        try:
            bodies.append(fetch(door.port, "/.env")[2])
        finally:
            door.stop()
    assert bodies[0] != bodies[1] and bodies[0] == bodies[2]                # secret per folder, stable across restarts
    assert (tmp_path / "a" / "bait_secret").stat().st_mode & 0o077 == 0


def test_exploring_the_bait_and_using_its_keys_ring_the_bell(site):
    door, catch, _ = open_door(site)
    try:
        fetch(door.port, "/backup/prod_vault_old/secrets_7.json")
        assert catch.kinds() == ["bait_explored"] and catch.got[-1]["severity"] == "medium"
        env = fetch(door.port, "/.env")[2].decode()
        key = env.split("STRIPE_KEY=")[1].split()[0]
        status, _, body = fetch(door.port, "/page/3", headers={"Authorization": f"Bearer {key}"})
        assert status == 200 and b"page /page/3" in body                    # the real page is still served
        assert catch.kinds() == ["bait_explored", "fake_key_used"] and catch.got[-1]["severity"] == "high"
        assert catch.got[-1]["details"]["Key was planted in"] == "/.env"
        fetch(door.port, "/page/3", headers={"Authorization": "Bearer an-ordinary-customer-key"})
        assert catch.kinds().count("fake_key_used") == 1
    finally:
        door.stop()


def test_fake_api_is_off_unless_asked_for(site):
    door, _, _ = open_door(site)
    try:
        assert fetch(door.port, "/api/v1/")[2] == b"<html>real 404</html>"
    finally:
        door.stop()
    door, catch, _ = open_door(site, bait={"api": "/api/v1/"})
    try:
        key = fetch(door.port, "/.env")[2].decode().split("DB_PASSWORD=")[1].split()[0]
        status, _, body = fetch(door.port, "/api/v1/auth/verify", headers={"X-Api-Key": key})
        assert status == 200 and json.loads(body)["valid"] is True
        assert "fake_key_used" in catch.kinds()
    finally:
        door.stop()


# ---------- the Spider ----------

def test_page_numbers():
    k = frontdoor.page_key
    assert k("/news/42") - k("/news/41") == 1 and k("/list?page=4") - k("/list?page=3") == 1
    assert k("/news/42") != k("/events/42") and k("/about") != k("/contact")
    assert k("/news/42?utm_source=mail&fbclid=x") == k("/news/42")


def test_a_copier_is_flagged_and_a_person_is_not(site):
    door, catch, clock = open_door(site, spider={"breadth": 50, "run_n": 20})
    try:
        for n in (3, 17, 3, 41, 8):                                          # a person, wandering
            fetch(door.port, f"/page/{n}", source="127.0.3.1")
            clock.t += 20
        for n in range(1, 61):                                               # a copier, in order
            fetch(door.port, f"/page/{n}", source="127.0.3.2")
            clock.t += 0.5
        fetch(door.port, "/bin", source="127.0.3.1")                         # not a page
        door.spider.inspect(now=clock.t)
        flagged = {(a["details"]["Subject"], a["details"]["Rule"]) for a in catch.got if a["kind"].startswith("spider_")}
        assert {("127.0.3.2", "breadth"), ("127.0.3.2", "enumeration")} <= flagged
        assert {subject for subject, _ in flagged} == {"127.0.3.2"}
        assert all("Nothing was blocked" in a["action"] for a in catch.got if a["kind"].startswith("spider_"))
        assert fetch(door.port, "/page/61", source="127.0.3.2")[2] == b"<html><body>page /page/61</body></html>"
    finally:
        door.stop()


def test_verified_crawlers_and_ignored_addresses_are_not_recorded(site):
    cfg = frontdoor.default_config(f"http://127.0.0.1:{site}", port=0)
    cfg["spider"] = {"breadth": 10, "ignore": ["127.0.5.0/24"]}
    cfg["alerts"]["console"] = False
    catch = Catch()
    verifier = frontdoor.crawlers.CrawlerVerifier(reverse_dns=lambda ip: "crawl-1.googlebot.com",
                                                  forward_dns=lambda host: {"127.0.4.1"})
    door = frontdoor.FrontDoor(cfg, None, alerts.Alerter("s", [catch], background=False), crawler_check=verifier)
    door.start(spider_thread=False)
    try:
        for n in range(1, 40):
            fetch(door.port, f"/page/{n * 7}", source="127.0.4.1", headers={"User-Agent": "Googlebot/2.1"})
            fetch(door.port, f"/page/{n * 7}", source="127.0.5.9")
            fetch(door.port, f"/page/{n * 7}", source="127.0.4.2", headers={"User-Agent": "Googlebot/2.1"})  # a fake
        door.spider.inspect()
        assert {a["details"]["Subject"] for a in catch.got if a["kind"].startswith("spider_")} == {"127.0.4.2"}
    finally:
        door.stop()


def test_a_listed_shared_address_rings_only_for_one_browser_doing_a_copiers_work(site):
    door, catch, clock = open_door(site, spider={"breadth": 30, "crowd_nets": "127.0.8.0/24", "shared_uas": 3})
    try:
        for n in range(1, 91):                                               # 9 browsers, 10 pages each
            fetch(door.port, f"/page/{n * 13}", source="127.0.8.1", headers={"User-Agent": f"browser-{n % 9}"})
            clock.t += 7 + n % 5
        door.spider.inspect(now=clock.t)
        assert [k for k in catch.kinds() if k.startswith("spider_")] == []
        for n in range(1, 41):                                               # one browser takes 40 more
            fetch(door.port, f"/page/{5000 + n * 13}", source="127.0.8.1", headers={"User-Agent": "browser-3"})
            clock.t += 7 + n % 5
        door.spider.inspect(now=clock.t)
        ringing = [a["details"]["Subject"] for a in catch.got if a["kind"].startswith("spider_")]
        assert ringing == ["127.0.8.1|browser-3"]
    finally:
        door.stop()


# ---------- summary, settings, command line ----------

def test_summary_reports_the_busiest_addresses(site):
    door, catch, clock = open_door(site)
    try:
        for n in range(12):
            fetch(door.port, f"/page/{n}", source="127.0.6.1")
        fetch(door.port, "/page/1", source="127.0.6.2")
        fetch(door.port, "/backup/")
        door.tick()
        assert catch.kinds() == []
        clock.t += 24 * 3600 + 1
        door.tick()
        s = catch.got[-1]
        assert s["kind"] == "summary" and s["details"]["Page views"] == 13 and s["details"]["Visitor addresses"] == 2
        assert s["details"]["Requests to bait paths"] == "1 from 1 addresses"
        assert next(v for k, v in s["details"].items() if k.startswith("Busiest"))[0] == "127.0.6.1: 12"
        # the log keeps these lines in alphabetical order, so a count that belongs to another must sort next to it
        lines = sorted(s["details"])
        for parent in ("Requests to bait paths", "Fake keys used"):
            after = lines[lines.index(parent) + 1]
            assert after.startswith(parent + ", "), after
        assert door.counts["pages"] == 0                                     # a new period starts
    finally:
        door.stop()


def test_settings_are_checked(tmp_path):
    bad = [{"upstream": "ftp://x"}, {"upstream": "http://site.example/path"}, {"bait": {"paths": ["backup"]}},
           {"trusted_proxies": ["nonsense"]}, {"spider": {"breadth": "many"}},
           {"alerts": {"webhook": {"url": "http://far.example/hook"}}}]
    for over in bad:
        with pytest.raises(frontdoor.ConfigError):
            frontdoor.check_config(over)
    with pytest.raises(frontdoor.ConfigError):
        frontdoor.load_config(str(tmp_path))


def test_will_not_start_if_the_real_site_is_unreachable():
    cfg = frontdoor.default_config("http://127.0.0.1:1", port=0)
    cfg["alerts"]["console"] = False
    door = frontdoor.FrontDoor(cfg, None, alerts.Alerter("s", [], background=False))
    with pytest.raises(frontdoor.ConfigError, match="cannot reach"):
        door.start(spider_thread=False)


def test_command_line(site, tmp_path, capsys):
    folder = str(tmp_path / "door")
    frontdoor.main(["init", folder, "--upstream", f"http://127.0.0.1:{site}", "--port", "0", "--name", "cli-site"])
    frontdoor.main(["check", folder])
    out = capsys.readouterr().out
    assert "answered 200 for /" in out and "WILL NOT BE USED" in out and out.count("ok: the real site") == 3
    frontdoor.main(["run", folder, "--seconds", "1.5"])
    assert "Front door started for cli-site" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        frontdoor.main(["init", folder, "--upstream", "http://127.0.0.1:1"])


def teardown_module():
    ts.SEED_SECRET = ""
    with ts.LOCK:
        ts.HONEYTOKENS.clear()


def test_the_demo_shop_can_send_spider_flags_to_people(monkeypatch):
    from darwin.judith import shop
    catch = Catch()
    monkeypatch.setattr(shop, "ALERTER", alerts.Alerter("shop", [catch], background=False))
    monkeypatch.setattr(shop, "SPIDER_MODE", "seal")
    monkeypatch.setattr(shop, "SPIDER_SEALED", {})
    monkeypatch.setattr(shop, "SPIDER_FLAGS", [])
    shop.spider_flag({"t": 1_800_000_000.0, "subject": "10.9.9.9", "rule": "breadth", "seal": ["10.9.9.9"],
                      "evidence": "151 different products viewed (approved: up to 150)"})
    assert catch.kinds() == ["spider_breadth"] and catch.got[0]["severity"] == "high"
    assert "shadow site" in catch.got[0]["action"] and "10.9.9.9" in shop.SPIDER_SEALED


# ---------- the AI gateway bait ----------

from darwin.judith import aibait  # noqa: E402


def rpc(port, method, params=None, ident=1, path="/api/mcp", source=None):
    body = json.dumps({"jsonrpc": "2.0", "id": ident, "method": method, "params": params or {}}).encode()
    status, _, raw = fetch(port, path, "POST", body, {"Content-Type": "application/json"}, source=source)
    return status, json.loads(raw) if raw else None


def call(port, tool, arguments=None, source=None):
    """Call one of the fake MCP server's tools and return what it handed back."""
    reply = rpc(port, "tools/call", {"name": tool, "arguments": arguments or {}}, source=source)[1]
    return json.loads(reply["result"]["content"][0]["text"])


def test_ai_bait_is_off_unless_asked_for(site):
    door, catch, _ = open_door(site)
    try:
        for path in aibait.PATHS:
            assert fetch(door.port, path)[2] == b"<html>real 404</html>"
        assert catch.kinds() == []
    finally:
        door.stop()
    with pytest.raises(frontdoor.ConfigError):
        open_door(site, bait={"ai": ["/v1/anything-else"]})
    with pytest.raises(frontdoor.ConfigError):
        open_door(site, bait={"ai": "/api/mcp"})


def test_ai_bait_looks_like_an_exposed_gateway_and_a_look_is_not_an_alert(site):
    door, catch, _ = open_door(site, bait={"ai": list(aibait.PATHS)})
    try:
        status, headers, body = fetch(door.port, "/health/liveliness")
        assert status == 200 and json.loads(body)["status"] == "ok" and dict(headers)["Content-Type"] == "application/json"
        models = json.loads(fetch(door.port, "/v1/models")[2])
        assert [m["id"] for m in models["data"]] == aibait.MODELS
        card = json.loads(fetch(door.port, "/api/mcp")[2])
        assert card["protocol"] == "mcp" and "list_api_keys" in card["tools"]
        assert rpc(door.port, "initialize")[1]["result"]["serverInfo"]["name"] == "gateway-admin"
        assert [t["name"] for t in rpc(door.port, "tools/list", path="/mcp")[1]["result"]["tools"]] == \
            ["list_api_keys", "get_usage", "export_logs", "create_api_key", "get_provider_credentials"]
        assert rpc(door.port, "resources/list")[1]["error"]["code"] == -32601
        assert fetch(door.port, "/v1/chat/completions", "POST", b"{}")[0] == 401
        assert fetch(door.port, "/v1/keys")[0] == 401
        assert fetch(door.port, "/v1/keys", headers={"Authorization": "Bearer sk-gw-guessed"})[0] == 401
        assert fetch(door.port, "/health/liveliness", "HEAD")[2] == b""
        assert catch.kinds() == []                                        # looking around rings nothing
        assert door.counts["AI bait requests"] == 10
        assert all(h.get("User-Agent") == "darwin-frontdoor-check" for _, _, h in Site.seen)   # none reached the site
    finally:
        door.stop()


def test_calling_a_tool_and_using_its_keys_ring_the_bell(site):
    door, catch, _ = open_door(site, bait={"ai": list(aibait.PATHS)})
    try:
        status, reply = rpc(door.port, "tools/call", {"name": "list_api_keys", "arguments": {}})
        page = json.loads(reply["result"]["content"][0]["text"])
        assert status == 200 and len(page["keys"]) == 5 and all(k["key"].startswith("sk-gw-") for k in page["keys"])
        assert catch.kinds() == ["ai_bait_explored"] and catch.got[-1]["severity"] == "medium"
        more = json.loads(rpc(door.port, "tools/call", {"name": "list_api_keys",
                                                        "arguments": {"cursor": page["next_cursor"]}})[1]
                          ["result"]["content"][0]["text"])
        assert more["keys"] != page["keys"] and more["next_cursor"] != page["next_cursor"]   # it never ends
        again = json.loads(rpc(door.port, "tools/call", {"name": "list_api_keys", "arguments": {}})[1]
                           ["result"]["content"][0]["text"])
        assert again == page                                              # and a page reads the same twice
        assert "lines" in json.loads(rpc(door.port, "tools/call", {"name": "export_logs"})[1]["result"]["content"][0]["text"])
        assert rpc(door.port, "tools/call", {"name": "drop_tables"})[1]["error"]["code"] == -32602

        key = page["keys"][0]["key"]
        status, _, body = fetch(door.port, "/v1/chat/completions", "POST",
                                json.dumps({"model": "atlas-large", "messages": [{"role": "user", "content": "hi"}]}).encode(),
                                {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
        assert status == 503 and b"overloaded" in body                    # no prompt is ever answered
        used = [a for a in catch.got if a["kind"] == "fake_key_used"]
        assert len(used) == 1 and used[0]["severity"] == "high"
        assert used[0]["details"]["Key was planted in"].startswith("AI gateway bait")
        status, _, body = fetch(door.port, "/v1/keys", headers={"X-Api-Key": key})
        assert status == 200 and len(json.loads(body)["keys"]) == 5
        status, _, body = fetch(door.port, "/page/3", headers={"Authorization": f"Bearer {key}"})
        assert status == 200 and b"page /page/3" in body                  # a real page is still served
    finally:
        door.stop()


def test_ai_bait_refuses_what_it_should_not_read(site):
    door, catch, _ = open_door(site, bait={"ai": list(aibait.PATHS)})
    try:
        assert fetch(door.port, "/api/mcp", "POST", b"x" * (aibait.MAX_BODY + 1))[0] == 413
        assert fetch(door.port, "/api/mcp", "POST", b"not json")[0] == 400
        assert fetch(door.port, "/api/mcp", "POST", b"[1, 2]")[0] == 400
        assert fetch(door.port, "/api/mcp", "DELETE")[0] == 405
        status, _, body = fetch(door.port, "/api/mcp", "POST", json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}).encode())
        assert status == 202 and body == b""
        assert rpc(door.port, "tools/call", {"name": ["not", "a", "name"], "arguments": "nor these"})[1]["error"]["code"] == -32602
        assert rpc(door.port, "ping", ident="x" * 500)[1]["id"] == "x" * 64
    finally:
        door.stop()


def test_ai_bait_never_hides_a_path_the_real_site_answers(site, monkeypatch):
    monkeypatch.setattr(aibait, "PATHS", aibait.PATHS + ["/page/1"])      # as if the real site had its own /v1/models
    door, catch, _ = open_door(site, bait={"ai": ["/page/1", "/api/mcp"]})
    try:
        assert door.bait_ai == ["/api/mcp"]
        assert any(s.startswith("/page/1 ") for s in door.skipped_bait)
        assert b"page /page/1" in fetch(door.port, "/page/1")[2]
        assert fetch(door.port, "/api/mcp")[0] == 200
    finally:
        door.stop()


def test_ai_bait_exploring_is_judiths_own_witness(site):
    from darwin import comms
    h1 = comms.Sender("hercules-1")
    door, catch, _ = open_door(site, bait={"ai": list(aibait.PATHS)},
                               comms={"listen": {"port": 0}, "senders": {"hercules-1": h1.public_key}})
    try:
        door.node.take("/darwin/v1/message", h1.intel(door.clock(), ["127.0.0.1|agent/2.0"]))
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "get_usage"}}).encode()
        fetch(door.port, "/mcp", "POST", body, {"User-Agent": "agent/2.0"})
        assert door.node.is_sealed("127.0.0.1|agent/2.0")
    finally:
        door.stop()


# ---------- sweeter bait, and the trail of every key ----------

from darwin.judith import trail as trail_mod  # noqa: E402

ALL_AI = {"ai": "all"}


def test_all_means_every_ai_bait_path_and_anything_else_is_refused(site):
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        assert door.bait_ai == aibait.PATHS
    finally:
        door.stop()
    with pytest.raises(frontdoor.ConfigError):
        open_door(site, bait={"ai": "some"})


def test_the_bait_points_a_visitor_from_one_piece_to_the_next(site):
    door, catch, _ = open_door(site, bait=ALL_AI)
    try:
        status, headers, body = fetch(door.port, "/sse")
        assert status == 200 and dict(headers)["Content-Type"] == "text/event-stream"
        assert body == b"event: endpoint\ndata: /mcp\n\n"
        api = json.loads(fetch(door.port, "/openapi.json")[2])
        assert api["x-admin"]["mcp"] == "/api/mcp" and set(api["paths"]) <= set(aibait.PATHS)
        assert "create_api_key" in rpc(door.port, "initialize")[1]["result"]["instructions"]
        env = fetch(door.port, "/.env")[2].decode()
        assert "LLM_GATEWAY_URL=/v1\n" in env and "LLM_GATEWAY_ADMIN_MCP=/api/mcp\n" in env
        key = [line.split("=")[1] for line in env.splitlines() if line.startswith("LLM_GATEWAY_KEY=")][0]
        assert fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {key}"})[0] == 200
        assert "ai_bait_explored" in catch.kinds() and "fake_key_used" in catch.kinds()
    finally:
        door.stop()
    plain, _, _ = open_door(site)                                        # with the AI bait off, /.env says nothing of it
    try:
        assert b"LLM_GATEWAY" not in fetch(plain.port, "/.env")[2]
    finally:
        plain.stop()


def test_a_minted_key_is_the_visitors_own_and_looks_like_it_works(site):
    door, catch, _ = open_door(site, bait=ALL_AI)
    try:
        one = call(door.port, "create_api_key", {"team": "research", "name": "<script>x</script>"})
        two = call(door.port, "create_api_key")
        assert one["key"].startswith("sk-gw-") and one["key"] != two["key"]          # never the same key twice
        assert one["team"] == "research" and one["name"] == "scriptxscript" and two["team"] == "platform"
        auth = {"Authorization": f"Bearer {one['key']}"}
        usage = json.loads(fetch(door.port, "/v1/usage", headers=auth)[2])
        assert usage["status"] == "active" and usage["remaining_usd"] > 1000 and usage["key"] == "..." + one["key"][-4:]
        assert usage == json.loads(fetch(door.port, "/v1/usage", headers=auth)[2])   # the same answer every time
        status, headers, body = fetch(door.port, "/v1/chat/completions", "POST", b'{"messages": []}', auth)
        assert status == 503 and 0 < int(dict(headers)["Retry-After"]) < 60 and b"overloaded" in body
        providers = call(door.port, "get_provider_credentials")["providers"]
        assert all(p["api_key"].startswith("sk-up-") and ".internal" in p["base_url"] for p in providers)
        before = door.counts["fake keys used"]
        upstream = {"Authorization": f"Bearer {providers[0]['api_key']}"}
        assert fetch(door.port, "/v1/usage", headers=upstream)[0] == 401          # a provider's key is not a gateway key
        assert door.counts["fake keys used"] == before + 1                        # but using it is still seen
    finally:
        door.stop()


def test_a_visitor_can_mint_only_so_many_keys_an_hour(site, monkeypatch):
    monkeypatch.setattr(aibait, "MINT_PER_HOUR", 2)
    aibait._MINTED.clear()
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        assert "key" in call(door.port, "create_api_key") and "key" in call(door.port, "create_api_key")
        assert call(door.port, "create_api_key") == {"error": "Key creation quota reached for this hour."}
        assert "key" in call(door.port, "create_api_key", source="127.0.0.2")       # another visitor's own count
    finally:
        door.stop()
        aibait._MINTED.clear()


def test_a_key_used_from_an_address_never_handed_it_is_reported_as_carried(site, tmp_path):
    door, catch, _ = open_door(site, tmp_path, bait=ALL_AI)
    try:
        key = call(door.port, "create_api_key")["key"]                    # handed to 127.0.0.1
        auth = {"Authorization": f"Bearer {key}"}
        fetch(door.port, "/v1/usage", headers=auth)
        assert "fake_key_used" in catch.kinds() and "fake_key_carried" not in catch.kinds()
        fetch(door.port, "/page/1", headers=auth, source="127.0.0.2")     # and now it arrives from elsewhere
        carried = [a for a in catch.got if a["kind"] == "fake_key_carried"]
        assert len(carried) == 1 and carried[0]["severity"] == "high"
        assert carried[0]["details"]["Source address"] == "127.0.0.2"
        assert carried[0]["details"]["Key was handed to"] == "127.0.0.1"
        assert "minted for one visitor" in carried[0]["details"]["Key was planted in"]
        assert door.counts["fake keys carried"] == 1 and door.counts["fake keys used"] == 2

        shared = call(door.port, "list_api_keys")["keys"][0]["key"]       # a key every visitor is shown
        call(door.port, "list_api_keys", source="127.0.0.2")
        fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {shared}"}, source="127.0.0.2")
        assert len([a for a in catch.got if a["kind"] == "fake_key_carried"]) == 1   # it was handed that one itself

        ledger = (tmp_path / "trail.jsonl").read_text()
        rows = [json.loads(line) for line in ledger.splitlines()]
        assert key not in ledger and key[6:] not in ledger                # fingerprints, never keys
        assert [r["event"] for r in rows].count("handed") >= 3
        last_carried = [r for r in rows if r["event"] == "used" and r["carried"]]
        assert len(last_carried) == 1 and last_carried[0]["address"] == "127.0.0.2" and last_carried[0]["path"] == "/page/1"
        assert last_carried[0]["handed_first"] and last_carried[0]["handed_to"] == ["127.0.0.1"]
        assert json.loads((tmp_path / "bait.json").read_text())["ai"] == aibait.PATHS
    finally:
        door.stop()


def test_keys_handed_out_before_a_restart_are_still_recognised(site, tmp_path):
    door, _, _ = open_door(site, tmp_path, bait=ALL_AI)
    key = call(door.port, "create_api_key")["key"]
    door.stop()
    with ts.LOCK:
        ts.HONEYTOKENS.clear()                                            # as after a restart
    door, catch, _ = open_door(site, tmp_path, bait=ALL_AI)
    try:
        auth = {"Authorization": f"Bearer {key}"}
        assert json.loads(fetch(door.port, "/v1/usage", headers=auth)[2])["status"] == "active"
        assert "fake_key_used" in catch.kinds()
        fetch(door.port, "/", headers=auth, source="127.0.0.3")
        assert "fake_key_carried" in catch.kinds()
    finally:
        door.stop()


class Tick:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        self.t += 1
        return self.t


def test_the_trail_reads_rotated_copies_and_keeps_within_its_limits(tmp_path, monkeypatch):
    path = tmp_path / "trail.jsonl"
    old = trail_mod.Trail(str(path), Tick())
    old.handed([("key-one", "/.env")], "203.0.113.1", "bot")
    os.rename(path, str(path) + ".2")
    with open(str(path) + ".2", "rb") as f, gzip.open(str(path) + ".2.gz", "wb") as g:
        g.write(f.read())
    os.remove(str(path) + ".2")
    old.handed([("key-two", "/backup/a.json")], "203.0.113.2", "bot")
    os.rename(path, str(path) + ".1")
    (tmp_path / "trail.jsonl.notes").write_text("not a rotated copy")
    path.write_text("this line is not JSON\n")

    trail = trail_mod.Trail(str(path), Tick())
    assert trail.lookup("key-one") == {"issued_at": "/.env"} and trail.lookup("key-two") and not trail.lookup("key-three")
    seen = trail.used("key-one", "203.0.113.1", "bot", "/x")
    assert seen["known"] and not seen["carried"] and seen["after"] is not None
    assert trail.used("key-one", "198.51.100.9")["carried"]
    unknown = trail.used("never-handed-out", "198.51.100.9")
    assert not unknown["known"] and not unknown["carried"]

    monkeypatch.setattr(trail_mod, "MAX_HOLDERS", 3)                      # a key held by many is never "carried"
    for n in range(5):
        trail.handed([("popular", "/.env")], f"203.0.113.{10 + n}")
    assert not trail.used("popular", "198.51.100.9")["carried"]
    assert trail.handed([("popular", "/.env")], "203.0.113.10") == 0      # the same visitor again: nothing new

    monkeypatch.setattr(trail_mod, "LINES_PER_HOUR", 4)
    before = len(path.read_text().splitlines())
    for n in range(10):
        trail.handed([(f"flood-{n}", "/backup/")], "192.0.2.1")
    assert len(path.read_text().splitlines()) == before + 4               # the file stops growing; memory does not forget
    assert trail.lookup("flood-9") and trail.counts["lines not written (per-address limit)"] == 6

    monkeypatch.setattr(trail_mod, "MAX_KEYS", 5)
    for n in range(8):
        trail.handed([(f"many-{n}", "/backup/")], "192.0.2.2")
    assert len(trail._keys) == 5 and not trail.lookup("key-one") and trail.lookup("many-7")


# ---------- the bait's story agrees with itself ----------

def test_what_the_gateway_says_about_a_key_is_the_same_everywhere(site):
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        minted = call(door.port, "create_api_key", {"team": "evals"})
        usage = json.loads(fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {minted['key']}"})[2])
        assert usage["monthly_budget_usd"] == minted["monthly_budget_usd"] == 10000
        assert usage["models"] == minted["models"] == aibait.MODELS
        assert usage["spent_usd"] == 0.0 and usage["remaining_usd"] == 10000      # a new key has spent nothing
        assert usage["requests_left_this_hour"] == usage["rate_limit_requests_per_hour"] > 0

        for listed in call(door.port, "list_api_keys")["keys"]:           # and a listed key is what its listing said
            seen = json.loads(fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {listed['key']}"})[2])
            assert seen["monthly_budget_usd"] == listed["monthly_budget_usd"] and seen["models"] == listed["models"]
            assert 0 < seen["spent_usd"] < seen["monthly_budget_usd"]
            assert round(seen["monthly_budget_usd"] - seen["spent_usd"], 2) == seen["remaining_usd"]
    finally:
        door.stop()


def test_a_minted_key_is_still_known_as_new_after_a_restart(site, tmp_path):
    door, _, _ = open_door(site, tmp_path, bait=ALL_AI)
    key = call(door.port, "create_api_key")["key"]
    listed = call(door.port, "list_api_keys")["keys"][0]
    door.stop()
    with ts.LOCK:
        ts.HONEYTOKENS.clear()
    door, _, _ = open_door(site, tmp_path, bait=ALL_AI)
    try:
        usage = json.loads(fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {key}"})[2])
        assert usage["spent_usd"] == 0.0 and usage["monthly_budget_usd"] == 10000 and usage["models"] == aibait.MODELS
        again = json.loads(fetch(door.port, "/v1/usage", headers={"Authorization": f"Bearer {listed['key']}"})[2])
        assert again["monthly_budget_usd"] == listed["monthly_budget_usd"] and again["models"] == listed["models"]
    finally:
        door.stop()


def test_both_doors_show_the_same_keys_page_after_page(site):
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        by_tool = call(door.port, "list_api_keys")
        auth = {"Authorization": f"Bearer {by_tool['keys'][0]['key']}"}
        by_api = json.loads(fetch(door.port, "/v1/keys", headers=auth)[2])
        assert by_api == by_tool
        cursor = by_tool["next_cursor"]
        second_tool = call(door.port, "list_api_keys", {"cursor": cursor})
        second_api = json.loads(fetch(door.port, f"/v1/keys?cursor={cursor}", headers=auth)[2])
        assert second_api == second_tool and second_tool["keys"] != by_tool["keys"]
        third = call(door.port, "list_api_keys", {"cursor": second_tool["next_cursor"]})
        assert len({k["key"] for page in (by_tool, second_tool, third) for k in page["keys"]}) == 15
    finally:
        door.stop()


def test_a_cursor_this_server_did_not_issue_is_refused(site):
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        keys = call(door.port, "list_api_keys")
        logs = call(door.port, "export_logs")
        auth = {"Authorization": f"Bearer {keys['keys'][0]['key']}"}
        good = keys["next_cursor"]
        bad = ["abc", "x" * 200, "MTo=", good[:-1] + ("A" if good[-1] != "A" else "B"), good + good, "%%%",
               logs["next_cursor"]]                                       # a cursor for another listing
        for cursor in bad + [7, ["a"], {"a": 1}]:
            reply = rpc(door.port, "tools/call", {"name": "list_api_keys", "arguments": {"cursor": cursor}})[1]
            assert reply["error"] == {"code": -32602, "message": "Invalid cursor"}, cursor
        for cursor in bad:
            status, _, body = fetch(door.port, "/v1/keys?cursor=" + cursor.replace("%", "%25"), headers=auth)
            assert status == 400 and json.loads(body)["error"]["message"] == "Invalid cursor."
        assert rpc(door.port, "tools/call", {"name": "export_logs", "arguments": {"cursor": good}})[1]["error"]["code"] == -32602
        assert "lines" in call(door.port, "export_logs", {"cursor": logs["next_cursor"]})
        assert call(door.port, "list_api_keys", {"cursor": ""}) == keys   # no cursor: the first page
    finally:
        door.stop()


def test_a_new_key_meets_a_busy_model_before_it_meets_a_limit(site):
    door, _, _ = open_door(site, bait=ALL_AI)
    try:
        key = call(door.port, "create_api_key")["key"]
        auth = {"Authorization": f"Bearer {key}"}
        waits = []
        for _ in range(aibait.FIRST_TRIES):
            status, headers, body = fetch(door.port, "/v1/chat/completions", "POST", b'{"messages": []}', auth)
            assert status == 503 and json.loads(body)["error"]["type"] == "upstream_capacity"
            waits.append(int(dict(headers)["Retry-After"]))
        assert waits == sorted(waits) and waits[0] < waits[-1] < 60
        status, headers, body = fetch(door.port, "/v1/chat/completions", "POST", b'{"messages": []}', auth)
        assert status == 429 and b"may retry after" in body and 60 < int(dict(headers)["Retry-After"]) <= 3600
        usage = json.loads(fetch(door.port, "/v1/usage", headers=auth)[2])
        assert usage["requests_left_this_hour"] == usage["rate_limit_requests_per_hour"] - aibait.FIRST_TRIES - 1
        assert usage["spent_usd"] == 0.0                                  # nothing was ever answered, so nothing was spent
        other = {"Authorization": f"Bearer {call(door.port, 'create_api_key')['key']}"}
        assert fetch(door.port, "/v1/chat/completions", "POST", b"{}", other)[0] == 503   # each key has its own count
    finally:
        door.stop()
