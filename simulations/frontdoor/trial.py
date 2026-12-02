"""
A live trial of Judith's front door on this machine.

    python -m simulations.frontdoor.trial        (about two minutes)

It starts a pretend school-district website (an invented district, 340 pages:
news items, school pages, a calendar, a stylesheet, an image, a contact form),
puts the front door in front of it, and sends simulated visitors through, each
from its own 127.x.y.z address. Alerts are counted when the alerter hands them
to its sink. Time is compressed: people click every 0.2 to 1.5 seconds.

    fidelity         every page fetched directly and through the front door,
                     compared byte for byte
    overhead         the same request timed both ways
    people           150 visitors reading 3 to 15 pages each
    school building  80 people behind ONE address, first with that address
                     unknown to the Spider, then listed as shared
    search crawler   a verified crawler reading the whole site
    fast copier      walks /news/1..300 in order, 30 pages a second
    patient copier   200 pages in random order with irregular gaps
    spread copier    100 addresses taking 4 pages each
    scanner          probes 25 well-known paths, goes three levels into the
                     bait, then tries a key it found there on the real site

What is measured and what is assumed
  - Measured: whether pages arrive unchanged, the added delay, which visitors
    raised an alert and how long it took.
  - Assumed: how the simulated people and copiers behave. Real visitors click
    far more slowly; the Spider's limits are per day, so compressing time does
    not change who crosses them, only how soon.
  - The front door is alert-only. "Pages copied before the alert" shows how
    much warning a person would get, not what was prevented: nothing is.
"""
import http.client
import http.server
import json
import random
import statistics
import threading
import time

from darwin import alerts, crawlers
from darwin.judith import frontdoor
from darwin.judith import pitcher as ts

NEWS, SCHOOLS = 300, 24
DISTRICT = "Larkmoor Valley Schools"             # invented
LOGO = bytes(random.Random(5).randrange(256) for _ in range(20_000))
BROWSERS = [f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/{v}.0.0.0 Safari/537.36" for v in range(138, 144)]
PROBES = ["/.env", "/wp-login.php", "/backup/", "/.git/config", "/phpinfo.php", "/admin/", "/config.php.bak",
          "/server-status", "/.aws/credentials", "/internal/", "/db.sql", "/vendor/phpunit/", "/.git/",
          "/xmlrpc.php", "/actuator/env", "/.DS_Store", "/login", "/old/", "/test/", "/api/v1/", "/debug",
          "/.htpasswd", "/dump.sql", "/cgi-bin/", "/console"]


def page(title, body):
    nav = ('<a href="/">Home</a> <a href="/news">News</a> <a href="/staff">Staff</a> '
           '<a href="/calendar?month=1">Calendar</a> <a href="/lunch">Lunch</a>')
    return (f'<!doctype html><html><head><title>{title} - {DISTRICT}</title><link rel="stylesheet" '
            f'href="/assets/site.css"></head><body><img src="/assets/logo.png" alt=""><nav>{nav}</nav>'
            f'<h1>{title}</h1>{body}</body></html>').encode()


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        parts = path.strip("/").split("/")
        r = random.Random(self.path)
        text = " ".join(r.choice(["term", "schedule", "students", "board", "notice", "bus", "field"]) for _ in range(120))
        if path == "/":
            return self._send(200, page("Welcome", f"<p>{text}</p>"))
        if path == "/news":
            return self._send(200, page("News", "".join(f'<a href="/news/{n}">Item {n}</a> ' for n in range(1, NEWS + 1))))
        if parts[0] == "news" and len(parts) == 2 and parts[1].isdigit() and 1 <= int(parts[1]) <= NEWS:
            return self._send(200, page(f"News item {parts[1]}", f"<p>{text}</p>"))
        if parts[0] == "schools" and len(parts) == 2 and parts[1].isdigit() and 1 <= int(parts[1]) <= SCHOOLS:
            return self._send(200, page(f"School {parts[1]}", f"<p>{text}</p>"))
        if path in ("/staff", "/lunch") or (path == "/calendar" and query.startswith("month=")):
            return self._send(200, page(path.strip("/").title(), f"<p>{text}</p>"))
        if path == "/assets/site.css":
            return self._send(200, b"body{font-family:sans-serif}" * 40, "text/css")
        if path == "/assets/logo.png":
            return self._send(200, LOGO, "image/png")
        self._send(404, page("Not found", "<p>No such page.</p>"))

    do_HEAD = do_GET

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self._send(200, json.dumps({"received": len(body), "check": sum(body) % 65521}).encode(), "application/json")


def all_pages():
    return (["/", "/news", "/staff", "/lunch"] + [f"/news/{n}" for n in range(1, NEWS + 1)]
            + [f"/schools/{n}" for n in range(1, SCHOOLS + 1)] + [f"/calendar?month={m}" for m in range(1, 13)])


class Sink:
    name = "trial"

    def __init__(self):
        self.got = []

    def deliver(self, alert):
        self.got.append((time.time(), alert))

    def about(self, subject_prefix="", kind_prefix=""):
        return [(t, a) for t, a in self.got if a["kind"].startswith(kind_prefix) and a["kind"] != "started"
                and str(a["details"].get("Subject", a["details"].get("Source address", ""))).startswith(subject_prefix)]


def get(port, path, source, ua=BROWSERS[0], headers=None, method="GET", body=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=15, source_address=(source, 0) if source else None)
    try:
        conn.request(method, path, body=body, headers=dict({"User-Agent": ua}, **(headers or {})))
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def open_door(site_port, crawler=None, **spider):
    cfg = frontdoor.default_config(f"http://127.0.0.1:{site_port}", "larkmoor-website", port=0)
    cfg["spider"] = dict({"period": 1}, **spider)
    cfg["alerts"]["console"] = False
    sink = Sink()
    door = frontdoor.FrontDoor(cfg, None, alerts.Alerter("larkmoor-website", [sink], background=False),
                               crawler_check=crawler)
    door.start()
    return door, sink


def person(port, source, ua, rng, pages):
    popular = ["/", "/news", "/lunch", "/staff", "/calendar?month=12"] + [f"/news/{n}" for n in range(NEWS - 15, NEWS + 1)]
    for _ in range(pages):
        path = rng.choice(popular) if rng.random() < 0.7 else rng.choice(all_pages())
        get(port, path, source, ua)
        if rng.random() < 0.5:
            get(port, "/assets/site.css", source, ua)
        time.sleep(rng.uniform(0.2, 1.5))


def crowd(port, people, rng, address_of, pages=(3, 15)):
    threads = [threading.Thread(target=person, args=(port, address_of(i), rng.choice(BROWSERS),
                                                     random.Random(rng.random()), rng.randint(*pages)))
               for i in range(people)]
    for t in threads:
        t.start()
        time.sleep(0.02)
    for t in threads:
        t.join()


def flags_text(found):
    rules = sorted({a["details"].get("Rule", a["kind"]) for _, a in found})
    return ", ".join(rules) if rules else "none"


def main():
    rng = random.Random(7)
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    site.daemon_threads = True
    threading.Thread(target=site.serve_forever, daemon=True).start()
    sp = site.server_address[1]
    print(f"Pretend site: {DISTRICT}, {len(all_pages())} pages. Spider limit: 150 different pages per address per day.\n")

    # --- 1. is the front door invisible? ---
    door, sink = open_door(sp)
    try:
        urls = all_pages() + ["/assets/site.css", "/assets/logo.png", "/nothing-here", "/news/9999"]
        wrong = sum(1 for u in urls if get(sp, u, "127.0.1.1") != get(door.port, u, "127.0.1.1"))
        blob = bytes(rng.randrange(256) for _ in range(200_000))
        wrong += get(sp, "/contact", None, method="POST", body=blob) != get(door.port, "/contact", None, method="POST", body=blob)
        print(f"fidelity:        {len(urls) + 1} requests compared with the real site byte for byte, {wrong} differed")
        direct, via = [], []
        for i in range(300):
            for port, out in ((sp, direct), (door.port, via)):
                t0 = time.perf_counter()
                get(port, f"/news/{i % NEWS + 1}", "127.0.1.2")
                out.append((time.perf_counter() - t0) * 1000)
        print(f"overhead:        {statistics.median(direct):.1f} ms direct, {statistics.median(via):.1f} ms through "
              f"the front door (median of 300, same machine)")
    finally:
        door.stop()

    # --- 2. people ---
    door, sink = open_door(sp)
    try:
        crowd(door.port, 150, rng, lambda i: f"127.0.{10 + i // 200}.{i % 200 + 1}")
        time.sleep(2.5)
        print(f"\npeople:          150 visitors, {door.counts['pages']} page views. Alerts: {flags_text(sink.about())}")
        before = door.counts["pages"]
        crowd(door.port, 80, rng, lambda i: "127.0.50.1", pages=(4, 14))
        time.sleep(2.5)
        seen = len(door._pages_by["127.0.50.1"])
        print(f"school building: 80 people behind one address, {door.counts['pages'] - before} page views, "
              f"{seen} different pages. Alerts: {flags_text(sink.about('127.0.50.1'))}")
    finally:
        door.stop()
    door, sink = open_door(sp, crowd_nets="127.0.50.0/24")
    try:
        crowd(door.port, 80, rng, lambda i: "127.0.50.1", pages=(4, 14))
        time.sleep(2.5)
        print(f"school building, address listed as shared: {len(door._pages_by['127.0.50.1'])} different pages. "
              f"Alerts: {flags_text(sink.about('127.0.50.1'))}")
    finally:
        door.stop()

    # --- 3. copiers, a crawler and a scanner ---
    verifier = crawlers.CrawlerVerifier(reverse_dns=lambda ip: "crawl-66-249-66-1.googlebot.com",
                                        forward_dns=lambda host: {"127.0.60.1"})
    door, sink = open_door(sp, crawler=verifier)
    try:
        for path in all_pages():
            get(door.port, path, "127.0.60.1", "Mozilla/5.0 (compatible; Googlebot/2.1)")
        time.sleep(2.5)
        print(f"\nsearch crawler:  verified crawler read all {len(all_pages())} pages. Alerts: {flags_text(sink.about('127.0.60.1'))}")

        t0, n = time.time(), 0
        for n in range(1, NEWS + 1):
            get(door.port, f"/news/{n}", "127.0.61.1", "python-requests/2.32")
            time.sleep(1 / 30)
        done = time.time()
        time.sleep(2.5)
        found = sink.about("127.0.61.1", "spider_")
        first = min(t for t, _ in found) if found else None
        copied = NEWS if first is None or first > done else int((first - t0) * NEWS / (done - t0))
        print(f"fast copier:     300 pages in {done - t0:.0f} s. Alerts: {flags_text(found)}. First alert after "
              f"{first - t0:.1f} s, about {copied} pages in" if found else "fast copier: NOT DETECTED")

        t0, order = time.time(), rng.sample(all_pages(), 200)
        stamps = []
        for path in order:
            get(door.port, path, "127.0.62.1", BROWSERS[2])
            stamps.append(time.time())
            time.sleep(rng.uniform(0.05, 0.4))
        time.sleep(2.5)
        found = sink.about("127.0.62.1", "spider_")
        first = min(t for t, _ in found) if found else None
        print(f"patient copier:  200 pages, random order, irregular gaps. Alerts: {flags_text(found)}."
              + (f" First alert when it held {sum(1 for s in stamps if s <= first)} pages" if found else " NOT DETECTED"))

        targets = rng.sample(all_pages(), 340)[:400]
        for i in range(100):
            for path in targets[(i * 3) % 330:(i * 3) % 330 + 4]:
                get(door.port, path, f"127.0.{70 + i // 200}.{i % 200 + 1}", rng.choice(BROWSERS))
        time.sleep(2.5)
        found = [x for x in sink.about("127.0.7", "spider_")] + sink.about("", "spider_fleet")
        print(f"spread copier:   100 addresses x 4 pages (400 page views). Alerts: {flags_text(found)}")

        src = "127.0.80.1"
        before = len(sink.got)
        for path in PROBES:
            get(door.port, path, src, "curl/8.5")
        probes_alerts = len(sink.got) - before
        status, body = get(door.port, "/backup/", src, "curl/8.5")
        path = "/backup/"
        for _ in range(3):
            links = [x.split('"')[0] for x in body.decode().split('href="')[1:]]
            path = next((link for link in links if link.endswith("/")), links[0])
            status, body = get(door.port, path, src, "curl/8.5")
        env = get(door.port, "/.env", src, "curl/8.5")[1].decode()
        key = env.split("STRIPE_KEY=")[1].split()[0]
        t0 = time.time()
        get(door.port, "/staff", src, "curl/8.5", headers={"Authorization": f"Bearer {key}"})
        found = sink.about(src)
        print(f"scanner:         {len(PROBES)} probes of well-known paths: {probes_alerts} alerts "
              f"({door.counts['bait requests']} bait requests counted for the summary). "
              f"After exploring the bait and trying a key from it: {flags_text(found)}")
    finally:
        door.stop()
        site.shutdown()
        ts.SEED_SECRET = ""


if __name__ == "__main__":
    main()
