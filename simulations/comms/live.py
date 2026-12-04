"""
A live trial of the phase 3 channel: real processes, real HTTP, this machine only.

    python -m simulations.comms.live          (about a minute and a half)

What runs
    3 Hercules decoy farms, each its own process with its own key
      (python -m darwin.hercules.run)
    Judith's front door in front of a pretend website, listening on the channel
    the tripwire kit, acting as Venus: listening on the channel, watching decoy
      files in a scratch folder
    a "wire" between every pair that talk, which the trial can cut, to play a
      network attacker

Each step below is something that could go wrong or someone who could abuse
the channel. For each the trial states what should happen and reports what did.
The channel's clock settings are shortened (a heartbeat every second, silence
after five) so the run fits in a minute and a half; nothing else is changed.

Everything is on 127.0.0.1. The simulated bots only visit the decoy farms and
the front door started by this script.
"""
import http.client
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from darwin import alerts, comms, comms_net
from darwin.judith import frontdoor
from darwin.judith import pitcher as ts
from darwin.tripwire import files as decoy_files
from darwin.tripwire.kit import Kit, default_config as kit_config, portal_url

POLICY = {"max_age": 30, "heartbeat_every": 1, "silence_after": 5, "gap_grace": 2, "corroboration_window": 120}
UA = "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/141.0"


class Wire:
    """A stretch of network between a sender and a receiver. cut() makes it drop everything silently."""

    def __init__(self, target_port):
        wire = self
        self.open, self.target, self.carried = True, target_port, []

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                if wire.open:
                    wire.carried.append((self.path, body))
                    try:
                        req = urllib.request.Request(f"http://127.0.0.1:{wire.target}{self.path}", data=body,
                                                     method="POST", headers={"Content-Type": "application/json"})
                        urllib.request.urlopen(req, timeout=5).close()
                    except OSError:
                        pass
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"


class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path.split("?")[0] in ("/", "/about", "/news")
        body = b"<html><body>a real page</body></html>" if ok else b"<html>not found</html>"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Sink:
    name = "trial"

    def __init__(self):
        self.got = []

    def deliver(self, alert):
        self.got.append((time.time(), alert))

    def kinds(self, since=0.0):
        return [a["kind"] for t, a in self.got if t >= since and a["kind"] not in ("started", "heartbeat", "summary")]

    def when(self, kind, since=0.0):
        return next((t for t, a in self.got if a["kind"] == kind and t >= since), None)

    def wait(self, kind, since, seconds):
        end = time.time() + seconds
        while time.time() < end and self.when(kind, since) is None:
            time.sleep(0.05)
        return self.when(kind, since)


def get(port, path, source, ua=UA, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10, source_address=(source, 0))
    try:
        conn.request("GET", path, headers=dict({"User-Agent": ua}, **(headers or {})))
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def post(url, path, message):
    data = message if isinstance(message, bytes) else json.dumps(message).encode()
    req = urllib.request.Request(url + path, data=data, method="POST", headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, r.read()


RESULTS = []


def report(step, expected, passed, observed):
    RESULTS.append(passed)
    print(f"{'PASS' if passed else 'FAIL'}  {step}\n      expected: {expected}\n      observed: {observed}\n", flush=True)


def main():
    root = tempfile.mkdtemp(prefix="darwin-comms-live-")
    procs = []
    try:
        run(root, procs)
    finally:
        for p in procs:
            p.terminate()
        shutil.rmtree(root, ignore_errors=True)
        ts.SEED_SECRET = ""
    print(f"{sum(RESULTS)} of {len(RESULTS)} steps as expected")
    sys.exit(0 if all(RESULTS) else 1)


def run(root, procs):
    # ----- keys: every machine makes its own; only public halves are exchanged -----
    names = ["hercules-1", "hercules-2", "hercules-3"]
    folders = {n: os.path.join(root, n) for n in names + ["judith", "venus"]}
    public = {n: comms_net.public_hex(f) for n, f in folders.items()}

    # ----- Judith's front door and the kit (Venus), each behind wires -----
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    site.daemon_threads = True
    threading.Thread(target=site.serve_forever, daemon=True).start()

    j_sink, v_sink = Sink(), Sink()
    jcfg = frontdoor.default_config(f"http://127.0.0.1:{site.server_address[1]}", "judith", port=0)
    jcfg["alerts"]["console"] = False
    jcfg["spider"] = {"period": 1}
    jcfg["comms"] = {"listen": {"host": "127.0.0.1", "port": 0}, "senders": {n: public[n] for n in names},
                     "peers": {}, "policy": POLICY}
    docs = os.path.join(root, "office-files")
    os.makedirs(docs)
    vcfg = kit_config("venus", [docs], http_port=0, tcp_ports=[])
    vcfg["alerts"]["console"] = False
    vcfg["comms"] = {"listen": {"host": "127.0.0.1", "port": 0}, "senders": {n: public[n] for n in names},
                     "peers": {}, "policy": POLICY}

    # the two receivers need each other's address before they start, so reserve wires first
    j_in, v_in = Wire(0), Wire(0)                         # relays INTO judith / INTO venus
    jcfg["comms"]["peers"] = {"venus": {"url": v_in.url, "public_key": public["venus"]}}
    vcfg["comms"]["peers"] = {"judith": {"url": j_in.url, "public_key": public["judith"]}}

    door = frontdoor.FrontDoor(jcfg, folders["judith"], alerts.Alerter("judith", [j_sink], background=False))
    door.start()
    with open(os.path.join(folders["venus"], "config.json"), "w") as f:
        json.dump(vcfg, f)
    kit = Kit(folders["venus"], None, alerts.Alerter("venus", [v_sink], background=False))
    kit.start()
    decoy_files.plant(kit.registry, [docs], "Invented Portal", portal_url(kit.cfg))
    kit.watch = decoy_files.FileWatch(kit.registry, True)
    j_in.target, v_in.target = door.node.port, kit.node.port
    door.node._stop.set()                                  # the trial ticks both receivers itself, twice a second
    kit.node._stop.set()
    stop = threading.Event()

    def ticker():
        while not stop.wait(0.5):
            door.node.tick()
            kit.node.tick()
            kit.tick()
    threading.Thread(target=ticker, daemon=True).start()

    # ----- three Hercules farms, each its own process, each behind its own wires -----
    wires = {}
    for i, name in enumerate(names):
        wires[name] = {"judith": Wire(door.node.port), "venus": Wire(kit.node.port)}
        cfg = {"name": name, "sites": 2, "port_base": 9600 + 10 * i, "diverse": True, "seed": 40 + i,
               "surge_n": 15, "surge_window": 10, "heartbeat_every": 1,
               "warn": [wires[name]["judith"].url, wires[name]["venus"].url], "intel": [wires[name]["judith"].url]}
        with open(os.path.join(folders[name], "config.json"), "w") as f:
            json.dump(cfg, f)
        procs.append(subprocess.Popen([sys.executable, "-m", "darwin.hercules.run", "run", folders[name]],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    ports = {name: 9600 + 10 * i for i, name in enumerate(names)}
    J, V = door.node.receiver, kit.node.receiver
    j_url, v_url = f"http://127.0.0.1:{door.node.port}", f"http://127.0.0.1:{kit.node.port}"
    print(f"Signatures: {comms_net.sigs.NAME} (Ed25519 half: {comms_net.ed25519.BACKEND} back end). Three Hercules processes, Judith's front door, "
          f"and the tripwire kit as Venus.\n")

    # ----- 0. an ordinary quiet stretch -----
    time.sleep(8)
    heard = sorted({s for (s, _, _) in J._seen})
    report("Quiet stretch (8 s of heartbeats only)",
           "both receivers hear all three farms; no flags, no alerts",
           heard == names and not J.flags and not V.flags and not j_sink.kinds() and not v_sink.kinds(),
           f"Judith heard {heard}; flags: Judith {len(J.flags)}, Venus {len(V.flags)}; alerts: "
           f"{j_sink.kinds() + v_sink.kinds() or 'none'}")

    # ----- 1. someone on the network with no key -----
    captured = next(body for path, body in reversed(wires["hercules-1"]["judith"].carried))
    forged = comms.Sender("hercules-1").surge(time.time())            # right name, wrong key
    tampered = dict(json.loads(captured), payload={"targets": ["everything"]})
    stranger = comms.wrap_relay("venus", comms_net.sigs.generate(), comms.Sender("hercules-2").surge(time.time()),
                                time.time())
    before = sum(J.rejected.values())
    replies = [post(j_url, comms_net.PATH_MESSAGE, m) for m in (b"not json at all", forged, tampered, captured)]
    replies.append(post(j_url, comms_net.PATH_RELAY, stranger))
    time.sleep(1)
    same = len({r for r in replies}) == 1
    report("Outsider with no key: nonsense, a forged warning, an altered message, a replay, a forged relay",
           "all ignored; every reply identical and empty, so nothing is learned from them",
           sum(J.rejected.values()) - before == 4 and same and not J.in_lockdown(time.time()) and not j_sink.kinds(),
           f"{sum(J.rejected.values()) - before} rejected, 1 recognised as a repeat; replies all "
           f"{replies[0][0]} with {len(replies[0][1])} bytes: {same}; alerts: {j_sink.kinds() or 'none'}")

    # ----- 2. one stolen key -----
    t0 = time.time()
    stolen = bytes.fromhex(open(os.path.join(folders["hercules-3"], "comms_key")).read().strip())
    thief = comms.Sender("hercules-3", stolen, {"warning": 5000, "intel": 5000})
    innocents = [f"127.0.200.{i % 250 + 1}|Mozilla/5.0 shopper-{i}" for i in range(500)]
    post(j_url, comms_net.PATH_MESSAGE, thief.surge(time.time()))
    post(v_url, comms_net.PATH_MESSAGE, thief.surge(time.time()))
    for i in range(0, 500, 250):
        post(j_url, comms_net.PATH_MESSAGE, thief.intel(time.time(), innocents[i:i + 250]))
    time.sleep(1.5)
    get(door.port, "/about", "127.0.200.1", "Mozilla/5.0 shopper-0")
    sealed = sum(1 for i in innocents if J.is_sealed(i, time.time()))
    report("One stolen Hercules key: a forged sweep warning and 500 innocent visitors named",
           "no sweep alert, nobody treated as reported; the sender is flagged for naming too many",
           sealed == 0 and not J.in_lockdown(time.time()) and not V.in_lockdown(time.time())
           and "sweep_reported" not in j_sink.kinds(t0) + v_sink.kinds(t0)
           and "reported_visitor" not in j_sink.kinds(t0) and "comms_over_cap" in j_sink.kinds(t0),
           f"{sealed} of 500 treated as reported; sweep alerts: 0; flags sent to people: "
           f"{[k for k in j_sink.kinds(t0) if k.startswith('comms_') and k != 'comms_note']}")

    # ----- 3. a lone bot seen by one farm, then by Judith herself -----
    t0 = time.time()
    lone = "127.0.90.7"
    for path in ("/", "/backup/", "/.env"):
        get(ports["hercules-1"], path, lone)
    time.sleep(2.5)
    get(door.port, "/about", lone)
    first = "reported_visitor" in j_sink.kinds(t0)
    get(door.port, "/backup/prod_vault_old/keys_3.json", lone)        # explores Judith's bait: her own sighting
    get(door.port, "/news", lone)
    second = j_sink.wait("reported_visitor", t0, 3)
    report("A lone bot visits one decoy farm, then the real site, then explores Judith's bait",
           "one farm's word is not enough (watched only); the farm plus Judith's own sighting is",
           not first and second is not None,
           f"after the farm's report alone: {'alert' if first else 'no alert'}; after Judith saw it in her bait: "
           f"{'alert, visitor named' if second else 'no alert'}")

    # ----- 4. a real sweep of two farms -----
    t0 = time.time()
    bots = [f"127.0.{91 + i // 200}.{i % 200 + 1}" for i in range(30)]
    for b in bots:
        for name in ("hercules-1", "hercules-2"):
            get(ports[name], "/", b)
    j_at, v_at = j_sink.wait("sweep_reported", t0, 8), v_sink.wait("sweep_reported", t0, 8)
    time.sleep(1.5)
    get(door.port, "/about", bots[3])
    seen = j_sink.wait("reported_visitor", j_at or t0, 3)
    victim = sorted(os.listdir(docs))[0]
    t1 = time.time()
    os.unlink(os.path.join(docs, victim))
    armed = v_sink.wait("decoy_changed_while_armed", t1, 6)
    report("A real sweep: 30 bots work through two decoy farms, one then visits the real site",
           "both receivers told within seconds; the bot is recognised on arrival; the kit, now armed, treats "
           "one deleted decoy file as an attack",
           None not in (j_at, v_at, seen, armed),
           f"Judith alerted after {j_at - t0:.1f} s, Venus after {v_at - t0:.1f} s; bot recognised: "
           f"{seen is not None}; single deleted decoy raised a critical alert: {armed is not None}"
           if j_at and v_at else f"Judith alerted: {j_at is not None}; Venus alerted: {v_at is not None}")

    # ----- 5. the direct path from one farm to Judith is cut -----
    t0 = time.time()
    wires["hercules-1"]["judith"].open = False
    j_miss = j_sink.wait("comms_missing_direct", t0, 10)
    j_silent = j_sink.wait("comms_silent", t0, 10)
    still = max((n for (s, st, n) in J._seen if s == "hercules-1" and st == "warning"), default=0)
    time.sleep(2)
    later = max((n for (s, st, n) in J._seen if s == "hercules-1" and st == "warning"), default=0)
    report("A network attacker cuts the path from hercules-1 to Judith",
           "Judith keeps receiving its warnings through Venus, and tells a person the direct path is being dropped",
           j_miss is not None and j_silent is not None and later > still,
           f"'reached only through its peer' alert after {j_miss - t0:.1f} s; 'gone quiet' alert after "
           f"{j_silent - t0:.1f} s; hercules-1 messages still arriving via Venus: {later > still}"
           if j_miss and j_silent else f"missing-direct alert: {j_miss is not None}; silent alert: {j_silent is not None}")
    wires["hercules-1"]["judith"].open = True

    # ----- 6. the stolen key tells Judith and Venus different stories -----
    t0 = time.time()
    now = time.time()
    a = thief._message("surge", {"targets": ["bank"]}, now, seq=7000)
    b = thief._message("surge", {"targets": []}, now, seq=7000)
    post(j_url, comms_net.PATH_MESSAGE, a)
    post(v_url, comms_net.PATH_MESSAGE, b)
    j_eq, v_eq = j_sink.wait("comms_equivocation", t0, 6), v_sink.wait("comms_equivocation", t0, 6)
    report("The stolen key sends Judith and Venus different messages under one number",
           "each learns of the other copy through the relay; both stop believing that sender and tell a person",
           j_eq is not None and v_eq is not None and "hercules-3" in J._distrusted and "hercules-3" in V._distrusted,
           f"Judith alerted after {j_eq - t0:.1f} s, Venus after {v_eq - t0:.1f} s; hercules-3 no longer believed "
           f"by both" if j_eq and v_eq else f"Judith alerted: {j_eq is not None}; Venus alerted: {v_eq is not None}")

    # ----- 7. a farm dies -----
    t0 = time.time()
    procs[1].terminate()
    j_s = next((t for t, a_ in j_sink.got if a_["kind"] == "comms_silent" and a_["details"]["About"] == "hercules-2"), None)
    end = time.time() + 12
    while time.time() < end and not (j_s and any(a_["kind"] == "comms_silent" and a_["details"]["About"] == "hercules-2"
                                                 for _, a_ in v_sink.got)):
        time.sleep(0.1)
        j_s = next((t for t, a_ in j_sink.got if a_["kind"] == "comms_silent" and a_["details"]["About"] == "hercules-2"), None)
    v_s = next((t for t, a_ in v_sink.got if a_["kind"] == "comms_silent" and a_["details"]["About"] == "hercules-2"), None)
    report("hercules-2 stops (its process is killed)",
           "both receivers notice the silence and tell a person (five missed heartbeats)",
           j_s is not None and v_s is not None,
           f"Judith alerted after {j_s - t0:.1f} s, Venus after {v_s - t0:.1f} s" if j_s and v_s else
           f"Judith alerted: {j_s is not None}; Venus alerted: {v_s is not None}")

    stop.set()
    kit.stop()
    door.stop()
    site.shutdown()


if __name__ == "__main__":
    main()
