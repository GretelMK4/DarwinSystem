"""The phase 3 channel on a network: keys on disk, HTTP intake, signed relays, and the plants connected."""
import http.client
import http.server
import json
import os
import threading
import time

import pytest

from darwin import alerts, comms, comms_net, sigs
from darwin.hercules import run as hercules_run
from darwin.judith import frontdoor
from darwin.judith import pitcher as ts
from darwin.tripwire import files as decoy_files
from darwin.tripwire.kit import Kit, default_config, load_config, portal_url


class Catch:
    name = "catch"

    def __init__(self):
        self.got = []

    def deliver(self, alert):
        self.got.append(alert)

    def kinds(self):
        return [a["kind"] for a in self.got if a["kind"] not in ("started", "heartbeat")]


def post(port, path, message, source=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5, source_address=(source, 0) if source else None)
    try:
        data = message if isinstance(message, bytes) else json.dumps(message).encode()
        conn.request("POST", path, body=data, headers={"Content-Type": "application/json"})
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def wait(condition, seconds=5.0):
    end = time.time() + seconds
    while time.time() < end and not condition():
        time.sleep(0.02)
    return condition()


# ---------- keys and numbers on disk ----------

def test_key_is_made_once_private_and_stable(tmp_path):
    folder = str(tmp_path / "h1")
    first = comms_net.public_hex(folder)
    assert comms_net.public_hex(folder) == first and len(first) == 192
    assert os.stat(os.path.join(folder, comms_net.KEY_FILE)).st_mode & 0o077 == 0
    assert comms_net.public_hex(str(tmp_path / "h2")) != first


def test_sender_numbers_survive_a_restart(tmp_path):
    folder = str(tmp_path)
    a = comms_net.load_sender(folder, "hercules-1")
    r = comms.Receiver("judith", {"hercules-1": a.public_key})
    assert r.receive(a.surge(10), 10) == "accepted" and r.receive(a.heartbeat(11), 11) == "accepted"
    b = comms_net.load_sender(folder, "hercules-1")                     # the process starts again
    assert b.public_key == a.public_key
    env = b.heartbeat(12)
    assert env["seq"] == 3 and r.receive(env, 12) == "accepted" and r.flags == []


def test_a_sender_that_lost_its_numbers_is_caught_not_obeyed():
    a = comms.Sender("hercules-1")
    r = comms.Receiver("judith", {"hercules-1": a.public_key})
    r.receive(a.surge(10), 10)
    again = comms.Sender("hercules-1", a._secret)                       # same key, numbering back at 1
    r.receive(again.heartbeat(11), 11)
    assert [f["flag"] for f in r.flags] == ["equivocation"]


# ---------- the receiver's judgement: additions for the network ----------

def test_a_jump_in_the_numbers_is_one_flag_not_thousands():
    h = comms.Sender("hercules-1", seq={"warning": 5000})
    r = comms.Receiver("judith", {"hercules-1": h.public_key})
    r.receive(comms.Sender("hercules-1", h._secret).heartbeat(0), 0)
    r.receive(h.surge(1), 1)
    r.tick(60)
    assert [f["flag"] for f in r.flags] == ["jump"]


def test_several_lost_messages_are_one_flag():
    h = comms.Sender("hercules-1")
    r = comms.Receiver("judith", {"hercules-1": h.public_key})
    r.receive(h.heartbeat(0), 0)
    for t in (1, 2, 3, 4):
        h.heartbeat(t)                                                   # four lost
    r.receive(h.heartbeat(5), 5)
    r.tick(60)
    gaps = [f for f in r.flags if f["flag"] == "gap"]
    assert len(gaps) == 1 and "4 messages (#2 to #5)" in gaps[0]["detail"]


def test_relays_must_be_signed_by_an_approved_peer():
    h, venus_key, stranger = comms.Sender("hercules-1"), sigs.generate(), sigs.generate()
    r = comms.Receiver("judith", {"hercules-1": h.public_key}, peers={"venus": sigs.public_key(venus_key).hex()})
    env = h.surge(10)
    assert r.receive_relay(comms.wrap_relay("venus", stranger, env, 10), 10) == "rejected: bad relay signature"
    assert r.receive_relay(comms.wrap_relay("mallory", stranger, env, 10), 10) == "rejected: relay not approved"
    assert r.receive_relay(comms.wrap_relay("venus", venus_key, env, 10), 400) == "rejected: stale relay"
    forged = comms.Sender("hercules-1").surge(10)                        # an approved peer cannot invent a message
    assert r.receive_relay(comms.wrap_relay("venus", venus_key, forged, 10), 10) == "rejected: bad signature"
    swapped = dict(comms.wrap_relay("venus", venus_key, env, 10), env=h.surge(10))
    assert r.receive_relay(swapped, 10) == "rejected: bad relay signature"
    assert r.receive_relay({"relay": "venus"}, 10) == "rejected: malformed relay"
    assert r.receive_relay(comms.wrap_relay("venus", venus_key, env, 10), 10) == "accepted"
    assert r.relay_out() == []                                           # and it is never passed on again


def test_the_spiders_address_counts_as_a_witness_for_reports_before_and_after():
    h = comms.Sender("hercules-1")
    r = comms.Receiver("judith", {"hercules-1": h.public_key})
    r.receive(h.intel(10, ["203.0.113.5|bot-a"]), 10)
    assert not r.is_sealed("203.0.113.5|bot-a", 11)
    r.local_evidence_address("203.0.113.5", 12)                          # the Spider flags the address
    assert r.is_sealed("203.0.113.5|bot-a", 13)
    r.receive(h.intel(20, ["203.0.113.5|bot-b", "198.51.100.1|other"]), 20)
    assert r.is_sealed("203.0.113.5|bot-b", 21) and not r.is_sealed("198.51.100.1|other", 21)
    r.local_evidence_address("192.0.2.9", 30)                            # the Spider alone never seals
    assert not any(i.startswith("192.0.2.9") for i in r.sealed)


def test_a_long_running_receiver_forgets_what_no_longer_matters():
    h = comms.Sender("hercules-1")
    r = comms.Receiver("judith", {"hercules-1": h.public_key})
    for t in range(0, 300, 10):
        r.receive(h.heartbeat(t), t)
    r.receive(h.intel(300, ["203.0.113.5|bot"]), 300)
    r.tick(300)
    assert len(r._seen) < 30
    r.tick(300 + 3601)
    assert not r._ident and not r.watch


# ---------- over HTTP ----------

@pytest.fixture
def node():
    h = comms.Sender("hercules-1")
    n = comms_net.ReceiverNode("judith", None, {"listen": {"port": 0}, "senders": {"hercules-1": h.public_key}})
    n.start(tick_every=0)
    yield n, h
    n.stop()


def test_messages_arrive_and_every_reply_looks_the_same(node):
    n, h = node
    replies = {post(n.port, comms_net.PATH_MESSAGE, m) for m in
               (h.surge(time.time()), comms.Sender("hercules-1").surge(time.time()), b"{broken", b"[]")}
    assert replies == {(204, b"")}
    assert [a["action"] for a in n.receiver.actions] == ["elevated (surge not yet corroborated)"]
    assert sum(n.receiver.rejected.values()) == 3


def test_only_allowed_addresses_and_sane_requests_are_read(node):
    n, h = node
    n.allow = comms_net._nets(["127.0.7.0/24"])
    assert post(n.port, comms_net.PATH_MESSAGE, h.surge(time.time()), source="127.0.8.1") == (204, b"")
    assert n.receiver.actions == [] and n.refused == 1
    post(n.port, "/elsewhere", h.surge(time.time()), source="127.0.7.1")
    post(n.port, comms_net.PATH_MESSAGE, b"x" * (comms_net.MAX_BODY + 1), source="127.0.7.1")
    assert n.receiver.actions == [] and n.refused == 3
    post(n.port, comms_net.PATH_MESSAGE, h.surge(time.time()), source="127.0.7.1")
    assert len(n.receiver.actions) == 1


def test_a_flood_from_one_address_is_cut_off(node):
    n, h = node
    for _ in range(140):
        post(n.port, comms_net.PATH_MESSAGE, b"{}")
    assert n.refused >= 20 and n.receiver.rejected["malformed"] <= 120


def test_settings_are_checked():
    good = "ab" * 96
    with pytest.raises(ValueError, match="before the channel signed every message twice"):
        comms_net.check_settings({"senders": {"h": "ab" * 32}})          # a key from the Ed25519-only channel
    for bad in ({"listen": {"port": "x"}}, {"senders": {"h": "short"}}, {"allow_from": ["nonsense"]},
                {"peers": {"v": {"url": "ftp://x", "public_key": good}}}, {"peers": {"v": {"url": "http://x"}}},
                {"policy": {"no_such_setting": 1}}):
        with pytest.raises((ValueError, TypeError)):
            comms_net.check_settings(bad)
    assert comms_net.check_settings({"senders": {"h": good}})["listen"]["port"] == 8091


# ---------- the plants connected ----------

class Site(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ok = self.path == "/"
        body = b"<html>home</html>" if ok else b"<html>none</html>"
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def get(port, path, ua="bot/1.0", headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request("GET", path, headers=dict({"User-Agent": ua}, **(headers or {})))
        r = conn.getresponse()
        return r.status, r.read()
    finally:
        conn.close()


def test_hercules_to_judith_and_venus_with_relays_both_ways(tmp_path):
    """Two Hercules, Judith's front door and the kit as Venus, over real sockets. hercules-2 can reach only
    Venus, so Judith hears it only through the relay."""
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    h1, h2 = comms.Sender("hercules-1"), comms.Sender("hercules-2")
    senders = {"hercules-1": h1.public_key, "hercules-2": h2.public_key}
    jdir, vdir, docs = tmp_path / "judith", tmp_path / "venus", tmp_path / "docs"
    for d in (jdir, vdir, docs):
        d.mkdir()
    keys = {"judith": comms_net.public_hex(str(jdir)), "venus": comms_net.public_hex(str(vdir))}

    vcfg = default_config("venus", [str(docs)], http_port=0, tcp_ports=[])
    vcfg["alerts"]["console"] = False
    vcfg["comms"] = {"listen": {"port": 0}, "senders": senders, "peers": {}}
    (vdir / "config.json").write_text(json.dumps(vcfg))
    v_catch = Catch()
    kit = Kit(str(vdir), load_config(str(vdir)), alerts.Alerter("venus", [v_catch], background=False))
    decoy_files.plant(kit.registry, [str(docs)], "Invented Portal", portal_url(kit.cfg))
    kit.watch = decoy_files.FileWatch(kit.registry, True)
    kit.start()

    jcfg = frontdoor.default_config(f"http://127.0.0.1:{site.server_address[1]}", "judith", port=0)
    jcfg["alerts"]["console"] = False
    jcfg["comms"] = {"listen": {"port": 0}, "senders": senders,
                     "peers": {"venus": {"url": f"http://127.0.0.1:{kit.node.port}", "public_key": keys["venus"]}}}
    j_catch = Catch()
    door = frontdoor.FrontDoor(jcfg, str(jdir), alerts.Alerter("judith", [j_catch], background=False))
    door.start(spider_thread=False)
    # Venus learns Judith's address now that it is known (in a real set-up both are in the settings files)
    kit.node.peer_urls = [f"http://127.0.0.1:{door.node.port}"]
    kit.node.receiver._peers = {"judith": bytes.fromhex(keys["judith"])}
    try:
        now = time.time()
        post(door.node.port, comms_net.PATH_MESSAGE, h1.surge(now))        # hercules-1 reaches both
        post(kit.node.port, comms_net.PATH_MESSAGE, h1.surge(now + 0.01))
        assert "sweep_reported" not in j_catch.kinds() + v_catch.kinds()   # one voice is not enough
        post(kit.node.port, comms_net.PATH_MESSAGE, h2.surge(now))         # hercules-2 reaches only Venus
        assert wait(lambda: "sweep_reported" in j_catch.kinds() and "sweep_reported" in v_catch.kinds())
        assert kit.node.in_lockdown() and door.node.in_lockdown()

        victim = sorted(os.listdir(docs))[0]                               # armed: one decoy is enough
        os.unlink(docs / victim)
        kit.tick()
        assert "decoy_changed_while_armed" in v_catch.kinds()
        assert [a for a in v_catch.got if a["kind"] == "decoy_changed_while_armed"][0]["severity"] == "critical"

        # visitor identities and fake keys go to Judith only, and Venus refuses them
        ident = "127.0.0.1|bot/1.0"
        post(door.node.port, comms_net.PATH_MESSAGE, h1.intel(time.time(), [ident], ["FAKEKEYFROMHERCULES1"]))
        post(kit.node.port, comms_net.PATH_MESSAGE, h1.intel(time.time(), [ident]))
        assert kit.node.receiver.rejected["wrong stream"] == 1
        get(door.port, "/")
        assert "reported_visitor" not in j_catch.kinds()                   # one witness: watched only
        post(door.node.port, comms_net.PATH_MESSAGE, h2.intel(time.time(), [ident]))
        get(door.port, "/")
        assert "reported_visitor" in j_catch.kinds()
        get(door.port, "/", headers={"X-Api-Key": "FAKEKEYFROMHERCULES1"})
        used = [a for a in j_catch.got if a["kind"] == "fake_key_used"]
        assert len(used) == 1 and "Hercules" in used[0]["details"]["Key was planted in"]
    finally:
        door.stop()
        kit.stop()
        site.shutdown()
        ts.SEED_SECRET = ""


def test_the_spider_is_judiths_own_witness(tmp_path):
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    h1 = comms.Sender("hercules-1")
    cfg = frontdoor.default_config(f"http://127.0.0.1:{site.server_address[1]}", "judith", port=0)
    cfg["alerts"]["console"] = False
    cfg["comms"] = {"listen": {"port": 0}, "senders": {"hercules-1": h1.public_key}}
    catch = Catch()
    door = frontdoor.FrontDoor(cfg, None, alerts.Alerter("judith", [catch], background=False))
    door.start(spider_thread=False)
    try:
        door.node.take(comms_net.PATH_MESSAGE, h1.intel(time.time(), ["127.0.0.1|bot/1.0"]))
        door._flag({"t": time.time(), "subject": "127.0.0.1", "rule": "breadth", "evidence": "151 pages"})
        assert door.node.is_sealed("127.0.0.1|bot/1.0")
        get(door.port, "/")
        assert "reported_visitor" in catch.kinds()
    finally:
        door.stop()
        site.shutdown()
        ts.SEED_SECRET = ""


def test_channel_flags_reach_people_in_plain_words():
    catch = Catch()
    alerter = alerts.Alerter("judith", [catch], background=False)
    for flag in comms_net.FLAG_TEXT:
        comms_net.alert_flag(alerter, {"flag": flag, "subject": f"hercules-1 warning #{len(flag)}", "detail": "d"}, "judith")
    assert len(catch.got) == len(comms_net.FLAG_TEXT) and all(a["action"] for a in catch.got)
    assert {a["severity"] for a in catch.got if a["kind"] in ("comms_equivocation", "comms_blind")} == {"critical"}


def test_hercules_runner_sends_heartbeats_and_what_it_catches(tmp_path, node):
    n, _ = node
    folder = str(tmp_path / "h")
    hercules_run.main(["init", folder, "--name", "hercules-9"])
    cfg = json.loads(open(os.path.join(folder, "config.json")).read())
    cfg.update(sites=1, port_base=9871, surge_n=3, heartbeat_every=0.2,
               warn=[f"http://127.0.0.1:{n.port}"], intel=[f"http://127.0.0.1:{n.port}"])
    n.receiver._keys["hercules-9"] = bytes.fromhex(comms_net.public_hex(folder))
    herc, link = hercules_run.start(folder, cfg)
    try:
        for i in range(4):
            get(9871, "/", ua=f"sweeper-{i}")
        assert wait(lambda: any(a["action"].startswith("elevated") for a in n.receiver.actions), 6)
        assert wait(lambda: len(n.receiver.watch) == 4, 6)
        assert all(i.startswith("127.0.0.1|sweeper-") for i in n.receiver.watch)
        assert n.receiver.flags == [] and n.receiver._high[("hercules-9", "warning")] >= 2
    finally:
        link.stop()
        herc.stop()


def test_a_receiver_that_starts_late_does_not_cry_wolf():
    h = comms.Sender("hercules-1", seq={"warning": 4000, "intel": 900})   # a farm that has been running for days
    r = comms.Receiver("judith", {"hercules-1": h.public_key})            # a receiver that has just (re)started
    r.receive(h.heartbeat(0), 0)
    r.receive(h.intel(1, ["203.0.113.5|bot"]), 1)
    r.tick(60)
    assert r.flags == []
    h.heartbeat(61)                                                        # from now on, losses are noticed
    r.receive(h.heartbeat(62), 62)
    r.tick(120)
    assert [f["flag"] for f in r.flags] == ["gap"]


def test_a_touch_on_the_kits_decoy_port_is_a_witness_for_judith(tmp_path):
    """One Hercules names a visitor; the same address touches the kit's decoy port; Judith seals it."""
    import socket
    site = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    h1 = comms.Sender("hercules-1")
    senders = {"hercules-1": h1.public_key}
    jdir, kdir, docs = tmp_path / "judith", tmp_path / "kit", tmp_path / "docs"
    for d in (jdir, kdir, docs):
        d.mkdir()
    keys = {"judith": comms_net.public_hex(str(jdir)), "kit": comms_net.public_hex(str(kdir))}

    jcfg = frontdoor.default_config(f"http://127.0.0.1:{site.server_address[1]}", "judith", port=0)
    jcfg["alerts"]["console"] = False
    jcfg["comms"] = {"listen": {"port": 0}, "senders": senders,
                     "peers": {"kit": {"url": "http://127.0.0.1:9", "public_key": keys["kit"]}}}
    j_catch = Catch()
    door = frontdoor.FrontDoor(jcfg, str(jdir), alerts.Alerter("judith", [j_catch], background=False))
    door.start(spider_thread=False)

    kcfg = default_config("kit", [str(docs)], http_port=None, tcp_ports=[0])
    kcfg["alerts"]["console"] = False
    kcfg["comms"] = {"listen": {"port": 0}, "senders": senders,
                     "peers": {"judith": {"url": f"http://127.0.0.1:{door.node.port}", "public_key": keys["judith"]}}}
    (kdir / "config.json").write_text(json.dumps(kcfg))
    kit = Kit(str(kdir), load_config(str(kdir)), alerts.Alerter("kit", [Catch()], background=False))
    kit.start()
    try:
        ident = "127.0.0.1|bot/1.0"
        post(door.node.port, comms_net.PATH_MESSAGE, h1.intel(time.time(), [ident]))
        get(door.port, "/")
        assert "reported_visitor" not in j_catch.kinds()                   # one Hercules: watched only
        for _ in range(3):                                                 # three touches, one message
            socket.create_connection(("127.0.0.1", kit.decoy.ports["tcp"][0]), timeout=3).close()
        assert wait(lambda: door.node.is_sealed(ident))
        assert wait(lambda: kit.node.courier.sent == 1) and not kit.node.report_sighting("127.0.0.1")
        seal = [a for a in door.node.receiver.actions if a["action"] == "seal"][0]
        assert seal["support"] == ["hercules-1", "peer:kit"]
        get(door.port, "/")
        assert "reported_visitor" in j_catch.kinds()
    finally:
        door.stop()
        kit.stop()
        site.shutdown()
        ts.SEED_SECRET = ""


def test_sightings_are_not_sent_when_switched_off_or_from_ignored_addresses(tmp_path):
    assert comms_net.check_settings({})["share_sightings"] is True
    with pytest.raises(ValueError):
        comms_net.check_settings({"share_sightings": "yes"})
    peers = {"judith": {"url": "http://127.0.0.1:9", "public_key": "00" * 96}}
    quiet = comms_net.ReceiverNode("kit", None, {"peers": peers, "share_sightings": False})
    assert not quiet.report_sighting("203.0.113.5")
    alone = comms_net.ReceiverNode("kit", None, {})                       # no peers: nobody to tell
    assert not alone.report_sighting("203.0.113.5")
    node = comms_net.ReceiverNode("kit", None, {"peers": peers})
    assert node.report_sighting("203.0.113.5") and not node.report_sighting("203.0.113.5")
    assert node.report_sighting("203.0.113.6")
