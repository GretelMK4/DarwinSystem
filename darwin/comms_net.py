"""
The phase 3 channel on a real network: keys on disk, messages over HTTP.

darwin/comms.py decides what a message is worth. This module moves messages
between machines and connects the plants:

    HerculesLink     a Hercules farm -> Judith and Venus. Sends a heartbeat on
                     a fixed beat, "a swarm is sweeping" warnings to every
                     receiver, and visitor identities and fake keys to Judith
                     only.
    ReceiverNode     Judith's front door, or the tripwire kit acting as Venus.
                     Listens for messages, judges them (comms.Receiver),
                     passes each warning it received directly on to its peers,
                     and calls back with actions and flags. A node with decoys
                     of its own (the kit) also tells its peers which addresses
                     touched them (report_sighting).

One way. A sender POSTs a message and gets "204 No Content" whatever the
receiver thought of it: accepted, rejected and malformed all look the same, so
nothing a receiver knows flows back down the channel.

Keys. `python -m darwin.comms_net key <folder>` makes this machine's key (if
it has none) and prints the PUBLIC half (192 characters). That half is what you
copy into the other machines' settings. The private half stays in
<folder>/comms_key, readable by its owner only, and is never sent anywhere.

Signatures. Every message carries two, Ed25519 and the hash-based SLH-DSA, and
is accepted only if both are good (darwin/sigs.py). A signature is 50 KB and
takes about 0.2 seconds to make, so signing is done on the sending thread, never
while a visitor's request or an incoming message waits. A `comms_key` file from
before this change still works, but its public half is different and longer:
print it again and replace it in every receiver's settings.

Settings block ("comms") used by the front door and the tripwire kit:

    listen      {"host": "127.0.0.1", "port": 8091}   where this receiver listens
    allow_from  addresses or networks allowed to connect (the Hercules sites
                and the peers). Empty = this machine only.
    senders     {"hercules-1": "<public key>", ...}   the Hercules it approves
    peers       {"venus-office": {"url": "http://10.0.0.7:8091",
                                  "public_key": "<public key>"}}
                receivers it relays to and accepts relays from
    policy      overrides for comms.Policy ({"seal_quorum": 2, ...}).
                "peer_sightings": false refuses peers' sightings of addresses.
    share_sightings   tell peers which addresses touched this machine's own
                decoys (default true; only the tripwire kit has any)

Limits, stated plainly
  - Nothing is encrypted. Messages name visitor addresses; carry them over a
    private network, a VPN or TLS (put a web server in front of `listen`).
    Signatures stop forgery, also by a quantum computer; they hide nothing.
  - Checking a message costs a few milliseconds of processor time, so a
    machine that is allowed to connect can keep a receiver busy with rubbish.
    Keep allow_from narrow.
  - A sender whose message numbers are lost (the folder was wiped) must be
    given a new name and key, or receivers will take its restarted numbering
    for a sender telling two stories.
  - Messages that cannot be delivered are dropped after a short queue. The
    numbering and the heartbeat make the loss visible at the receiver; nothing
    is re-sent later.
  - No key rotation yet: to replace a key, change the settings on every
    receiver and restart them.
  - Tested between processes on one machine, never across a real network.
"""
import ipaddress
import json
import os
import queue
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from darwin import comms, ed25519, sigs
from darwin.httpbase import QuietHandler

KEY_FILE, SEQ_FILE = "comms_key", "comms_seq.json"
MAX_BODY = 512_000                 # a full intel message with its signature, or a relay carrying one
PATH_MESSAGE, PATH_RELAY, PATH_SIGHTING = "/darwin/v1/message", "/darwin/v1/relay", "/darwin/v1/sighting"
SIGHTING_REPEAT = 240.0            # seconds before the same address is reported to peers again
RATE_PER_ADDRESS = 50.0            # messages a second one address may send (burst of twice that)


# ---------- keys and numbers on disk ----------

def load_key(folder, create=True) -> bytes:
    """This machine's private key, from <folder>/comms_key (made on first use, owner-readable only)."""
    path = os.path.join(folder, KEY_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            secret = bytes.fromhex(f.read().strip())
        if len(secret) != 32:
            raise ValueError(f"{path} does not hold a 32-byte key")
        return secret
    except FileNotFoundError:
        if not create:
            raise
    secret = sigs.generate()
    os.makedirs(folder, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secret.hex())
    return secret


def public_hex(folder) -> str:
    return sigs.public_key(load_key(folder)).hex()


def load_sender(folder, sender_id) -> comms.Sender:
    """A Sender whose key and message numbers live in `folder` and survive restarts."""
    path = os.path.join(folder, SEQ_FILE)
    try:
        with open(path, encoding="utf-8") as f:
            seq = json.load(f)
    except (FileNotFoundError, ValueError):
        seq = {}
    lock = threading.Lock()

    def save(numbers):
        with lock:
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(numbers, f)
            os.replace(tmp, path)

    return comms.Sender(sender_id, load_key(folder), seq, save)


# ---------- sending ----------

class Courier:
    """Posts messages to a set of receivers on a background thread. Never blocks the caller, never retries.

    A message may be given as a function that returns it. The function is called on the courier's own
    thread, so a slow step (signing) never holds up whoever handed the message over."""

    def __init__(self, timeout=5.0, max_queue=1000):
        self.timeout = timeout
        self.sent, self.failed = 0, 0
        self._q = queue.Queue(max_queue)
        self._thread = threading.Thread(target=self._work, name="darwin-courier", daemon=True)
        self._thread.start()

    def post(self, urls, path, message):
        targets = [url.rstrip("/") + path for url in urls]
        if not targets:
            return
        try:
            self._q.put_nowait((targets, message))
        except queue.Full:
            self.failed += len(targets)

    def _work(self):
        while True:
            targets, message = self._q.get()
            try:
                data = json.dumps(message() if callable(message) else message).encode()
            except Exception as e:                        # a message that cannot be built is a lost message
                print(f"darwin comms: could not prepare a message: {type(e).__name__}: {e}", file=sys.stderr)
                self.failed += len(targets)
                self._q.task_done()
                continue
            for url in targets:
                try:
                    req = urllib.request.Request(url, data=data, method="POST",
                                                 headers={"Content-Type": "application/json"})
                    with urllib.request.urlopen(req, timeout=self.timeout):
                        pass
                    self.sent += 1
                except (OSError, urllib.error.URLError, ValueError):
                    self.failed += 1
            self._q.task_done()

    def drain(self, timeout=5.0):
        end = time.time() + timeout
        while self._q.unfinished_tasks and time.time() < end:
            time.sleep(0.02)


class HerculesLink:
    """Connects one Hercules farm (darwin.hercules.honeyfarm.Hercules) to its receivers.

    `warn_urls`: every receiver (Judith and Venus). `intel_urls`: Judith only. Call start(); it polls the
    farm once a second and sends a heartbeat every `heartbeat_every` seconds."""

    def __init__(self, hercules, sender, warn_urls, intel_urls, heartbeat_every=30.0, poll=1.0, clock=time.time):
        self.hercules, self.sender, self.clock = hercules, sender, clock
        self.warn_urls, self.intel_urls = list(warn_urls), list(intel_urls)
        self.heartbeat_every, self.poll = heartbeat_every, poll
        self.courier = Courier()
        self._stop = threading.Event()
        self._beat = 0.0

    def step(self):
        now = self.clock()
        ids, toks, surge = self.hercules.take_intel() if self.hercules is not None else ([], [], False)
        if surge:
            self.courier.post(self.warn_urls, PATH_MESSAGE, self.sender.surge(now))
        ids, toks = list(ids), list(toks)
        while ids or toks:                              # in pieces a receiver will read in full
            part_ids, ids = ids[:comms.MAX_PER_MESSAGE], ids[comms.MAX_PER_MESSAGE:]
            part_toks, toks = toks[:comms.MAX_PER_MESSAGE], toks[comms.MAX_PER_MESSAGE:]
            self.courier.post(self.intel_urls, PATH_MESSAGE, self.sender.intel(now, part_ids, part_toks))
        if now - self._beat >= self.heartbeat_every:
            self._beat = now
            self.courier.post(self.warn_urls, PATH_MESSAGE, self.sender.heartbeat(now))

    def start(self):
        def loop():
            while not self._stop.is_set():
                self.step()
                self._stop.wait(self.poll)
        threading.Thread(target=loop, name=f"darwin-link-{self.sender.id}", daemon=True).start()
        return self

    def stop(self):
        self._stop.set()
        self.courier.drain(2.0)


# ---------- receiving ----------

def _nets(items):
    return [ipaddress.ip_network(str(i), strict=False) for i in (items or [])]


def check_settings(cfg):
    """Raise ValueError if a "comms" settings block is unusable. Returns it with defaults filled in."""
    cfg = dict(cfg)
    listen = dict({"host": "127.0.0.1", "port": 8091}, **cfg.get("listen", {}))
    if not (isinstance(listen["port"], int) and 0 <= listen["port"] <= 65535):
        raise ValueError("comms.listen.port is not a port number")
    _nets(cfg.get("allow_from"))
    senders = cfg.get("senders") or {}
    peers = cfg.get("peers") or {}
    for name, key in senders.items():
        comms.Receiver._public(key)
    for name, peer in peers.items():
        if not isinstance(peer, dict) or not str(peer.get("url", "")).startswith(("http://", "https://")):
            raise ValueError(f"comms.peers.{name} needs a url starting with http:// or https://")
        comms.Receiver._public(peer.get("public_key"))
    comms.Policy(**(cfg.get("policy") or {}))
    if not isinstance(cfg.get("share_sightings", True), bool):
        raise ValueError("comms.share_sightings must be true or false")
    return dict(cfg, listen=listen, senders=senders, peers=peers, allow_from=cfg.get("allow_from") or [],
                policy=cfg.get("policy") or {}, share_sightings=cfg.get("share_sightings", True))


class ReceiverNode:
    """A receiver on the network: Judith's front door (both streams) or the tripwire kit (warnings only)."""

    def __init__(self, name, folder, cfg, streams=comms.STREAMS, on_action=None, on_flag=None, is_shared=None,
                 clock=time.time):
        self.cfg = check_settings(cfg)
        self.name, self.folder, self.clock = name, folder, clock
        self.secret = load_key(folder) if folder else sigs.generate()
        self.public_key = sigs.public_key(self.secret).hex()
        self.allow = _nets(self.cfg["allow_from"])
        self.peer_urls = [p["url"] for p in self.cfg["peers"].values()]
        self.receiver = comms.Receiver(
            name, self.cfg["senders"], streams, comms.Policy(**self.cfg["policy"]), is_shared,
            peers={n: p["public_key"] for n, p in self.cfg["peers"].items()},
            on_action=on_action, on_flag=on_flag)
        self.lock = threading.RLock()
        self.courier = Courier()
        self.refused = 0                       # connections turned away (address not allowed, too fast, too big)
        self._rate = {}                        # address -> (tokens, time)
        self._sighted = {}                     # address -> when it was last reported to the peers
        self._server = None
        self._stop = threading.Event()
        self.port = None

    # -- what the owner of the node calls --

    def is_sealed(self, identity) -> bool:
        with self.lock:
            return self.receiver.is_sealed(identity, self.clock())

    def in_lockdown(self) -> bool:
        with self.lock:
            return self.receiver.in_lockdown(self.clock())

    def knows_token(self, token) -> bool:
        with self.lock:
            return token in self.receiver.tokens

    def local_evidence(self, identity):
        with self.lock:
            self.receiver.local_evidence(identity, self.clock())

    def local_evidence_address(self, address):
        with self.lock:
            self.receiver.local_evidence_address(address, self.clock())

    def report_sighting(self, address) -> bool:
        """Tell the peers that this address touched one of this machine's own decoys. The same address
        is not repeated more often than every SIGHTING_REPEAT seconds. True if a message was queued."""
        if not (self.cfg["share_sightings"] and self.peer_urls):
            return False
        now = self.clock()
        with self.lock:
            if now - self._sighted.get(address, float("-inf")) < SIGHTING_REPEAT:
                return False
            if len(self._sighted) > 10_000:
                self._sighted.clear()
            self._sighted[address] = now
        self.courier.post(self.peer_urls, PATH_SIGHTING,
                          lambda: comms.wrap_sighting(self.name, self.secret, [address], now))
        return True

    # -- the network side --

    def _allowed(self, address) -> bool:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            return False
        if ip.version == 6 and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if not self.allow:
            return ip.is_loopback
        return any(ip.version == n.version and ip in n for n in self.allow)

    def _within_rate(self, address) -> bool:
        now = time.monotonic()
        with self.lock:
            tokens, last = self._rate.get(address, (2 * RATE_PER_ADDRESS, now))
            tokens = min(2 * RATE_PER_ADDRESS, tokens + (now - last) * RATE_PER_ADDRESS)
            ok = tokens >= 1
            self._rate[address] = (tokens - 1 if ok else tokens, now)
            if len(self._rate) > 10_000:
                self._rate.clear()
            return ok

    def take(self, path, message) -> str:
        """Judge one decoded message (also what the HTTP handler calls). Returns the receiver's verdict."""
        with self.lock:
            now = self.clock()
            if path == PATH_RELAY:
                return self.receiver.receive_relay(message, now)
            if path == PATH_SIGHTING:
                return self.receiver.receive_sighting(message, now)
            verdict = self.receiver.receive(message, now)
            out = self.receiver.relay_out()
        for env in out:                                   # pass on what arrived directly, signed as ours
            self.courier.post(self.peer_urls, PATH_RELAY,
                              lambda env=env: comms.wrap_relay(self.name, self.secret, env, now))
        return verdict

    def tick(self):
        with self.lock:
            self.receiver.tick(self.clock())

    def start(self, tick_every=5.0):
        node = self

        class Handler(QuietHandler):
            timeout = 10

            def _done(self):
                self.send_response_only(204)              # the same answer, whatever happened
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_POST(self):
                address = self.client_address[0]
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    length = -1
                if (self.path not in (PATH_MESSAGE, PATH_RELAY, PATH_SIGHTING) or not 0 < length <= MAX_BODY
                        or not node._allowed(address) or not node._within_rate(address)):
                    node.refused += 1
                    self.close_connection = True
                    return self._done()
                try:
                    message = json.loads(self.rfile.read(length))
                except (ValueError, UnicodeDecodeError):
                    message = None
                try:
                    node.take(self.path, message)
                except Exception as e:                    # a bad message must never take the receiver down
                    print(f"darwin comms: error judging a message: {type(e).__name__}: {e}", file=sys.stderr)
                self._done()

            def do_GET(self):
                node.refused += 1
                self.close_connection = True
                self._done()

        class Server(ThreadingHTTPServer):
            daemon_threads = True

        listen = self.cfg["listen"]
        self._server = Server((listen["host"], listen["port"]), Handler)
        self.port = self._server.server_address[1]
        threading.Thread(target=self._server.serve_forever, name="darwin-intake", daemon=True).start()
        if tick_every:
            def loop():
                while not self._stop.wait(tick_every):
                    self.tick()
            threading.Thread(target=loop, name="darwin-comms-tick", daemon=True).start()
        return self

    def stop(self):
        self._stop.set()
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        self.courier.drain(2.0)


# ---------- telling a person ----------

FLAG_TEXT = {
    "equivocation": ("critical", "A decoy site sent two different messages under one number",
                     "Its key has probably been stolen, or the site itself has been taken over. It is no longer "
                     "believed, and anything that rested on its word alone has been withdrawn. Replace that "
                     "Hercules and its key."),
    "silent": ("high", "A decoy site has gone quiet",
               "No heartbeat has arrived from it directly. It may be down, or something may be blocking its "
               "messages. Check that the Hercules is running and can reach this machine."),
    "blind": ("critical", "Every decoy site has gone quiet at once",
              "Assume the channel to this machine is being cut, or this machine's network is failing. Warnings "
              "would not reach it. Check the network path now."),
    "gap": ("medium", "A numbered message from a decoy site never arrived",
            "One lost message can be an ordinary network fault. Repeated gaps mean something is dropping "
            "messages on the way."),
    "missing_direct": ("high", "A warning reached this machine only through its peer",
                       "The direct path from that decoy site dropped the message; the copy passed on by the "
                       "peer got through. Something between the decoy site and this machine is losing or "
                       "blocking traffic."),
    "jump": ("high", "A decoy site's message numbers jumped",
             "Either that Hercules was restarted and lost its place, or someone else is signing messages with "
             "its key. If nobody restarted it, treat its key as stolen: replace the Hercules and its key."),
    "over_cap": ("medium", "A decoy site or peer named more visitors than it is allowed to",
                 "The extra names were ignored. A sweep by a very large swarm can do this honestly; so can a "
                 "stolen key trying to get many visitors flagged."),
}


def alert_flag(alerter, flag, here):
    """Send one channel flag to people through darwin.alerts."""
    severity, what, action = FLAG_TEXT.get(flag["flag"], ("medium", "The channel between the plants raised a flag", ""))
    return alerter.alert(severity, "comms_" + flag["flag"], f"{what} ({here})",
                         {"About": flag["subject"], "Detail": flag["detail"]}, action,
                         key=f"comms|{flag['flag']}|{flag['subject'].split(' #')[0]}")


# ---------- command line ----------

def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) != 2 or argv[0] != "key":
        sys.exit("usage: python -m darwin.comms_net key <folder>\n"
                 "Makes this machine's key in the folder (if it has none) and prints the public half.")
    print(public_hex(argv[1]))
    if ed25519.BACKEND == "pure":
        print("Note: the `cryptography` package is not installed, so the Ed25519 half of each signature uses\n"
              "the slower built-in code (see darwin/ed25519.py). Install it for anything beyond a trial.",
              file=sys.stderr)


if __name__ == "__main__":
    main()
