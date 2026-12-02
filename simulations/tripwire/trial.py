"""
A live trial of the tripwire kit on this machine.

    python -m simulations.tripwire.trial            (about four minutes)
    python -m simulations.tripwire.trial quick      (about one minute, one run each)

The trial builds a pretend file server in a scratch folder (20 folders of
50 small files), plants decoys in three of the folders, starts the kit with a
real clock and a real webhook receiver on localhost, and then plays each
visitor below. An alert counts when it ARRIVES at the webhook, not when the
kit notices.

    office work       people creating, editing and reading ordinary files
    backup            a job that reads every file once
    password hunter   opens files whose names suggest passwords, then tries
                      the logins it found on the address written beside them
    port scan         connects to every decoy port
    file scrambler    rewrites and renames every file, folder by folder, at
                      20, 200 and 2,000 files a second (ransomware behaviour,
                      abstractly: XOR with a random byte, no real technique)
    informed scrambler  the same, but it knows the kit's public default file
                      names and leaves those files alone

Everything the simulated visitors touch is inside the scratch folder this
script creates; the scrambler refuses any other path. Nothing here talks to
another machine.

What is measured and what is assumed
  - Measured: seconds from the first decoy touched to the alert arriving, and
    how many ordinary files had already been scrambled by then.
  - Assumed: the scrambler's speeds, its folder-by-folder order, and that the
    decoys sit in 3 of 20 folders. A real program may be faster, may go in
    another order, and may start in a folder with no decoy.
  - The kit only detects. "Files scrambled before the alert" is what a person
    reading the alert at once could not have saved; whatever is scrambled
    after it depends on how fast a person acts, which this does not measure.
"""
import http.server
import json
import os
import random
import shutil
import socket
import statistics
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

from darwin.tripwire import files as decoy_files
from darwin.tripwire.kit import Kit, default_config, load_config, portal_url

FOLDERS, FILES_PER_FOLDER, DECOY_FOLDERS = 20, 50, 3
HUNT_WORDS = ("password", "login", "admin", "credential", "secret", ".env", "recovery", "vpn")


class Bell:
    """A webhook receiver that notes when each alert arrives."""

    def __init__(self):
        bell = self
        self.got = []

        class Hook(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                bell.got.append((time.time(), body))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Hook)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/hook"

    def kinds(self):
        return [b["kind"] for _, b in self.got if b["kind"] not in ("started", "heartbeat")]

    def first(self, kind):
        return next((t for t, b in self.got if b["kind"] == kind), None)

    def wait(self, kind, seconds):
        end = time.time() + seconds
        while time.time() < end and self.first(kind) is None:
            time.sleep(0.02)
        return self.first(kind)


class World:
    """A scratch file server with decoys, a running kit, and a bell."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.root = tempfile.mkdtemp(prefix="darwin-tripwire-trial-")
        self.share, kit_dir = os.path.join(self.root, "share"), os.path.join(self.root, "kit")
        os.makedirs(kit_dir)
        self.folders = []
        for i in range(FOLDERS):
            folder = os.path.join(self.share, f"dept-{i:02d}")
            os.makedirs(folder)
            self.folders.append(folder)
            for j in range(FILES_PER_FOLDER):
                ext = self.r.choice([".txt", ".csv", ".docx", ".pdf", ".xlsx"])
                with open(os.path.join(folder, f"record-{j:03d}{ext}"), "wb") as f:
                    f.write(self.r.randbytes(self.r.randint(200, 4000)))
        self.bell = Bell()
        cfg = default_config("trial-server", self.r.sample(self.folders, DECOY_FOLDERS), http_port=0, tcp_ports=[0, 0])
        cfg["alerts"].update(console=False, webhook={"url": self.bell.url})
        with open(os.path.join(kit_dir, "config.json"), "w") as f:
            json.dump(cfg, f)
        cfg = load_config(kit_dir)
        # the decoy files need the portal's address, which is only known once the server has a port:
        # start the server first, then plant
        self.kit = Kit(kit_dir, cfg)
        self.kit.start()
        cfg["decoy"]["http_port"] = self.kit.decoy.ports["http"]
        decoy_files.plant(self.kit.registry, cfg["files"]["folders"], cfg["decoy"]["brand"], portal_url(cfg))
        self.kit.watch = decoy_files.FileWatch(self.kit.registry, True)
        self.decoys = {e["path"] for e in self.kit.registry.entries}
        self.reads_visible = all(self.kit.watch.read_ok.values())
        self._stop = threading.Event()
        self._loop = threading.Thread(target=self._run, daemon=True)
        self._loop.start()

    def _run(self):
        while not self._stop.is_set():
            self.kit.tick()
            self._stop.wait(self.kit.cfg["files"]["poll_seconds"])

    def ordinary_files(self):
        return [os.path.join(d, n) for d in self.folders for n in sorted(os.listdir(d))
                if os.path.join(d, n) not in self.decoys]

    def close(self):
        self._stop.set()
        self._loop.join(5)
        self.kit.stop()
        self.bell.server.shutdown()
        shutil.rmtree(self.root, ignore_errors=True)


# ---------- the visitors ----------

def office_work(w, seconds):
    """Ordinary use: read, edit and create ordinary files. People do not open files they have no reason to."""
    files, end, n = w.ordinary_files(), time.time() + seconds, 0
    while time.time() < end:
        path = w.r.choice(files)
        act = w.r.random()
        if act < 0.6:
            open(path, "rb").read()
        elif act < 0.9:
            with open(path, "ab") as f:
                f.write(b"edit")
        else:
            with open(os.path.join(os.path.dirname(path), f"new-{n}.txt"), "w") as f:
                f.write("notes")
        n += 1
        time.sleep(0.02)
    return n


def backup(w):
    for folder in w.folders:
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), "rb") as f:
                f.read()


def password_hunter(w):
    """Returns (time the first decoy was opened, time the first login was tried, logins tried)."""
    found, t_read = [], None
    for folder in w.folders:
        for name in sorted(os.listdir(folder)):
            if not any(word in name.lower() for word in HUNT_WORDS) or name.endswith(".docx"):
                continue
            text = open(os.path.join(folder, name), "rb").read().decode("utf-8", "replace")
            t_read = t_read or time.time()
            fields = text.replace(",", " ").replace("=", " ").split()
            url = next((x for x in fields if x.startswith("http://127.0.0.1:")), None)      # localhost only
            user = next((x for x in fields if x.startswith("svc-")), None)
            if url and user:
                found.append((url, user, fields[fields.index(user) + 1]))
    t_login = None
    for url, user, password in found[:3]:
        t_login = t_login or time.time()
        data = urllib.parse.urlencode({"username": user, "password": password}).encode()
        urllib.request.urlopen(url, data=data, timeout=5).read()
    return t_read, t_login, len(found[:3])


def port_scan(w):
    ports = [w.kit.decoy.ports["http"]] + w.kit.decoy.ports["tcp"]
    for port in ports:
        socket.create_connection(("127.0.0.1", port), timeout=3).close()
    return len(ports)


def scramble(w, per_second, skip_names=(), stop_when=None):
    """Rewrite and rename every file under the scratch share. Returns (log of (time, path), first decoy time)."""
    log, first_decoy, key = [], None, w.r.randrange(1, 256)
    start = time.time()
    for folder in w.folders:
        if os.path.commonpath([folder, w.root]) != w.root or "darwin-tripwire-trial-" not in folder:
            raise RuntimeError("the scrambler only works inside the trial's own scratch folder")
        for name in sorted(os.listdir(folder)):
            if name in skip_names or name.endswith(".locked"):
                continue
            path = os.path.join(folder, name)
            with open(path, "rb") as f:
                data = f.read()
            with open(path, "wb") as f:
                f.write(bytes(b ^ key for b in data))
            os.rename(path, path + ".locked")
            now = time.time()
            log.append((now, path))
            if path in w.decoys and first_decoy is None:
                first_decoy = now
            if stop_when and stop_when():
                return log, first_decoy
            ahead = len(log) / per_second - (now - start)
            if ahead > 0:
                time.sleep(ahead)
    return log, first_decoy


# ---------- the trial ----------

def median(xs):
    xs = [x for x in xs if x is not None]
    return statistics.median(xs) if xs else None


def fmt(x, unit="s"):
    return "never" if x is None else f"{x:.1f} {unit}"


def main(runs=3):
    print(f"Pretend file server: {FOLDERS} folders x {FILES_PER_FOLDER} files, decoys in {DECOY_FOLDERS} folders, "
          f"checked every 2 s. {runs} run(s) per visitor.\n")

    # people and routine jobs
    w = World(1)
    try:
        if not w.reads_visible:
            print("NOTE: this file system does not record reads; 'opened' alerts cannot fire here.\n")
        n = office_work(w, 30)
        time.sleep(3)
        print(f"office work, 30 s ({n} file actions on ordinary files): alerts {w.bell.kinds() or 'none'}")
        backup(w)
        time.sleep(4)
        print(f"backup reading every file once:                 alerts {w.bell.kinds() or 'none'}")
        if w.bell.kinds():
            print("    (a backup opens the decoys too; this is the known false alarm of read detection)")
    finally:
        w.close()

    rows = []
    for i in range(runs):
        w = World(10 + i)
        try:
            t_read, t_login, tried = password_hunter(w)
            got_planted = w.bell.wait("planted_login_used", 8)
            got_read = w.bell.wait("decoy_read", 5)
            named = [b["details"]["Decoy file that was read"] for _, b in w.bell.got if b["kind"] == "planted_login_used"]
            rows.append((got_read - t_read if got_read else None, got_planted - t_login if got_planted else None,
                         len(named), all(p in w.decoys for p in named), tried))
        finally:
            w.close()
    print(f"\npassword hunter ({runs} runs): opened decoys, tried {rows[0][4]} logins from them")
    print(f"    'decoy opened' alert arrived after          {fmt(median(r[0] for r in rows))} (median)")
    print(f"    'planted login used' alert arrived after    {fmt(median(r[1] for r in rows))} (median)")
    print(f"    alerts naming the file that was read:       {sum(r[2] for r in rows)} of {sum(r[4] for r in rows)}, "
          f"all correct: {all(r[3] for r in rows)}")

    w = World(20)
    try:
        n = port_scan(w)
        w.bell.wait("decoy_touch", 5)
        time.sleep(1)
        print(f"\nport scan of {n} decoy ports:                      {w.bell.kinds().count('decoy_touch')} alert "
              f"(the rest are in the log)")
    finally:
        w.close()

    total = FOLDERS * FILES_PER_FOLDER
    print(f"\nfile scrambler ({runs} runs per speed, {total} ordinary files):")
    print("    speed        first decoy -> critical alert    ordinary files scrambled before the alert")
    for speed in (20, 200, 2000):
        delays, lost = [], []
        for i in range(runs):
            w = World(100 + speed + i)
            try:
                result = {}
                t = threading.Thread(target=lambda: result.update(zip(("log", "first"), scramble(w, speed))))
                t.start()
                t.join()
                arrived = w.bell.wait("ransomware_pattern", 10)
                log, first = result["log"], result["first"]
                delays.append(arrived - first if arrived and first else None)
                lost.append(sum(1 for when, path in log if path not in w.decoys and (arrived is None or when <= arrived)))
            finally:
                w.close()
        print(f"    {speed:>5}/s      {fmt(median(delays)):>10}                       "
              f"{min(lost)} to {max(lost)} of {total} (median {int(statistics.median(lost))})")

    w = World(30)
    try:
        log, first = scramble(w, 200, skip_names=set(decoy_files.TEMPLATES))
        time.sleep(4)
        print(f"\ninformed scrambler (skips the public default decoy names): {len(log)} of {total} files scrambled, "
              f"alerts {w.bell.kinds() or 'none'}")
    finally:
        w.close()


if __name__ == "__main__":
    main(1 if sys.argv[1:] == ["quick"] else 3)
