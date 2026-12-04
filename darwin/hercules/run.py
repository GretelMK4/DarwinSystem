"""
Run a Hercules decoy farm on its own and connect it to its receivers.

    python -m darwin.hercules.run init <folder> --name hercules-1
    python -m darwin.comms_net key <folder>          print this farm's public key for the receivers
    python -m darwin.hercules.run run  <folder>

Settings (<folder>/config.json)
    name             this farm's name on the channel; receivers approve it by name and key
    sites            how many decoy sites (default 3), on ports port_base, port_base+1, ...
    host             address the decoy sites listen on (default 127.0.0.1)
    diverse          give each site its own look, header and timing (default true)
    surge_n, surge_window   this many new visitors within this many seconds is
                     reported as "a swarm is sweeping"
    warn             receiver addresses that get warnings and heartbeats (Judith's
                     front door AND the tripwire kit): ["http://10.0.0.5:8091", ...]
    intel            receiver addresses that also get visitor identities and the
                     fake keys handed out (Judith's front door only)
    heartbeat_every  seconds between heartbeats (default 30; receivers expect this)
    stats_every      seconds between lines written to <folder>/stats.jsonl (default 300)
    visitor_log      also write who visited to <folder>/visitors.jsonl (default true):
                     one line per visitor, and a new line when that visitor comes back

A Hercules only sends. It listens for nothing from the receivers, and learns
nothing from them: every message gets the same empty reply.

Research prototype. A decoy site that faces the internet will be visited by
real scanners within hours; every one of them is recorded (address and browser
string) and, if `intel` is set, reported to Judith. See docs/RESPONSIBLE_USE.md.
"""
import argparse
import json
import os
import secrets
import signal
import sys
import time

from darwin import comms_net
from darwin.hercules.honeyfarm import Hercules

CONFIG = "config.json"


def default_config(name="hercules-1") -> dict:
    return {"name": name, "sites": 3, "host": "127.0.0.1", "port_base": 9500, "diverse": True,
            "seed": secrets.randbelow(10 ** 9), "surge_n": 30, "surge_window": 10,
            "warn": [], "intel": [], "heartbeat_every": 30, "stats_every": 300,
            "visitor_log": True}


def load_config(folder) -> dict:
    path = os.path.join(folder, CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            cfg = dict(default_config(), **json.load(f))
    except FileNotFoundError:
        sys.exit(f"no {CONFIG} in {folder}: run 'python -m darwin.hercules.run init {folder}' first")
    except ValueError as e:
        sys.exit(f"{path} is not valid JSON: {e}")
    for url in cfg["warn"] + cfg["intel"]:
        if not str(url).startswith(("http://", "https://")):
            sys.exit(f"receiver address {url!r} must start with http:// or https://")
    if not 1 <= int(cfg["sites"]) <= 12:
        sys.exit("sites must be between 1 and 12")
    return cfg


def start(folder, cfg=None):
    """Start the farm and its link. Returns (hercules, link)."""
    cfg = cfg or load_config(folder)
    herc = Hercules(int(cfg["sites"]), bool(cfg["diverse"]), seed=cfg["seed"], port_base=cfg["port_base"],
                    per_site_keys=True, surge_n=cfg["surge_n"], surge_window=cfg["surge_window"])
    herc.host = cfg["host"]
    herc.start()
    sender = comms_net.load_sender(folder, cfg["name"])
    link = comms_net.HerculesLink(herc, sender, cfg["warn"], cfg["intel"], cfg["heartbeat_every"]).start()
    return herc, link


def write_visitors(herc, path, name, written):
    """Add a line to visitors.jsonl for every visitor who is new or has made more requests
    since their last line. `written` remembers what has been written: {(address, agent): requests}."""
    rows = [r for r in herc.visitor_rows() if written.get((r["address"], r["agent"])) != r["requests"]]
    if not rows:
        return 0
    with open(path, "a", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(dict(r, t=r["last"], name=name)) + "\n")
            written[(r["address"], r["agent"])] = r["requests"]
    return len(rows)


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m darwin.hercules.run", description="A Hercules decoy farm.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init")
    s.add_argument("folder")
    s.add_argument("--name", default="hercules-1")
    s = sub.add_parser("run")
    s.add_argument("folder")
    args = p.parse_args(argv)
    if args.cmd == "init":
        os.makedirs(args.folder, exist_ok=True)
        path = os.path.join(args.folder, CONFIG)
        if os.path.exists(path):
            sys.exit(f"{path} already exists")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(default_config(args.name), f, indent=2)
        try:
            os.chmod(args.folder, 0o700)
        except OSError:
            pass
        print(f"Wrote {path}\nPublic key for the receivers' settings (senders: {{\"{args.name}\": ...}}):\n"
              f"  {comms_net.public_hex(args.folder)}\nNext: put the receivers' addresses in warn and intel, then\n"
              f"  python -m darwin.hercules.run run {args.folder}")
        return
    cfg = load_config(args.folder)
    if cfg["host"] not in ("127.0.0.1", "localhost", "::1"):
        print(f"WARNING: decoy sites listening on {cfg['host']}. Research prototype: every visitor is recorded.",
              file=sys.stderr)
    herc, link = start(args.folder, cfg)
    print(f"{cfg['name']}: {len(herc.sites)} decoy sites on {cfg['host']} ports "
          f"{cfg['port_base']}-{cfg['port_base'] + len(herc.sites) - 1}; "
          f"warnings to {len(cfg['warn'])} receiver(s), intel to {len(cfg['intel'])}", flush=True)
    stop = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.append(1))
    stats_path, last = os.path.join(args.folder, "stats.jsonl"), 0.0
    visitors_path, written = os.path.join(args.folder, "visitors.jsonl"), {}

    def record_visitors():
        if cfg["visitor_log"]:
            try:
                write_visitors(herc, visitors_path, cfg["name"], written)
            except OSError as e:
                print(f"cannot write {visitors_path}: {e}", file=sys.stderr)

    while not stop:
        time.sleep(0.5)
        if time.time() - last >= cfg["stats_every"]:          # a running record of what the farm has caught
            last = time.time()
            try:
                with open(stats_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(dict(herc.stats(), t=last, name=cfg["name"],
                                            messages_sent=link.courier.sent,
                                            messages_failed=link.courier.failed)) + "\n")
            except OSError as e:
                print(f"cannot write {stats_path}: {e}", file=sys.stderr)
            record_visitors()
    record_visitors()                                         # whoever came since the last line
    link.stop()
    herc.stop()


if __name__ == "__main__":
    main()
