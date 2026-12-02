"""
Command line for the tripwire kit.

    python -m darwin.tripwire init   <kit folder> --folder <folder to protect> [--folder ...]
    python -m darwin.tripwire plant  <kit folder>     write the decoy files
    python -m darwin.tripwire test   <kit folder>     send a test alert through every channel
    python -m darwin.tripwire run    <kit folder>     watch (leave this running)
    python -m darwin.tripwire status <kit folder>     what is planted and whether it is intact
    python -m darwin.tripwire remove <kit folder>     delete the decoy files again

The kit folder holds the settings, the list of decoys and the alert log. Keep
it where ordinary users and file shares cannot read it.
"""
import argparse
import json
import os
import signal
import sys
import time

from darwin.alerts import stamp
from darwin.tripwire import files as decoy_files
from darwin.tripwire.kit import CONFIG, ConfigError, Kit, default_config, load_config, portal_url


def cmd_init(args):
    os.makedirs(args.kit, exist_ok=True)
    path = os.path.join(args.kit, CONFIG)
    if os.path.exists(path):
        sys.exit(f"{path} already exists; edit it, or choose another folder")
    for folder in args.folder:
        if not os.path.isdir(os.path.expanduser(folder)):
            sys.exit(f"{folder} is not a folder")
    cfg = default_config(args.name, args.folder, args.bind, args.advertise, args.http_port)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    try:
        os.chmod(args.kit, 0o700)
        os.chmod(path, 0o600)
    except OSError:
        pass
    print(f"Wrote {path}\n")
    if args.bind == "127.0.0.1":
        print("The decoy server will listen on 127.0.0.1, which only this machine can reach.\n"
              "To catch other machines on your network, set decoy.bind to this machine's own\n"
              "address and decoy.advertise to the name or address they would use for it.\n")
    print("Next:\n"
          "  1. Open the file and fill in alerts.email or alerts.webhook (see docs/TRIPWIRE.md).\n"
          "  2. Change decoy.brand to an invented name that would look at home on your network.\n"
          f"  3. python -m darwin.tripwire plant {args.kit}\n"
          f"  4. python -m darwin.tripwire test  {args.kit}\n"
          f"  5. python -m darwin.tripwire run   {args.kit}")


def cmd_plant(args):
    cfg = load_config(args.kit)
    if not cfg["files"]["folders"]:
        sys.exit("files.folders is empty: add at least one folder to the settings")
    registry = decoy_files.Registry(args.kit)
    planted, skipped = decoy_files.plant(registry, cfg["files"]["folders"], cfg["decoy"]["brand"], portal_url(cfg),
                                         cfg["files"]["rename"])
    for path in planted:
        print(f"planted  {path}")
    for path, why in skipped:
        print(f"skipped  {path}  ({why})")
    for folder in sorted({os.path.dirname(p) for p in planted}):
        if cfg["files"]["watch_reads"] and not decoy_files.reads_detectable(folder):
            print(f"\nNote: {folder} does not record when a file is opened, so the kit can only tell you\n"
                  f"when a decoy there is changed or removed, not when it is read.")
    print(f"\n{len(planted)} decoy file(s) planted, {len(registry.entries)} in total. "
          f"The login inside each points at {portal_url(cfg)}")


def cmd_test(args):
    kit = Kit(args.kit)
    now = time.time()
    alert = {"ts": now, "time": stamp(now), "host": kit.cfg["name"], "severity": "info", "kind": "test",
             "summary": f"Test alert from the tripwire on {kit.cfg['name']}",
             "details": {"Meaning": "If you can read this, alerts from this tripwire reach you."},
             "action": "Nothing. This was a test.", "contact": kit.cfg.get("contact", "")}
    failed = False
    for name, err in kit.alerter.deliver_now(alert).items():
        print(f"{name:8} {'ok' if err is None else 'FAILED: ' + err}")
        failed = failed or err is not None
    if len(kit.alerter.sinks) <= 1 and kit.cfg["alerts"]["console"]:
        print("\nOnly the terminal is set up. Nobody will be told anything unless alerts.email or\n"
              "alerts.webhook is filled in.")
    sys.exit(1 if failed else 0)


def cmd_status(args):
    cfg = load_config(args.kit)
    registry = decoy_files.Registry(args.kit)
    if not registry.entries:
        print("No decoy files planted yet.")
    for e in registry.entries:
        try:
            state = "intact" if decoy_files.quiet_hash(e["path"]) == e["sha256"] else "CHANGED"
        except OSError:
            state = "MISSING"
        print(f"{state:8} {e['path']}")
    for folder in sorted({os.path.dirname(e["path"]) for e in registry.entries}):
        ok = decoy_files.reads_detectable(folder)
        print(f"\n{folder}: opening a file {'is' if ok else 'is NOT'} detectable here")
    d = cfg["decoy"]
    print(f"\nDecoy server: {d['bind']}, sign-in page port {d['http_port']}, other ports {d['tcp_ports']}")
    a = cfg["alerts"]
    print(f"Alerts: email {'on' if a['email'] else 'off'}, webhook {'on' if a['webhook'] else 'off'}, "
          f"heartbeat every {a['heartbeat_hours']} h")


def cmd_remove(args):
    load_config(args.kit)
    removed, kept = decoy_files.remove(decoy_files.Registry(args.kit))
    for path in removed:
        print(f"removed  {path}")
    for path, why in kept:
        print(f"kept     {path}  ({why})")


def cmd_run(args):
    kit = Kit(args.kit)
    if not kit.registry.entries:
        print("Warning: no decoy files are planted; only the decoy server is running.", file=sys.stderr)
    stop = []
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.append(1))
    try:
        kit.start()
    except OSError as e:
        sys.exit(f"cannot start the decoy server: {e}\n(ports below 1024 need administrator rights; "
                 f"a port already in use must be changed in the settings)")
    end = time.time() + args.seconds if args.seconds else None
    try:
        while not stop and (end is None or time.time() < end):
            kit.tick()
            time.sleep(kit.cfg["files"]["poll_seconds"])
    finally:
        kit.stop()


def main(argv=None):
    p = argparse.ArgumentParser(prog="python -m darwin.tripwire", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("init", help="create a kit folder with default settings")
    s.add_argument("kit")
    s.add_argument("--folder", action="append", default=[], help="folder to plant decoys in (repeatable)")
    s.add_argument("--name", help="what to call this machine in alerts (default: its host name)")
    s.add_argument("--bind", default="127.0.0.1", help="address the decoy server listens on")
    s.add_argument("--advertise", help="name or address written into the decoy files")
    s.add_argument("--http-port", type=int, default=8880)
    s.set_defaults(fn=cmd_init)
    for name, fn, text in (("plant", cmd_plant, "write the decoy files"),
                           ("test", cmd_test, "send a test alert"),
                           ("status", cmd_status, "show what is planted"),
                           ("remove", cmd_remove, "delete the decoy files"),
                           ("run", cmd_run, "watch and alert until stopped")):
        s = sub.add_parser(name, help=text)
        s.add_argument("kit")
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
