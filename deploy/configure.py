"""
Write the settings for every part of the test server, with each part's keys in place.

    python3 configure.py <state folder> <share folder> [--force]

Run by setup.sh as the `darwin` user, from the code folder. It makes each part's key
pair (private halves never leave their own folder), then writes:

    <state>/frontdoor/config.json    Judith's front door, behind nginx
    <state>/tripwire/config.json     the tripwire kit (Venus's seat on the channel)
    <state>/hercules-1/config.json   two decoy farms
    <state>/hercules-2/config.json

Existing settings files are left alone unless --force is given, so your own edits
(an alert email address, a changed limit) survive a second run. One thing is added
to an existing file: a setting that did not exist when the file was written (the
front door's AI gateway bait). A setting you have already chosen is never changed.

Ports. Public: 80 (nginx, set up by setup.sh), 8080-8081 and 8888-8889 (decoy farms),
8000, 2222, 3389, 5900 (the kit's decoy sign-in page and ports). This machine only:
18000 (the pretend site), 18080 (front door), 8091 and 8092 (the channel).
"""
import json
import os
import sys

from darwin import comms_net
from darwin.hercules import run as hercules_run
from darwin.judith import aibait, frontdoor
from darwin.tripwire import kit as tripwire_kit

FRONTDOOR_PORT, SITE_PORT = 18080, 18000
CHANNEL = {"frontdoor": 8091, "tripwire": 8092}
FARMS = {"hercules-1": 8080, "hercules-2": 8888}
KIT_HTTP, KIT_TCP = 8000, [2222, 3389, 5900]
PUBLIC_PORTS = [80, 8080, 8081, 8888, 8889, KIT_HTTP] + KIT_TCP


def write(folder, cfg, force, add=None):
    """Write the settings file. An existing one is kept; `add(existing settings)` may put in a setting
    it lacks, returning True if it changed anything."""
    path = os.path.join(folder, "config.json")
    if os.path.exists(path) and not force:
        if add:
            with open(path, encoding="utf-8") as f:
                kept = json.load(f)
            if add(kept):
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(kept, f, indent=2)
                print(f"updated {path} (new settings added, yours kept)")
                return
        print(f"kept    {path}")
        return
    with open(path, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(path, 0o600)
    print(f"wrote   {path}")


def main(state, share, force=False):
    names = ["frontdoor", "tripwire"] + list(FARMS)
    folders = {n: os.path.join(state, n) for n in names}
    for folder in folders.values():
        os.makedirs(folder, mode=0o700, exist_ok=True)
    public = {n: comms_net.public_hex(folders[n]) for n in names}
    senders = {n: public[n] for n in FARMS}
    local = "http://127.0.0.1:%d"

    door = frontdoor.default_config(local % SITE_PORT, "test-site", port=FRONTDOOR_PORT)
    door["trusted_proxies"] = ["127.0.0.1"]
    door["bait"]["ai"] = list(aibait.PATHS)

    def add_ai_bait(kept):
        if "ai" in kept.setdefault("bait", {}):
            return False
        kept["bait"]["ai"] = list(aibait.PATHS)
        return True

    door["comms"] = {"listen": {"host": "127.0.0.1", "port": CHANNEL["frontdoor"]}, "senders": senders,
                     "peers": {"tripwire": {"url": local % CHANNEL["tripwire"], "public_key": public["tripwire"]}}}
    write(folders["frontdoor"], frontdoor.check_config(door), force, add_ai_bait)

    folders_to_watch = sorted(os.path.join(share, d) for d in os.listdir(share)
                              if os.path.isdir(os.path.join(share, d)))
    kit = tripwire_kit.default_config("test-server", folders_to_watch, bind="0.0.0.0", advertise="127.0.0.1",
                                      http_port=KIT_HTTP, tcp_ports=KIT_TCP)
    kit["decoy"]["brand"] = "Ostrelby Staff Portal"
    kit["comms"] = {"listen": {"host": "127.0.0.1", "port": CHANNEL["tripwire"]}, "senders": senders,
                    "peers": {"frontdoor": {"url": local % CHANNEL["frontdoor"], "public_key": public["frontdoor"]}}}
    write(folders["tripwire"], kit, force)

    for i, (name, port) in enumerate(FARMS.items()):
        cfg = hercules_run.default_config(name)
        cfg.update(sites=2, host="0.0.0.0", port_base=port,
                   warn=[local % CHANNEL["frontdoor"], local % CHANNEL["tripwire"]],
                   intel=[local % CHANNEL["frontdoor"]])
        write(folders[name], cfg, force)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], "--force" in sys.argv[3:])
