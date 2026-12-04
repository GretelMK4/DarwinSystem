"""
The tripwire kit's settings and its main loop: watch the decoy files, run the
decoy server, and turn what they see into alerts.

Settings live in <kit folder>/config.json:

    name                what this machine is called in alerts
    contact             who to call, added to every alert (optional)
    files.folders       folders to plant decoy files in
    files.rename        {"default decoy file name": "name to use instead"}. The
                        default names are public; change them
    files.poll_seconds  how often the decoys are checked (default 2)
    files.watch_reads   also alert when a decoy is opened (default true)
    files.storm_count   this many decoys changed or removed ...
    files.storm_seconds ... within this many seconds is reported as one
                        critical "ransomware pattern" alert (default 3 in 60)
    decoy.bind          address the decoy server listens on. 127.0.0.1 (the
                        default) is reachable from this machine only; set the
                        machine's own network address to catch other machines
    decoy.advertise     host name or address written into the decoy files
    decoy.http_port     port of the decoy sign-in page (null turns it off)
    decoy.tcp_ports     extra ports that only accept and report connections
    decoy.brand         invented organisation name on the sign-in page
    decoy.ignore        addresses or networks that never ring the bell
    alerts.console      print alerts to the terminal
    alerts.email        {"host","port","security","username","password_env",
                         "from","to"} or null
    alerts.webhook      {"url","style"} or null; style is json, slack or discord
    alerts.cooldown_seconds, alerts.hourly_cap   rate limits (see darwin/alerts.py)
    alerts.heartbeat_hours   send "still watching" this often (0 turns it off)
    comms               optional: act as Venus on the phase 3 channel (see
                        darwin/comms_net.py and docs/PHASE3.md). The kit then
                        listens for "a swarm is sweeping" warnings from Hercules
                        decoy sites and passes each one on to its peer (Judith's
                        front door). When two decoy sites agree, it is ARMED for
                        half an hour: one changed or removed decoy is treated as
                        an attack, and an opened decoy is a high alert. It also
                        tells you when the channel is being blocked or lied on.
"""
import collections
import json
import os
import socket
import time

from darwin import comms_net
from darwin.alerts import Alerter, AlertError, sinks_from_config
from darwin.tripwire import files as decoy_files
from darwin.tripwire.decoy import Decoy, parse_ignore

CONFIG = "config.json"

ACTIONS = {
    "ransomware_pattern":
        "Disconnect this computer from the network now (unplug the cable or turn off Wi-Fi) but leave it "
        "switched on, and call your IT contact. Do not restore or open files until someone has looked. "
        "If the files are on a shared drive, the program changing them may be running on a different "
        "computer that uses the share.",
    "decoy_changed":
        "Nobody has a reason to change or remove this file. Find out who or what was using this computer "
        "or shared folder at that time. If more files start changing, disconnect it from the network.",
    "decoy_read":
        "Something opened a decoy file. A backup, an antivirus scan or a file search can do this; so can a "
        "person or program looking for passwords. Check what was running on this computer at that time. "
        "If this happens at every backup, turn files.watch_reads off for that folder's kit.",
    "planted_login_used":
        "Someone read the decoy file named above and tried the login written inside it. Treat the computer "
        "or shared folder that holds that file as broken into: have it examined, and change the passwords "
        "of the people who use it, starting with any that were stored in files there. The source address "
        "is the machine the attempt came from; find it too.",
    "decoy_login":
        "There is no real service at this address, so nobody should be signing in to it. Find the machine "
        "with the source address and ask its user what they were doing. Repeated attempts with different "
        "usernames mean something is guessing passwords on your network.",
    "decoy_touch":
        "This port is a decoy with no real service behind it. A connection usually means something is "
        "exploring your network. Find the machine with the source address. If it is your own scanner or "
        "monitoring tool, add its address to decoy.ignore.",
    "folder_unreachable":
        "The folder holding decoy files cannot be reached, so they are not being watched. If it is a "
        "shared drive, check that it is still connected.",
}


class ConfigError(ValueError):
    """The kit's settings are wrong."""


def default_config(name=None, folders=(), bind="127.0.0.1", advertise=None, http_port=8880,
                   tcp_ports=(2222, 3390, 4450)) -> dict:
    return {
        "name": name or socket.gethostname(),
        "contact": "",
        "files": {"folders": [os.path.abspath(os.path.expanduser(f)) for f in folders],
                  "rename": {}, "poll_seconds": 2, "watch_reads": True, "storm_count": 3, "storm_seconds": 60},
        "decoy": {"bind": bind, "advertise": advertise or (bind if bind not in ("0.0.0.0", "::") else ""),
                  "http_port": http_port, "tcp_ports": list(tcp_ports),
                  "brand": "Harrowgate Records Portal", "ignore": []},
        "alerts": {"console": True, "email": None, "webhook": None,
                   "cooldown_seconds": 600, "hourly_cap": 30, "heartbeat_hours": 24},
        "comms": None,
    }


def _merge(base, over):
    out = dict(base)
    for k, v in over.items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load_config(kit_dir) -> dict:
    """Read <kit_dir>/config.json over the defaults, and check it."""
    path = os.path.join(kit_dir, CONFIG)
    try:
        with open(path, encoding="utf-8") as f:
            given = json.load(f)
    except FileNotFoundError:
        raise ConfigError(f"no {CONFIG} in {kit_dir}: run 'python -m darwin.tripwire init {kit_dir}' first")
    except json.JSONDecodeError as e:
        raise ConfigError(f"{path} is not valid JSON: {e}")
    if not isinstance(given, dict):
        raise ConfigError(f"{path} must hold one JSON object")
    cfg = _merge(default_config(), given)
    d, f, a = cfg["decoy"], cfg["files"], cfg["alerts"]
    for port in [d["http_port"]] + list(d["tcp_ports"] or []):
        if port is not None and not (isinstance(port, int) and 0 <= port <= 65535):
            raise ConfigError(f"decoy port {port!r} is not a port number")
    if d["http_port"] is not None and not d["advertise"]:
        raise ConfigError("decoy.advertise is empty: set it to the name or address other machines use to "
                          "reach this one; it is written into the decoy files")
    try:
        parse_ignore(d["ignore"])
    except ValueError as e:
        raise ConfigError(f"decoy.ignore: {e}")
    unknown = set(f["rename"]) - set(decoy_files.TEMPLATES)
    if unknown or not all(isinstance(v, str) and v for v in f["rename"].values()):
        raise ConfigError(f"files.rename: keys must be default decoy names ({', '.join(decoy_files.TEMPLATES)}) "
                          f"and values new file names")
    if not (isinstance(f["poll_seconds"], (int, float)) and f["poll_seconds"] > 0):
        raise ConfigError("files.poll_seconds must be a positive number")
    if not (isinstance(f["storm_count"], int) and f["storm_count"] >= 2):
        raise ConfigError("files.storm_count must be 2 or more")
    try:
        sinks_from_config(a)
    except (AlertError, KeyError, TypeError) as e:
        raise ConfigError(f"alerts: {e if isinstance(e, AlertError) else 'missing or malformed setting ' + str(e)}")
    if cfg["comms"]:
        try:
            comms_net.check_settings(cfg["comms"])
        except (KeyError, TypeError, ValueError) as e:
            raise ConfigError(f"comms: {e}")
    return cfg


def portal_url(cfg) -> str:
    d = cfg["decoy"]
    host = d["advertise"]
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"http://{host}:{d['http_port']}/login" if d["http_port"] is not None else "(no portal)"


class Kit:
    """One running tripwire. start(), then tick() in a loop, then stop()."""

    def __init__(self, kit_dir, cfg=None, alerter=None, clock=time.time):
        self.dir = os.path.abspath(kit_dir)
        self.cfg = cfg or load_config(self.dir)
        self.clock = clock
        a = self.cfg["alerts"]
        self.alerter = alerter or Alerter(
            self.cfg["name"], sinks_from_config(a), log_path=os.path.join(self.dir, "alerts.jsonl"),
            cooldown=a["cooldown_seconds"], hourly_cap=a["hourly_cap"], contact=self.cfg.get("contact", ""))
        self.registry = decoy_files.Registry(self.dir)
        self.watch = decoy_files.FileWatch(self.registry, self.cfg["files"]["watch_reads"])
        d = self.cfg["decoy"]
        self.decoy = Decoy(d["bind"], d["http_port"], d["tcp_ports"], d["brand"],
                           self.registry.by_username, self._decoy_event, d["ignore"])
        self.node = None
        if self.cfg["comms"]:
            self.node = comms_net.ReceiverNode(self.cfg["name"], self.dir, self.cfg["comms"], streams=("warning",),
                                               on_action=self._comms_action, clock=clock,
                                               on_flag=lambda f: comms_net.alert_flag(self.alerter, f, self.cfg["name"]))
        self._destroyed = collections.deque()         # times of recent changed/missing events
        self._storm_until = 0.0
        self._beat = self.clock()

    # -- life cycle --

    def start(self):
        self.decoy.start()
        self._beat = self.clock()
        blind = sorted(f for f, ok in self.watch.read_ok.items() if not ok)
        details = {"Decoy files watched": len(self.registry.entries),
                   "Decoy ports": self._ports_text()}
        if blind and self.cfg["files"]["watch_reads"]:
            details["Cannot see files being opened in"] = blind
        if self.node:
            self.node.start()
            details["Listening for decoy sites on"] = f"{self.node.cfg['listen']['host']}:{self.node.port}"
            details["Decoy sites approved"] = ", ".join(sorted(self.node.cfg["senders"])) or "none"
        self.alerter.alert("info", "started", f"Tripwire started on {self.cfg['name']}", details,
                           notify=True, force=True)
        return self

    def stop(self):
        self.decoy.stop()
        if self.node:
            self.node.stop()
        self.alerter.close()

    def _ports_text(self):
        p = self.decoy.ports
        ports = ([p["http"]] if "http" in p else []) + p.get("tcp", [])
        return f"{self.cfg['decoy']['bind']} " + ", ".join(map(str, ports)) if ports else "none"

    # -- one pass of the loop --

    def tick(self):
        now = self.clock()
        self._file_events(self.watch.check(), now)
        hours = self.cfg["alerts"]["heartbeat_hours"]
        if hours and now - self._beat >= hours * 3600:
            self._beat = now
            total = len(self.registry.entries)
            self.alerter.alert("info", "heartbeat", f"Tripwire on {self.cfg['name']} is still watching",
                               {"Decoy files in place": f"{self.watch.intact()} of {total}",
                                "Decoy ports": self._ports_text()}, notify=True, force=True)

    def _file_events(self, events, now):
        f = self.cfg["files"]
        destroyed = [e for e in events if e["event"] in ("changed", "missing")]
        for _ in destroyed:
            self._destroyed.append(now)
        while self._destroyed and now - self._destroyed[0] > f["storm_seconds"]:
            self._destroyed.popleft()

        armed = bool(self.node and self.node.in_lockdown())
        if destroyed and armed and len(self._destroyed) < f["storm_count"]:
            self.alerter.alert(
                "critical", "decoy_changed_while_armed",
                f"A decoy file was changed or removed on {self.cfg['name']} while decoy sites report a sweep",
                {"Files": [self._describe(e) for e in destroyed]}, ACTIONS["ransomware_pattern"],
                key="armed|" + destroyed[0]["path"])
        elif destroyed and len(self._destroyed) >= f["storm_count"]:
            # one message for the burst, repeated at most once per storm window while it goes on
            lines = [self._describe(e) for e in destroyed]
            self.alerter.alert(
                "critical", "ransomware_pattern",
                f"{len(self._destroyed)} decoy files changed or removed within {f['storm_seconds']} seconds "
                f"on {self.cfg['name']}: the pattern of ransomware or mass deletion",
                {"Files": lines}, ACTIONS["ransomware_pattern"],
                key="storm", force=now >= self._storm_until)
            self._storm_until = now + f["storm_seconds"]
        else:
            for e in destroyed:
                what = "changed" if e["event"] == "changed" else "removed or renamed"
                self.alerter.alert("high", "decoy_changed", f"A decoy file was {what} on {self.cfg['name']}",
                                   {"File": self._describe(e)}, ACTIONS["decoy_changed"],
                                   key=f"file|{e['event']}|{e['path']}")

        reads = [e["path"] for e in events if e["event"] == "read"]
        if reads:
            one = len(reads) == 1
            self.alerter.alert("high" if armed else "medium", "decoy_read",
                               f"{'A decoy file was' if one else f'{len(reads)} decoy files were'} opened on "
                               f"{self.cfg['name']}", {"Files": reads}, ACTIONS["decoy_read"],
                               key="read|" + (reads[0] if one else os.path.dirname(reads[0])))
        for e in events:
            if e["event"] == "unreachable":
                self.alerter.alert("high", "folder_unreachable",
                                   f"A watched folder cannot be reached on {self.cfg['name']}",
                                   {"Folder": e["path"]}, ACTIONS["folder_unreachable"],
                                   key=f"down|{e['path']}")
            elif e["event"] == "back":
                self.alerter.alert("info", "decoy_back", "A decoy file that was missing is present again",
                                   {"File": e["path"]})

    def _comms_action(self, action):
        what, support = action["action"], ", ".join(action["support"]) or "nobody"
        if what == "arm":
            self.alerter.alert(
                "high", "sweep_reported", f"Two decoy sites report that a swarm is sweeping ({self.cfg['name']})",
                {"Reported by": support},
                "This tripwire is on heightened watch for the next half hour: a single changed or removed decoy "
                "file will be treated as an attack. Nothing on this computer has been touched yet.", key="sweep")
        elif "withdrawn" in what:
            self.alerter.alert("medium", "report_withdrawn", f"An earlier sweep report was withdrawn "
                               f"({self.cfg['name']})", {"What": what},
                               "It rested on a decoy site that is no longer believed. Heightened watch has ended.",
                               key="withdrawn")
        else:
            self.alerter.alert("info", "comms_note", f"{what} ({self.cfg['name']})", {"Reported by": support})

    @staticmethod
    def _describe(e) -> str:
        if e["event"] == "changed":
            return f"{e['path']} (contents changed)"
        to = e.get("renamed_to") or []
        return f"{e['path']} (missing" + (f"; possibly renamed to {', '.join(to)})" if to else ")")

    # -- decoy server events (called from its threads) --

    def _decoy_event(self, e):
        name, src, port = self.cfg["name"], e["source"], e["port"]
        where = {"Source address": src, "Decoy port": port}
        if e["event"] == "planted":
            args = ("critical", "planted_login_used",
                    f"A login that exists only inside a decoy file was tried from {src}",
                    dict(where, **{"Decoy file that was read": e["file"], "Username": e["username"],
                                   "Password": "matches the file" if e["password_matches"]
                                   else "does not match the file"}),
                    ACTIONS["planted_login_used"], f"planted|{e['username']}|{src}")
        elif e["event"] == "login":
            args = ("high", "decoy_login", f"Sign-in attempt on the decoy page of {name} from {src}",
                    dict(where, Username=e["username"] or "(empty)"), ACTIONS["decoy_login"], f"login|{src}")
        else:
            args = ("medium", "decoy_touch", f"{src} connected to a decoy port on {name}",
                    dict(where, What=e.get("what", "")), ACTIONS["decoy_touch"], f"touch|{src}")
        severity, kind, summary, details, action, key = args
        if e.get("ignored"):
            self.alerter.alert("info", kind, summary + " (address is on the ignore list)", details)
        else:
            self.alerter.alert(severity, kind, summary, details, action, key=key)
            if self.node:                       # a touch on a decoy is this kit's own sighting: tell Judith
                self.node.report_sighting(src)
