"""
The trail: who was handed each fake key, and where it turned up afterwards.

Judith's bait hands out keys that open nothing. A key coming back is the clearest signal
the bait gives, and WHERE it comes back from says more: a key handed to one address and
later used from another has travelled. Either the visitor passed it on, or one visitor
is working from several addresses. That is the "ant pheromone" idea made measurable: a
few visitors leave with what looks like gold, and the trail shows whether anyone
follows it back.

    trail = Trail("/var/lib/darwin/frontdoor/trail.jsonl")
    trail.handed([(key, "where it was planted"), ...], address, browser_string)
    seen = trail.used(key, address, browser_string, path)
    seen["carried"]        True if this address was never handed the key

What is kept. One line per request that was handed keys, and one per use of a key, in
<folder>/trail.jsonl: the time, the visitor's address and browser string, where the key
was planted, and a FINGERPRINT of each key (the first 16 characters of a SHA-256), never
the key. The file is read again at start, with the copies a daily log rotation sets
aside, so a key handed out before a restart is still recognised afterwards for as long
as those copies are kept.

Limits. A visitor cannot grow this without bound: at most LINES_PER_HOUR lines are
written per address per hour, MAX_KEYS keys are remembered (oldest forgotten first),
and MAX_HOLDERS addresses per key (past that, the key counts as widely held and its
use is never called "carried").
"""
import collections
import glob
import gzip
import hashlib
import json
import sys
import threading
import time

MAX_KEYS = 200_000
MAX_HOLDERS = 32
LINES_PER_HOUR = 1_000


def fingerprint(key: str) -> str:
    return hashlib.sha256(b"darwin trail|" + key.encode("utf-8", "replace")).hexdigest()[:16]


def _lines(path):
    """Every line of the ledger, oldest first: rotated copies (path.3.gz, path.2.gz, path.1), then the file."""
    rotated = []
    for old in glob.glob(glob.escape(path) + ".*"):
        number = old[len(path) + 1:].removesuffix(".gz")
        if number.isdigit():
            rotated.append((int(number), old))
    for _, old in sorted(rotated, reverse=True) + [(0, path)]:
        try:
            with (gzip.open if old.endswith(".gz") else open)(old, "rt", encoding="utf-8", errors="replace") as f:
                yield from f
        except (OSError, EOFError):
            pass


class Trail:
    def __init__(self, path=None, clock=time.time):
        self.path, self.clock = path, clock
        self._lock = threading.Lock()
        self._keys = collections.OrderedDict()        # fingerprint -> {"where", "first", "holders": {address: time}}
        self._written = collections.defaultdict(collections.deque)      # address -> times of its recent lines
        self.counts = collections.Counter()
        if path:
            self._load()

    # ---------- memory ----------

    def _remember(self, fp, where, address, when):
        entry = self._keys.get(fp)
        if entry is None:
            entry = self._keys[fp] = {"where": where, "first": when, "holders": {}, "many": False}
            while len(self._keys) > MAX_KEYS:
                self._keys.popitem(last=False)
        if address in entry["holders"]:
            return False
        if len(entry["holders"]) >= MAX_HOLDERS:
            entry["many"] = True
            return False
        entry["holders"][address] = when
        return True

    def _load(self):
        for line in _lines(self.path):
            try:
                rec = json.loads(line)
                if rec.get("event") != "handed":
                    continue
                for fp in rec["keys"]:
                    self._remember(str(fp), str(rec.get("where", "")), str(rec["address"]), float(rec["t"]))
            except (ValueError, KeyError, TypeError):
                continue

    def _write(self, address, rec):
        if not self.path:
            return
        now = rec["t"]
        recent = self._written[address]
        while recent and now - recent[0] > 3600.0:
            recent.popleft()
        if len(recent) >= LINES_PER_HOUR:
            self.counts["lines not written (per-address limit)"] += 1
            return
        recent.append(now)
        if len(self._written) > 50_000:
            self._written.clear()
        try:
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec) + "\n")
        except OSError as e:
            print(f"cannot write {self.path}: {e}", file=sys.stderr)

    # ---------- what the front door calls ----------

    def handed(self, keys, address, agent=""):
        """These (key, where) pairs were just served to this visitor. Returns how many were new to it."""
        if not keys:
            return 0
        now = self.clock()
        with self._lock:
            new = [(fingerprint(k), w) for k, w in keys]
            new = [(fp, w) for fp, w in new if self._remember(fp, w, address, now)]
            if not new:
                return 0
            self.counts["keys handed out"] += len(new)
            self._write(address, {"t": now, "event": "handed", "address": address, "agent": agent[:200],
                                  "where": new[0][1][:160], "keys": [fp for fp, _ in new]})
        return len(new)

    def lookup(self, key):
        """Where a key was planted, if this trail has ever handed it out (also before a restart). Else None."""
        with self._lock:
            entry = self._keys.get(fingerprint(key))
            return {"issued_at": entry["where"]} if entry else None

    def used(self, key, address, agent="", path=""):
        """A fake key was just sent by this visitor. Records it and says what the trail knows:
        {"known", "carried", "handed_to": [addresses], "where", "after": seconds since this address got it}."""
        now = self.clock()
        fp = fingerprint(key)
        with self._lock:
            entry = self._keys.get(fp)
            holders = entry["holders"] if entry else {}
            got = holders.get(address)
            carried = bool(entry) and got is None and not entry["many"]
            seen = {"known": bool(entry), "carried": carried, "handed_to": list(holders)[:5],
                    "where": entry["where"] if entry else "", "after": None if got is None else round(now - got)}
            self.counts["keys used"] += 1
            self.counts["keys carried"] += carried
            self._write(address, dict(seen, t=now, event="used", address=address, agent=agent[:200],
                                      path=path[:160], key=fp,
                                      handed_first=round(entry["first"]) if entry else None))
        return seen
