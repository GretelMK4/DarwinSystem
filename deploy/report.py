#!/usr/bin/env python3
"""
What happened on the test server: one page of plain text.

    sudo darwin-report            the last 24 hours, visitor addresses partly hidden
    sudo darwin-report 72         the last 72 hours
    sudo darwin-report 24 --full  show whole addresses

The report is safe to paste into a chat by default: the last part of every visitor
address is replaced with "x" (for the long IPv6 kind, everything after the first three
groups). Requests the server made to itself, which is what the setup script's checks
are, are counted apart from visitors. It reads only the logs Darwin and nginx already keep,
including the copies the nightly log rotation sets aside (name.1, name.2.gz, ...).
"""
import collections
import datetime
import glob
import gzip
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

STATE = os.environ.get("DARWIN_STATE", "/var/lib/darwin")
ACCESS_LOG = os.environ.get("DARWIN_ACCESS_LOG", "/var/log/nginx/darwin-site.access.log")
SERVICES = ["nginx", "darwin-frontdoor", "darwin-tripwire", "darwin-hercules-1", "darwin-hercules-2"]
LINE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+ "[^"]*" "([^"]*)"')
ADDRESS = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b")
ADDRESS6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:.])")


def own(address):
    """True for the server talking to itself (127.0.0.1, ::1): the setup script's checks, not a visitor."""
    try:
        return ipaddress.ip_address(str(address).strip("[]")).is_loopback
    except ValueError:
        return False


def hide(text):
    """Replace the last part of every address in the text with "x"."""
    def six(m):
        try:
            groups = ipaddress.IPv6Address(m.group(0)).exploded.split(":")
        except ValueError:
            return m.group(0)                         # a time of day or something else with colons
        return ":".join(g.lstrip("0") or "0" for g in groups[:3]) + ":x"
    return ADDRESS6.sub(six, ADDRESS.sub(r"\1.x", text))


def log_lines(path, since):
    """Every line of a log, oldest first: the rotated copies (path.3.gz, path.2.gz, path.1) and then
    the log itself. A rotated copy last written before `since` holds nothing recent and is skipped.
    Raises OSError only if the log itself cannot be read."""
    rotated = []
    for old in glob.glob(glob.escape(path) + ".*"):
        number = old[len(path) + 1:].removesuffix(".gz")
        try:
            if number.isdigit() and os.path.getmtime(old) >= since:
                rotated.append((int(number), old))
        except OSError:
            pass
    for _, old in sorted(rotated, reverse=True):
        try:
            with (gzip.open if old.endswith(".gz") else open)(old, "rt", encoding="utf-8", errors="replace") as f:
                yield from f
        except (OSError, EOFError):
            pass
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            yield from f
    except FileNotFoundError:
        if not rotated:
            raise


def jsonl(path, since):
    out = []
    try:
        for line in log_lines(path, since):
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and rec.get("ts", rec.get("t", 0)) >= since:
                out.append(rec)
    except OSError:
        pass
    return out


def log_time(text):
    """nginx's time ("04/Dec/2026:04:01:07 +0000") as seconds since 1970, or None."""
    try:
        return datetime.datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        return None


def top(counter, n=8):
    return [f"    {count:>6}  {str(item)[:90]}" for item, count in counter.most_common(n)] or ["    (none)"]


def kinds(records):
    return collections.Counter(f"{r.get('severity', '?'):8} {r.get('kind', '?')}" for r in records)


def bait_kind():
    """A function that says whether a path is Judith's bait ("ai", "bait" or None), from the list the front
    door leaves in bait.json when it starts. None if there is no such list yet."""
    try:
        with open(os.path.join(STATE, "frontdoor", "bait.json"), encoding="utf-8") as f:
            listed = json.load(f)
        paths, api, ai = list(listed.get("paths") or []), listed.get("api"), set(listed.get("ai") or [])
    except (OSError, ValueError, AttributeError, TypeError):
        return None

    def kind(path):
        if path in ai or path.rstrip("/") in ai:
            return "ai"
        if api and (path == api.rstrip("/") or path.startswith(api)):
            return "bait"
        for p in paths:
            if path == p or path == p.rstrip("/") or (p.endswith("/") and path.startswith(p)):
                return "bait"
        return None
    return kind


def trail_section(since, bait, bait_addresses):
    """Fake keys handed out and where they turned up, from the front door's trail.jsonl."""
    rows = [r for r in jsonl(os.path.join(STATE, "frontdoor", "trail.jsonl"), since) if r.get("address") and not own(r["address"])]
    handed = [r for r in rows if r.get("event") == "handed"]
    used = [r for r in rows if r.get("event") == "used"]
    carried = [r for r in used if r.get("carried")]
    back = {r["address"] for r in used if isinstance(r.get("after"), (int, float)) and r["after"] >= 3600}
    out = ["", "The trail: fake keys handed out, and where they turned up"]
    if bait is None:
        out.append("    requests to bait paths: not known yet (update Darwin and restart the front door)")
    else:
        out.append(f"    requests to bait paths: {sum(bait.values())} from {len(bait_addresses['all'])} addresses "
                   f"(AI gateway bait: {bait['ai']} from {len(bait_addresses['ai'])})")
    out.append(f"    keys handed out: {sum(len(r.get('keys', [])) for r in handed)} to "
               f"{len({r['address'] for r in handed})} addresses")
    out.append(f"    keys used: {len(used)} uses of {len({r.get('key') for r in used})} keys by "
               f"{len({r['address'] for r in used})} addresses")
    out.append(f"    addresses that came back with a key an hour or more after getting it: {len(back)}")
    out.append(f"    keys used from an address that was never handed them: {len(carried)}")
    for r in carried[-10:]:
        when = time.strftime("%Y-%m-%d %H:%M", time.gmtime(r.get("t", 0)))
        out.append(f"        {when}  key {str(r.get('key', ''))[:8]}  handed to {', '.join(r.get('handed_to') or ['?'])}  "
                   f"used from {r['address']}  on {str(r.get('path', ''))[:40]}")
    scouts = collections.defaultdict(list)            # who was handed a key -> its uses from other addresses
    for r in carried:
        scouts[(r.get("handed_to") or ["?"])[0]].append(r)
    out.append(f"    visitors whose keys were then used from other addresses (a scout, and who followed): {len(scouts)}")
    for scout, uses in sorted(scouts.items(), key=lambda kv: -len({u["address"] for u in kv[1]}))[:8]:
        first = min(uses, key=lambda u: u.get("t", 0))
        took = first.get("handed_first")
        gap = f", the first {(first.get('t', 0) - took) / 3600:.1f} hours after it took them" \
            if isinstance(took, (int, float)) else ""
        out.append(f"        {scout}: its keys came back from {len({u['address'] for u in uses})} other addresses "
                   f"({len(uses)} uses){gap}")
    return out


def main(hours=24.0, full=False):
    since = time.time() - hours * 3600
    out = [f"Darwin test server report: last {hours:g} hours, written {time.strftime('%Y-%m-%d %H:%M %Z')}", ""]

    out.append("Services")
    for name in SERVICES:
        try:
            state = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True, timeout=10).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            state = "unknown"
        out.append(f"    {name:20} {state or 'unknown'}")

    # the pretend website, as nginx saw it
    hits, addresses, paths, agents, statuses = 0, collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    own_hits = 0
    is_bait = bait_kind()
    bait, bait_addresses = (collections.Counter() if is_bait else None), {"all": set(), "ai": set()}
    try:
        for line in log_lines(ACCESS_LOG, since):
            m = LINE.match(line)
            if not m:
                continue
            when = log_time(m.group(2))
            if when is None or when < since:
                continue
            if own(m.group(1)):
                own_hits += 1
                continue
            hits += 1
            addresses[m.group(1)] += 1
            paths[m.group(4).split("?")[0][:80]] += 1
            agents[m.group(6)[:80] or "(none)"] += 1
            statuses[m.group(5)] += 1
            kind = is_bait(m.group(4).split("?")[0]) if is_bait else None
            if kind:
                bait[kind] += 1
                bait_addresses["all"].add(m.group(1))
                if kind == "ai":
                    bait_addresses["ai"].add(m.group(1))
    except OSError:
        out += ["", f"(cannot read {ACCESS_LOG})"]
    listening = "ports 80 and 443" if os.path.exists(os.path.join(STATE, "domains")) else "port 80"
    out += ["", f"Pretend website ({listening}): {hits} requests from {len(addresses)} addresses",
            "  answers: " + ", ".join(f"{k}: {v}" for k, v in sorted(statuses.items())) if statuses else "  answers: none",
            ] + ([f"  (not counted: {own_hits} requests the server made to itself, from the setup checks)"]
                 if own_hits else []) + [
            "  busiest addresses"] + top(addresses, 5) + ["  most requested paths"] + top(paths) + \
           ["  most common browser strings"] + top(agents, 6)

    door = jsonl(os.path.join(STATE, "frontdoor", "alerts.jsonl"), since)
    flags = jsonl(os.path.join(STATE, "frontdoor", "spider_flags.jsonl"), since)
    out += ["", f"Judith's front door: {len(door)} log entries, {len(flags)} Spider flags", "  by kind"] + top(kinds(door), 14)
    out += ["  Spider flags by rule"] + top(collections.Counter(f.get("rule", "?") for f in flags))
    notable = [r for r in door if r.get("severity") in ("high", "critical")][-12:]
    out += ["  latest high and critical"] + ([f"    {r.get('time', '')[:16]}  {r.get('summary', '')[:110]}" for r in notable] or ["    (none)"])
    summary = next((r for r in reversed(door) if r.get("kind") == "summary"), None)
    if summary:
        out += ["  latest daily summary"] + [f"    {k}: {v}" for k, v in summary.get("details", {}).items()]

    kit = jsonl(os.path.join(STATE, "tripwire", "alerts.jsonl"), since)
    sources = collections.Counter(r.get("details", {}).get("Source address", "") for r in kit
                                  if r.get("kind", "").startswith("decoy_") and r.get("details", {}).get("Source address"))
    ports = collections.Counter(r.get("details", {}).get("Decoy port", "") for r in kit
                                if r.get("kind") == "decoy_touch" and not own(r.get("details", {}).get("Source address", "")))
    own_touches = sum(sources.pop(a) for a in [a for a in sources if own(a)])
    out += ["", f"Tripwire kit: {len(kit)} log entries, {len(sources)} different addresses touched its decoy ports"
                + (f" ({own_touches} more touches were the server's own setup checks)" if own_touches else ""),
            "  by kind"] + top(kinds(kit), 14) + ["  decoy ports touched"] + top(ports) + ["  busiest addresses"] + top(sources, 5)
    files = [r for r in kit if r.get("kind") in ("decoy_changed", "decoy_read", "ransomware_pattern",
                                                 "decoy_changed_while_armed", "planted_login_used")]
    out += ["  decoy FILES touched or planted logins used (this would mean someone is inside the server)"] + \
           ([f"    {r.get('time', '')[:16]}  {r.get('summary', '')[:110]}" for r in files[-10:]] or ["    (none)"])

    out += ["", "Hercules decoy farms"]
    seen = {"the pretend website": set(addresses), "the tripwire kit": set(sources)}
    for name in ("hercules-1", "hercules-2"):
        rows = jsonl(os.path.join(STATE, name, "stats.jsonl"), since - 86400)   # a day extra, to count from
        if not rows:
            out.append(f"    {name}: no record yet")
            continue
        last = rows[-1]
        before = [r for r in rows if r.get("t", 0) < since]
        first = before[-1] if before else rows[0]
        if last.get("identities_caught", 0) < first.get("identities_caught", 0):
            first = {}                                # the farm restarted and its count began again
        out.append(f"    {name}: {last.get('identities_caught', 0)} visitors caught since it last started "
                   f"(+{last.get('identities_caught', 0) - first.get('identities_caught', 0)} in this period), "
                   f"{last.get('requests_absorbed', 0)} requests absorbed, {last.get('surge_reports_sent', 0)} sweep "
                   f"warnings, {last.get('messages_sent', 0)} messages sent, {last.get('messages_failed', 0)} failed")
        latest, own_visits = {}, set()                # each visitor's newest line in this period
        for r in jsonl(os.path.join(STATE, name, "visitors.jsonl"), since):
            if own(r.get("address", "")):
                own_visits.add((r["address"], r.get("agent", "")))
            elif r.get("address"):
                latest[(r["address"], r.get("agent", ""))] = r
        seen[name] = {address for address, _ in latest}
        if not latest and not own_visits and not glob.glob(os.path.join(STATE, name, "visitors.jsonl*")):
            out.append("      who visited: not recorded yet (update Darwin and restart this farm)")
            continue
        out.append(f"      visitors in this period: {len(latest)}"
                   + (" (the server's own setup checks are not counted)" if own_visits else ""))
        for (address, agent), r in sorted(latest.items(), key=lambda kv: -kv[1].get("requests", 0))[:8]:
            out.append(f"        {r.get('requests', 0):>5} requests on {len(r.get('sites', []))} decoy site(s)  "
                       f"{address}  {agent[:50] or '(no browser string)'}")

    places = collections.defaultdict(list)
    for place, found in seen.items():
        for address in found:
            places[address].append(place)
    repeat = sorted((a, p) for a, p in places.items() if len(p) > 1)
    out += ["", f"Addresses seen in more than one place: {len(repeat)}"] + \
           ([f"    {a}: {', '.join(p)}" for a, p in repeat[:12]] or ["    (none)"])

    out += trail_section(since, bait, bait_addresses)

    channel = [r for r in door + kit if r.get("kind", "").startswith(("comms_", "sweep_", "reported_", "visitor_reported"))]
    out += ["", f"The channel between the plants: {len(channel)} entries"] + top(kinds(channel), 12)

    text = "\n".join(out) + "\n"
    if not full:
        text = hide(text)
    sys.stdout.write(text)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--help" in sys.argv or "-h" in sys.argv:
        sys.exit(__doc__)
    main(float(args[0]) if args else 24.0, "--full" in sys.argv)
