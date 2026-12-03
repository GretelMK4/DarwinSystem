#!/usr/bin/env python3
"""
What happened on the test server: one page of plain text.

    sudo darwin-report            the last 24 hours, visitor addresses partly hidden
    sudo darwin-report 72         the last 72 hours
    sudo darwin-report 24 --full  show whole addresses

The report is safe to paste into a chat by default: the last part of every visitor
address is replaced with "x". It reads only the logs Darwin and nginx already keep.
"""
import collections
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


def jsonl(path, since):
    out = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if rec.get("ts", rec.get("t", 0)) >= since:
                    out.append(rec)
    except OSError:
        pass
    return out


def top(counter, n=8):
    return [f"    {count:>6}  {str(item)[:90]}" for item, count in counter.most_common(n)] or ["    (none)"]


def kinds(records):
    return collections.Counter(f"{r.get('severity', '?'):8} {r.get('kind', '?')}" for r in records)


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
    try:
        with open(ACCESS_LOG, encoding="utf-8", errors="replace") as f:
            for line in f:
                m = LINE.match(line)
                if not m:
                    continue
                try:
                    when = time.mktime(time.strptime(m.group(2).split()[0], "%d/%b/%Y:%H:%M:%S"))
                except ValueError:
                    continue
                if when < since - 86400:              # log times are local; allow a day's slack, then filter
                    continue
                hits += 1
                addresses[m.group(1)] += 1
                paths[m.group(4).split("?")[0][:80]] += 1
                agents[m.group(6)[:80] or "(none)"] += 1
                statuses[m.group(5)] += 1
    except OSError:
        out += ["", f"(cannot read {ACCESS_LOG})"]
    out += ["", f"Pretend website (port 80): {hits} requests from {len(addresses)} addresses",
            "  answers: " + ", ".join(f"{k}: {v}" for k, v in sorted(statuses.items())) if statuses else "  answers: none",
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
    ports = collections.Counter(r.get("details", {}).get("Decoy port", "") for r in kit if r.get("kind") == "decoy_touch")
    out += ["", f"Tripwire kit: {len(kit)} log entries, {len(sources)} different addresses touched its decoy ports",
            "  by kind"] + top(kinds(kit), 14) + ["  decoy ports touched"] + top(ports) + ["  busiest addresses"] + top(sources, 5)
    files = [r for r in kit if r.get("kind") in ("decoy_changed", "decoy_read", "ransomware_pattern",
                                                 "decoy_changed_while_armed", "planted_login_used")]
    out += ["  decoy FILES touched or planted logins used (this would mean someone is inside the server)"] + \
           ([f"    {r.get('time', '')[:16]}  {r.get('summary', '')[:110]}" for r in files[-10:]] or ["    (none)"])

    out += ["", "Hercules decoy farms"]
    for name in ("hercules-1", "hercules-2"):
        rows = jsonl(os.path.join(STATE, name, "stats.jsonl"), 0)
        if not rows:
            out.append(f"    {name}: no record yet")
            continue
        last = rows[-1]
        first = next((r for r in rows if r.get("t", 0) >= since), rows[0])
        out.append(f"    {name}: {last.get('identities_caught', 0)} visitors caught in all "
                   f"(+{last.get('identities_caught', 0) - first.get('identities_caught', 0)} in this period), "
                   f"{last.get('requests_absorbed', 0)} requests absorbed, {last.get('surge_reports_sent', 0)} sweep "
                   f"warnings, {last.get('messages_sent', 0)} messages sent, {last.get('messages_failed', 0)} failed")

    channel = [r for r in door + kit if r.get("kind", "").startswith(("comms_", "sweep_", "reported_", "visitor_reported"))]
    out += ["", f"The channel between the plants: {len(channel)} entries"] + top(kinds(channel), 12)

    text = "\n".join(out) + "\n"
    if not full:
        text = ADDRESS.sub(r"\1.x", text)
    sys.stdout.write(text)


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if "--help" in sys.argv or "-h" in sys.argv:
        sys.exit(__doc__)
    main(float(args[0]) if args else 24.0, "--full" in sys.argv)
