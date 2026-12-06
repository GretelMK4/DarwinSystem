"""The test server's report (deploy/report.py): what it counts, and from which files."""
import gzip
import importlib.util
import json
import os
import time

import pytest

from darwin.hercules import run as hercules_run
from darwin.hercules.honeyfarm import Hercules

HERE = os.path.dirname(os.path.abspath(__file__))


@pytest.fixture
def report(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("darwin_report", os.path.join(HERE, "..", "deploy", "report.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "STATE", str(tmp_path / "state"))
    monkeypatch.setattr(module, "ACCESS_LOG", str(tmp_path / "access.log"))
    monkeypatch.setattr(module, "SERVICES", [])
    for part in ("frontdoor", "tripwire", "hercules-1", "hercules-2"):
        os.makedirs(tmp_path / "state" / part)
    return module


def access_line(address, when, path="/", agent="bot"):
    stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime(when))
    return f'{address} - - [{stamp}] "GET {path} HTTP/1.1" 404 153 "-" "{agent}"\n'


def write_jsonl(path, rows, compress=False):
    with (gzip.open if compress else open)(path, "wt", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


def run(report, capsys, *args):
    report.main(*args)
    return capsys.readouterr().out


def test_the_website_count_covers_only_the_hours_asked_for(report, tmp_path, capsys):
    now = time.time()
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("203.0.113.9", now - 30 * 3600, "/old"))      # 30 hours ago: outside 24
        f.write(access_line("203.0.113.10", now - 2 * 3600, "/new"))
    out = run(report, capsys)
    assert "Pretend website (port 80): 1 requests from 1 addresses" in out
    assert "/new" in out and "/old" not in out
    assert "Pretend website (port 80): 2 requests" in run(report, capsys, 48.0)


def test_entries_set_aside_by_the_nightly_rotation_are_still_counted(report, tmp_path, capsys):
    now = time.time()
    with open(tmp_path / "access.log.1", "w") as f:                       # yesterday's copy
        f.write(access_line("203.0.113.11", now - 20 * 3600))
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("203.0.113.12", now - 3600))
    kit = tmp_path / "state" / "tripwire" / "alerts.jsonl"
    touch = {"severity": "medium", "kind": "decoy_touch", "details": {"Source address": "203.0.113.11", "Decoy port": 2222}}
    write_jsonl(str(kit) + ".2.gz", [dict(touch, ts=now - 22 * 3600)], compress=True)
    write_jsonl(str(kit) + ".1", [dict(touch, ts=now - 10 * 3600)])
    write_jsonl(kit, [dict(touch, ts=now - 60)])
    out = run(report, capsys)
    assert "Pretend website (port 80): 2 requests from 2 addresses" in out
    assert "Tripwire kit: 3 log entries, 1 different addresses" in out


def test_old_rotated_copies_are_not_opened(report, tmp_path, capsys):
    kit = tmp_path / "state" / "tripwire" / "alerts.jsonl"
    with open(str(kit) + ".9.gz", "w") as f:
        f.write("this is not gzip and must never be read")
    old = time.time() - 9 * 86400
    os.utime(str(kit) + ".9.gz", (old, old))
    write_jsonl(kit, [])
    assert "Tripwire kit: 0 log entries" in run(report, capsys)


def test_farm_visitors_are_listed_and_addresses_seen_twice_are_named(report, tmp_path, capsys):
    now = time.time()
    state = tmp_path / "state"
    for name, address in (("hercules-1", "198.51.100.7"), ("hercules-2", "198.51.100.7")):
        write_jsonl(state / name / "stats.jsonl", [{"t": now - 600, "identities_caught": 1, "requests_absorbed": 4}])
        write_jsonl(state / name / "visitors.jsonl", [
            {"t": now - 900, "address": address, "agent": "scanner/1.0", "requests": 2, "sites": ["a.example"]},
            {"t": now - 700, "address": address, "agent": "scanner/1.0", "requests": 4, "sites": ["a.example", "b.example"]}])
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("198.51.100.7", now - 300))
        f.write(access_line("192.0.2.44", now - 300))
    out = run(report, capsys, 24.0, True)
    assert "visitors in this period: 1" in out
    assert "4 requests on 2 decoy site(s)  198.51.100.7  scanner/1.0" in out
    assert "Addresses seen in more than one place: 1" in out
    assert "198.51.100.7: the pretend website, hercules-1, hercules-2" in out
    assert "192.0.2.44:" not in out
    hidden = run(report, capsys)
    assert "198.51.100.x" in hidden and "198.51.100.7" not in hidden


def test_a_farm_that_has_not_been_updated_says_so(report, tmp_path, capsys):
    write_jsonl(tmp_path / "state" / "hercules-1" / "stats.jsonl", [{"t": time.time(), "identities_caught": 5}])
    out = run(report, capsys)
    assert "hercules-1: 5 visitors caught since it last started (+0 in this period)" in out
    assert "who visited: not recorded yet" in out


def test_the_farm_writes_each_visitor_once_and_again_when_they_return(tmp_path):
    herc = Hercules(1, True, seed=1, port_base=9790)
    herc.visitors["198.51.100.7|scanner/1.0"] = {"first": 10.0, "last": 12.0, "requests": 2, "sites": {"a.example"}}
    path, written = str(tmp_path / "visitors.jsonl"), {}
    assert hercules_run.write_visitors(herc, path, "hercules-1", written) == 1
    assert hercules_run.write_visitors(herc, path, "hercules-1", written) == 0          # nothing new
    herc.visitors["198.51.100.7|scanner/1.0"].update(requests=3, last=20.0)
    assert hercules_run.write_visitors(herc, path, "hercules-1", written) == 1
    rows = [json.loads(line) for line in open(path)]
    assert [r["requests"] for r in rows] == [2, 3]
    assert rows[-1] == {"address": "198.51.100.7", "agent": "scanner/1.0", "first": 10.0, "last": 20.0,
                        "requests": 3, "sites": ["a.example"], "t": 20.0, "name": "hercules-1"}


def test_long_addresses_are_hidden_too(report, tmp_path, capsys):
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("2001:db8:2:b:101::6e1", time.time() - 60))
    hidden = run(report, capsys)
    assert "2001:db8:2:x" in hidden and "6e1" not in hidden
    assert "written 20" in hidden                                        # the time of day is left alone
    assert "2001:db8:2:b:101::6e1" in run(report, capsys, 24.0, True)


def test_the_servers_own_checks_are_not_counted_as_visitors(report, tmp_path, capsys):
    now = time.time()
    state = tmp_path / "state"
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("127.0.0.1", now - 60, "/backup/", "curl/8.18.0"))
        f.write(access_line("::1", now - 60, "/backup/", "curl/8.18.0"))
        f.write(access_line("203.0.113.5", now - 60, "/wp-login.php"))
    touch = {"severity": "medium", "kind": "decoy_touch", "ts": now - 60}
    write_jsonl(state / "tripwire" / "alerts.jsonl", [
        dict(touch, details={"Source address": "127.0.0.1", "Decoy port": 8000}),
        dict(touch, details={"Source address": "203.0.113.5", "Decoy port": 2222})])
    for name in ("hercules-1", "hercules-2"):
        write_jsonl(state / name / "stats.jsonl", [{"t": now - 60, "identities_caught": 1}])
        write_jsonl(state / name / "visitors.jsonl", [
            {"t": now - 60, "address": "127.0.0.1", "agent": "curl/8.18.0", "requests": 1, "sites": ["a.example"]}])
    out = run(report, capsys, 24.0, True)
    assert "Pretend website (port 80): 1 requests from 1 addresses" in out
    assert "not counted: 2 requests the server made to itself" in out
    assert "/backup/" not in out and "curl" not in out
    assert "1 different addresses touched its decoy ports (1 more touches were the server's own setup checks)" in out
    assert "visitors in this period: 0 (the server's own setup checks are not counted)" in out
    assert "8000" not in out.split("decoy ports touched")[1].split("busiest addresses")[0]
    assert "Addresses seen in more than one place: 1" in out
    assert "203.0.113.5: the pretend website, the tripwire kit" in out
    assert "127.0.0.1" not in out


def test_the_trail_section_counts_bait_keys_and_keys_that_travelled(report, tmp_path, capsys):
    now = time.time()
    door = tmp_path / "state" / "frontdoor"
    (door / "bait.json").write_text(json.dumps({"paths": ["/backup/", "/.env"], "api": None,
                                                "ai": ["/api/mcp", "/mcp", "/v1/usage"]}))
    with open(tmp_path / "access.log", "w") as f:
        f.write(access_line("203.0.113.5", now - 7200, "/api/mcp"))
        f.write(access_line("203.0.113.5", now - 7100, "/mcp/"))
        f.write(access_line("203.0.113.6", now - 600, "/backup/keys/a.json"))
        f.write(access_line("203.0.113.6", now - 500, "/catalog/"))
        f.write(access_line("198.51.100.20", now - 60, "/v1/usage?x=1"))
        f.write(access_line("127.0.0.1", now - 60, "/api/mcp"))
    write_jsonl(door / "trail.jsonl", [
        {"t": now - 7200, "event": "handed", "address": "203.0.113.5", "where": "create_api_key", "keys": ["aaaaaaaaaaaaaaaa"]},
        {"t": now - 600, "event": "handed", "address": "203.0.113.6", "where": "/backup/keys/a.json", "keys": ["bbbb", "cccc"]},
        {"t": now - 60, "event": "handed", "address": "127.0.0.1", "where": "/.env", "keys": ["dddd"]},
        {"t": now - 300, "event": "used", "address": "203.0.113.5", "key": "aaaaaaaaaaaaaaaa", "path": "/v1/usage",
         "carried": False, "handed_to": ["203.0.113.5"], "after": 6900},
        {"t": now - 60, "event": "used", "address": "198.51.100.20", "key": "aaaaaaaaaaaaaaaa", "path": "/v1/usage",
         "carried": True, "handed_to": ["203.0.113.5"], "after": None, "handed_first": now - 7200},
        {"t": now - 50, "event": "used", "address": "198.51.100.21", "key": "aaaaaaaaaaaaaaaa", "path": "/v1/keys",
         "carried": True, "handed_to": ["203.0.113.5"], "after": None, "handed_first": now - 7200},
        {"t": now - 40, "event": "used", "address": "198.51.100.21", "key": "aaaaaaaaaaaaaaaa", "path": "/v1/keys",
         "carried": True, "handed_to": ["203.0.113.5"], "after": None, "handed_first": now - 7200},
        {"t": now - 30, "event": "used", "address": "127.0.0.1", "key": "dddd", "path": "/", "carried": False, "after": 30}])
    out = run(report, capsys, 24.0, True)
    assert "requests to bait paths: 4 from 3 addresses (AI gateway bait: 3 from 2)" in out
    assert "keys handed out: 3 to 2 addresses" in out
    assert "keys used: 4 uses of 1 keys by 3 addresses" in out
    assert "came back with a key an hour or more after getting it: 1" in out
    assert "never handed them: 3" in out
    assert "(a scout, and who followed): 1" in out
    assert "203.0.113.5: its keys came back from 2 other addresses (3 uses), the first 2.0 hours after it took them" in out
    assert "key aaaaaaaa  handed to 203.0.113.5  used from 198.51.100.20  on /v1/usage" in out
    hidden = run(report, capsys)
    assert "handed to 203.0.113.x  used from 198.51.100.x" in hidden


def test_the_website_heading_names_port_443_once_a_name_is_set_up(report, tmp_path, capsys):
    assert "Pretend website (port 80): 0 requests" in run(report, capsys)
    (tmp_path / "state" / "domains").write_text("gateway.example.org\n")
    assert "Pretend website (ports 80 and 443): 0 requests" in run(report, capsys)


def test_the_trail_section_says_so_when_the_front_door_is_not_yet_updated(report, capsys):
    out = run(report, capsys)
    assert "requests to bait paths: not known yet" in out and "keys handed out: 0 to 0 addresses" in out
