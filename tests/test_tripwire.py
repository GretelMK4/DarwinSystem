"""The tripwire kit: decoy files, the decoy server, and alerts."""
import http.server
import json
import os
import socket
import threading
import time
import urllib.parse
import urllib.request
import zipfile

import pytest

from darwin import alerts
from darwin.tripwire import files as decoy_files
from darwin.tripwire.kit import ConfigError, Kit, default_config, load_config, portal_url


class Catch:
    """A sink that keeps what it is given."""
    name = "catch"

    def __init__(self):
        self.got = []

    def deliver(self, alert):
        self.got.append(alert)

    def kinds(self):
        return [a["kind"] for a in self.got]


class Clock:
    def __init__(self):
        self.t = 1_800_000_000.0

    def __call__(self):
        return self.t


def make_kit(tmp_path, clock=None, **decoy):
    """A kit with decoys planted in tmp_path/docs, listening on free localhost ports."""
    docs, kit_dir = tmp_path / "docs", tmp_path / "kit"
    docs.mkdir()
    kit_dir.mkdir()
    cfg = default_config("test-pc", [str(docs)], http_port=0, tcp_ports=[0])
    cfg["decoy"].update(decoy)
    cfg["alerts"].update(console=False)
    (kit_dir / "config.json").write_text(json.dumps(cfg))
    cfg = load_config(str(kit_dir))
    registry = decoy_files.Registry(str(kit_dir))
    planted, skipped = decoy_files.plant(registry, cfg["files"]["folders"], cfg["decoy"]["brand"], portal_url(cfg))
    assert len(planted) == 4 and not skipped
    catch, clock = Catch(), clock or Clock()
    alerter = alerts.Alerter("test-pc", [catch], log_path=str(kit_dir / "alerts.jsonl"),
                             background=False, clock=clock)
    return Kit(str(kit_dir), cfg, alerter, clock), catch, docs, clock


def post_login(port, username, password):
    data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    with urllib.request.urlopen(f"http://127.0.0.1:{port}/login", data=data, timeout=5) as r:
        return r.read().decode()


# ---------- decoy files ----------

def test_planting_never_overwrites_and_is_recorded(tmp_path):
    docs = tmp_path / "docs"
    docs.mkdir()
    mine = docs / "IT-admin-logins.txt"
    mine.write_text("a real file that was already here")
    registry = decoy_files.Registry(str(tmp_path / "kit"))
    planted, skipped = decoy_files.plant(registry, [str(docs)], "Invented Portal", "http://127.0.0.1:1/login")
    assert mine.read_text() == "a real file that was already here"
    assert len(planted) == 3 and [p for p, _ in skipped] == [str(mine)]
    assert len({e["username"] for e in registry.entries}) == 3          # every decoy has its own login
    again = decoy_files.Registry(str(tmp_path / "kit"))
    assert [e["path"] for e in again.entries] == planted
    with zipfile.ZipFile(docs / "Recovery access.docx") as z:           # a real, openable document
        assert "Invented Portal" in z.read("word/document.xml").decode()
    # planting twice adds nothing
    assert decoy_files.plant(again, [str(docs)], "Invented Portal", "http://127.0.0.1:1/login")[0] == []


def test_remove_keeps_changed_decoys_as_evidence(tmp_path):
    kit, _, docs, _ = make_kit(tmp_path)
    (docs / "passwords-backup.csv").write_bytes(b"encrypted")
    removed, kept = decoy_files.remove(kit.registry)
    assert len(removed) == 3 and [os.path.basename(p) for p, _ in kept] == ["passwords-backup.csv"]
    assert sorted(os.listdir(docs)) == ["passwords-backup.csv"]


def test_untouched_decoys_raise_nothing(tmp_path):
    kit, catch, _, clock = make_kit(tmp_path)
    for _ in range(100):                                                # includes three full content checks
        clock.t += 2
        kit.tick()
    assert catch.got == []


def test_one_changed_file_is_a_high_alert_once(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    (docs / "IT-admin-logins.txt").write_bytes(b"something else")
    kit.tick()
    clock.t += 2
    kit.tick()
    assert catch.kinds() == ["decoy_changed"] and catch.got[0]["severity"] == "high"
    assert "IT-admin-logins.txt" in catch.got[0]["details"]["File"]


def test_a_rewrite_that_keeps_size_and_date_is_caught_by_the_full_check(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    path = docs / "portal-sync.env.bak"
    st = os.stat(path)
    path.write_bytes(bytes(b ^ 0x5A for b in path.read_bytes()))        # "encrypted" in place, same length
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))                 # and the date put back
    kit.tick()
    assert catch.got == []
    for _ in range(30):
        kit.tick()
    assert catch.kinds() == ["decoy_changed"]


def test_ransomware_pattern_is_one_critical_alert(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    for name in sorted(os.listdir(docs)):                               # rewrite and rename, as ransomware does
        (docs / name).write_bytes(os.urandom(64))
        os.rename(docs / name, docs / (name + ".locked"))
    kit.tick()
    assert catch.kinds() == ["ransomware_pattern"] and catch.got[0]["severity"] == "critical"
    listed = catch.got[0]["details"]["Files"]
    assert len(listed) == 4 and all(".locked" in line for line in listed)
    assert "Disconnect" in catch.got[0]["action"]


def test_slow_destruction_still_becomes_a_ransomware_alert(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    for name in sorted(os.listdir(docs))[:3]:
        os.unlink(docs / name)
        clock.t += 10
        kit.tick()
    assert catch.kinds() == ["decoy_changed", "decoy_changed", "ransomware_pattern"]


def test_an_offline_folder_is_not_called_ransomware(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    os.rename(docs, tmp_path / "unmounted")
    kit.tick()
    kit.tick()
    assert catch.kinds() == ["folder_unreachable"]
    os.rename(tmp_path / "unmounted", docs)
    kit.tick()
    assert catch.kinds() == ["folder_unreachable"]                      # back, intact: nothing more


def test_opening_a_decoy_is_a_medium_alert(tmp_path):
    if not decoy_files.reads_detectable(str(tmp_path)):
        pytest.skip("this file system does not record reads")
    kit, catch, docs, clock = make_kit(tmp_path)
    kit.tick()
    (docs / "passwords-backup.csv").read_bytes()
    kit.tick()
    assert catch.kinds() == ["decoy_read"] and catch.got[0]["severity"] == "medium"
    clock.t += 700                                                      # past the cooldown: armed again
    (docs / "passwords-backup.csv").read_bytes()
    kit.tick()
    assert catch.kinds() == ["decoy_read", "decoy_read"]


# ---------- the decoy server ----------

def test_planted_login_names_the_file_that_was_read(tmp_path):
    kit, catch, docs, _ = make_kit(tmp_path)
    kit.start()
    try:
        text = (docs / "IT-admin-logins.txt").read_text()
        user = text.split("Username:")[1].split()[0]
        password = text.split("Password:")[1].split()[0]
        assert f":{0}/" in text or "/login" in text
        page = post_login(kit.decoy.ports["http"], user, password)
        assert "Invalid username or password" in page                   # the decoy never lets anyone in
    finally:
        kit.stop()
    hit = [a for a in catch.got if a["kind"] == "planted_login_used"]
    assert len(hit) == 1 and hit[0]["severity"] == "critical"
    assert hit[0]["details"]["Decoy file that was read"].endswith("IT-admin-logins.txt")
    assert hit[0]["details"]["Password"] == "matches the file"
    assert password not in json.dumps(catch.got)                        # passwords are never recorded
    assert password not in open(os.path.join(kit.dir, "alerts.jsonl")).read()


def test_other_logins_are_reported_without_the_password(tmp_path):
    kit, catch, _, _ = make_kit(tmp_path)
    kit.start()
    try:
        post_login(kit.decoy.ports["http"], "j.smith\r\nBcc: x@example.org", "Hunter2-real-password")
    finally:
        kit.stop()
    hit = [a for a in catch.got if a["kind"] == "decoy_login"]
    assert len(hit) == 1 and hit[0]["severity"] == "high"
    assert "\n" not in hit[0]["details"]["Username"] and "\r" not in hit[0]["details"]["Username"]
    assert "Hunter2" not in json.dumps(catch.got)
    assert "Hunter2" not in open(os.path.join(kit.dir, "alerts.jsonl")).read()


def test_a_port_scan_is_one_alert_not_one_per_port(tmp_path):
    kit, catch, _, _ = make_kit(tmp_path)
    kit.start()
    try:
        for port in [kit.decoy.ports["http"]] + kit.decoy.ports["tcp"] * 5:
            socket.create_connection(("127.0.0.1", port), timeout=3).close()
        deadline = time.time() + 5
        while time.time() < deadline and catch.kinds().count("decoy_touch") < 1:
            time.sleep(0.05)
        time.sleep(0.3)
    finally:
        kit.stop()
    assert catch.kinds().count("decoy_touch") == 1
    log = [json.loads(line) for line in open(os.path.join(kit.dir, "alerts.jsonl"))]
    assert sum(1 for r in log if r["kind"] == "decoy_touch") == 6       # all of them are in the log


def test_ignored_addresses_are_logged_but_do_not_ring(tmp_path):
    kit, catch, _, _ = make_kit(tmp_path, ignore=["127.0.0.0/8"])
    kit.start()
    try:
        post_login(kit.decoy.ports["http"], "anyone", "x")
    finally:
        kit.stop()
    assert [k for k in catch.kinds() if k != "started"] == []
    log = [json.loads(line) for line in open(os.path.join(kit.dir, "alerts.jsonl"))]
    assert any(r["kind"] == "decoy_login" and r["outcome"] == "logged" for r in log)


def test_oversized_form_is_refused(tmp_path):
    kit, _, _, _ = make_kit(tmp_path)
    kit.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{kit.decoy.ports['http']}/login", data=b"u=" + b"a" * 9000)
        with pytest.raises(urllib.error.HTTPError) as err:
            urllib.request.urlopen(req, timeout=5)
        assert err.value.code == 413
    finally:
        kit.stop()


# ---------- alerts ----------

def alert_n(alerter, n, **kw):
    return [alerter.alert("high", "k", f"event {i}", **kw) for i in range(n)]


def test_same_key_is_held_during_the_cooldown_and_counted(tmp_path):
    clock, catch = Clock(), Catch()
    a = alerts.Alerter("pc", [catch], cooldown=600, background=False, clock=clock)
    assert alert_n(a, 3, key="x") == ["sent", "held", "held"]
    clock.t += 601
    assert a.alert("high", "k", "later", key="x") == "sent"
    assert catch.got[-1]["suppressed"] == 2 and "2 similar" in alerts.render(catch.got[-1])[1]


def test_hourly_cap_sends_one_notice_then_logs_only(tmp_path):
    clock, catch = Clock(), Catch()
    log = tmp_path / "a.jsonl"
    a = alerts.Alerter("pc", [catch], log_path=str(log), hourly_cap=5, background=False, clock=clock)
    out = [a.alert("high", "k", f"e{i}", key=f"k{i}") for i in range(40)]
    assert out.count("sent") == 5 and out.count("capped") == 35
    assert [x["kind"] for x in catch.got].count("alert_cap") == 1 and len(catch.got) == 6
    assert len(log.read_text().splitlines()) == 40                      # nothing is lost from the record
    assert a.alert("critical", "k", "still gets through", key="c") == "sent"
    clock.t += 3601
    assert a.alert("high", "k", "next hour", key="n") == "sent"


def test_info_is_logged_only_and_bad_severity_is_refused():
    catch = Catch()
    a = alerts.Alerter("pc", [catch], background=False)
    assert a.alert("info", "k", "note") == "logged" and catch.got == []
    with pytest.raises(alerts.AlertError):
        a.alert("urgent", "k", "x")


def test_a_failing_sink_does_not_stop_the_others():
    class Broken:
        name = "broken"

        def deliver(self, alert):
            raise OSError("mail server unreachable")

    catch = Catch()
    a = alerts.Alerter("pc", [Broken(), catch], background=False)
    assert a.alert("high", "k", "x") == "sent"
    assert len(catch.got) == 1 and a.failures == [("broken", "OSError: mail server unreachable")]


def test_background_delivery_reaches_a_webhook():
    got = []

    class Hook(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *a):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Hook)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/hook"
        a = alerts.Alerter("pc", [alerts.WebhookSink(url), alerts.WebhookSink(url, style="slack")])
        a.alert("critical", "planted_login_used", "A planted login was tried", {"Source address": "10.1.2.3"},
                action="Look at it.")
        a.close(10)
    finally:
        server.shutdown()
    full = next(g for g in got if "severity" in g)
    slack = next(g for g in got if "severity" not in g)
    assert full["severity"] == "critical" and full["details"]["Source address"] == "10.1.2.3"
    assert list(slack) == ["text"] and "CRITICAL" in slack["text"] and "Look at it." in slack["text"]


def test_webhook_and_email_settings_are_checked():
    with pytest.raises(alerts.AlertError):
        alerts.WebhookSink("http://chat.example.org/hook")              # plain http to another machine
    with pytest.raises(alerts.AlertError):
        alerts.WebhookSink("file:///etc/passwd")
    with pytest.raises(alerts.AlertError):                              # a login over an unprotected link
        alerts.EmailSink("mail.example.org", "a@example.org", "b@example.org", security="none", username="a")
    alerts.WebhookSink("https://chat.example.org/hook")
    alerts.WebhookSink("http://127.0.0.1:9/hook")


def test_email_is_sent_with_starttls_and_login(monkeypatch):
    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            calls.append(("connect", host, port))

        def starttls(self, context=None):
            calls.append(("starttls",))

        def login(self, user, password):
            calls.append(("login", user, password))

        def send_message(self, msg):
            calls.append(("send", msg["From"], msg["To"], msg["Subject"], msg.get_content()))

        def quit(self):
            calls.append(("quit",))

    monkeypatch.setattr(alerts.smtplib, "SMTP", FakeSMTP)
    sink = alerts.EmailSink("mail.example.org", "tripwire@example.org", ["it@example.org", "head@example.org"],
                            username="tripwire", environ={"DARWIN_SMTP_PASSWORD": "s3cret"})
    a = alerts.Alerter("office-pc", [sink], background=False, contact="IT desk, ext. 100")
    a.alert("high", "decoy_changed", "A decoy file was changed\r\nBcc: evil@example.org",
            {"File": "/srv/share/IT-admin-logins.txt"}, action="Find out who.")
    assert [c[0] for c in calls] == ["connect", "starttls", "login", "send", "quit"]
    assert calls[0] == ("connect", "mail.example.org", 587) and calls[2] == ("login", "tripwire", "s3cret")
    _, sender, to, subject, body = calls[3]
    assert to == "it@example.org, head@example.org" and "\n" not in subject and "HIGH" in subject
    assert "IT-admin-logins.txt" in body and "Find out who." in body and "IT desk, ext. 100" in body
    assert a.failures == []


def test_email_without_its_password_fails_loudly(monkeypatch):
    sink = alerts.EmailSink("mail.example.org", "a@example.org", "b@example.org", username="a", environ={})
    a = alerts.Alerter("pc", [sink], background=False)
    a.alert("high", "k", "x")
    assert a.failures and "DARWIN_SMTP_PASSWORD" in a.failures[0][1]


# ---------- settings, heartbeat, command line ----------

def test_settings_are_checked(tmp_path):
    with pytest.raises(ConfigError):
        load_config(str(tmp_path))                                      # no settings file
    cfg = default_config("pc", [], bind="0.0.0.0")
    (tmp_path / "config.json").write_text(json.dumps(cfg))
    with pytest.raises(ConfigError, match="advertise"):                 # must say how others reach it
        load_config(str(tmp_path))
    cfg["decoy"]["advertise"] = "office-pc.lan"
    cfg["decoy"]["ignore"] = ["not-an-address"]
    (tmp_path / "config.json").write_text(json.dumps(cfg))
    with pytest.raises(ConfigError, match="ignore"):
        load_config(str(tmp_path))
    cfg["decoy"]["ignore"] = []
    cfg["alerts"]["webhook"] = {"url": "ftp://x"}
    (tmp_path / "config.json").write_text(json.dumps(cfg))
    with pytest.raises(ConfigError, match="alerts"):
        load_config(str(tmp_path))


def test_start_notice_and_heartbeat(tmp_path):
    kit, catch, docs, clock = make_kit(tmp_path)
    kit.start()
    try:
        assert catch.kinds() == ["started"] and catch.got[0]["details"]["Decoy files watched"] == 4
        clock.t += 23 * 3600
        kit.tick()
        assert catch.kinds() == ["started"]
        os.unlink(docs / "passwords-backup.csv")
        clock.t += 3601
        kit.tick()
        assert catch.kinds() == ["started", "decoy_changed", "heartbeat"]
        assert catch.got[-1]["details"]["Decoy files in place"] == "3 of 4"
    finally:
        kit.stop()


def test_command_line_from_init_to_remove(tmp_path, capsys):
    from darwin.tripwire.__main__ import main
    docs, kit_dir = tmp_path / "docs", tmp_path / "kit"
    docs.mkdir()
    main(["init", str(kit_dir), "--folder", str(docs), "--name", "cli-pc", "--http-port", "0"])
    cfg = json.loads((kit_dir / "config.json").read_text())
    cfg["decoy"]["tcp_ports"] = []
    (kit_dir / "config.json").write_text(json.dumps(cfg))
    main(["plant", str(kit_dir)])
    assert len(os.listdir(docs)) == 4
    main(["status", str(kit_dir)])
    assert capsys.readouterr().out.count("intact") == 4
    (docs / "IT-admin-logins.txt").write_text("changed while nobody was watching")
    main(["run", str(kit_dir), "--seconds", "0.5"])
    err = capsys.readouterr().err
    assert "Tripwire started on cli-pc" in err and "A decoy file was changed on cli-pc" in err
    main(["remove", str(kit_dir)])
    assert os.listdir(docs) == ["IT-admin-logins.txt"]                  # the changed one stays as evidence
    with pytest.raises(SystemExit):
        main(["init", str(kit_dir)])                                    # never overwrites existing settings


def test_status_does_not_set_off_the_read_alarm(tmp_path, capsys):
    if not decoy_files.reads_detectable(str(tmp_path)):
        pytest.skip("this file system does not record reads")
    from darwin.tripwire.__main__ import main
    kit, catch, _, _ = make_kit(tmp_path)
    kit.tick()
    main(["status", kit.dir])
    kit.tick()
    assert catch.got == [] and capsys.readouterr().out.count("intact") == 4
