"""
Alerts for people.

A trap that nobody hears about protects nothing. This module turns an event
("a decoy file was changed", "someone used a planted login") into a message a
person will actually see: a line in a log file, an email, or a post to a
webhook (a chat channel, a paging service).

    alerter = Alerter("front-office-pc", sinks=[EmailSink(...)], log_path="alerts.jsonl")
    alerter.alert("high", "decoy_changed", "A decoy file was changed", {"file": path})

What it does
  - Every alert is written to the log file, always, in full (one JSON object
    per line). The log is the record; email and webhooks are the bell.
  - The bell is rate limited, because an attacker who finds a tripwire can
    lean on it to bury the owner in mail. Alerts that share a `key` are sent
    at most once per `cooldown` seconds (the next one says how many were held
    back), and at most `hourly_cap` messages go out per hour, plus the same
    again for critical alerts.
  - Delivery runs on a background thread and failed deliveries are retried, so
    a slow mail server cannot stall the watcher.
  - Text that came from a visitor (a username typed into a decoy login page)
    is cleaned before it is put in a message.

What it does not do
  - It does not prove a message arrived. Use the `test` command of the
    tripwire kit after setting it up, and turn the heartbeat on: a tripwire
    that has been switched off looks exactly like a quiet day.
  - It does not hide the alerting from someone who already controls the
    machine. They can read the configuration and block the mail. Send alerts
    to a mailbox or channel outside the network being watched.
"""
import collections
import ipaddress
import json
import os
import queue
import smtplib
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request
from email.message import EmailMessage

SEVERITIES = ("info", "medium", "high", "critical")
RETRY_DELAYS = (30, 120, 600)          # seconds between delivery attempts


class AlertError(ValueError):
    """The alert settings are wrong."""


def clean(text, limit=200) -> str:
    """Make text from an untrusted source safe to put in a message: printable, one line, bounded."""
    text = str(text)
    out = "".join(ch if ch.isprintable() and ch not in "\r\n" else "?" for ch in text[:limit])
    return out + ("..." if len(text) > limit else "")


def stamp(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S %z", time.localtime(ts))


def render(alert) -> tuple:
    """(subject, body) in plain language."""
    subject = f"[Darwin tripwire] {alert['severity'].upper()}: {alert['summary']}"
    lines = [alert["summary"], "",
             f"When:     {alert['time']}",
             f"Tripwire: {alert['host']}",
             f"Severity: {alert['severity']}"]
    for k, v in alert.get("details", {}).items():
        if isinstance(v, (list, tuple)):
            lines.append(f"{k}:")
            lines += [f"  - {item}" for item in v]
        else:
            lines.append(f"{k}: {v}")
    if alert.get("suppressed"):
        lines += ["", f"{alert['suppressed']} similar alert(s) were held back since the last message; "
                      f"they are in the log file."]
    if alert.get("action"):
        lines += ["", "What to do", alert["action"]]
    if alert.get("contact"):
        lines += ["", f"Contact: {alert['contact']}"]
    lines += ["", "Sent by the Darwin System tripwire kit (research prototype)."]
    return clean(subject, 180), "\n".join(lines)


# ---------- sinks ----------

class ConsoleSink:
    name = "console"

    def __init__(self, stream=None):
        self.stream = stream

    def deliver(self, alert):
        subject, body = render(alert)
        print(f"\n{subject}\n{body}\n", file=self.stream or sys.stderr, flush=True)


class WebhookSink:
    """POST the alert as JSON. `style`: "json" (every field), "slack" ({"text"}) or "discord" ({"content"})."""
    name = "webhook"

    def __init__(self, url, style="json", timeout=10):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise AlertError("webhook url must start with https:// (or http:// for this machine only)")
        if parts.scheme == "http" and not _is_local(parts.hostname):
            raise AlertError("webhook url must use https:// unless it points at this machine")
        if style not in ("json", "slack", "discord"):
            raise AlertError('webhook style must be "json", "slack" or "discord"')
        self.url, self.style, self.timeout = url, style, timeout

    def deliver(self, alert):
        subject, body = render(alert)
        if self.style == "slack":
            data = {"text": f"*{subject}*\n{body}"}
        elif self.style == "discord":
            data = {"content": f"**{subject}**\n{body}"[:1900]}
        else:
            data = dict(alert, text=f"{subject}\n{body}")
        req = urllib.request.Request(self.url, data=json.dumps(data).encode(),
                                     headers={"Content-Type": "application/json",
                                              "User-Agent": "darwin-tripwire"}, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout) as reply:
            if reply.status >= 300:
                raise OSError(f"webhook answered {reply.status}")


class EmailSink:
    """Send the alert by SMTP. `security`: "starttls" (default, port 587), "ssl" (port 465) or "none".

    The password is read from the environment variable named by `password_env`, so it never has to be
    written into a file."""
    name = "email"

    def __init__(self, host, sender, recipients, port=None, security="starttls", username="",
                 password_env="DARWIN_SMTP_PASSWORD", timeout=20, environ=os.environ):
        if security not in ("starttls", "ssl", "none"):
            raise AlertError('email security must be "starttls", "ssl" or "none"')
        if isinstance(recipients, str):
            recipients = [recipients]
        if not host or not sender or not recipients:
            raise AlertError("email needs host, from and at least one recipient")
        if username and security == "none":
            raise AlertError('email with a login needs security "starttls" or "ssl": '
                             'with "none" the password would cross the network unprotected')
        self.host, self.sender, self.recipients = host, sender, list(recipients)
        self.port = port or {"starttls": 587, "ssl": 465, "none": 25}[security]
        self.security, self.username, self.timeout = security, username, timeout
        self.password_env, self.environ = password_env, environ

    def deliver(self, alert):
        subject, body = render(alert)
        msg = EmailMessage()
        msg["From"], msg["To"], msg["Subject"] = self.sender, ", ".join(self.recipients), subject
        msg.set_content(body)
        password = self.environ.get(self.password_env, "")
        if self.username and not password:
            raise AlertError(f"email login is set but the environment variable {self.password_env} is empty")
        if self.security == "ssl":
            server = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout,
                                      context=ssl.create_default_context())
        else:
            server = smtplib.SMTP(self.host, self.port, timeout=self.timeout)
        try:
            if self.security == "starttls":
                server.starttls(context=ssl.create_default_context())
            if self.username:
                server.login(self.username, password)
            server.send_message(msg)
        finally:
            try:
                server.quit()
            except (smtplib.SMTPException, OSError):
                pass


def _is_local(host) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def sinks_from_config(cfg: dict, environ=os.environ) -> list:
    """Build the sinks named in an `alerts` settings block."""
    sinks = []
    if cfg.get("console", True):
        sinks.append(ConsoleSink())
    hook = cfg.get("webhook")
    if hook:
        sinks.append(WebhookSink(hook["url"], hook.get("style", "json")))
    mail = cfg.get("email")
    if mail:
        sinks.append(EmailSink(mail["host"], mail["from"], mail["to"], port=mail.get("port"),
                               security=mail.get("security", "starttls"), username=mail.get("username", ""),
                               password_env=mail.get("password_env", "DARWIN_SMTP_PASSWORD"), environ=environ))
    return sinks


def from_config(cfg: dict, host, log_path=None, contact="", **kw):
    """An Alerter from an `alerts` settings block (console, email, webhook, cooldown_seconds, hourly_cap)."""
    return Alerter(host, sinks_from_config(cfg), log_path=log_path, cooldown=cfg.get("cooldown_seconds", 600),
                   hourly_cap=cfg.get("hourly_cap", 30), contact=contact, **kw)


# ---------- the alerter ----------

class Alerter:
    def __init__(self, host, sinks=(), log_path=None, cooldown=600.0, hourly_cap=30, contact="",
                 background=True, clock=time.time):
        self.host, self.sinks, self.log_path = host, list(sinks), log_path
        self.cooldown, self.hourly_cap, self.contact = cooldown, hourly_cap, contact
        self.clock = clock
        self.failures = []                         # (sink name, error text) of deliveries given up on
        self._last, self._held = {}, {}            # key -> last sent time / alerts held back since
        self._sent = {False: collections.deque(), True: collections.deque()}     # is critical -> send times
        self._cap_told = 0.0
        self._lock = threading.RLock()
        self._queue = queue.Queue() if background else None
        self._worker = None
        if background:
            self._worker = threading.Thread(target=self._work, name="darwin-alerts", daemon=True)
            self._worker.start()

    # -- public --

    def alert(self, severity, kind, summary, details=None, action="", key=None, notify=None, force=False) -> str:
        """Record an alert and, unless it is rate limited, ring the bell.

        Returns "sent", "held" (same key sent recently), "capped" (hourly limit) or "logged" (log only).
        `notify` defaults to True for everything above "info". `force` skips the rate limits."""
        if severity not in SEVERITIES:
            raise AlertError(f"unknown severity {severity!r}")
        now = self.clock()
        alert = {"ts": now, "time": stamp(now), "host": self.host, "severity": severity, "kind": kind,
                 "summary": clean(summary, 300), "details": dict(details or {}), "action": action}
        if self.contact:
            alert["contact"] = self.contact
        if notify is None:
            notify = severity != "info"
        outcome = self._decide(alert, key or kind, now, notify, force)
        self._log(dict(alert, outcome=outcome))
        if outcome == "sent":
            self._send(alert)
        return outcome

    def close(self, timeout=30.0):
        """Wait for queued deliveries (not for retries that are still waiting their turn)."""
        if self._queue is not None:
            end = time.time() + timeout
            while self._queue.unfinished_tasks and time.time() < end:
                time.sleep(0.05)

    def deliver_now(self, alert) -> dict:
        """Try every sink once, in this thread. {sink name: None or error text}. For the `test` command."""
        out = {}
        for sink in self.sinks:
            try:
                sink.deliver(alert)
                out[sink.name] = None
            except Exception as e:                 # a sink must never take the tripwire down
                out[sink.name] = f"{type(e).__name__}: {e}"
        return out

    # -- internals --

    def _decide(self, alert, key, now, notify, force):
        if not notify:
            return "logged"
        with self._lock:
            if not force:
                last = self._last.get(key)
                if last is not None and now - last < self.cooldown:
                    self._held[key] = self._held.get(key, 0) + 1
                    return "held"
                sent = self._sent[alert["severity"] == "critical"]
                while sent and now - sent[0] > 3600:
                    sent.popleft()
                if len(sent) >= self.hourly_cap:
                    tell = now - self._cap_told > 3600
                    if tell:
                        self._cap_told = now
                else:
                    tell = None
                if tell is not None:
                    if tell:
                        notice = dict(alert, severity="high", kind="alert_cap", details={}, suppressed=0,
                                      summary=f"More than {self.hourly_cap} alerts in an hour: further alerts "
                                              f"this hour are in the log file only",
                                      action=f"Read the log file on the tripwire machine: {self.log_path}")
                        self._send(notice)
                    return "capped"
                sent.append(now)
            self._last[key] = now
            held = self._held.pop(key, 0)
            if held:
                alert["suppressed"] = held
        return "sent"

    def _log(self, record):
        if not self.log_path:
            return
        try:
            with self._lock, open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError as e:
            print(f"darwin alerts: cannot write {self.log_path}: {e}", file=sys.stderr)

    def _send(self, alert):
        if self._queue is None:
            for name, err in self.deliver_now(alert).items():
                if err:
                    self._gave_up(name, err, alert)
        else:
            for sink in self.sinks:
                self._queue.put((sink, alert, 0, 0.0))

    def _work(self):
        while True:
            sink, alert, attempt, not_before = self._queue.get()
            try:
                wait = not_before - time.time()
                if wait > 0:
                    time.sleep(min(wait, 1.0))
                    self._queue.put((sink, alert, attempt, not_before))
                    continue
                try:
                    sink.deliver(alert)
                except Exception as e:             # a sink must never take the tripwire down
                    if attempt < len(RETRY_DELAYS) and not isinstance(e, AlertError):
                        self._queue.put((sink, alert, attempt + 1, time.time() + RETRY_DELAYS[attempt]))
                    else:
                        self._gave_up(sink.name, f"{type(e).__name__}: {e}", alert)
            finally:
                self._queue.task_done()

    def _gave_up(self, name, err, alert):
        self.failures.append((name, err))
        print(f"darwin alerts: {name} delivery failed: {err}", file=sys.stderr)
        self._log({"ts": time.time(), "time": stamp(time.time()), "host": self.host, "severity": "info",
                   "kind": "delivery_failed", "summary": f"{name} delivery failed: {clean(err)}",
                   "details": {"for": alert["kind"]}, "outcome": "logged"})
