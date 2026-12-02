"""
Decoy files: planting them and watching them.

A decoy file is one that nobody has a reason to open, change or delete. Two
kinds of intruder touch it anyway:

  - ransomware, which rewrites or renames every document it can reach, and
  - a person or program hunting for passwords, which opens files with names
    like "IT-admin-logins".

Each decoy holds a login that works nowhere. The address in it points at the
tripwire's own decoy server, and the username is unique to that one file, so
when somebody tries the login the alert can say which file they read.

Watching is done by polling, with the standard library only:

    changed   the contents no longer match what was planted
    missing   the file is gone (deleted, or renamed as ransomware does)
    read      the file's last-access time moved

Limits, stated plainly
  - "read" depends on the file system recording access times. Many do not
    (Linux mounted `noatime`, Windows with last-access updates off, most
    network shares). `reads_detectable()` tests the folder and the kit says
    so at start-up. "changed" and "missing" work everywhere.
  - A backup, an antivirus scan or a desktop search that opens the decoy looks
    the same as a thief opening it. Read alerts are therefore medium severity.
  - Polling sees a change up to `poll_seconds` after it happened, and an
    intruder who reads the decoy registry in the state folder knows which
    files to leave alone. Keep the state folder somewhere ordinary users and
    file shares cannot reach.
  - Copying a decoy somewhere else and reading the copy later is invisible.
    The login inside still gives the copy away when it is used.
"""
import hashlib
import io
import json
import os
import secrets
import tempfile
import time
import zipfile

ALPHABET = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
ARM_GAP_NS = 2_000_000_000          # the access time is set this far before the modification time
REGISTRY = "planted.json"
MAX_HASH_BYTES = 8_000_000


def _secret(n=16) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(n))


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read(MAX_HASH_BYTES))
    return h.hexdigest()


def quiet_hash(path) -> str:
    """Hash a decoy without leaving a trace in its access time (so looking does not ring the bell)."""
    st = os.stat(path)
    try:
        return sha256_file(path)
    finally:
        os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns))


def arm(path):
    """Set the access time just before the modification time, so the next read moves it
    (Linux's default `relatime` only records a read when the access time is the older of the two)."""
    st = os.stat(path)
    os.utime(path, ns=(st.st_mtime_ns - ARM_GAP_NS, st.st_mtime_ns))
    return st.st_mtime_ns - ARM_GAP_NS


def reads_detectable(folder) -> bool:
    """Does this folder's file system record a read? Tested with a scratch file that is removed again."""
    try:
        fd, path = tempfile.mkstemp(prefix=".dw-", dir=folder)
    except OSError:
        return False
    try:
        os.write(fd, b"probe")
        os.close(fd)
        armed = arm(path)
        with open(path, "rb") as f:
            f.read()
        return os.stat(path).st_atime_ns > armed
    except OSError:
        return False
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ---------- decoy contents (invented names and random values only) ----------

def _txt_logins(brand, url, user, password):
    return (f"{brand} - admin access\r\n"
            f"(do not email this file)\r\n\r\n"
            f"Portal:    {url}\r\n"
            f"Username:  {user}\r\n"
            f"Password:  {password}\r\n\r\n"
            f"Backup operator account. Rotates yearly.\r\n").encode()


def _csv_passwords(brand, url, user, password):
    return (f"system,address,username,password,notes\r\n"
            f"{brand},{url},{user},{password},service account\r\n").encode()


def _env_backup(brand, url, user, password):
    return (f"# {brand} sync job\n"
            f"PORTAL_URL={url}\n"
            f"PORTAL_USER={user}\n"
            f"PORTAL_PASSWORD={password}\n"
            f"SYNC_INTERVAL_MINUTES=30\n").encode()


def _docx(brand, url, user, password):
    """A minimal real .docx (a zip of three small XML files), so it opens in a word processor."""
    def para(text):
        text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        return f'<w:p><w:r><w:t xml:space="preserve">{text}</w:t></w:r></w:p>'
    body = "".join(para(t) for t in (f"{brand}: recovery access", "", f"Portal: {url}",
                                     f"Username: {user}", f"Password: {password}", "",
                                     "Keep this document off shared drives."))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
                   'officedocument.wordprocessingml.document.main+xml"/></Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                   'relationships/officeDocument" Target="word/document.xml"/></Relationships>')
        z.writestr("word/document.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
                   f'<w:body>{body}</w:body></w:document>')
    return buf.getvalue()


# file name -> (account-name stem, content builder). Change the names in a real deployment: these are public.
TEMPLATES = {
    "IT-admin-logins.txt": ("svc-backup", _txt_logins),
    "passwords-backup.csv": ("svc-sync", _csv_passwords),
    "portal-sync.env.bak": ("svc-portal", _env_backup),
    "Recovery access.docx": ("svc-recovery", _docx),
}


# ---------- the registry of what was planted ----------

class Registry:
    """The list of planted decoys, kept in <state_dir>/planted.json (readable by its owner only)."""

    def __init__(self, state_dir):
        self.path = os.path.join(state_dir, REGISTRY)
        self.entries = []
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                self.entries = json.load(f)["files"]

    def save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"files": self.entries}, f, indent=1)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def by_path(self, path):
        return next((e for e in self.entries if e["path"] == path), None)

    def by_username(self, username):
        return next((e for e in self.entries if e["username"] == username), None)


def plant(registry: Registry, folders, brand, url, rename=None) -> tuple:
    """Write the decoy files into each folder. Returns (planted paths, skipped [(path, reason)]).

    `rename` maps a default file name to the name to use instead ({"IT-admin-logins.txt": "wifi keys.txt"}).
    Never overwrites: a name that already exists is skipped, whether or not it is one of ours."""
    rename = rename or {}
    planted, skipped = [], []
    for folder in folders:
        folder = os.path.abspath(os.path.expanduser(folder))
        if not os.path.isdir(folder):
            skipped.append((folder, "not a folder"))
            continue
        for name, (stem, build) in TEMPLATES.items():
            path = os.path.join(folder, os.path.basename(rename.get(name, name)))
            if registry.by_path(path):
                skipped.append((path, "already planted"))
                continue
            user, password = f"{stem}-{secrets.token_hex(2)}", _secret()
            data = build(brand, url, user, password)
            try:
                with open(path, "xb") as f:
                    f.write(data)
            except FileExistsError:
                skipped.append((path, "a file with this name already exists; left untouched"))
                continue
            except OSError as e:
                skipped.append((path, f"cannot write: {e}"))
                continue
            st = os.stat(path)
            registry.entries.append({
                "path": path, "username": user,
                "password_sha256": hashlib.sha256(password.encode()).hexdigest(),
                "sha256": hashlib.sha256(data).hexdigest(), "size": len(data),
                "mtime_ns": st.st_mtime_ns, "planted_at": time.time()})
            arm(path)
            planted.append(path)
    registry.save()
    return planted, skipped


def remove(registry: Registry) -> tuple:
    """Delete the planted decoys. A decoy whose contents changed is left in place (it is evidence).
    Returns (removed paths, kept [(path, reason)])."""
    removed, kept, remaining = [], [], []
    for e in registry.entries:
        path = e["path"]
        try:
            if not os.path.exists(path):
                removed.append(path)
            elif sha256_file(path) != e["sha256"]:
                kept.append((path, "contents changed since planting; left as evidence"))
                remaining.append(e)
            else:
                os.unlink(path)
                removed.append(path)
        except OSError as err:
            kept.append((path, f"cannot remove: {err}"))
            remaining.append(e)
    registry.entries = remaining
    registry.save()
    return removed, kept


# ---------- the watcher ----------

class FileWatch:
    """Polls the planted decoys. check() returns a list of events:

        {"event": "changed" | "missing" | "read" | "back" | "unreachable", "path": ..., ...}

    Each event is reported once: a changed file is re-baselined to its new contents, a missing file
    stays quiet until it comes back, and a read re-arms the access time."""

    def __init__(self, registry: Registry, watch_reads=True, rehash_every=30):
        self.registry, self.watch_reads = registry, watch_reads
        self.rehash_every, self._checks = rehash_every, 0     # every Nth check compares contents in full,
                                                              # for a rewrite that kept the size and date
        self._state = {}                 # path -> {"gone", "sha256", "size", "mtime_ns", "armed"}
        self._down = set()               # folders currently unreachable
        self.read_ok = {}                # folder -> does it record reads
        for e in registry.entries:
            self._state[e["path"]] = {"gone": False, "sha256": e["sha256"], "size": e["size"],
                                      "mtime_ns": e["mtime_ns"], "armed": None}
        for folder in {os.path.dirname(p) for p in self._state}:
            self.read_ok[folder] = bool(watch_reads) and reads_detectable(folder)
        for path, s in self._state.items():
            self._arm(path, s)

    def _arm(self, path, s):
        s["armed"] = None
        if self.read_ok.get(os.path.dirname(path)):
            try:
                s["armed"] = arm(path)
            except OSError:
                pass

    def check(self) -> list:
        events = []
        self._checks += 1
        deep = self.rehash_every and self._checks % self.rehash_every == 0
        for path, s in self._state.items():
            folder = os.path.dirname(path)
            try:
                reachable = os.path.isdir(folder)
            except OSError:
                reachable = False
            if not reachable:
                # a share that went offline is not ransomware: say so once, per folder
                if folder not in self._down:
                    self._down.add(folder)
                    events.append({"event": "unreachable", "path": folder})
                continue
            self._down.discard(folder)
            try:
                st = os.stat(path)
            except FileNotFoundError:
                if not s["gone"]:
                    s["gone"] = True
                    events.append({"event": "missing", "path": path, "renamed_to": self._renamed(path)})
                continue
            except OSError as e:
                if not s["gone"]:
                    s["gone"] = True
                    events.append({"event": "missing", "path": path, "renamed_to": [], "error": str(e)})
                continue
            if s["gone"]:
                s["gone"] = False
                events.append({"event": "back", "path": path})
            if st.st_size != s["size"] or st.st_mtime_ns != s["mtime_ns"]:
                try:
                    digest = sha256_file(path)
                except OSError:
                    digest = "unreadable"
                changed = digest != s["sha256"]
                s.update(sha256=digest, size=st.st_size, mtime_ns=st.st_mtime_ns)
                self._arm(path, s)                       # hashing read the file; re-arm
                if changed:
                    events.append({"event": "changed", "path": path, "size": st.st_size})
                continue
            if s["armed"] is not None and st.st_atime_ns > s["armed"]:
                self._arm(path, s)
                events.append({"event": "read", "path": path})
            if deep:
                try:
                    digest = sha256_file(path)
                except OSError:
                    digest = "unreadable"
                if digest != s["sha256"]:
                    s["sha256"] = digest
                    events.append({"event": "changed", "path": path, "size": st.st_size})
                self._arm(path, s)
        return events

    @staticmethod
    def _renamed(path) -> list:
        """Files in the same folder whose name starts with the decoy's name (ransomware appends an extension)."""
        folder, name = os.path.split(path)
        try:
            return sorted(n for n in os.listdir(folder) if n.startswith(name) and n != name)[:5]
        except OSError:
            return []

    def intact(self) -> int:
        return sum(1 for s in self._state.values() if not s["gone"])
