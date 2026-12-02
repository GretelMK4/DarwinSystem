# The tripwire kit

Decoy files, a decoy sign-in page and alerts, for one ordinary computer or file server.
It is the first part of the Darwin System that can be installed on a real machine.

> **Research prototype.** Tested on Linux, in simulations on one machine. Not tested on
> Windows or macOS, on network shares, or against real intruders. It detects and tells
> a person. It does not block, quarantine or restore anything.

## What it is for

Most break-ins at schools, clinics and small offices are not clever. Someone signs in
with a stolen password, looks around for more passwords, copies what they can, and
then scrambles the files for ransom. The kit puts three things in that person's path
that nobody else has a reason to touch:

| Tripwire | What sets it off | Alert |
|---|---|---|
| Decoy files | Changed, renamed or deleted. Three or more within a minute is reported as the ransomware pattern | high, or critical for the pattern |
| Decoy files | Opened (only where the file system records it; the kit tells you) | medium |
| Decoy sign-in page and ports | Any connection, any sign-in attempt | medium, or high for a sign-in |
| The login inside a decoy file | Tried on the decoy sign-in page. The alert names the file it was read from | critical |

The last row is the Darwin part. Each decoy file holds a username that exists nowhere
else, and the address beside it is the kit's own decoy page. When that username turns
up, you know which folder the intruder has been reading, and from which machine.

Every alert says what happened, where, when, and what to do next in plain words.

## Before you rely on it

The things that stop most of these attacks do not involve decoys: sign-ins with a
second step, backups kept offline and tested, and updates installed. Do those first.
A tripwire tells you sooner that something got past them. Free services such as
Canarytokens already offer decoy files and links that alert; if you only want that,
they are more mature than this. What this kit adds is that it runs entirely on your
own machine, and that the decoy files and the decoy server confirm each other.

## Set it up

You need Python 3.10 or newer. Nothing else is installed.

```
git clone https://github.com/GretelMK4/DarwinSystem
cd DarwinSystem

# 1. Make a kit folder and say which folders to protect
python -m darwin.tripwire init ~/tripwire --folder ~/Documents --folder /srv/share/office

# 2. Edit ~/tripwire/config.json (see below)

# 3. Write the decoy files
python -m darwin.tripwire plant ~/tripwire

# 4. Check that an alert reaches you
python -m darwin.tripwire test ~/tripwire

# 5. Start watching, and leave it running
python -m darwin.tripwire run ~/tripwire
```

`status` shows what is planted and whether it is intact. `remove` deletes the decoys
again, except any that were changed, which are left as evidence.

### What to change in config.json

**Where alerts go.** Out of the box they only print to the terminal, which tells
nobody. Fill in one of these, then run `test`.

```json
"email": {
  "host": "smtp.example.org", "port": 587, "security": "starttls",
  "username": "tripwire@example.org", "password_env": "DARWIN_SMTP_PASSWORD",
  "from": "tripwire@example.org", "to": ["it@example.org", "principal@example.org"]
}
```

The mail password is read from the environment variable you name, so it is never
written in a file. Many mail providers need an "app password" for this.

```json
"webhook": {"url": "https://hooks.example.org/services/...", "style": "slack"}
```

`style` is `slack`, `discord` or `json` (every field, for your own receiver).

Send alerts somewhere outside the network being watched, such as a phone or an outside
mailbox. An intruder who controls your mail server can delete what it receives.

**Who can reach the decoy page.** By default it listens on `127.0.0.1`, which only the
machine itself can reach. To catch other machines, set `decoy.bind` to this machine's
own network address and `decoy.advertise` to the name or address others would use for
it, then plant. Do not expose it to the internet: it is meant for your inside network.

**The names.** This code is public, so an intruder can know the default file names and
skip them. Set `files.rename` to names that fit your own folders, and `decoy.brand` to
an invented name that would look at home on your network. Never use the name of a real
organisation or product.

```json
"rename": {"IT-admin-logins.txt": "wifi and door codes.txt",
           "passwords-backup.csv": "accounts 2025.csv"}
```

**Your own scanners.** If you run a vulnerability scanner or monitoring tool, put its
address in `decoy.ignore`. It is still written to the log.

**The kit folder.** It holds the list of which files are decoys. Keep it where ordinary
users and shared drives cannot read it. `init` makes it readable by its owner only.

### Keeping it running

`run` stops when its terminal closes. On Linux, a systemd service keeps it going
(an example, not tested as part of this project):

```
[Unit]
Description=Darwin tripwire
After=network-online.target

[Service]
WorkingDirectory=/opt/DarwinSystem
Environment=DARWIN_SMTP_PASSWORD=...
ExecStart=/usr/bin/python3 -m darwin.tripwire run /var/lib/tripwire
Restart=always

[Install]
WantedBy=multi-user.target
```

The kit sends a "still watching" message every 24 hours (`alerts.heartbeat_hours`).
That message matters: a tripwire that has been switched off looks exactly like a quiet
day. If the daily message stops, find out why.

## What the trial showed

`python -m simulations.tripwire.trial` builds a pretend file server in a scratch folder
(20 folders of 50 files, decoys in 3 folders), runs the kit with a real clock and a
real webhook receiver, and plays simulated visitors against it. Results from
1 December 2026, three runs each, on Linux:

| Visitor | What the kit did |
|---|---|
| Office work: 30 seconds, about 1,480 reads, edits and new files among the ordinary files | No alerts |
| Backup that reads every file once | One medium "decoy opened" alert (a false alarm) |
| Password hunter: opens files with names like "password" or "admin", tries 3 logins it found | "Decoy opened" alert 2.0 s after the first decoy was read. "Planted login used" alert within 0.1 s of the attempt. 9 of 9 alerts named the right file |
| Port scan of the 3 decoy ports | One alert; every connection is in the log |
| File scrambler, 20 files a second | Critical alert 2.0 s after it touched the first decoy. By then 37 to 277 of 1,000 ordinary files were scrambled (median 237) |
| File scrambler, 200 files a second | Alert after 2.0 s; 389 to 793 of 1,000 already scrambled (median 397) |
| File scrambler, 2,000 files a second | Alert after 1.8 s; all 1,000 already scrambled |
| Scrambler that skips the kit's public default file names | No alert. All 1,000 scrambled |

What to take from this:

- **Ordinary work did not ring the bell.** People have no reason to open the decoys.
- **A backup did.** Anything that reads every file opens the decoys too. If that
  happens on your machine, set `files.watch_reads` to `false` and keep the other
  tripwires, or accept one medium alert per backup.
- **The stolen-login alert is the strongest signal.** It was immediate, and it named
  the right file every time.
- **Against a file scrambler the kit is a smoke alarm, not a sprinkler.** The alert
  arrived about two seconds after the first decoy was touched. How much was already
  lost depended on the scrambler's speed and on how far it got before reaching a
  folder with a decoy. A fast one finished this small server before any person could
  have reacted. Decoys in more folders mean an earlier alarm; nothing here stops the
  damage.
- **A scrambler that knew the default file names was never seen.** Change the names.

## Limits

- **It only detects.** A person has to read the alert and act.
- **An intruder with administrator rights on the machine can stop the kit**, read the
  list of decoys, or block its alerts. The heartbeat is the only defence against that.
- **Opened-file alerts are best effort.** Many file systems do not record reads, and
  the kit cannot tell a thief from a backup. Changed and deleted alerts work everywhere.
- **It checks every two seconds**, so it is always a little behind.
- **Not hardened against flooding.** The alert log grows without limit, and the decoy
  page starts a thread per connection. Keep it on your inside network.
- **A copied decoy is invisible** until the login in it is used.
- **Careful intruders may not bite.** Someone who tests a found password on your real
  systems instead of the address written next to it will not touch the decoy page.
- **The source address in an alert is a machine, not a person**, and it may be a
  machine of yours that the intruder is working through.
- **Simulated visitors only.** Both the kit and the intruders in the trial were
  written by the same team. Nobody outside has attacked it.
- **Privacy.** The log records the address of whatever touched a tripwire and the
  username typed into the decoy page. It never records the password typed. The rules on
  visitor data in the [responsible-use charter](RESPONSIBLE_USE.md) apply.

## How it fits the Darwin System

The decoy files are Venus's trigger hairs, built for computers and file servers
instead of phones. The decoy server is a one-machine Hercules: nothing legitimate ever
arrives. The alerts module (`darwin/alerts.py`) is shared, and is meant to carry the
Spider's flags to a person too.

The kit can also take Venus's seat on the protected channel between the plants (the
`comms` block in `config.json`; see [PHASE3.md](PHASE3.md)). It then hears "a swarm is
sweeping" warnings from Hercules decoy farms, passes them on to Judith's front door,
and when two farms agree it is armed for half an hour: a single changed or removed
decoy file is treated as an attack. That link has only been tested between processes
on one machine.
