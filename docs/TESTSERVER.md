# The test server

One small rented server, on the open internet, running the whole Darwin System at
once, so that its limits can be set from real traffic instead of simulations.

> **Research prototype on a public address.** Everything that connects is recorded
> (address and browser string). The server exists to be probed; put nothing else on
> it, and nothing you care about.

## What runs on it

| Part | Where | What visitors see |
|---|---|---|
| A pretend website for an invented parts supplier (410 pages) | port 80, through Judith's front door | an ordinary small catalogue site |
| Judith's bait | port 80: `/backup/`, `/.env`, `/.git/`, `/internal/` | generated folders, files and fake keys |
| Judith's AI gateway bait | port 80: `/api/mcp`, `/mcp`, `/sse`, `/openapi.json`, `/v1/models`, `/v1/keys`, `/v1/usage`, `/v1/chat/completions`, `/health/liveliness`, `/health/readiness` | what looks like an AI gateway left open: a model list, an API description, and tools that hand out fake keys and make new ones. A fake key is told it is live and funded, and that the model behind the gateway is busy. No model is behind it and no prompt is answered |
| Pointers to the bait | port 80: extra lines in `robots.txt`, a staff note in a comment on the home page, and lines in the fake `/.env` | where the bait is, for a visitor that reads what browsers do not show |
| Two Hercules decoy farms | ports 8080-8081 and 8888-8889 | four fake sites, nothing real behind them |
| The tripwire kit's decoy sign-in page and ports | 8000, and 2222, 3389, 5900 | a staff sign-in page that never lets anyone in; ports that accept and hang up |
| The tripwire kit's decoy files | `/srv/darwin-share` on the server itself | nothing: only someone who has broken into the server can touch them |
| The protected channel between the plants | this machine only (8091, 8092) | nothing |

The pretend site asks search engines and well-behaved crawlers to stay away
(`robots.txt` and a noindex tag on every page) and has no forms, so ordinary people
should not land on it and it collects nothing from anyone who does. What arrives is
mostly scanners and bots that ignore those requests, which is the traffic worth
studying.

Everything runs as an unprivileged user (`darwin`) under systemd with memory and task
limits. The setup does not touch SSH, the firewall, or anything else on the server
except nginx's stock welcome page.

## Set it up

On a fresh **Ubuntu 22.04 or newer** (or Debian 12) server, logged in over SSH:

```
sudo apt-get update && sudo apt-get install -y git
git clone https://github.com/GretelMK4/DarwinSystem
cd DarwinSystem
sudo bash deploy/setup.sh
```

It takes a minute or two and ends with a list of checks. All should say `ok`.
Running it again is safe: keys and any settings you edited are kept.

## Look at what happened

```
sudo darwin-report          # the last 24 hours
sudo darwin-report 168      # the last week
```

The report is one page of plain text: requests to the pretend site, the paths and
browser strings scanners used, Spider flags, bait explored, fake keys used, what the
decoy farms caught and who their visitors were, any address seen in more than one
place (both farms, a farm and the site, and so on), the trail (requests to bait, fake
keys handed out, keys used, and keys used from an address that was never handed them),
and whether the channel raised anything. Requests the server made to itself (the setup script's own checks) are
counted apart from visitors. It covers exactly the hours asked for, including entries the nightly log
rotation has set aside. Visitor addresses have
their last part replaced with `x`, so the report is safe to paste into a chat or an
issue. `--full` shows whole addresses; keep that version to yourself.

The line to watch most closely is **"decoy FILES touched or planted logins used"**.
Internet scanners cannot reach those files. If that section is ever not empty,
someone is inside the server itself: stop it and rebuild it.

## Give it a name and HTTPS (optional)

A server with only a number for an address gets little traffic. One with a name and a
certificate gets more: every certificate issued is published in public logs, and
scanners read those logs within minutes.

Before you do it:

- **The names on a certificate are published for good.** Buy a domain for this and
  nothing else. Do not use one tied to you or to a real site, and turn on the
  registrar's privacy option.
- **The names are bait too.** `gateway.` and `mcp.` say what the pretend site is
  supposed to be hiding.
- **More visitors means more of everything**, including password guessing on SSH. Use
  SSH keys or a long random password.

Then:

1. At the domain's registrar, add an A record for each name, pointing at this server's
   address (and an AAAA record if the server has an IPv6 address).
2. Wait a few minutes, then run:

```
cd DarwinSystem
git pull
sudo DARWIN_DOMAIN="gateway.example.org mcp.example.org" bash deploy/setup.sh
```

The script checks that each name points at this server before it asks for anything. It
then gets a free certificate from Let's Encrypt (running it accepts Let's Encrypt's
terms of service), serves the same site and bait on port 443, and leaves the
certificate to renew itself. The names are remembered, so later updates need no
`DARWIN_DOMAIN`.

- `DARWIN_EMAIL=you@example.org` gives Let's Encrypt an address for expiry warnings.
- `DARWIN_DOMAIN=off` goes back to port 80 only. The certificate stays on the machine;
  `sudo certbot delete --cert-name darwin` removes it. Its names stay in the public logs.
- If your hosting company's firewall is on, open port 443 there.
- If Let's Encrypt refuses, the script prints its reason and port 80 keeps working. Run
  the script again once the cause is fixed.

Tested by running the whole setup on a fresh machine with a stand-in for Let's
Encrypt's tool (6 December 2026). It has not yet been run against Let's Encrypt itself.

## Update it

```
cd DarwinSystem
git pull
sudo bash deploy/setup.sh
```

Keys, settings and logs are kept. The services restart, so each decoy farm's running
count of visitors begins again from zero; the logs of who visited are not affected.

Three things in your settings files are brought up to date by the setup: a setting that
did not exist when the file was written is added; the list of AI bait paths, if it is
still the one an earlier setup wrote, becomes `"all"`; and the public keys of this server's
own plants are replaced with their current ones. (The update of 3 December 2026 made
those keys longer, because every message on the channel is now signed twice. The plants
would not start with the old ones.)

## What to expect

- **Within hours:** probes of `/.env`, `/.git/config`, `/wp-login.php` and similar on
  port 80 and on the decoy farms, and connections to 3389 and 2222. This is the
  internet's background noise and it never stops.
- **Password guessing against the server's real SSH port.** That is not Darwin; every
  server gets it. Use SSH keys or a long random password.
- **Possibly an email from the hosting company.** A decoy sign-in page or fake keys can
  be mistaken for something malicious by an automated scanner. Answer within their
  deadline and explain that it is a defensive research honeypot that uses invented
  names, records no passwords and attacks nothing. If they ask you to stop, run the
  uninstall script.

## What we want to learn

1. How many different pages a day ordinary scanners and crawlers read, so the Spider's
   limit (150) can be judged against something real.
2. Whether anything takes Judith's bait beyond a single probe, and whether fake keys
   are ever tried.
3. Whether the same visitor turns up on both decoy farms and then on the site, which
   is what the two-witness rule depends on.
4. How often the channel flags something when nobody is attacking it.
5. What breaks: errors, memory growth, anything the simulations never showed.
6. Whether anything goes beyond a look at the AI gateway bait: calls one of its tools,
   or tries a key it handed out. (The first night's traffic included a probe of
   `/api/mcp`.)
7. How often an address that touched the kit's decoy ports also reaches a decoy farm
   and then the site, now that the kit's sighting counts as a witness.
8. The pheromone idea: does a visitor that leaves with a key bring anything back? The
   report's trail section counts three things. Keys handed out. Keys used again an
   hour or more later (the visitor kept the key and returned). Keys used from an
   address that was never handed them (the key travelled). Read the last one with
   care: the same scanner can arrive from two addresses, as one did on the second day,
   over IPv6 on the site and IPv4 on a decoy farm. A key made by `create_api_key` is
   the strongest evidence, because no other visitor is ever shown it. One small server
   can show that keys travel. It cannot show that a travelled key drew a swarm.

## Email alerts (optional)

Out of the box nothing is emailed; everything goes to the logs and the report. To get
the front door's alerts by email or webhook, edit `alerts` in
`/var/lib/darwin/frontdoor/config.json` as described in [TRIPWIRE.md](TRIPWIRE.md) and
run `sudo systemctl restart darwin-frontdoor`. Leave the tripwire kit on logs only
here: on a public address its decoy ports are touched constantly.

## Stop it

```
sudo bash /opt/darwin/DarwinSystem/deploy/uninstall.sh            # stop; keep logs and keys
sudo bash /opt/darwin/DarwinSystem/deploy/uninstall.sh --purge    # stop and delete everything
```

## Visitor data

The logs hold the addresses and browser strings of whatever connected. They are kept
for 30 days and then deleted automatically. Do not publish whole addresses, and do
not use them to contact, scan or probe anyone: Darwin is defensive only. The
[responsible-use charter](RESPONSIBLE_USE.md) applies.

## Limits

- One machine and one address. The decoy farms and the site Judith protects share an
  address, which a careful attacker could notice.
- No HTTPS. There is no domain name, so the site is reachable by address only.
- The setup script was tested on Ubuntu 24.04 in a container without systemd; the
  systemd units themselves were checked for syntax but first run for real on your
  server.
- The fake keys in the bait use a format that looks like a well-known payment
  provider's keys. They are random and work nowhere.
- A server that advertises decoys is still a server. Keep it updated, and do not reuse
  its passwords anywhere.
