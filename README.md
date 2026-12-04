# The Darwin System

**Defensive deception against automated AI attack swarms.** Three traps modeled on
carnivorous plants, plus an internal watcher called the Spider, wired together so each
one makes the others stronger. They lure automated attackers in, keep them busy with
convincing fakes, and warn people early.

> **Research prototype.** Tested only in simulations, including live red-team attacks
> by Claude Opus 5.5 (medium effort) and Claude Fable 5.2 agents. Not yet tested on production systems.

**Want something you can install today?** The [tripwire kit](docs/TRIPWIRE.md) puts decoy
files and a decoy sign-in page on one computer or file server and emails a person when
anything touches them. The [front door](docs/FRONTDOOR.md) puts Judith's bait and the
Spider in front of a website you already have, alert-only. Both are new and have only
been tested in simulation.

A project of **GretelMK4**. Apache License 2.0. Python standard library only.

## The idea

Hacking an attacker back is illegal for private defenders and risks hitting innocent
machines that attackers hijack. Darwin never touches the attacker's systems. Everything
happens on infrastructure you own: you make your own site expensive, confusing and
dangerous to attack.

The design rests on one observation. Some things on a network have no legitimate users
at all: a hidden link, a decoy server, a hidden decoy app. Anything that touches them is
almost certainly an attacker. That gives an alarm with very few false positives, and it
gives attackers something to waste their time on.

## The three plants

| Plant | Trap type | Where it lives | What it does |
|---|---|---|---|
| **Judith** | pitcher plant (pitfall) | inside a real website you protect | Bait leads into endless generated mazes and a fake API where planted keys "work". Past a set depth the trap seals one way: that visitor now sees a shadow copy of the site with believable fake data. Several pitchers per site, a lockdown when alarms combine. |
| **Hercules** | sundew (flypaper) | a farm of fake servers with no real purpose | No legitimate visitor ever arrives, so everything is sticky from the first request. Whatever it catches (visitor identities, the fake keys it handed out, sweep surges) is shared with Judith as signed intel. |
| **The Spider** | internal watcher (not a plant) | inside Judith's site | Keeps a ledger of what every visitor address does and flags what the owner has not approved, such as one address reading far more of the catalog than any shopper. Catches the patient attackers the traps miss. |
| **Venus** | flytrap (snap trap) | phones and workstations | Decoy files and hidden decoy apps act as trigger hairs. Touching one pauses the suspect app; repeated touches cut the device's network and alert the user. |

Connected, the plants cover each other's blind spots. In testing each plant alone was
beatable, and an unconnected Hercules once made Judith worse by drawing off the
attackers that would have tripped her alarm.

### Why these names

- **Darwin**: Charles Darwin, whose favourite plant was the sundew.
- **Judith**: the *Judith Hindle* pitcher plant (not the biblical Judith).
- **Hercules**: the Hercules sundew.
- **Venus**: the Venus flytrap.

The "ant pheromone" scout idea came from watching real pitcher plants feed on ants:
a few scouts are allowed to leave with fake "gold", so the swarm recruits itself.

## What is real code and what is a model

Be clear about this before you rely on anything here.

| Part | Status |
|---|---|
| Judith's pitcher (`darwin/judith/pitcher.py`) | Working local server: bait, maze, fake API, one-way seal, scouts, catch and release, dashboard |
| Judith's shop (`darwin/judith/shop.py`) | Working local server: five pitchers, lockdown, shadow site and shield, hidden links, crowd tripwires, signed intel intake, verified-crawler protection |
| Hercules (`darwin/hercules/honeyfarm.py`) | Working local library: a farm of fake sites on localhost ports |
| The Spider (`darwin/judith/spider.py`) | Working first version of the phase 2 watcher, on by default: it flags for people and Judith silently seals the flagged address for six hours (`SPIDER=alert` to flag only): per-address ledger with owner-set rules, a site-wide rule for swarms spread over many addresses, gentler handling of addresses listed as shared, fingerprints of Darwin's own files |
| Signed intel (`darwin/intel.py`) | Working: HMAC-SHA256 envelopes with replay protection; optional per-plant keys, messages addressed to one receiver, reports that expire and can need two plants to agree, fake keys a receiver can check |
| **Tripwire kit** (`darwin/tripwire/`, `darwin/alerts.py`) | Working, installable: decoy files, a decoy sign-in server, alerts by email or webhook. Tested on Linux in a simulated trial only. [Guide](docs/TRIPWIRE.md) |
| **Judith's front door** (`darwin/judith/frontdoor.py`) | Working: a pass-through proxy for an existing website with bait paths, optional AI gateway bait (a fake model gateway and MCP endpoint that hand out fake keys), a trail of every fake key (who was handed it, and where it was next used), the Spider in alert-only mode, alerts and a daily summary. Tested against a simulated site only. [Guide](docs/FRONTDOOR.md) |
| **Protected communication, phase 3** (`darwin/comms.py`, `darwin/comms_net.py`, `darwin/sigs.py`, `darwin/ed25519.py`, `darwin/slhdsa.py`) | Working between processes on one machine: a key pair per Hercules, two signatures on every message (Ed25519 and the hash-based, quantum-resistant SLH-DSA; both required), heartbeats, two-witness rule, signed relays between Judith's front door and the tripwire kit, and the kit's decoy-port touches counted as a witness. Never run across a real network. [Design and results](docs/PHASE3.md) |
| Test server (`deploy/`) | One script that sets the whole system up on a small rented Ubuntu server, and a report tool. Tested in a container; not yet run on a real server. [Guide](docs/TESTSERVER.md) |
| Hercules runner (`darwin/hercules/run.py`) | Working: runs a decoy farm on its own and reports to its receivers over the phase 3 channel |
| Crawler verification (`darwin/crawlers.py`) | Working, but tested only with fake DNS, never against live search-engine traffic |
| **Venus** (`darwin/venus/`) | **Model only.** Two probability simulations of a phone. No app or on-device code exists |
| Long-tail coverage detector, visible decoy products, behavioural linking, tail cap | **Model only** (`simulations/attackers/patient_swarm.py`). Not implemented in the shop |
| Critical-infrastructure and corporate scenarios, real-attack replay | **Abstract models** with assumed probabilities |

## Quick start

Python 3.10 or newer. Nothing to install to run it.

```
git clone https://github.com/GretelMK4/DarwinSystem
cd DarwinSystem

# Judith's pitcher on http://127.0.0.1:8088, dashboard on http://127.0.0.1:8089
python -m darwin.judith.pitcher

# in a second terminal: send a simulated crawler into it
python -m simulations.attackers.crawler greedy 20
```

The tripwire kit on this machine (see [docs/TRIPWIRE.md](docs/TRIPWIRE.md)):

```
python -m darwin.tripwire init ~/tripwire --folder ~/Documents
python -m darwin.tripwire plant ~/tripwire
python -m darwin.tripwire run ~/tripwire
```

The front door in front of a site of your own (see [docs/FRONTDOOR.md](docs/FRONTDOOR.md)):

```
python -m darwin.judith.frontdoor init ~/frontdoor --upstream http://127.0.0.1:8000
python -m darwin.judith.frontdoor run ~/frontdoor
```

The full ecosystem against a 300-bot swarm (about one to two minutes):

```
python -m simulations.ecosystem.full ecosystem
SWARM=v4b python -m simulations.ecosystem.full eco_v3
```

Tests:

```
python -m pip install pytest
python -m pytest -q
```

Everything binds to `127.0.0.1` unless you change it. Results and logs are written to `results/`, which git
ignores. The networked simulations use fixed ports (8088, 8089, 9000-9950): run one at
a time.

## Layout

```
darwin/
  judith/      pitcher.py, shop.py, spider.py, frontdoor.py, aibait.py, trail.py, dashboard.html
  hercules/    honeyfarm.py, run.py
  venus/       flytrap_model.py, decoy_apps_model.py   (models only)
  tripwire/    files.py, decoy.py, kit.py   (the installable kit)
  alerts.py    email, webhook and log alerts for people
  comms.py, comms_net.py               the phase 3 channel between the plants
  sigs.py, ed25519.py, slhdsa.py       its signature: Ed25519 and hash-based SLH-DSA, both required
  intel.py     the older signed link, still used by the demonstration shop
  crawlers.py  verified search-crawler protection
simulations/
  attackers/   crawler.py, swarm.py, ant_scouts.py, patient_swarm.py
  ecosystem/   fake_internet.py, full.py
  models/      infrastructure.py, corporate.py, real_attacks_replay.py, spider.py
  nightly/     evening.py, n20261127.py   (many-address swarms, shared addresses, intel abuse)
  redteam/     target.py, score.py
  tripwire/    trial.py
  frontdoor/   trial.py
  comms/       live.py   (the phase 3 channel between real processes)
deploy/        setup.sh, uninstall.sh, report.py   (the test server)
tests/         unit and server tests
docs/          FINDINGS.md, TRIPWIRE.md, FRONTDOOR.md, PHASE3.md, TESTSERVER.md, RESPONSIBLE_USE.md, writeup.html, redteam/ (raw red-team results)
```

Every module's docstring explains its settings and how to run it.

## Results so far

Full detail, with the command behind every number, is in
[docs/FINDINGS.md](docs/FINDINGS.md). The short version:

**Against loud, fast swarms the traps work, and people are not harmed.**

| Test | Without Darwin | With Darwin |
|---|---|---|
| 150 bots copying a 3,000-item catalog | 100% stolen (standard rate limit) | 27% stolen; 73% of the swarm's haul was fake |
| 300 adaptive bots, full ecosystem, 6,000 items | 100% stolen | 0.2% stolen; 99.8% of the haul was fake |
| Live red team: three *patient* Claude Fable 5.2 agents, own addresses, 30 minutes, Spider on | not run | 99 products stolen (1.6%); none of the agents believed it had been detected |
| Live red team: three Claude Fable 5.2 agents, 6,000 items, Hercules connected | not run | 2 products stolen; the agents were 90 to 98% sure their copies were genuine |
| Live red team: three Claude Opus 5.5 agents, 6,000 items | not run | 1.8% stolen; one agent believed it had everything |
| Bots that chose the trap as their first target (fake internet of 61 sites) | 1 of 40 with no bait | 33 of 40 with bait |

In every web test, simulated shoppers saw zero fake pages. A few who arrived during a
lockdown had to wait for a puzzle or got a "busy, retry" reply.

**Against patient or well-informed attackers they do not.**

- A swarm that knew every threshold was never detected. It took 3% of the catalog in a
  90-second test only because it chose to go slowly.
- In the 24-hour model, a patient swarm takes 100% of the catalog from the code as
  released.
- Each defence in turn was beaten outright (100% stolen) by the first swarm that avoided
  its trigger.
- In the critical-infrastructure model, attackers with stolen logins still reached a
  controller in 39% of trials.

The Fable 5.2 red-team run is in `docs/redteam/`. The Opus 5.5 result is reported from
the design sessions; its raw files are not in this repository yet.

## Honest limits

- **Both sides were written by the same team.** The simulated attackers could only be
  as clever as we thought to make them. Every new attacker tactic broke something, so a
  real adversary will find cracks these tests never imagined. The red-team run by AI
  agents that had not seen the defence is the only result here not graded by our own
  attacker model, and it was a single run against loud, fast attackers.
- **A patient attacker with enough addresses still wins.** The pitchers and tripwires
  alone lose the whole catalog to a swarm that stays under every threshold (24 hours in
  the model). The Spider, on by default, seals an address once it has viewed more than a
  shopper-sized slice of the catalog (150 products) or shows a copying pattern. An
  attacker who knows that needs about 40 addresses for a 6,000-product catalog. That
  case is untested.
- **The Spider can seal real people who share an address.** Its ledger is per source
  address, and it seals by default. An office, a campus or a mobile carrier behind one
  address can cross the limit together and be shown fake pages. Set the thresholds from
  your own traffic, or run `SPIDER=alert`, before putting this in front of real users.
  The simulations in which every visitor shares one address run it in alert mode for
  this reason.
- **Fast linking,** the one modelled countermeasure that cut a patient swarm's haul to
  about a fifth, did it by wrongly sealing about 2% of real shoppers. It is off by
  default and not implemented in the shop.
- **This code is public.** Assume attackers know every trigger, default and file name.
  A real deployment must change the bait, the paths and the thresholds.
- **The fakes fail against any trusted outside copy:** an older scrape, a
  price-comparison site, or a person checking from an ordinary connection. The shadow
  site works only when the attacker has nothing real to compare against.
- **Attackers with real logins who ignore bait leave little for deception to catch.**
  Darwin belongs beside controls that do not depend on deception: patching, logins that
  cannot be phished, backups, monitoring.
- **Thresholds were tuned to simulated traffic.** A real flash sale could trip the
  traffic tripwire. A real site would set every number from its own baseline.
- **Time was compressed and repeats were few.** Web tests ran for about a minute, mostly
  one or two runs each; results move from run to run.
- **Not hardened.** The dashboard and stats ports have no login and rely on being bound
  to localhost. Per-visitor state is kept in memory without a size limit. The entry
  puzzle costs a bot a fraction of a second per identity. Unless you set a key per
  plant (`DARWIN_INTEL_KEYS`), all plants share one intel key. Intel travels
  unencrypted.
- **Many addresses: simulated only.** The live tests used one address per attacker.
  Swarms spread over thousands of addresses have been run only in the in-process
  nightly simulations, which found that the Spider's site-wide rule limits how fast
  such a swarm can copy but does not stop a patient one.
- **A second, clean identity exposes the fakes.** An attacker who fetches the same
  products again from an address the site has never flagged can compare the two copies.
- **The front door only watches.** It passes every request through and tells a person.
  In its trial a copier spread over 100 addresses was not noticed, and people sharing
  one address rang a false alarm until that address was listed as shared.
- **The tripwire kit only detects.** It tells a person; it stops nothing. In its trial a
  fast file scrambler finished a small server before the alert could be acted on.
- **Identity is IP address plus User-Agent.** Visitors behind one shared address with
  the same browser look like one visitor.
- **Venus does not exist as software yet**, and what a phone platform allows a decoy
  app and a network watcher to do is untested.
- **The building blocks are not new.** Honeytokens, tarpits, decoy networks and crawler
  mazes exist today. The combination here has not been checked against the literature.

## Roadmap

| Phase | Status |
|---|---|
| **1. The three plants** | **Released.** Judith and Hercules as working local prototypes, Venus as a model. |
| **2. The Spider** | **Released, first version.** Built, on by default, and it caught three patient AI agents in a live test. |
| **3. Protected communication** | **Connected, not yet proven.** Hercules, Judith's front door and the tripwire kit talk over the new channel and passed a live trial between processes on one machine. Not yet run across a real network. |
| **4. Venus** | **Started on computers, not on phones.** The tripwire kit is the first working piece. No phone app exists. |

**Phase 1: the three plants.** Design complete and in this release.

**Phase 2: the Spider.** An internal watcher that lives inside the site, like an immune
cell. It inspects the site and Darwin itself on a slow cycle and flags whatever the
owner has not approved, and Judith silently seals what it flags. It is not an AI agent.
What phase 2 still owes before it can be called finished:

- a live test against attackers who spread across many addresses (simulated so far)
- thresholds set from real shopper traffic (shared addresses are handled only when the
  owner lists them)
- the watcher extended beyond the web shop (databases, file stores, the other plants)
- a test against an intruder who tampers with Darwin from the inside

**Phase 3: protected communication.** Messages between the plants that cannot be forged,
replayed, read or silenced. Done: a key pair per Hercules, so receivers hold nothing
that can forge; two signatures on every message, one of them hash-based, so a quantum
computer that breaks today's signatures still cannot forge one; a two-witness rule; heartbeats and numbering, so blocking and silence
are noticed; Judith's front door and the tripwire kit passing each other what they
receive and catching a sender that tells them different things; the tripwire kit
telling Judith which addresses touched its decoy ports, as one more witness. Still owed: a run
across a real network, key rotation, encrypted transport, two stolen keys (which still
win), the demonstration shop moved onto the new channel, and a Spider that cannot be
switched off by whoever it is watching. See [docs/PHASE3.md](docs/PHASE3.md).

**Phase 4: Venus.** Trigger hairs on people's own devices. The tripwire kit covers
computers and file servers. Still owed: a phone app, and phones that pass warnings to
each other and act as independent witnesses for Judith.

**Soonest, for real usefulness:** the whole system on a small rented server on the open
internet for a few weeks ([docs/TESTSERVER.md](docs/TESTSERVER.md)), so that its
limits are set from real traffic and not from simulations.

The phone side of phase 4 is a first Venus on a real phone (decoy files, a hidden decoy
app, decoy aging), and then a network of them: phones that pass signed Hercules
warnings to each other and to Judith, so a warning cannot be blocked, and that report
what their own decoys caught, so Judith has witnesses that do not depend on any
Hercules. The open problems are what a phone's operating system allows, fake phones
flooding the network, keeping phone reports anonymous, and how phones reach each other.

Also needed before anyone should depend on this: independent red teams, a few weeks of
Judith and Hercules on an isolated server to see what real bots do.

## Responsible use

Defensive only. No hack-back. Fictional brands only. Owned infrastructure only. Real
people come first. Read the [responsible-use charter](docs/RESPONSIBLE_USE.md) before
running or changing this code; it also covers the privacy of visitor data.

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md). Please do not open a public
issue.

## Contributing

The most useful thing you can do is break it. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Credits and license

Concept and design: OJ, GretelMK4. Simulations and prototype code built with Claude.

Copyright 2026 GretelMK4. Licensed under the [Apache License 2.0](LICENSE).
