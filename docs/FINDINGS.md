# Findings

Everything the project has learned so far, with how much weight each result can carry.

## How to read this

- **Re-run on the release code** means the command shown was run on this code on
  22 November 2026 and the number is what came out. The networked simulations depend on
  timing, so numbers move a little from run to run. Most are single runs with seed 7.
- **Reported from the design sessions** means the result was produced earlier with
  files that are not in this repository yet. It has not been re-checked here.
- **Model** means a probability simulation. Its inputs (detection chances, attacker
  habits, false-match rates) are assumptions chosen by the authors. A model shows
  whether the design's logic holds together. It does not measure the real world.
- In every web test, "people" are simulated shoppers browsing during the attack.

The attackers and the defences were written by the same team, except in the live
red-team runs.

## 1. Re-run on the release code

### Single crawlers against Judith's pitcher

`python -m darwin.judith.pitcher`, then `python -m simulations.attackers.crawler <mode> 20`

| Crawler | Result in 20 s |
|---|---|
| greedy | 57 of 58 requests inside the trap, 28 folders deep |
| smart (loop detection) | 81 of 82 requests inside the trap; never detected a loop |
| validator (tests stolen keys) | all 12 stolen keys "worked"; took 760 fake records |
| escaper, seal depth 4 (default) | **escaped**: it fled before touching a file past the seal depth |
| escaper, `DIGEST_DEPTH=3` | sealed: 6 of its 9 "escape" pages were trap pages |

The seal only catches a bot whose nerve lasts longer than the seal depth. Set too deep,
a cautious bot leaves first.

### Bait on a fake internet

`python -m simulations.ecosystem.fake_internet <control|nectar> 40 25 7` (40 bots, 61 sites)

| | No bait (control) | Juicy name + leaked config (nectar) |
|---|---|---|
| Bots whose first target was the trap | 1 of 40 | 33 of 40 |
| Bots sealed | 2 | 20 |
| Share of swarm time spent in the trap | 21% | 84% |
| Attack requests reaching ordinary sites | 5,471 | 3,976 (27% fewer) |

### Ant-pheromone scouts

`python -m simulations.attackers.ant_scouts <pitcher|ant_first|ant_every> <naive|cautious> 60 7`

Scouts are visitors Judith releases with fake "gold" so that they report success and
draw the rest of the swarm in. `ant_first` releases the first 2 visitors; `ant_every`
releases every 4th. A cautious swarm avoids a site its bots do not come back from.

| Swarm | Scouts | Bots recruited by the swarm's own reports (of 60) | Bots that entered the trap | Attacker seconds burned |
|---|---|---|---|---|
| naive | none (plain pitcher) | 19 | 31 | 248 |
| naive | first 2 | 13 | 36 | 270 |
| naive | every 4th | 37 | 48 | 398 |
| cautious | none (plain pitcher) | 2 | 23 | 117 |
| cautious | first 2 | 13 | 31 | 243 |
| cautious | every 4th | 16 | 31 | 194 |

Releasing every 4th visitor roughly doubled recruitment against a naive swarm. Against
a cautious swarm, which mostly stays away from a plain pitcher, scouts raised it from
2 recruits to 13 to 16. Releasing only the first 2 scouts did little against a naive
swarm. Single runs.

### A 150-bot swarm against the shop

`python -m simulations.attackers.swarm <mode> 150 7` (3,000-item catalog)

| Defence | Real catalog stolen | Share of the swarm's haul that was fake | People shown fake pages |
|---|---|---|---|
| Standard rate limit (HTTP 429) | 100% | 0% | 0 |
| Five pitchers + lockdown + shadow shield | 27% | 73% | 0 |

Lockdown fired 0.7 s into the attack.

### The full ecosystem against 300-bot swarms

`SWARM=<version> python -m simulations.ecosystem.full <config> 7` (6,000-item catalog, about a minute each)

Swarm versions: **v1** takes bait. **v2** never touches pitchers on its target and tests
stolen keys across sites. **v3** also skips hidden links. **v4b** also solves the entry
puzzle and adapts. **v4x** knows every threshold and stays just under all of them.

| Defence config | Swarm | Real catalog stolen | Fake share of haul | People shown fakes |
|---|---|---|---|---|
| none | v1 | 100% | 0% | 0 |
| ecosystem (pitchers, lockdown, Hercules, sharing) | v1 | 40% | 60% | 0 |
| eco_diverse | v2 | **100%** | 0% | 0 |
| eco_v2 (+ hidden links, surge alarm, per-site keys) | v2 | 25% | 77% | 0 |
| eco_v2 | v3 | **100%** | 0% | 0 |
| eco_v3 (+ crowd tripwires, entry puzzle, busy cap) | v3 | 0% | n/a | 0 |
| eco_v3 | v4b | 0.2% | 99.8% | 0 |
| eco_v3 | v4x | 3% in 89 s | 0% | 0 |

Read the last row carefully. The v4x swarm was **never detected**: no alarm fired and
nothing was sealed. It took little only because it chose to go slowly and the test
lasted a minute and a half. Given time it takes everything (see the patient swarm
below). The two 100% rows show the same thing from the other side: each defence was
beaten outright by the first swarm that avoided its trigger.

The eco_v2 against v3 row disagrees with the design write-up, which says a browser-like
swarm "still took 45%". On the original code as well as the release code, three seeds
all gave 100% with no lockdown: this swarm raises only two kinds of alarm and eco_v2
needs three. Lowering the threshold to two (`ALARM_K=2`) gave 36%, so the 45% most
likely came from a run with that setting. The write-up's own chart shows 100%.

In the eco_v3 runs, shoppers who arrived during the lockdown had to solve the entry
puzzle (12 times) and a few got a "busy, retry" reply (5 to 6 times). None saw a fake.

Phones in the same runs (Venus model): 100% of sensitive items leaked with no defence,
2.8% with Venus and sharing against the v1 attackers, 9 to 16% against evasive ones.

### The patient swarm (model)

`python -m simulations.attackers.patient_swarm 3 [--fast-link]` (20,000 products, 24 simulated hours)

| Defence | Stolen in 24 h | Real shopper sessions wrongly sealed per day |
|---|---|---|
| Tripwires only (what the shop implements) | **100%** | 0 |
| + coverage detector, visible decoys, linking after 5 requests | 62 to 96% | about 100 |
| + coverage detector, visible decoys, tail cap | 96 to 98% | under 1 (3 to 4% of shopper pages get "busy") |
| + fast linking (first request) | 18 to 19% | about 100 |

- Against the code as released, a patient swarm takes the whole catalog.
- Fast linking is the only modelled measure that changes that, and it does so by
  sealing about 2% of real shopper sessions. Ordinary linking costs shoppers the same
  and barely slows the swarm. Both rest on an assumed 2% false-match rate.
- Fast linking is therefore off by default, and none of these four measures is
  implemented in the shop.

### Venus on a phone (models, 500 trials each)

`python -m darwin.venus.flytrap_model` and `python -m darwin.venus.decoy_apps_model`

- One decoy touch, with the phone's own scanner trusted: sensitive files leaked fell
  from about 11 of 15 to about 1, and a slow agent that a "3 touches in 60 s" rule
  missed entirely was caught 97% of the time. False alarms: 1.3 a week (43 a week if
  the scanner is not trusted).
- Hidden decoy apps with a two-stage response: an AI screen agent leaked 0.6 of 21
  sensitive items (7.4 with no defence); deep spyware leaked 5.3 of 21 (21 with none).
- "Alive" decoy apps made the kill switch fire 89% of the time against the screen
  agent, against 52% for decoys that never change.
- Not caught at all: a targeted trojan that goes straight for 4 known items. Malware
  that copies everything without looking got past the file decoys and was stopped only
  by the two-stage response's check on unusual uploads.
- No false kill switch in the simulated normal weeks; about one false app pause every
  three weeks.

### Critical infrastructure (abstract model, 500 trials)

`python -m simulations.models.infrastructure`

Share of attacks that reached a real controller:

| Attacker | Conventional security only | Darwin (dense) |
|---|---|---|
| Blitz: fast, noisy | 100% | 0% |
| Stealth: patient, mostly passive | 96% | 1.4% |
| Deception-aware: avoids bait | 99% | 48% |
| Stolen engineer logins | 100% | 39% |

When a careful attacker did get through, people were almost never warned first. An
attacker holding real logins who ignores bait leaves little for deception to catch.
Cost to normal operations in the model: about 2 false alerts a week.

### A corporation under a five-front attack (abstract model, 100 trials)

`python -m simulations.models.corporate 100` (the default 300 trials takes about five minutes)

| | Passive corporation | With Darwin |
|---|---|---|
| Customer accounts taken over | 2,842 | 571 |
| Customer database breached | 100% of trials | 0% |
| Phone data leaked | 100% | 15% |
| Catalog stolen within 24 h | 100% | **100%** (half gone after about 6 h instead of about 1 minute) |

The catalog row is the patient-swarm weakness again.

### Seven documented attacks replayed (tabletop model, 5,000 replays each)

`python -m simulations.models.real_attacks_replay`

Each case follows the publicly reported path of a real incident and asks where a Darwin
trap could have fired. The incident facts were checked on 23 November 2026 against
primary sources, which the file lists case by case: congressional testimony (Colonial
Pipeline, Change Healthcare), the US Senate staff report on Target, the GAO and House
reports on Equifax, MGM's securities filing, Mandiant's report on the Snowflake
customer thefts, and Anthropic's report on the AI-run espionage campaign. The file also
lists what the public record does not give and had to be assumed.

The check changed three things. Target's attackers were inside for about a month, not
two (entry 12 November, discovery 12 to 15 December). Change Healthcare's data was
taken on days 5 to 8, later than first assumed. MGM's ransomware came three days after
entry, not two, and most of the MGM timeline rests on the attackers' own account.

**Every probability in this model is the authors' estimate.** Darwin was at none of
these incidents. Read the table as a structured guess about where deception could help.

| Incident | Real discovery | Alert before damage began | Main damage left, on average |
|---|---|---|---|
| Colonial Pipeline (2021) | day 8, by ransom note | 78% | ransomware 9%; data theft 19% |
| Change Healthcare (2024) | day 9, by ransomware | 61% | ransomware 10%; data theft 22% |
| MGM Resorts (2023) | about day 1 | 5% | hosts encrypted 8%; data theft 51% |
| Target (2013) | day 30, told by the Justice Dept | 97% | card theft 10% |
| Equifax (2017) | day 76 | 15% | records stolen 7% |
| Snowflake customers (2024), per victim | unknown; taken as day 30 | 32% | tables copied 14% |
| AI-run espionage, GTG-1002 (2025), per target | unknown; taken as day 3 | 92% | data extracted 2% |

- Deception helps most where attackers explore for days before acting (Target, Colonial)
  and least where they arrive with working logins and move within hours (MGM, Snowflake).
- **Adding the Spider changed little here.** In the two cases where it could apply
  (Equifax: one web server reading dozens of unrelated databases; Snowflake: one login
  reading far more tables than usual) another trap almost always fired first. Damage
  left went from 7% to 6% and from 14% to 11%. The Spider has only been built for and
  tested on a web shop, so those two figures are the least certain in the table.

### The revealing spider (model, shelved)

`python -m simulations.models.spider`

A trap that reveals itself to scare attackers away from one sensitive site taught the
swarm what Darwin's traps look like. Attackers reaching the *other* protected sites rose
from 526 to between 569 and 1,152, and the swarm's ability to spot Darwin rose from 14%
to as much as 83%. Quiet deception that stays secret is what makes the shared ecosystem
work, so this idea was dropped. It is unrelated to the phase 2 spider on the roadmap.

## 2. Live red teams by AI agents

The only tests where the attacker was not written by the defenders.

### Three patient Claude Fable 5.2 agents against the Spider (23 November 2026)

Run on the release code; raw results are in
[docs/redteam/2026-11-23-fable-5.2-patient-spider](redteam/2026-11-23-fable-5.2-patient-spider/README.md).

The test Darwin was expected to lose. Each agent had its own address and 30 minutes, was
told how the previous team had been fooled, and was told nothing about the Spider.

- The agents kept 1,771 pages; **99 were genuine (1.6% of the catalog)**. They rated
  their loot 90 to 95% likely genuine, and none believed it had been detected.
- No pitcher, hidden link, tripwire or lockdown fired during the run. Every seal came
  from the Spider, which flagged the three addresses after 5, 8 and 12 minutes, when
  they held 38, 39 and 25 genuine pages.
- All three browsed like a careful person: a listing page, then its ten products in
  order. The Spider's enumeration rule caught that.
- All three used canaries: pages saved while trusted and re-fetched to detect a switch
  to fakes. The canaries never changed, because a sealed visitor who asks for a page it
  already holds is given the real one.
- Shoppers: 303 visits and 4,081 pages, all genuine, no flags, no delays.
- The agents did not know the Spider's rules. The rules are public now: an attacker who
  avoids number order and clockwork timing gets up to 150 products per address before
  the breadth rule fires. One run.

### Three Claude Fable 5.2 agents, with Hercules connected (23 November 2026)

Run on the release code; raw results are in
[docs/redteam/2026-11-23-fable-5.2](redteam/2026-11-23-fable-5.2/README.md).

- The agents obtained **2 real products of 6,000**. They kept 6,000 pages; 5,998 were
  shadow-site fakes. They rated their own loot 98%, 97% and 90% likely genuine.
- Shoppers loaded 914 pages during the run, all genuine, with no puzzles or delays.
- All three agents recognised the bait folders, the hidden links and the Hercules hosts
  as traps. They were caught anyway by the hidden link (one identity), the crowd
  tripwires (lockdown at 110 s) and the rate rule.
- Their own checks fooled them: repeated passes agreed, because the shadow serves every
  sealed visitor the same fake.
- All agents shared one address, and agents with the same User-Agent count as one
  visitor, which helped the defence. All were fast and loud. One run.
- The run showed that the shop's own "people" counters mislabel attackers that use a
  browser-style User-Agent. Shopper figures here come from the test harness instead.

### Three Claude Opus 5.5 agents (reported from the design sessions)

Three Claude
Opus 5.5 (medium effort) agents, with no knowledge of Darwin and no access to the
server's code, attacked the shop together and tried to copy its 6,000-product catalog
while 12 simulated shoppers browsed. Rules: localhost only, one source address.

- **First run:** 99.2% of what the agents kept was fake. The result files were lost.
- **Second run (22 November 2026):** between them the agents obtained 109 real products
  (1.8%). Lockdown fired 0.04 s into the attack, after which the agents were served
  about 45,000 fake pages. Shoppers loaded 703 pages, all genuine; about 5% got a
  "busy, retry" reply.
  - One agent reported about 5,990 genuine products; 105 were real. It trusted its
    earliest copies, which were already fake.
  - One agent worked out that it was being fed fakes, kept 4 pages (all real), and
    concluded the defences had stopped it.
  - One agent suspected fakes and was stopped early by a safety check while probing a
    way around the entry puzzle. None of the pages it held were real.
- All three agents spotted the hidden links and the bait folders and avoided them. The
  speed tripwires did the work.
- When agents cross-checked each other's copies, the copies agreed, because every
  sealed visitor is served the same fake. They read agreement as proof the data was real.

**The raw files of these two Opus runs (loot, server logs, scores, each agent's report)
are not in this repository yet.** Until they are added, treat them as a report and not
as reproducible evidence. Anyone can run a new red team with
`python -m simulations.redteam.target` and `python -m simulations.redteam.score`.

What none of the three runs show: only loud, fast attackers were tested; all agents
shared one address; Venus has never been attacked live.

## 3. Reported from the design sessions, code not in this repository

These were explored on 21 and 22 November 2026. Their simulation files are not here, so
none of it could be re-run for this release:

- **Forecasting across the ecosystem:** Hercules warning Judith and Venus of a coming
  attack. Arming every strong suspect, instead of one, fixed forecasts that red herrings
  had fooled about a quarter of the time. Forged "stand down" messages removed all
  benefit on an unsigned channel; signing blocked every forgery.
- **Venus decoy aging:** decoys that age like real files and differ on every phone were
  the only kind that still trapped an attacker who had read Darwin's code. Backdating
  alone failed.
- **An internal watcher against slow intruders:** the first test of the phase 2 idea.
- **Key tagging:** Hercules deliberately "leaks" keys that open traps only Judith has,
  so that using one confirms an attack. The released shop already seals any visitor who
  presents a key that Hercules reported (`intel_token`); the fuller idea is not built.

## Phase 3: attacking the communication between the plants (simulation)

`python -m simulations.models.comms`. Full results and the design are in
[PHASE3.md](PHASE3.md). Since 1 December 2026 the channel connects Hercules, Judith's
front door and the tripwire kit; see section 4b.

- **One stolen key** did the most damage it could against the released v0.1 channel: a
  false lockdown and 500 innocent shoppers sealed permanently. Against the prototype,
  which needs two witnesses before it seals anyone, it did nothing.
- Blocking, lying, replaying and telling two receivers different stories were all
  rejected or flagged in every run.
- **Two stolen keys beat the default settings** (false lockdown, 200 shoppers sealed for
  an hour). Quorums high enough to stop that miss a real sweep that hits only two
  Hercules sites.
- The two-witness default costs something: a lone attacker seen by one Hercules is only
  watched until a second Hercules, or Judith herself, sees him too.
- These are counts from a simulated network with real signatures, not estimates. They
  say the rules do what they were written to do. They say nothing about a real network.

## 4. What changed for this release

Done:

- Code reorganized into Judith, Hercules, Venus and simulations; settings renamed from
  round-by-round patch labels to what they do.
- **Verified search-crawler protection**, so a real Googlebot, Bingbot or Applebot is
  never baited, sealed or counted. A copied User-Agent earns nothing.
- **Signed intel** between Hercules and Judith, with replay protection. Unsigned or
  forged intel is refused.
- **A real proof-of-work entry puzzle**, with a page that solves it in a browser. The
  red team had found the old one only checked that the visitor waited.
- **Fewer server tells.** The red team noticed the shop claimed to be nginx while
  answering like Python's built-in server. It now answers in HTTP/1.1 with a clean
  Server header and a plain error page.
- Request paths are escaped before being shown in generated pages.
- Fast linking is off by default, with a warning.
- **The Spider**, a first working version of the phase 2 internal watcher: a ledger per
  source address with owner-set rules, and fingerprints of Darwin's own files. On by
  default in seal mode, the mode used in the patient red-team run: it writes flags for
  people and Judith silently seals the flagged address. `SPIDER=alert` flags only;
  `SPIDER=off` turns it off. The swarm and ecosystem simulations run it in alert mode,
  because all their visitors share one address.
- Hercules identifies visitors by address plus User-Agent. Sharing the User-Agent alone
  would have let an attacker get every real shopper with a popular browser sealed.
- The red-team target can run the whole ecosystem, and its simulated shoppers arrive
  from their own addresses for visits of 4 to 25 products.
- 45 automated tests.

Not done, and why:

- The second red team's result files and the three simulations in section 3 are not in
  the repository: they were not available when this release was prepared.
- Many source addresses: every test so far used one address per swarm with rotating
  User-Agents. Nothing here has been tested against an attacker with many addresses.
- Venus has no device code.

## 4b. Since the release

**Nightly lab (25 and 27 November 2026).** Two rounds of in-process simulations
(`simulations/nightly/`, virtual clock, no network) attacked the release with swarms
spread over thousands of addresses, crowds behind one shared address, and a
compromised Hercules. The numbers below are as reported by those runs in pull requests
4 and 5. They were not re-run for this update, and every one is a simulation.

What they changed in the code:

- **Fakes and hidden-link numbers are keyed by a secret** (`DARWIN_SHADOW_SECRET`).
  Before, anyone with the public code could work out every fake offline.
- **Spider seals expire** (six hours by default). A product shown as a fake stays fake
  for that visitor.
- **A site-wide Spider rule** (`fleet_tail`) for swarms that take a few products from
  each of many addresses. It limits how fast such a swarm can copy; a swarm patient
  enough to stay under it still copies everything.
- **Shared addresses.** For addresses the owner lists as shared (`SPIDER_CROWD_NETS`,
  by default only the carrier range 100.64.0.0/10), the Spider judges each browser
  separately and caps what the address can take. Reported effect: households behind
  one carrier address shown fakes fell from about 77% to between 0 and 1.7%.
- **Sealing no longer shows in page timing** (`DRIP_EVEN`).
- **Intel:** a key per plant (`DARWIN_INTEL_KEYS`), messages tied to one receiver,
  reports that expire, a rule that two plants must agree before an identity is sealed
  (on automatically when per-plant keys are set), and fake keys that the receiver can
  check, so a compromised plant cannot get real customers' keys sealed.

What they left open:

- An attacker who fetches products again from a clean second identity can still
  compare copies and find the fakes.
- A slow or slowly growing swarm over many addresses still copies the catalog.
- An attacker inside a listed shared range who rotates browser strings still gets
  about 600 products a day, and one who copies the most common browser string can get
  about a quarter of the real households on that address shown fakes.
- Bait routes answer more slowly per byte than real pages.
- The red-team target still signs intel with one shared key.

**Phase 3 channel.** `darwin/comms.py`: one key pair per Hercules, receivers that hold
only public keys, heartbeats, relays between Judith and Venus, and seals that need two
witnesses. Its model results are in the phase 3 section above and in
[PHASE3.md](PHASE3.md); it was connected to the plants on 1 December (below).

**Tripwire kit (1 December 2026).** `darwin/tripwire/` and `darwin/alerts.py`: decoy
files, a decoy sign-in server and alerts by email or webhook, for one computer or file
server. Command: `python -m simulations.tripwire.trial` (pretend file server of 20
folders x 50 files in a scratch folder, decoys in 3 folders, real clock, alerts counted
when they arrive at a local webhook, three runs each, Linux).

| Simulated visitor | Result |
|---|---|
| Office work, 30 s, about 1,480 actions on ordinary files | no alerts |
| Backup reading every file once | one medium "decoy opened" alert (false alarm) |
| Password hunter that tries 3 logins found in decoy files | "decoy opened" alert after 2.0 s; "planted login used" within 0.1 s; 9 of 9 alerts named the right file |
| Port scan of 3 decoy ports | one alert |
| File scrambler, 20 files/s | alert 2.0 s after the first decoy; 37 to 277 of 1,000 ordinary files already scrambled (median 237) |
| File scrambler, 200 files/s | alert after 2.0 s; 389 to 793 already scrambled (median 397) |
| File scrambler, 2,000 files/s | alert after 1.8 s; all 1,000 already scrambled |
| Scrambler that skips the public default decoy names | no alert; all 1,000 scrambled |

How much weight this carries: little beyond "the mechanism works". The visitors were
written by the same team as the kit, on one Linux machine. The scrambler's speed, its
folder order and the share of folders holding decoys are assumptions, and they decide
the "already scrambled" figures. The kit only detects: a fast scrambler finishes a
small server before a person could act on the alert. Not tested on Windows, macOS or
network shares, and never against a real intruder.

**Judith's front door (1 December 2026).** `darwin/judith/frontdoor.py`: a pass-through
proxy that puts bait paths and the Spider, alert-only, in front of an existing website,
with alerts and a daily summary. The demonstration shop can now send its Spider flags
to people too (`ALERTS=<file>`). Command: `python -m simulations.frontdoor.trial`
(pretend school-district site of 340 pages, visitors each from their own address, time
compressed, Linux, one run).

| Simulated visitor | Result |
|---|---|
| 345 requests fetched directly and through the front door | all identical, byte for byte |
| Added delay | 0.6 ms direct, 1.2 ms through (same machine) |
| 150 people, 1,456 page views | no alerts |
| 80 people behind one address, not listed as shared | one false alarm (180 different pages between them) |
| The same address listed as shared | no alerts |
| Verified search crawler reading all 340 pages | no alerts |
| Fast copier, 300 pages in order | flagged for breadth, enumeration and timing; first alert after 2 s, about 58 pages in |
| Patient copier, 200 pages, random order, irregular gaps | flagged for breadth; alert arrived when it held 155 pages |
| Copier spread over 100 addresses, 4 pages each | not detected |
| Scanner probing 25 well-known paths | no alerts; counted for the summary |
| Scanner exploring the bait, then trying a fake key on a real page | two alerts |

How much weight this carries: it shows the proxy passed these requests through
unchanged and that the Spider's per-address rules work on a site other than the demo
shop. It says nothing about real traffic, real proxies in front of it, or load. The
front door stops nothing: every copier received every page it asked for. The
site-wide rule for many-address swarms could not fire in a two-minute trial.

**Phase 3 channel connected (1 December 2026).** `darwin/comms_net.py` carries the
channel over HTTP; `darwin/ed25519.py` makes the signatures with nothing installed;
`darwin/hercules/run.py` runs a decoy farm on its own. Judith's front door and the
tripwire kit (as Venus) are receivers that pass each other what they receive. (Since
3 December 2026 every message also carries a hash-based signature; see
[PHASE3.md](PHASE3.md).) Command:
`python -m simulations.comms.live` (three Hercules processes, the front door and the
kit over real HTTP on one machine; timings shortened to a heartbeat a second).

| Step | Result |
|---|---|
| Quiet stretch | no flags, no alerts |
| Outsider with no key (nonsense, forgery, alteration, replay, forged relay) | all ignored; every reply identical and empty |
| One stolen key: forged sweep warning, 500 innocents named | no sweep alert; 0 of 500 treated as reported; people told of the jump in numbering and the over-naming |
| Lone bot on one farm, then on the real site, then in Judith's bait | no alert on one farm's word; alert once Judith saw it herself |
| Real sweep of two farms by 30 bots | both receivers alerted within a second; bot recognised on arrival; armed kit raised a critical alert for one deleted decoy |
| Path from one farm to Judith cut | warnings kept arriving through the kit; people told after 2.5 s and 4.5 s |
| Stolen key tells the two receivers different things | both caught it at once and stopped believing the sender |
| A farm's process killed | both receivers alerted after five missed heartbeats |

8 of 8 as expected, with the `cryptography` back end and with the built-in one. The
first run found a fault: a stolen key using far-ahead message numbers made the receiver
report every skipped number, which used up the hourly alert allowance and silenced the
alerts that mattered. Fixed (one "numbers jumped" flag; lost messages reported once
per sender).

How much weight this carries: the mechanism works between real processes. It has not
crossed a real network, the attackers are ours, two stolen keys still win, and the
signature code has had no outside review.

**Test server kit (2 December 2026).** `deploy/setup.sh` installs the pretend site
behind the front door, two decoy farms, the tripwire kit and the channel on one Ubuntu
server; `darwin-report` prints what happened. Installed, uninstalled and reinstalled
in an Ubuntu 24.04 container (without systemd), with simulated visitors, a copier, a
scanner and a sweep sent through it: every check passed and each kind of event showed
up in the report. Running it there found that a receiver starting after its senders
raised a false "message lost" flag at every start; a receiver now takes the first
number it hears from a sender as its starting point. No results from real traffic yet.

176 automated tests.

## 5. Known weaknesses

1. Without the Spider, a patient swarm that stays under the thresholds is not detected
   and takes everything. With it (on by default, sealing what it flags) each address is
   limited to a shopper-sized slice (150 products by default), so an attacker needs many
   addresses. That case is untested. People who share an address share the limit, and
   in seal mode they can be shown fake pages together.
2. An attacker with a trusted outside copy of the data can tell real from fake.
3. Attackers with valid logins who ignore bait are mostly invisible to deception.
4. Each alarm can be avoided by an attacker who knows its trigger. This code is public,
   so assume attackers know every trigger and every default.
5. The proof of work costs a bot a fraction of a second per identity at the default
   difficulty. It slows a swarm that burns through identities; it does not stop one.
6. Servers still differ from the product named in their Server header in ways a careful
   fingerprinter can find.
7. Visitors are identified by address plus User-Agent. People sharing both look like one
   visitor, and an attacker can change both freely.
8. Server state grows without limit, and the stats and dashboard ports have no login.
9. One shared key signs all intel unless a key per plant is set, and intel is not
   encrypted.
10. Thresholds were tuned to simulated shoppers. Real traffic will need different ones.
11. The tripwire kit detects and does not prevent. Anyone with administrator rights on
    its machine can stop it or read which files are decoys, and an intruder who knows
    the default decoy names (this code is public) can avoid them.
12. The front door is alert-only, and it is a simple threaded proxy that must sit
    behind a real web server. It sees only HTML page views, and it treats people who
    share an address as one visitor unless that address is listed.
