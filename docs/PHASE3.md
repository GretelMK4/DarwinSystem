# Phase 3: protected communication between the plants

Status: **connected, tested between processes on one machine.** The channel
(`darwin/comms.py`, carried over HTTP by `darwin/comms_net.py`) now links Hercules
decoy farms, Judith's front door and the tripwire kit, which takes Venus's seat as the
second receiver. It has not run across a real network. The demonstration shop still
uses the older link (`darwin/intel.py`). Nothing extra needs installing.

## The design

- **One way only.** A Hercules only sends. Judith and Venus only receive from Hercules.
  Nothing flows back, so a compromised receiver cannot reach a sender.
- **A key per Hercules.** Each Hercules signs with its own private key. Receivers hold
  only the public keys of the senders they approve, so breaking into a receiver gives an
  attacker nothing to forge with, and a stolen Hercules key forges that one Hercules.
- **Receivers inspect what they are sent**, the way the Spider inspects visitors:

  1. **Corroboration sets the size of the response.** Nothing happens on one Hercules'
     word. Sealing a visitor needs two witnesses: two Hercules, or one Hercules plus
     something the receiver saw for itself, or either of those plus the tripwire kit
     seeing the same address touch one of its decoy ports. A lockdown (Judith) or arming (Venus) needs
     two different Hercules reporting a sweep. A visitor named by only one Hercules goes
     on a watch list. Hercules sites see different attackers, so differing reports are
     normal; the test is whether a report is corroborated.
  2. **Missing messages are evidence.** Senders number their messages and send a
     heartbeat every 30 seconds. A gap in the numbers or a silence is flagged.
  3. **Judith and Venus pass each other the original signed messages**, one way each,
     unchanged, and never pass on something that was itself passed on. Each checks the
     Hercules signature herself. Comparing the two views exposes a sender that told
     them different things and a receiver whose own channel is being cut.
  4. **Public-key signatures** (Ed25519). `darwin/ed25519.py` does them with nothing
     installed, and uses the `cryptography` package when it is present, which is faster
     and safer against timing attacks. Install it for anything beyond a trial.
  5. **Intel is bounded**, because Hercules reports what attackers choose to show it.
     Seals earned from intel expire after an hour. On an address the owner has marked
     as shared by many people, intel only puts a visitor on a watch list. One sender
     can name at most 200 visitors an hour.

- **Venus gets warnings, not visitor data.** Surge reports and heartbeats go to both
  receivers. Visitor identities and issued fake keys go to Judith only.

## Who does what with a message

| | Judith's front door | The tripwire kit (Venus on computers) |
|---|---|---|
| Hears | warnings, heartbeats, visitor identities, fake keys | warnings and heartbeats only |
| Two decoy farms report a sweep | tells a person | tells a person and is **armed** for half an hour: one changed decoy file is treated as an attack |
| A visitor two witnesses reported arrives | tells a person | not applicable |
| A fake key that a decoy farm handed out is used on the site | tells a person | not applicable |
| Its own sighting | a Spider flag, deep bait exploration, a tool called on the AI gateway bait, or a fake key used: one witness | an address touching a decoy port or the decoy sign-in page: sent to Judith, signed, as one witness for every visitor on that address |
| Passes on to the other | every warning it received directly, wrapped in its own signature | the same |
| The channel is blocked, lied on or goes quiet | tells a person | tells a person |

The front door is alert-only, so "sealed" in the tables below means "recognised and
reported to a person" there.

## Setting it up

Every machine makes its own key. Only the public halves are copied around.

```
# on each Hercules machine
python -m darwin.hercules.run init ~/hercules --name hercules-1     # prints its public key
# on Judith's and the kit's machines (folders that already exist)
python -m darwin.comms_net key ~/frontdoor
python -m darwin.comms_net key ~/tripwire
```

Then, in the front door's `config.json` (the kit's is the same, with the front door as
its peer):

```json
"comms": {
  "listen": {"host": "10.0.0.5", "port": 8091},
  "allow_from": ["10.0.0.0/24"],
  "senders": {"hercules-1": "<public key>", "hercules-2": "<public key>"},
  "peers": {"office-pc": {"url": "http://10.0.0.7:8091", "public_key": "<the kit's public key>"}}
}
```

and in each Hercules' `config.json`:

```json
"warn":  ["http://10.0.0.5:8091", "http://10.0.0.7:8091"],
"intel": ["http://10.0.0.5:8091"]
```

`python -m darwin.hercules.run run ~/hercules` starts the farm. Messages are signed
but not secret: keep these addresses on a private network or behind TLS.

## The live trial

`python -m simulations.comms.live` (about a minute and a half). Three Hercules farms as
separate processes, the front door in front of a pretend site, and the tripwire kit,
all talking over real HTTP on one machine, with a "wire" between each pair that the
trial can cut. The channel's timings were shortened (a heartbeat a second, silence
after five). Run on 1 December 2026, with the `cryptography` back end and again with
the built-in one: 8 of 8 steps as expected both times.

| Step | What happened |
|---|---|
| Eight quiet seconds | Both receivers heard all three farms. No flags, no alerts |
| Outsider with no key: nonsense, a forged warning, an altered message, a replay, a forged relay | All ignored. Every reply was the same empty answer, so nothing is learned from them |
| **One stolen key**: a forged sweep warning and 500 innocent visitors named | No sweep alert; 0 of 500 treated as reported. People were told the sender's numbering had jumped and that it named too many visitors |
| A lone bot visits one decoy farm, then the real site, then explores Judith's bait | No alert on the farm's word alone. Alert, naming the visitor, once Judith had seen it herself |
| **A real sweep**: 30 bots work through two farms, one then visits the real site | Both receivers told a person within a second. The bot was recognised on arrival. The kit, now armed, raised a critical alert for one deleted decoy file |
| A network attacker cuts the path from one farm to Judith | Judith kept receiving that farm's warnings through the kit, and told a person the direct path was dropping messages (2.5 s) and had gone quiet (4.5 s) |
| The stolen key sends Judith and the kit different messages under one number | Each learned of the other copy through the relay. Both stopped believing that sender and told a person at once |
| A farm's process is killed | Both receivers told a person after five missed heartbeats (4.9 s) |

The first run of this trial found a real fault. The stolen key's messages used numbers
far ahead of the genuine ones, the receiver reported every skipped number as a lost
message, and the flood used up the hourly alert allowance, so the alerts that mattered
never went out. A jump in the numbering is now one flag ("numbers jumped: a restart
that lost its place, or someone else using the key"), and lost messages are reported
once per sender, not once each.

## The model

`python -m simulations.models.comms` (50 runs per row; a few minutes)

Five Hercules sites, Judith and Venus. The signatures are real; the network, clock and
attackers are simulated. Each scenario is one way to abuse the channel, run against the
v0.1 channel and the new one. Results are counts, not estimates.

### What the new channel stops

| Abuse | v0.1 channel | Phase 3 channel |
|---|---|---|
| Forged messages, no key | rejected | rejected |
| **One stolen key**, naming 500 innocent shoppers | false lockdown; 500 sealed, permanently | nothing: no lockdown, nobody sealed |
| A real sweep while two of three reporting sites are blocked from Judith | Judith locks down on the one report that got through, and never learns she was being blocked | Judith locks down using the copies Venus passed her, and flags the blocking within 50 seconds |
| Judith cut off from everything | nothing happens, and Judith does not know | no lockdown, but Judith flags "blind" after 165 seconds |
| A compromised Judith lies to Venus (altered, invented and hour-old messages) | not applicable: Venus is not connected | every lie rejected; Venus still warned of the real sweep by her own direct copies |
| A compromised Hercules tells Judith "sweep" and Venus "all quiet" under one message number | not applicable | both catch it at their next exchange; the sender is distrusted and the lockdown it helped cause is withdrawn |
| An attacker behind an address shared with real shoppers shows itself to four Hercules sites | 8 real shoppers sealed permanently | attacker watched, nobody sealed (with the rule off: 8 shoppers sealed for an hour) |
| Recorded messages replayed two hours later | rejected | rejected |
| One message in ten lost, real sweep | lockdown in every run; Venus not connected | lockdown in every run; Venus warned in 98%; the loss itself flagged in every run |

### The quorum setting

The default is **two witnesses to seal a visitor, two Hercules to lock down** ("2 / 2").
It was chosen from this comparison:

| Setting (seal / lockdown) | One stolen key | Two stolen keys | Real sweep of 3 sites | Real sweep of 2 sites | Lone attacker on 1 site |
|---|---|---|---|---|---|
| 1 / 2 | 200 innocents sealed 1 h | false lockdown, 400 sealed 1 h | caught | caught | sealed |
| **2 / 2 (default)** | **nothing** | false lockdown, 200 sealed 1 h | caught | caught | watched |
| 3 / 3 | nothing | nothing | caught | **missed** | watched |

What 2 / 2 costs, measured:

- **A lone attacker who touches one Hercules is watched, not sealed.** He is sealed as
  soon as a second witness appears: a second Hercules (sealed in every run), or
  something Judith sees him do herself (sealed in every run). Judith's own sighting
  alone, with no Hercules report, seals nobody.
- **Fewer swarm identities are sealed from intel alone**, because only those seen by two
  sites qualify: about 20 of 40 in a three-site sweep and 10 of 40 in a two-site sweep,
  against 35 and 30 with a quorum of one. The lockdown itself still fires in every run,
  and in a lockdown Judith's own rules take over.

What 2 / 2 does not fix:

- **Two stolen keys still win.** Used together they cause a false lockdown, arm Venus
  falsely, and get 200 innocent shoppers sealed for an hour. Only 3 / 3 stopped that,
  and 3 / 3 missed every two-site sweep.
- **"Something Judith sees herself" must be something shoppers rarely do.** An attacker
  with one stolen key can name an innocent shopper and wait. If that shopper then does
  whatever counts as Judith's own sighting, the two together seal him for an hour. In
  the front door a sighting is a Spider flag, going two levels into the bait, or using
  a fake key: things an ordinary visitor does not do. A shared address that the owner
  has not listed can still trip the Spider.

### Other things the test showed

- **The silence alarm waits five missed heartbeats (160 seconds).** At three (100
  seconds), with one message in ten lost and nobody attacking, a false "silent" flag
  appeared in about one run in five. At five there were none in 50 runs, at the cost
  of noticing a real cut a minute later.
- **The shared-address rule only works for addresses the owner has listed.** An
  unlisted shared address behaves like the "rule off" row above.
- **A cut-off Judith knows she is blind but still cannot see the attack.** The flag is
  for people; nothing automatic follows from it yet.

## Not done, and not covered by these tests

- A real network. Everything so far ran between processes on one machine.
- Key rotation and revocation. To replace a key today, edit every receiver's settings
  and restart it.
- A sender that loses its message numbers (its folder is wiped) must be given a new
  name and key; otherwise receivers take its restart for a sender telling two stories.
- The signature code in `darwin/ed25519.py` matches the standard's examples and the
  `cryptography` package on every case tried, but it has had no outside review, and
  the built-in signer's timing depends on the key.
- The demonstration shop is not on this channel.
- The kit's sightings are a witness, so a stolen kit key together with one stolen
  Hercules key can get visitors reported, as two stolen Hercules keys can. A kit names
  at most 200 addresses an hour, a sighting counts for ten minutes, and
  `"policy": {"peer_sightings": false}` on Judith refuses them. On the open internet a
  kit's decoy ports are touched all day, so with sightings on, any scanner that also
  visits one decoy farm is reported when it reaches the site. That is accurate, and on
  a busy address it is frequent.
- Encryption. Messages are signed, not secret.
- An attacker who controls the clock of a receiver.
- Whether several Hercules sites are truly independent. Sites that share a host or an
  operator share their fate, and a quorum of them proves little.
- Fake-key reports are accepted from a single sender. A deployment must make sure a
  fake key can never collide with a genuine one.
- Venus on phones is still a model. The second receiver here is the tripwire kit on a
  computer. Many Venus phones relaying to each other and acting as independent
  witnesses is phase 4.
