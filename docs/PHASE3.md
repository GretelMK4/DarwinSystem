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
  4. **Two public-key signatures on every message, both required** (`darwin/sigs.py`).
     One is Ed25519. The other is SLH-DSA, a hash-based signature that no known quantum
     attack touches, at the highest security level in its standard. A message is
     accepted only if both are good, so forging one takes breaking both. See
     [The signatures](#the-signatures) below. Nothing needs installing; the
     `cryptography` package, when present, makes the Ed25519 half faster and safer
     against timing attacks.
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

A public key is 192 characters. One of 64 characters is from before every message was
signed twice (3 December 2026) and is refused with a message saying so: print the
plant's key again and replace it in every receiver's settings. The private key file
itself does not need replacing.

## The signatures

Every message, every relay and every sighting carries two signatures over the same
bytes, and a receiver accepts it only if **both** are good.

| | Ed25519 | SLH-DSA-SHA2-256f | Together |
|---|---|---|---|
| Rests on | a problem a large quantum computer could solve | SHA-2 only | |
| Standard | RFC 8032 | FIPS 205, security category 5 (the highest) | |
| Public key | 32 bytes | 64 bytes | 96 bytes (192 characters) |
| Signature | 64 bytes | 49,856 bytes | 49,920 bytes |
| To sign | well under a millisecond | about 0.2 seconds | about 0.2 seconds |
| To check | well under a millisecond | about 5 milliseconds | about 5 milliseconds |

(Times are for the built-in code on one ordinary processor core.)

- **Why both.** The hash-based half is the one a quantum computer cannot break. It is
  also new code here that nobody outside the project has reviewed. With both required,
  a fault in the new half cannot make the channel weaker than Ed25519 alone was, and
  the channel stays unforgeable if Ed25519 falls, provided the new half is right.
- **Why this kind.** SLH-DSA is stateless. The other hash-based family (LMS, XMSS)
  keeps a counter and breaks completely if a counter value is ever used twice, which a
  restored backup or a copied folder will do. This project already asks people to
  handle one such counter with care (the message numbers); it should not hang its
  signatures on another.
- **One secret, two keys.** The 32-byte secret in a plant's `comms_key` file is a seed.
  Each half's key is derived from it under its own label. Both halves sign a label, the
  signer's whole public key and the message, so the halves of one plant's signature
  cannot be combined with another's.
- **No way back.** Messages are version 2. A receiver refuses version 1 (one Ed25519
  signature) outright; there is no setting that accepts it.
- **Checked against NIST's examples.** `darwin/slhdsa.py` reproduces NIST's published
  key generation, signing and verification examples byte for byte: all of them for the
  three fast SHA-2 parameter sets, and a sample for the three small ones. A sample is
  kept in `tests/data/` and run with the tests.
- **What it costs.** A farm signs one heartbeat every 30 seconds, and each receiver
  signs one relay per warning it hears. On the test server (two farms, two receivers)
  that is six signatures, about one second of one processor core, every 30 seconds
  (more on a slow rented core). Signing is done on
  the sending thread, never while a visitor's request or an incoming message waits.
- **What it does not do.** It does not hide anything: messages are still readable by
  whoever can see the network. It protects against forging, now and against a future
  quantum computer. And a key stolen from a machine is as good to a thief as before.

## The live trial

`python -m simulations.comms.live` (about a minute and a half). Three Hercules farms as
separate processes, the front door in front of a pretend site, and the tripwire kit,
all talking over real HTTP on one machine, with a "wire" between each pair that the
trial can cut. The channel's timings were shortened (a heartbeat a second, silence
after five). Run on 1 December 2026, and again on 3 December 2026 after every message
began carrying two signatures, each time with the `cryptography` back end and with the
built-in one: 8 of 8 steps as expected every time. The times below are from the
3 December runs (two processor cores).

| Step | What happened |
|---|---|
| Eight quiet seconds | Both receivers heard all three farms. No flags, no alerts |
| Outsider with no key: nonsense, a forged warning, an altered message, a replay, a forged relay | All ignored. Every reply was the same empty answer, so nothing is learned from them |
| **One stolen key**: a forged sweep warning and 500 innocent visitors named | No sweep alert; 0 of 500 treated as reported. People were told the sender's numbering had jumped and that it named too many visitors |
| A lone bot visits one decoy farm, then the real site, then explores Judith's bait | No alert on the farm's word alone. Alert, naming the visitor, once Judith had seen it herself |
| **A real sweep**: 30 bots work through two farms, one then visits the real site | Both receivers told a person within three seconds (2.5 to 2.9 s). The bot was recognised on arrival. The kit, now armed, raised a critical alert for one deleted decoy file |
| A network attacker cuts the path from one farm to Judith | Judith kept receiving that farm's warnings through the kit, and told a person the direct path was dropping messages (6.1 to 7.5 s) and had gone quiet (4.5 to 5.4 s) |
| The stolen key sends Judith and the kit different messages under one number | Each learned of the other copy through the relay. Both stopped believing that sender and told a person (the kit after about 3 s, Judith after about 6 s) |
| A farm's process is killed | Both receivers told a person after five missed heartbeats (5.3 to 5.6 s) |

The two-signature channel is slower in this trial than the Ed25519 one was (the sweep
alert took under a second before, and the relayed copies arrived at once). The trial
sends a heartbeat a second from three farms, and every one is signed by its farm and
again by each receiver that relays it, so the five processes spend most of two
processor cores signing and relays queue for a few seconds. At the real setting, one
heartbeat every 30 seconds, signing uses a few percent of one core and nothing queues.
A deployment with many more farms per receiver would feel this cost sooner.

The first run of this trial found a real fault. The stolen key's messages used numbers
far ahead of the genuine ones, the receiver reported every skipped number as a lost
message, and the flood used up the hourly alert allowance, so the alerts that mattered
never went out. A jump in the numbering is now one flag ("numbers jumped: a restart
that lost its place, or someone else using the key"), and lost messages are reported
once per sender, not once each.

## The model

`python -m simulations.models.comms` (50 runs per row; several minutes)

Five Hercules sites, Judith and Venus. Signatures are made and checked, but by default
only the Ed25519 half of each: this model is about the channel's rules, it sends tens
of thousands of messages, and the hash-based half would turn minutes into hours.
`--both-signatures` uses the real two-part signature (give it a small number of
runs). The live trial above and the tests always use both. The network, clock and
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
- Outside review of the signature code. `darwin/ed25519.py` matches the standard's
  examples and the `cryptography` package on every case tried, and `darwin/slhdsa.py`
  matches NIST's examples, but neither has been read by anyone outside the project.
  The built-in Ed25519 signer's timing depends on the key; the hash-based signer's
  timing has not been studied.
- A receiver spends about five milliseconds checking each message that carries a good
  Ed25519 signature, and almost nothing on one that does not. Whoever could forge
  Ed25519 signatures (a quantum computer) could not get a message accepted, but could
  make a receiver work. The per-address rate limit and `allow_from` bound this.
- The demonstration shop is not on this channel.
- The kit's sightings are a witness, so a stolen kit key together with one stolen
  Hercules key can get visitors reported, as two stolen Hercules keys can. A kit names
  at most 200 addresses an hour, a sighting counts for ten minutes, and
  `"policy": {"peer_sightings": false}` on Judith refuses them. On the open internet a
  kit's decoy ports are touched all day, so with sightings on, any scanner that also
  visits one decoy farm is reported when it reaches the site. That is accurate, and on
  a busy address it is frequent.
- Encryption. Messages are signed, not secret, and the quantum-resistant signature
  does not change that. If the channel is ever encrypted, the key exchange will need
  its own quantum-resistant method; a signature does not provide one.
- An attacker who controls the clock of a receiver.
- Whether several Hercules sites are truly independent. Sites that share a host or an
  operator share their fate, and a quorum of them proves little.
- Fake-key reports are accepted from a single sender. A deployment must make sure a
  fake key can never collide with a genuine one.
- Venus on phones is still a model. The second receiver here is the tripwire kit on a
  computer. Many Venus phones relaying to each other and acting as independent
  witnesses is phase 4.
