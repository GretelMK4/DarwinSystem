"""
Protected communication between the plants (roadmap phase 3, prototype).

This module is the message format and the receiver's judgement. It does no
networking: darwin/comms_net.py carries the messages over HTTP and connects
Hercules, Judith's front door and the tripwire kit (Venus on computers). The
demonstration shop still uses the older link in darwin/intel.py.

The design
  One-way channels. A Hercules only sends; Judith and Venus only receive from
  Hercules. Nothing flows back, so a compromised receiver cannot reach a sender.

  A key per Hercules. Every Hercules signs with its own private key.
  Receivers hold only the PUBLIC keys of the senders they approve. Whoever
  breaks into a receiver cannot forge a single message, and a stolen Hercules
  key forges that one Hercules and no other.

  Receivers act as watchers of what they are sent, in five ways:

  1. Corroboration decides the size of the response. By default nothing
     happens on one Hercules' word: sealing a visitor needs two witnesses
     (two Hercules, or one Hercules plus something the receiver saw for
     itself; see local_evidence), and a lockdown (Judith) or arming (Venus)
     needs two different Hercules to say "a swarm is sweeping". A visitor
     named by only one Hercules goes on a watch list.
     Hercules sites see different attackers, so reports that differ are
     normal: the test is whether a report is corroborated, never whether all
     reports match.

  2. Missing messages are evidence. Every sender numbers its messages and
     sends a heartbeat on a fixed beat. A gap in the numbers, or silence, is
     flagged. Blocking the alarm becomes an alarm.

  3. Judith and Venus pass each other the ORIGINAL signed messages, one way
     each, unchanged. Each checks the Hercules signature herself, so a
     compromised Judith cannot lie to Venus about what a Hercules said. A
     relayed message is never relayed again. Comparing the two views exposes
     a sender that told them different things under the same number, and a
     receiver whose own channel is being cut.

  4. Public-key signatures, two on every message and both required
     (darwin/sigs.py): Ed25519, and the hash-based SLH-DSA-SHA2-256f, which
     no known quantum attack touches. Forging a message takes breaking both.
     It works with nothing installed.

  5. Hercules reports what attackers choose to show it, so intel is bounded:
     seals earned from intel alone expire; on an address the owner has marked
     as shared by many people, intel only puts a visitor on a watch list; and
     each sender can name only so many visitors per hour.

Two streams per sender
  "warning"  surge reports and heartbeats: go to Judith and Venus
  "intel"    visitor identities and issued fake keys: go to Judith only.
             Venus runs on people's phones and has no need for visitor data.
  Each stream is numbered separately; heartbeats carry the intel number so
  Judith can tell when intel has gone missing.

Relays over a network are wrapped and signed by the receiver that passes them
on (wrap_relay / receive_relay), so a receiver knows which peer handed it a
message. The Hercules signature inside is still checked: a peer can pass on
only what a Hercules really signed.

Sightings. A peer that keeps decoys of its own (the tripwire kit and its decoy
ports) can also tell Judith which ADDRESSES touched them (wrap_sighting /
receive_sighting), signed with the peer's key. A sighting is one witness for
every visitor on that address, on the same terms as the Spider's own: it seals
nobody alone, it expires with the corroboration window, and a peer can name only
so many addresses an hour. Only a receiver that takes intel (Judith) accepts
sightings, and only from an approved peer.

What this does not do
  - It does not encrypt. Run it over TLS if the contents matter.
  - It does not survive two stolen Hercules keys at the default quorums: two
    keys used together can cause a false lockdown and get up to
    `sender_identity_cap` visitors sealed for `seal_ttl` seconds each.
  - Quorums only mean something if the Hercules sites are independent:
    different hosts, different keys, different operators if possible.
  - Fake-key ("token") reports are accepted from a single sender. A real
    deployment must make sure a token can never collide with a genuine key.
  - A peer's sighting is a witness, so a stolen peer key together with ONE
    stolen Hercules key can get visitors sealed (as two Hercules keys can).
    Set the policy's peer_sightings to false to refuse sightings.
"""
import collections
import hashlib
import json

import base64
import binascii

from darwin import sigs

STREAMS = ("warning", "intel")
KINDS = {"surge": "warning", "heartbeat": "warning", "intel": "intel"}
MAX_GAP = 50                      # a jump in the numbering larger than this is flagged as a jump, not as
                                  # that many lost messages
MAX_TOKENS = 100_000              # fake keys remembered
MAX_PER_MESSAGE = 500             # identities or fake keys read from one message
MAX_SIGHTINGS = 50                # addresses read from one sighting
VERSION = 2                       # 2: two signatures on every message (darwin/sigs.py). 1 (Ed25519 alone) is refused.


def _encode(signature: bytes) -> str:
    return base64.b64encode(signature).decode()


def _decode(text) -> bytes:
    """A signature from a message. Raises ValueError unless it is base64 of exactly the right length."""
    if not isinstance(text, str) or len(text) != 4 * ((sigs.SIGNATURE_BYTES + 2) // 3):
        raise ValueError("not a signature")
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error:
        raise ValueError("not a signature")


def _canonical(env) -> bytes:
    body = {k: env[k] for k in ("v", "sender", "stream", "seq", "ts", "kind", "payload")}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def digest(env) -> str:
    return hashlib.sha256(_canonical(env)).hexdigest()


def wrap_relay(name, secret, env, now) -> dict:
    """A receiver passing an original message to its peer: {"relay", "ts", "env", "sig"}, signed by the relayer."""
    body = json.dumps({"relay": name, "ts": float(now), "digest": digest(env)}, sort_keys=True,
                      separators=(",", ":")).encode()
    return {"relay": name, "ts": float(now), "env": env, "sig": _encode(sigs.sign(secret, body))}


def _sighting_body(name, ts, addresses) -> bytes:
    return json.dumps({"sighting": name, "ts": float(ts), "addresses": addresses}, sort_keys=True,
                      separators=(",", ":")).encode()


def wrap_sighting(name, secret, addresses, now) -> dict:
    """A peer telling Judith which addresses touched its own decoys: {"sighting", "ts", "addresses", "sig"}."""
    addresses = sorted({str(a) for a in addresses})[:MAX_SIGHTINGS]
    return {"sighting": name, "ts": float(now), "addresses": addresses,
            "sig": _encode(sigs.sign(secret, _sighting_body(name, now, addresses)))}


class Sender:
    """One Hercules: its own key, its own message numbers.

    `secret` is the 32-byte channel secret (a new one is made if omitted). `seq` restores the message
    numbers after a restart and `on_seq(numbers)` is called whenever they change, so they can be saved:
    a sender that starts again from 1 would repeat numbers it has already used, which receivers treat
    as telling two stories."""

    def __init__(self, sender_id, secret=None, seq=None, on_seq=None):
        self.id = sender_id
        self._secret = secret or sigs.generate()
        self._public = sigs.public_key(self._secret)
        self._seq = {s: int((seq or {}).get(s, 0)) for s in STREAMS}
        self._on_seq = on_seq

    @property
    def public_key(self) -> str:
        return self._public.hex()

    def _message(self, kind, payload, now, seq=None):
        stream = KINDS[kind]
        if seq is None:
            self._seq[stream] += 1
            seq = self._seq[stream]
            if self._on_seq:
                self._on_seq(dict(self._seq))
        env = {"v": VERSION, "sender": self.id, "stream": stream, "seq": seq, "ts": float(now),
               "kind": kind, "payload": payload}
        env["sig"] = _encode(sigs.sign(self._secret, _canonical(env)))
        return env

    def surge(self, now, targets=()):
        return self._message("surge", {"targets": sorted(targets)}, now)

    def heartbeat(self, now):
        return self._message("heartbeat", {"intel_seq": self._seq["intel"]}, now)

    def intel(self, now, identities=(), tokens=()):
        return self._message("intel", {"identities": list(identities), "tokens": list(tokens)}, now)


class Policy:
    def __init__(self, **over):
        self.max_age = 120.0              # seconds a message stays acceptable
        self.heartbeat_every = 30.0
        self.silence_after = 160.0        # no direct heartbeat for this long (five missed beats) = flag
        self.gap_grace = 45.0             # how long a missing number may stay missing before a flag
        self.corroboration_window = 600.0 # reports this close together support each other
        self.seal_quorum = 2              # different witnesses needed to seal one visitor
        self.lockdown_quorum = 2          # different Hercules needed for lockdown / arming
        self.seal_ttl = 3600.0            # an intel seal lasts this long
        self.lockdown_ttl = 1800.0
        self.sender_identity_cap = 200    # visitors one sender may name per hour
        self.peer_sightings = True        # a peer's sighting of an address counts as one witness
        self.peer_address_cap = 200       # addresses one peer may name per hour
        self.shared_rule = True           # intel alone never seals on a shared address
        for k, v in over.items():
            if not hasattr(self, k):
                raise TypeError(f"unknown policy setting: {k}")
            setattr(self, k, v)


class Receiver:
    """
    Judith or Venus. Give it the public keys of the Hercules it approves and call
    receive() for every message, tick() regularly, and relay_out() to feed the peer.

    Results are in:
      actions   what this receiver decided ({"t", "action", "subject", "support"})
      flags     what looks wrong with the communication itself
      sealed    identity -> expiry time     watch: identities being watched
      lockdown_until
    """

    def __init__(self, name, approved, streams=STREAMS, policy=None, is_shared=None, peers=None,
                 on_action=None, on_flag=None):
        """`approved`: {sender name: public key hex}. `peers`: {peer name: public key hex} of the receivers
        allowed to relay to this one. `on_action(action)` and `on_flag(flag)` are called for each new one."""
        self.name = name
        self.policy = policy or Policy()
        self.streams = tuple(streams)
        self._keys = {sid: self._public(pk) for sid, pk in approved.items()}
        self._peers = {pid: self._public(pk) for pid, pk in (peers or {}).items()}
        self._on_action, self._on_flag = on_action, on_flag
        self._is_shared = is_shared or (lambda address: False)
        self._based = set()                               # (sender, stream) whose numbering has a starting point
        self._addr = collections.defaultdict(dict)        # address -> {witness: time}: seen misbehaving by this
                                                          # receiver itself ("local:...") or by a peer ("peer:...")
        self._peer_named = collections.defaultdict(collections.deque)   # peer -> times it named an address
        self._sightings = {}                              # signature of a sighting already read -> its time
        self._seen = {}                                   # (sender, stream, seq) -> (digest, message time, signature)
        self._high = collections.defaultdict(int)         # (sender, stream) -> highest number seen
        self._missing = {}                                # (sender, stream, seq) -> time first noticed missing
        self._last_direct = {}                            # sender -> time of last direct message
        self._silent = set()
        self._distrusted = set()
        self._surge = {}                                  # sender -> time of latest surge report
        self._ident = collections.defaultdict(dict)       # identity -> {sender: time}
        self._named = collections.defaultdict(collections.deque)   # sender -> times it named a visitor
        self._to_relay = []
        self._relay_only = {}                             # (sender, stream, seq) -> when a relayed copy arrived first
        self._elevated_at = None
        self._flagged = set()
        self.tokens = set()
        self.actions, self.flags = [], []
        self.sealed, self.watch = {}, set()
        self.lockdown_until = 0.0
        self.rejected = collections.Counter()
        self.started = None

    @staticmethod
    def _public(hex_key) -> bytes:
        try:
            raw = bytes.fromhex(hex_key)
        except (TypeError, ValueError):
            raw = b""
        if len(raw) == 32:
            raise ValueError("this is a public key from before the channel signed every message twice. Print "
                             "the plant's new key with `python -m darwin.comms_net key <folder>` and use that")
        if len(raw) != sigs.PUBLIC_BYTES:
            raise ValueError(f"a public key is {2 * sigs.PUBLIC_BYTES} hexadecimal characters")
        return raw

    # ---------- bookkeeping ----------

    def _flag(self, now, kind, subject, detail, once=True):
        if once and (kind, subject) in self._flagged:
            return
        self._flagged.add((kind, subject))
        self.flags.append({"t": now, "flag": kind, "subject": subject, "detail": detail})
        if self._on_flag:
            self._on_flag(self.flags[-1])

    def _act(self, now, action, subject, support):
        self.actions.append({"t": now, "action": action, "subject": subject, "support": sorted(support)})
        if self._on_action:
            self._on_action(self.actions[-1])

    def _reject(self, reason):
        self.rejected[reason] += 1
        return "rejected: " + reason

    # ---------- receiving ----------

    def receive(self, env, now, relayed_by=None):
        """Take one message. `relayed_by` names the peer that passed it on, if it did not come directly."""
        if self.started is None:
            self.started = now
        try:
            sender, stream, seq, ts, kind = env["sender"], env["stream"], env["seq"], float(env["ts"]), env["kind"]
            payload, sig = env["payload"], _decode(env["sig"])
            if not (isinstance(seq, int) and not isinstance(seq, bool) and seq > 0 and isinstance(payload, dict)
                    and isinstance(sender, str) and isinstance(kind, str) and env["v"] == VERSION):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            return self._reject("malformed")
        key = self._keys.get(sender)
        if key is None:
            return self._reject("sender not approved")
        if KINDS.get(kind) != stream or stream not in self.streams:
            return self._reject("wrong stream")
        if abs(now - ts) > self.policy.max_age:
            return self._reject("stale")
        d = digest(env)
        known, _, known_sig = self._seen.get((sender, stream, seq), (None, 0, None))
        sig_mark = hashlib.sha256(sig).digest()         # a signature is 50 KB: remember its fingerprint
        if not (known == d and known_sig == sig_mark) and not sigs.verify(key, _canonical(env), sig):
            return self._reject("bad signature")      # (an exact repeat, signature included, was checked before)

        if known is not None:
            if known != d:                 # same sender, same number, different content: it told two stories
                self._distrusted.add(sender)
                self._flag(now, "equivocation", sender,
                           f"two different messages numbered {stream} #{seq}; this sender is no longer trusted")
                self._recount(now)
            elif relayed_by is None:       # the direct copy of something a relay delivered first
                self._relay_only.pop((sender, stream, seq), None)
                self._last_direct[sender] = now
            return "duplicate"
        self._seen[(sender, stream, seq)] = (d, ts, sig_mark)
        self._track_numbers(sender, stream, seq, now, relayed_by)
        if relayed_by is None:
            self._last_direct[sender] = now
            if sender in self._silent:
                self._silent.discard(sender)
                self._flagged.discard(("silent", sender))
            if stream == "warning":
                self._to_relay.append(env)
        if sender in self._distrusted:
            return "accepted (sender distrusted: ignored)"

        if kind == "heartbeat":
            claimed = payload.get("intel_seq", 0)
            if "intel" in self.streams and isinstance(claimed, int):
                high = self._high[(sender, "intel")]
                if (sender, "intel") not in self._based:
                    self._based.add((sender, "intel"))      # first word on this: nothing to compare with yet
                elif claimed - high > MAX_GAP:
                    self._flag(now, "jump", f"{sender} intel", f"intel numbering from {sender} jumped from "
                               f"#{high} to #{claimed}")
                else:
                    for n in range(high + 1, claimed + 1):
                        self._missing.setdefault((sender, "intel", n), now)
                self._high[(sender, "intel")] = max(high, claimed)
        elif kind == "surge":
            self._surge[sender] = now
            self._decide_surge(now)
        elif kind == "intel":
            self._take_intel(sender, payload, now)
        return "accepted"

    def _track_numbers(self, sender, stream, seq, now, relayed_by):
        self._missing.pop((sender, stream, seq), None)
        if relayed_by is not None:
            self._relay_only[(sender, stream, seq)] = (now, relayed_by)   # flagged in tick() if no direct copy follows
        high = self._high[(sender, stream)]
        if (sender, stream) not in self._based:
            # The first this receiver has heard of this sender's numbering. Whatever came before (the
            # receiver was not running yet, or has just been restarted) is not a loss it can know about.
            self._based.add((sender, stream))
        elif seq - high - 1 > MAX_GAP:
            # a restart that lost its numbers, or someone else using the key: say so once, and do not
            # report every skipped number as a lost message (that would bury people in flags)
            self._flag(now, "jump", f"{sender} {stream}", f"{stream} numbering from {sender} jumped from "
                       f"#{high} to #{seq}")
        else:
            for n in range(high + 1, seq):
                self._missing.setdefault((sender, stream, n), now)
        self._high[(sender, stream)] = max(high, seq)

    def _take_intel(self, sender, payload, now):
        p = self.policy
        named = self._named[sender]
        while named and now - named[0] > 3600.0:
            named.popleft()
        tokens, identities = payload.get("tokens", []), payload.get("identities", [])
        for tok in (tokens if isinstance(tokens, list) else [])[:MAX_PER_MESSAGE]:
            if isinstance(tok, str) and 0 < len(tok) <= 128 and len(self.tokens) < MAX_TOKENS:
                self.tokens.add(tok)
        for ident in (identities if isinstance(identities, list) else [])[:MAX_PER_MESSAGE]:
            if not isinstance(ident, str) or not 0 < len(ident) <= 400:
                continue
            if len(named) >= p.sender_identity_cap:
                self._flag(now, "over_cap", sender,
                           f"named more than {p.sender_identity_cap} visitors in an hour; the rest are ignored")
                break
            named.append(now)
            self._ident[ident][sender] = now
            self._decide_identity(ident, now)

    def receive_relay(self, wrapper, now):
        """Take a message that a peer passed on (see wrap_relay). The peer must be approved and its
        signature good; then the original message inside is judged exactly as if it had come directly,
        except that it is marked as relayed."""
        try:
            name, ts, env, sig = wrapper["relay"], float(wrapper["ts"]), wrapper["env"], _decode(wrapper["sig"])
            if not isinstance(env, dict) or not isinstance(name, str):
                raise ValueError
            body = json.dumps({"relay": name, "ts": ts, "digest": digest(env)}, sort_keys=True,
                              separators=(",", ":")).encode()
        except (KeyError, TypeError, ValueError):
            return self._reject("malformed relay")
        key = self._peers.get(name)
        if key is None:
            return self._reject("relay not approved")
        if abs(now - ts) > self.policy.max_age:
            return self._reject("stale relay")
        if not sigs.verify(key, body, sig):
            return self._reject("bad relay signature")
        return self.receive(env, now, relayed_by=name)

    def receive_sighting(self, wrapper, now):
        """Take a peer's word that these addresses touched its decoys (see wrap_sighting). Each address
        gains the witness "peer:<name>" for the corroboration window, counted for every visitor identity
        on that address that has been or is later reported."""
        p = self.policy
        try:
            name, ts, addresses = wrapper["sighting"], float(wrapper["ts"]), wrapper["addresses"]
            sig = _decode(wrapper["sig"])
            if not (isinstance(name, str) and isinstance(addresses, list) and 0 < len(addresses) <= MAX_SIGHTINGS
                    and all(isinstance(a, str) and 0 < len(a) <= 64 and "|" not in a for a in addresses)):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            return self._reject("malformed sighting")
        if not p.peer_sightings or "intel" not in self.streams:
            return self._reject("sightings not taken")
        key = self._peers.get(name)
        if key is None:
            return self._reject("sighting peer not approved")
        if abs(now - ts) > p.max_age:
            return self._reject("stale sighting")
        sig_mark = hashlib.sha256(sig).digest()
        if sig_mark in self._sightings:
            return "duplicate"
        if not sigs.verify(key, _sighting_body(name, ts, addresses), sig):
            return self._reject("bad sighting signature")
        self._sightings[sig_mark] = ts
        named = self._peer_named[name]
        while named and now - named[0] > 3600.0:
            named.popleft()
        for address in addresses:
            if len(named) >= p.peer_address_cap:
                self._flag(now, "over_cap", name,
                           f"named more than {p.peer_address_cap} addresses in an hour; the rest are ignored")
                break
            named.append(now)
            self._witness_address(address, "peer:" + name, min(now, ts), now)
        return "accepted"

    def _witness_address(self, address, witness, seen, now):
        self._addr[address][witness] = seen
        for ident in [i for i in self._ident if i.split("|", 1)[0] == address]:
            self._decide_identity(ident, now)

    def _reports(self, ident) -> dict:
        """Everything said about a visitor: reports that name it, and witnesses of its address."""
        on_address = self._addr.get(ident.split("|", 1)[0])
        return dict(on_address, **self._ident[ident]) if on_address else self._ident[ident]

    def local_evidence(self, identity, now):
        """
        The receiver saw this visitor do something suspicious ITSELF (not enough to seal on its own).
        That counts as one witness, so one Hercules report plus the receiver's own eyes can seal.
        It cannot be forged over the network: only the receiver's own code calls this.
        """
        self._ident[identity]["local:" + self.name] = now
        self._decide_identity(identity, now)

    def local_evidence_address(self, address, now):
        """The same, when the receiver only knows the ADDRESS that misbehaved (the Spider's ledger is per
        address). It counts for every visitor identity on that address that a Hercules has reported or
        reports within the corroboration window."""
        self._witness_address(address, "local:" + self.name, now, now)

    # ---------- deciding ----------

    def _support(self, reports, now):
        w = self.policy.corroboration_window
        return {s for s, t in reports.items() if now - t <= w and s not in self._distrusted}

    def _decide_identity(self, ident, now):
        p = self.policy
        support = self._support(self._reports(ident), now)
        address = ident.split("|", 1)[0]
        if p.shared_rule and self._is_shared(address):
            if ident not in self.watch:
                self.watch.add(ident)
                self._act(now, "watch (shared address: intel alone never seals)", ident, support)
            return
        if len(support) >= p.seal_quorum:
            if self.sealed.get(ident, 0) <= now:
                self._act(now, "seal", ident, support)
            self.sealed[ident] = now + p.seal_ttl
        elif ident not in self.watch:
            self.watch.add(ident)
            self._act(now, "watch (not yet corroborated)", ident, support)

    def _decide_surge(self, now):
        support = self._support(self._surge, now)
        if len(support) >= self.policy.lockdown_quorum:
            if self.lockdown_until <= now:
                self._act(now, "lockdown" if "intel" in self.streams else "arm", "all", support)
            self.lockdown_until = now + self.policy.lockdown_ttl
        elif support and (self._elevated_at is None or now - self._elevated_at > self.policy.corroboration_window):
            self._elevated_at = now
            self._act(now, "elevated (surge not yet corroborated)", "all", support)

    def _recount(self, now):
        """A sender was just distrusted: withdraw whatever rested on its word alone."""
        if len(self._support(self._surge, now)) < self.policy.lockdown_quorum and self.lockdown_until > now:
            self.lockdown_until = now
            self._act(now, "lockdown withdrawn (support came from a distrusted sender)", "all", [])
        for ident in [i for i, until in self.sealed.items() if until > now]:
            if len(self._support(self._reports(ident), now)) < self.policy.seal_quorum:
                self.sealed[ident] = now
                self._act(now, "seal withdrawn (support came from a distrusted sender)", ident, [])

    # ---------- the slow cycle ----------

    def tick(self, now):
        """Look for what has NOT arrived: gaps in the numbering and senders gone quiet."""
        if self.started is None:
            self.started = now
        p = self.policy
        lost = collections.defaultdict(list)
        for (sender, stream, seq), since in list(self._missing.items()):
            if now - since > p.gap_grace:
                del self._missing[(sender, stream, seq)]
                lost[(sender, stream)].append(seq)
        for (sender, stream), numbers in lost.items():        # one flag per sender and stream per pass
            numbers.sort()
            which = f"#{numbers[0]}" if len(numbers) == 1 else f"{len(numbers)} messages (#{numbers[0]} to #{numbers[-1]})"
            self._flag(now, "gap", f"{sender} {stream} #{numbers[0]}",
                       f"{stream} {which} from {sender} never arrived", once=True)
        for (sender, stream, seq), (since, via) in list(self._relay_only.items()):
            if now - since > p.gap_grace:
                del self._relay_only[(sender, stream, seq)]
                self._flag(now, "missing_direct", sender,
                           f"{stream} #{seq} from {sender} reached {self.name} only through {via}: "
                           "the direct channel dropped it")
        for sender in self._keys:
            last = self._last_direct.get(sender, self.started)
            if now - last > p.silence_after and sender not in self._silent:
                self._silent.add(sender)
                self._flag(now, "silent", sender, f"nothing direct from {sender} for {now - last:.0f} s")
        if self._keys and len(self._silent) == len(self._keys):
            self._flag(now, "blind", self.name, "every approved sender is silent: assume the channel is cut")
        elif ("blind", self.name) in self._flagged:
            self._flagged.discard(("blind", self.name))
        # forget what can no longer matter, so a long-running receiver does not grow without limit
        for key in [k for k, (_, ts, _s) in self._seen.items() if now - ts > 2 * p.max_age]:
            del self._seen[key]
        keep = max(p.corroboration_window, p.seal_ttl)
        for ident in [i for i, reports in self._ident.items() if all(now - t > keep for t in reports.values())]:
            del self._ident[ident]
            self.watch.discard(ident)
            self.sealed.pop(ident, None)
        for address, seen in list(self._addr.items()):
            for witness in [w for w, t in seen.items() if now - t > p.corroboration_window]:
                del seen[witness]
            if not seen:
                del self._addr[address]
        for sig in [s for s, ts in self._sightings.items() if now - ts > 2 * p.max_age]:
            del self._sightings[sig]

    def is_sealed(self, identity, now) -> bool:
        return self.sealed.get(identity, 0) > now

    def in_lockdown(self, now) -> bool:
        return self.lockdown_until > now

    # ---------- relaying to the peer ----------

    def relay_out(self):
        """Original signed warning-stream messages this receiver got DIRECTLY, for the peer. Never re-relays."""
        out, self._to_relay = self._to_relay, []
        return out
