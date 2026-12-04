# Security policy

The Darwin System is a research prototype. It has been tested only in simulations,
including live red-team attacks by Claude Opus 5.5 (medium effort) and Claude Fable 5.2 agents. It has not
been tested on production systems, and it is not hardened for exposure to the internet.

## Reporting a vulnerability

Please report security problems privately. Do not open a public issue.

- **Preferred:** use GitHub's private vulnerability reporting for this repository
  (the **Security** tab, then **Report a vulnerability**).
- **Email:** ainzgown5150@gmail.com

Please include what you found, how to reproduce it, and what an attacker could do with
it. You should get a reply within 7 days. This is a small volunteer project, so fixes
may take time; we will tell you what we plan to do and credit you if you would like.

## What counts

Reports we especially want:

- a way for a trap to harm a real visitor: sealing people, serving them fake pages,
  trapping a real search crawler, or leaking visitor data
- a way to forge, replay or tamper with intel messages between the plants
- a way to use a Darwin server to attack a third party, or to reach anything on the
  host beyond the fake content it is meant to serve
- an injection or memory-exhaustion problem in the servers
- in the phase 3 channel (`darwin/comms.py`, `darwin/comms_net.py`, `darwin/sigs.py`,
  `darwin/ed25519.py`, `darwin/slhdsa.py`):
  a forged or altered message being accepted, a receiver learning to forge, a way to
  block or silence the channel without a flag, a way to bury real alerts under flags,
  or any fault in the signature code
- in the front door: a way to make it change, drop or misroute a real visitor's request
  or the site's answer, to make it reach anything other than the configured site, to
  make it believe a forged visitor address, or to exhaust it with little effort
- in the tripwire kit: a way to make it overwrite or delete a file that is not one of
  its decoys, to make it record a password typed into the decoy page, to inject content
  into an alert, or to silence it without administrator rights on the machine

A new way for an attacker to recognise or avoid the traps is welcome too, but it is
research feedback and not a vulnerability: please open a normal issue or discussion.

## Known limits

These are documented in the README and are not new findings: the dashboard and stats
ports have no login and rely on being bound to localhost; per-visitor state is kept in
memory without a size limit; the entry puzzle costs a bot only a fraction of a second;
all plants share one intel key unless a key per plant is set; intel is not encrypted;
the tripwire kit can be stopped by anyone with administrator rights on its machine.

## Out of scope

Anything that needs you to attack systems you do not own. See
[docs/RESPONSIBLE_USE.md](docs/RESPONSIBLE_USE.md).
