"""
The Darwin tripwire kit: decoy files, a decoy sign-in server and alerts, for
one ordinary computer or file server.

It is the small, installable part of the Darwin idea: things nobody has a
reason to touch, wired to a bell. Decoy files are Venus's trigger hairs, the
decoy server is a one-machine Hercules, and the two are linked: each decoy
file holds a login that exists nowhere else, so when it is tried on the decoy
server the alert names the file that was read.

    python -m darwin.tripwire init  ~/tripwire --folder ~/Documents
    python -m darwin.tripwire plant ~/tripwire
    python -m darwin.tripwire test  ~/tripwire
    python -m darwin.tripwire run   ~/tripwire

See docs/TRIPWIRE.md for the setup guide and the limits. Research prototype:
tested on Linux in simulations only. It detects and alerts; it does not block,
quarantine or restore anything, and it is not a replacement for backups,
patching or sign-ins that cannot be phished.
"""
from darwin.tripwire.kit import Kit, default_config, load_config, ConfigError

__all__ = ["Kit", "default_config", "load_config", "ConfigError"]
