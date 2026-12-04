"""
The channel's signature: Ed25519 AND a hash-based signature, both required.

    secret = generate()                  32 random bytes: keep private
    public = public_key(secret)          96 bytes: hand to receivers
    sig    = sign(secret, message)       49,920 bytes
    ok     = verify(public, message, sig)

Why two. Ed25519 (darwin/ed25519.py) is small, fast and well studied, but a large
quantum computer would break it. SLH-DSA (darwin/slhdsa.py) rests only on SHA-2, so
no known quantum attack touches it, but this project's copy of it is new code that
nobody outside has reviewed. A message is accepted only if BOTH signatures are good,
so forging one takes breaking both: the channel is never weaker than it was with
Ed25519 alone, whatever turns out to be wrong with the new part, and it stays
unforgeable if Ed25519 falls, as long as the new part is right.

The hash-based half is SLH-DSA-SHA2-256f, the highest security category in FIPS 205.

One secret, two keys. The 32-byte secret in a plant's `comms_key` file is a seed.
Each half's key is derived from it under its own label, so learning one half's key
says nothing about the seed or the other half.

Both halves sign the same thing: a label, the signer's whole public key, and the
message. Including the public key means a signature made under one pair of keys
cannot be presented as belonging to another.

What this costs, measured in plain Python on one core of a small server: about 0.2
seconds to sign, about 5 milliseconds to check, and 50 KB per signature. Hash-based
signing is hedged (fresh randomness in every signature), so signing the same message
twice gives two different, equally valid signatures.
"""
import functools
import hashlib

from darwin import ed25519, slhdsa

PARAMETERS = slhdsa.SHA2_256F
NAME = "ed25519+slh-dsa-sha2-256f"
CONTEXT = b"darwin-channel-v2"
SECRET_BYTES = 32
PUBLIC_BYTES = 32 + PARAMETERS.public_bytes               # 96
SIGNATURE_BYTES = 64 + PARAMETERS.signature_bytes         # 49,920


def generate() -> bytes:
    return ed25519.generate()


@functools.lru_cache(maxsize=64)
def _keys(secret: bytes):
    """(Ed25519 secret, SLH-DSA secret key, the 96-byte public key) for a 32-byte seed."""
    if len(secret) != SECRET_BYTES:
        raise ValueError("a channel secret is 32 bytes")
    ed_secret = hashlib.shake_256(b"darwin channel key v2: ed25519" + secret).digest(32)
    slh_seed = hashlib.shake_256(b"darwin channel key v2: slh-dsa-sha2-256f" + secret).digest(3 * PARAMETERS.n)
    slh_secret, slh_public = slhdsa.keygen(PARAMETERS, slh_seed)
    return ed_secret, slh_secret, ed25519.public_key(ed_secret) + slh_public


def public_key(secret: bytes) -> bytes:
    return _keys(secret)[2]


def _bound(public: bytes, message: bytes) -> bytes:
    return CONTEXT + b"\x00" + public + message


def sign(secret: bytes, message: bytes) -> bytes:
    ed_secret, slh_secret, public = _keys(secret)
    bound = _bound(public, message)
    return ed25519.sign(ed_secret, bound) + slhdsa.sign(slh_secret, bound, CONTEXT, PARAMETERS)


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """True only if both halves are good. The quick half is checked first, so most forgeries cost little."""
    if len(public) != PUBLIC_BYTES or len(signature) != SIGNATURE_BYTES:
        return False
    bound = _bound(public, message)
    if not ed25519.verify(public[:32], bound, signature[:64]):
        return False
    return slhdsa.verify(public[32:], bound, signature[64:], CONTEXT, PARAMETERS)
