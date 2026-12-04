"""
Ed25519 signatures for the phase 3 channel, with nothing to install.

Python's standard library cannot make public-key signatures, and the phase 3
design depends on them: a receiver must be able to check a message without
holding anything that could forge one. This module gives the channel one small
interface:

    secret = generate()                  32 random bytes: keep private
    public = public_key(secret)          32 bytes: hand to receivers
    sig    = sign(secret, message)       64 bytes
    ok     = verify(public, message, sig)

Two back ends, chosen automatically (BACKEND says which):

  "cryptography"   used when the `cryptography` package is installed. Fast and
                   written to resist timing attacks. Install it for anything
                   beyond a trial: pip install cryptography
  "pure"           the reference algorithm from RFC 8032, section 6, in plain
                   Python. It gives the same signatures (the tests check it
                   against the RFC's own examples and against the package),
                   but it is slow (several milliseconds per operation) and its
                   running time depends on the secret key. Someone who can
                   time many signing operations very precisely might learn
                   the key. Checking signatures involves no secret, so
                   receivers are not affected.

The channel never uses this alone: every message also carries a hash-based
signature, and both must be good (darwin/sigs.py). This code and darwin/slhdsa.py
are the only cryptography in the project that is not a call into the standard
library, and neither has had an outside review.
"""
import hashlib
import os
import secrets

try:
    if os.environ.get("DARWIN_ED25519") == "pure":       # force the built-in code (for testing it)
        raise ImportError
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
    BACKEND = "cryptography"
except ImportError:                                  # pragma: no cover - depends on the environment
    BACKEND = "pure"

# ---------- RFC 8032 reference algorithm ----------

_p = 2 ** 255 - 19
_q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _p - 2, _p)


_d = -121665 * _inv(121666) % _p
_sqrt_m1 = pow(2, (_p - 1) // 4, _p)


def _sha512_modq(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _q


def _add(P, Q):
    A, B = (P[1] - P[0]) * (Q[1] - Q[0]) % _p, (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C, D = 2 * P[3] * Q[3] * _d % _p, 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p != 0:
        x = x * _sqrt_m1 % _p
    if (x * x - x2) % _p != 0:
        return None
    if (x & 1) != sign:
        x = _p - x
    return x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _compress(P):
    zinv = _inv(P[2])
    x, y = P[0] * zinv % _p, P[1] * zinv % _p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decompress(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def _expand(secret):
    h = hashlib.sha512(secret).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def pure_public_key(secret: bytes) -> bytes:
    return _compress(_mul(_expand(secret)[0], _G))


def pure_sign(secret: bytes, message: bytes) -> bytes:
    a, prefix = _expand(secret)
    A = _compress(_mul(a, _G))
    r = _sha512_modq(prefix + message)
    Rs = _compress(_mul(r, _G))
    h = _sha512_modq(Rs + A + message)
    return Rs + ((r + h * a) % _q).to_bytes(32, "little")


def pure_verify(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    A, R = _decompress(public), _decompress(signature[:32])
    if A is None or R is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _q:
        return False
    h = _sha512_modq(signature[:32] + public + message)
    return _equal(_mul(s, _G), _add(R, _mul(h, A)))


# ---------- the interface the channel uses ----------

def generate() -> bytes:
    return secrets.token_bytes(32)


def _check_secret(secret):
    if not isinstance(secret, (bytes, bytearray)) or len(secret) != 32:
        raise ValueError("an Ed25519 secret key is exactly 32 bytes")


def public_key(secret: bytes) -> bytes:
    _check_secret(secret)
    if BACKEND == "cryptography":
        return Ed25519PrivateKey.from_private_bytes(bytes(secret)).public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pure_public_key(bytes(secret))


def sign(secret: bytes, message: bytes) -> bytes:
    _check_secret(secret)
    if BACKEND == "cryptography":
        return Ed25519PrivateKey.from_private_bytes(bytes(secret)).sign(message)
    return pure_sign(bytes(secret), message)


def verify(public: bytes, message: bytes, signature: bytes) -> bool:
    """True only for a valid signature. Never raises on malformed input."""
    if not (isinstance(public, (bytes, bytearray)) and isinstance(signature, (bytes, bytearray))):
        return False
    if len(public) != 32 or len(signature) != 64:
        return False
    if BACKEND == "cryptography":
        try:
            Ed25519PublicKey.from_public_bytes(bytes(public)).verify(bytes(signature), message)
            return True
        except (InvalidSignature, ValueError):
            return False
    return pure_verify(bytes(public), message, bytes(signature))
