"""SLH-DSA (FIPS 205): the built-in code against NIST's published examples, and against tampering.

tests/data/slhdsa_nist.json holds a sample of NIST's ACVP examples for every SHA-2 parameter set. When
the code was written it was also run once against ALL of NIST's key generation, signing and
verification examples for the three fast SHA-2 sets (30, 84 and 84 cases) and a sample for the three
small sets (6, 24 and 12), "pure" and "internal" interfaces, with no mismatch."""
import hashlib
import json
import os

import pytest

from darwin import slhdsa

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "slhdsa_nist.json")) as f:
    NIST = json.load(f)
P = slhdsa.SHA2_256F


@pytest.mark.parametrize("case", NIST["keygen"], ids=lambda c: f"{c['set']}-{c['tcId']}")
def test_key_generation_matches_nist(case):
    p = slhdsa.SETS[case["set"]]
    secret, public = slhdsa.keygen_internal(p, *(bytes.fromhex(case[k]) for k in ("skSeed", "skPrf", "pkSeed")))
    assert secret.hex().upper() == case["sk"] and public.hex().upper() == case["pk"]
    assert slhdsa.keygen(p, bytes.fromhex(case["skSeed"] + case["skPrf"] + case["pkSeed"])) == (secret, public)


@pytest.mark.parametrize("case", NIST["sign"], ids=lambda c: f"{c['set']}-{c['tcId']}")
def test_signatures_match_nist_byte_for_byte(case):
    p = slhdsa.SETS[case["set"]]
    message, context = bytes.fromhex(case["message"]), bytes.fromhex(case["context"])
    framed = slhdsa._framed(message, context) if case["interface"] == "external" else message
    randomness = bytes.fromhex(case["randomness"]) if case["randomness"] else None
    signature = slhdsa.sign_internal(p, framed, bytes.fromhex(case["sk"]), randomness)
    assert len(signature) == case["signature_bytes"] == p.signature_bytes
    assert hashlib.sha256(signature).hexdigest() == case["signature_sha256"]
    assert slhdsa.verify_internal(p, framed, signature, bytes.fromhex(case["pk"]))
    if case["interface"] == "external":
        assert slhdsa.verify(bytes.fromhex(case["pk"]), message, signature, context, p)
        if randomness is None:
            assert slhdsa.sign(bytes.fromhex(case["sk"]), message, context, p, deterministic=True) == signature


def test_sizes_are_the_standards():
    sizes = {"SHA2-128s": (32, 64, 7856), "SHA2-128f": (32, 64, 17088), "SHA2-192s": (48, 96, 16224),
             "SHA2-192f": (48, 96, 35664), "SHA2-256s": (64, 128, 29792), "SHA2-256f": (64, 128, 49856)}
    for name, p in slhdsa.SETS.items():
        assert (p.public_bytes, p.secret_bytes, p.signature_bytes) == sizes[name]


@pytest.fixture(scope="module")
def signed():
    secret, public = slhdsa.keygen()
    message = b"a swarm is sweeping"
    return secret, public, message, slhdsa.sign(secret, message, b"ctx")


def test_a_signature_checks_only_for_its_own_key_message_and_context(signed):
    secret, public, message, signature = signed
    assert len(public) == 64 and len(secret) == 128 and len(signature) == 49856
    assert slhdsa.verify(public, message, signature, b"ctx")
    assert not slhdsa.verify(public, message + b"!", signature, b"ctx")
    assert not slhdsa.verify(public, message, signature, b"other")
    assert not slhdsa.verify(public, message, signature)
    assert not slhdsa.verify(slhdsa.keygen()[1], message, signature, b"ctx")
    assert not slhdsa.verify(public, message, signature, b"x" * 256)
    with pytest.raises(ValueError):
        slhdsa.sign(secret, message, b"x" * 256)


def test_a_change_anywhere_in_a_signature_is_caught(signed):
    _, public, message, signature = signed
    n, p = P.n, P
    fors_end = n * (1 + p.k * (1 + p.a))
    places = {"the randomizer": 0, "a FORS secret": n, "a FORS path": 2 * n + 5, "the last FORS byte": fors_end - 1,
              "the first hypertree signature": fors_end, "an authentication path": fors_end + n * p.len + 3,
              "the middle layer": fors_end + 8 * n * (p.hp + p.len) + 17, "the last byte": len(signature) - 1}
    for where, at in places.items():
        altered = signature[:at] + bytes([signature[at] ^ 0x01]) + signature[at + 1:]
        assert not slhdsa.verify(public, message, altered, b"ctx"), where
    for wrong_length in (signature[:-1], signature + b"\x00", b"", signature[:n]):
        assert not slhdsa.verify(public, message, wrong_length, b"ctx")
    assert not slhdsa.verify(public[:-1], message, signature, b"ctx")


def test_signing_is_hedged_unless_asked_otherwise(signed):
    secret, public, message, signature = signed
    again = slhdsa.sign(secret, message, b"ctx")
    assert again != signature and slhdsa.verify(public, message, again, b"ctx")
    one, two = (slhdsa.sign(secret, message, b"ctx", deterministic=True) for _ in range(2))
    assert one == two and slhdsa.verify(public, message, one, b"ctx")


def test_wrong_sized_keys_and_seeds_are_refused():
    with pytest.raises(ValueError):
        slhdsa.keygen(P, b"short")
    with pytest.raises(ValueError):
        slhdsa.keygen_internal(P, b"a" * 32, b"b" * 32, b"c" * 16)
    with pytest.raises(ValueError):
        slhdsa.sign(b"not a key", b"m")
