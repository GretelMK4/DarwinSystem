"""Ed25519: the built-in code against the standard's own examples and against the cryptography package."""
import os

import pytest

from darwin import ed25519

# RFC 8032, section 7.1: (secret key, public key, message, signature)
RFC = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46b"
     "d25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c"
     "387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc659"
     "4a7c15e9716ed28dc027beceea1ec40a"),
]


@pytest.mark.parametrize("secret,public,message,signature", RFC)
def test_built_in_code_matches_the_standard(secret, public, message, signature):
    sk, pk, msg, sig = (bytes.fromhex(x) for x in (secret, public, message, signature))
    assert ed25519.pure_public_key(sk) == pk
    assert ed25519.pure_sign(sk, msg) == sig
    assert ed25519.pure_verify(pk, msg, sig)
    assert ed25519.public_key(sk) == pk and ed25519.sign(sk, msg) == sig and ed25519.verify(pk, msg, sig)


def test_anything_altered_fails():
    sk = ed25519.generate()
    pk, msg = ed25519.public_key(sk), b"a swarm is sweeping"
    sig = ed25519.sign(sk, msg)
    for check in (ed25519.verify, ed25519.pure_verify):
        assert check(pk, msg, sig)
        assert not check(pk, msg + b"!", sig)
        assert not check(ed25519.public_key(ed25519.generate()), msg, sig)
        for i in (0, 31, 32, 63):
            bad = bytearray(sig)
            bad[i] ^= 1
            assert not check(pk, msg, bytes(bad))
        assert not check(pk, msg, sig[:63]) and not check(pk[:31], msg, sig)
        assert not check(b"\xff" * 32, msg, sig)                          # not a point on the curve
        assert not check(pk, msg, sig[:32] + b"\xff" * 32)                # s out of range
    assert not ed25519.verify(None, msg, sig) and not ed25519.verify(pk, msg, "text")
    with pytest.raises(ValueError):
        ed25519.sign(b"short", msg)


def test_built_in_code_agrees_with_the_cryptography_package():
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    for n in range(40):
        sk, msg = os.urandom(32), os.urandom(n * 7)
        key = Ed25519PrivateKey.from_private_bytes(sk)
        pk = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        assert ed25519.pure_public_key(sk) == pk
        assert ed25519.pure_sign(sk, msg) == key.sign(msg)
        assert ed25519.pure_verify(pk, msg, key.sign(msg))
