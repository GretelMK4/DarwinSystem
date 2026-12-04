"""The channel's signature: Ed25519 and SLH-DSA together, both required."""
import pytest

from darwin import comms, ed25519, sigs, slhdsa


@pytest.fixture(scope="module")
def signed():
    secret = sigs.generate()
    return secret, sigs.public_key(secret), b"hercules-1 heartbeat #7", sigs.sign(secret, b"hercules-1 heartbeat #7")


def test_sizes_and_the_parameter_set():
    assert sigs.PARAMETERS is slhdsa.SHA2_256F                 # the highest category in FIPS 205
    assert (sigs.SECRET_BYTES, sigs.PUBLIC_BYTES, sigs.SIGNATURE_BYTES) == (32, 96, 49920)


def test_a_good_signature_checks_and_nothing_altered_does(signed):
    secret, public, message, signature = signed
    assert len(public) == 96 and len(signature) == 49920
    assert sigs.verify(public, message, signature)
    assert not sigs.verify(public, message + b"!", signature)
    assert not sigs.verify(sigs.public_key(sigs.generate()), message, signature)
    for at in (0, 63, 64, 1000, len(signature) - 1):           # either half, anywhere
        altered = signature[:at] + bytes([signature[at] ^ 0x80]) + signature[at + 1:]
        assert not sigs.verify(public, message, altered)
    for bad in (signature[:64], signature[64:], signature[:-1], b""):
        assert not sigs.verify(public, message, bad)
    assert not sigs.verify(public[:32], message, signature)


def test_each_half_alone_is_not_enough(signed):
    """Someone who could forge ONE of the two signatures still cannot get a message accepted."""
    secret, public, message, signature = signed
    ed_secret, slh_secret, _ = sigs._keys(secret)
    bound = sigs._bound(public, b"a forged order")
    only_ed = ed25519.sign(ed_secret, bound) + signature[64:]                       # Ed25519 broken, SLH-DSA not
    only_slh = signature[:64] + slhdsa.sign(slh_secret, bound, sigs.CONTEXT)        # the other way round
    both = ed25519.sign(ed_secret, bound) + slhdsa.sign(slh_secret, bound, sigs.CONTEXT)
    assert not sigs.verify(public, b"a forged order", only_ed)
    assert not sigs.verify(public, b"a forged order", only_slh)
    assert sigs.verify(public, b"a forged order", both)


def test_a_signature_is_tied_to_the_whole_public_key(signed):
    """The two halves of one plant's key cannot be mixed with another's."""
    secret, public, message, signature = signed
    other = sigs.generate()
    other_public = sigs.public_key(other)
    mixed = public[:32] + other_public[32:]
    assert not sigs.verify(mixed, message, signature)
    assert not sigs.verify(mixed, message, signature[:64] + sigs.sign(other, message)[64:])


def test_one_secret_always_gives_the_same_keys_and_the_halves_are_separate():
    secret = bytes(range(32))
    public = sigs.public_key(secret)
    sigs._keys.cache_clear()
    assert sigs.public_key(secret) == public and sigs.public_key(bytes(32)) != public
    ed_secret, slh_secret, _ = sigs._keys(secret)
    assert ed_secret != secret and secret not in slh_secret and ed_secret not in slh_secret
    assert ed25519.public_key(secret) != public[:32]            # the seed itself is never used as a key
    with pytest.raises(ValueError):
        sigs.public_key(b"short")


def test_messages_from_the_old_channel_are_refused():
    """Version 1 carried one Ed25519 signature. A receiver takes nothing but version 2."""
    h = comms.Sender("hercules-1")
    r = comms.Receiver("judith", {"hercules-1": h.public_key})
    good = h.surge(10)
    assert good["v"] == 2 and len(good["sig"]) == 66560           # 49,920 bytes as base64
    assert r.receive(dict(good, v=1), 10) == "rejected: malformed"
    ed_secret, _, public = sigs._keys(h._secret)
    old_style = dict(good, sig=ed25519.sign(ed_secret, comms._canonical(good)).hex())
    assert r.receive(old_style, 10) == "rejected: malformed"      # a bare Ed25519 signature is not a signature here
    assert r.receive(dict(good, sig=good["sig"][:-4] + "!!!!"), 10) == "rejected: malformed"
    assert r.receive(good, 10) == "accepted"
    with pytest.raises(ValueError, match="before the channel signed every message twice"):
        comms.Receiver("judith", {"hercules-1": public[:32].hex()})
