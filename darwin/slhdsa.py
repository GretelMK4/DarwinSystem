"""
SLH-DSA: the hash-based signature of FIPS 205, with nothing to install.

Every other public-key signature in common use (Ed25519 included) rests on a
problem that a large quantum computer could solve. This one rests only on the
hash function: forging a signature means breaking SHA-2 itself. The price is
size and time. A signature here is tens of thousands of bytes, and making one
takes hundreds of thousands of hash calls.

    secret, public = keygen()               secret: keep private
    sig = sign(secret, message, context)    hedged: fresh randomness in every signature
    ok  = verify(public, message, sig, context)

It is stateless: a signer keeps no counter, so a restored backup or a copied
folder cannot make it reuse anything. (The other hash-based family, LMS and
XMSS, breaks completely if a counter is ever used twice.)

The parameter set the channel uses is SHA2_256F: SLH-DSA-SHA2-256f, the highest
security category in the standard (5: as hard to break as AES-256).

    public key     64 bytes
    secret key    128 bytes
    signature  49,856 bytes

The other SHA-2 parameter sets are here so the code can be checked against all
of NIST's published examples, not only one set's. tests/test_slhdsa.py checks key
generation and signing against those examples for every set it has data for.

What this is not
  - Reviewed. It follows the standard's algorithms line by line and reproduces
    NIST's examples exactly, but nobody outside this project has read it.
  - Constant-time. Its running time depends on Python and on the data. Signing
    uses the secret key only as input to hashes, which leaks far less than
    arithmetic on a secret number does, but treat that as an argument, not a
    measurement.
  - Fast. See the timings in docs/PHASE3.md.
"""
import hashlib
import hmac
import secrets

WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)
W = 16                                    # Winternitz parameter (lg_w = 4) in every parameter set
LEN2 = 3                                  # checksum digits, for every n here


class Parameters:
    """One SHA-2 parameter set of FIPS 205 (table 2)."""

    def __init__(self, name, n, h, d, hp, a, k, m):
        self.name, self.n, self.h, self.d, self.hp, self.a, self.k, self.m = name, n, h, d, hp, a, k, m
        self.len1 = 2 * n
        self.len = self.len1 + LEN2
        self.big = hashlib.sha256 if n == 16 else hashlib.sha512       # for H, T_l, H_msg, PRF_msg
        self.big_block = 64 if n == 16 else 128
        self.public_bytes, self.secret_bytes = 2 * n, 4 * n
        self.signature_bytes = n * (1 + k * (1 + a) + h + d * self.len)

    def __repr__(self):
        return f"<SLH-DSA-{self.name}>"


SHA2_128S = Parameters("SHA2-128s", 16, 63, 7, 9, 12, 14, 30)
SHA2_128F = Parameters("SHA2-128f", 16, 66, 22, 3, 6, 33, 34)
SHA2_192S = Parameters("SHA2-192s", 24, 63, 7, 9, 14, 17, 39)
SHA2_192F = Parameters("SHA2-192f", 24, 66, 22, 3, 8, 33, 42)
SHA2_256S = Parameters("SHA2-256s", 32, 64, 8, 8, 14, 22, 47)
SHA2_256F = Parameters("SHA2-256f", 32, 68, 17, 4, 9, 35, 49)
SETS = {p.name: p for p in (SHA2_128S, SHA2_128F, SHA2_192S, SHA2_192F, SHA2_256S, SHA2_256F)}


def _address(layer, tree, kind, a=0, b=0, c=0) -> bytes:
    """A compressed address (ADRSc, 22 bytes): layer, tree, type, then the three words that depend on the type."""
    return bytes([layer]) + tree.to_bytes(8, "big") + bytes([kind]) + a.to_bytes(4, "big") + \
        b.to_bytes(4, "big") + c.to_bytes(4, "big")


def _base_2b(data, b, count):
    """`count` numbers of `b` bits each, read from the front of `data` (algorithm 4)."""
    out, position, bits, total = [], 0, 0, 0
    for _ in range(count):
        while bits < b:
            total = (total << 8) + data[position]
            position += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


def _mgf1(hash_function, seed, length) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hash_function(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


class _Hashes:
    """The tweakable hashes of section 11.2 for one public seed, with the seed's block hashed once."""

    def __init__(self, p, pk_seed):
        self.p, self.n, self.pk_seed = p, p.n, pk_seed
        self._small = hashlib.sha256(pk_seed + bytes(64 - p.n))
        self._large = p.big(pk_seed + bytes(p.big_block - p.n))

    def f(self, address, data) -> bytes:                      # F and PRF: always SHA-256
        h = self._small.copy()
        h.update(address + data)
        return h.digest()[:self.n]

    def h(self, address, data) -> bytes:                      # H and T_l
        h = self._large.copy()
        h.update(address + data)
        return h.digest()[:self.n]

    def chain(self, value, start, steps, layer, tree, keypair, chain) -> bytes:
        """`steps` applications of F to `value`, beginning at position `start` of a WOTS+ chain (algorithm 5)."""
        prefix = _address(layer, tree, WOTS_HASH, keypair, chain)[:18]
        small, n = self._small, self.n
        for j in range(start, start + steps):
            h = small.copy()
            h.update(prefix + j.to_bytes(4, "big") + value)
            value = h.digest()[:n]
        return value


def _digits(p, message):
    """A message as WOTS+ digits, with its checksum (the first part of algorithms 7 and 8)."""
    digits = _base_2b(message, 4, p.len1)
    checksum = sum(W - 1 - d for d in digits) << 4            # len2 * lg_w = 12 bits, in two bytes
    return digits + _base_2b(checksum.to_bytes(2, "big"), 4, LEN2)


def _wots_secret(hs, sk_seed, layer, tree, keypair, chain) -> bytes:
    return hs.f(_address(layer, tree, WOTS_PRF, keypair, chain), sk_seed)


def _wots_public(hs, sk_seed, layer, tree, keypair) -> bytes:
    """A WOTS+ public key (algorithm 6)."""
    p = hs.p
    ends = b"".join(hs.chain(_wots_secret(hs, sk_seed, layer, tree, keypair, i), 0, W - 1, layer, tree, keypair, i)
                    for i in range(p.len))
    return hs.h(_address(layer, tree, WOTS_PK, keypair), ends)


def _wots_public_from_signature(hs, signature, message, layer, tree, keypair) -> bytes:
    """The WOTS+ public key a signature belongs to (algorithm 8)."""
    p, n = hs.p, hs.n
    ends = b"".join(hs.chain(signature[i * n:(i + 1) * n], d, W - 1 - d, layer, tree, keypair, i)
                    for i, d in enumerate(_digits(p, message)))
    return hs.h(_address(layer, tree, WOTS_PK, keypair), ends)


def _xmss_tree(hs, sk_seed, layer, tree):
    """Every level of one XMSS tree, leaves first: levels[z][i] is the node of height z and index i."""
    levels = [[_wots_public(hs, sk_seed, layer, tree, i) for i in range(1 << hs.p.hp)]]
    for z in range(1, hs.p.hp + 1):
        below = levels[-1]
        levels.append([hs.h(_address(layer, tree, TREE, 0, z, i), below[2 * i] + below[2 * i + 1])
                       for i in range(len(below) // 2)])
    return levels


def _xmss_sign(hs, message, sk_seed, leaf, layer, tree):
    """An XMSS signature on `message` with leaf `leaf`, and the tree's root (algorithm 10)."""
    levels = _xmss_tree(hs, sk_seed, layer, tree)
    signature = b"".join(hs.chain(_wots_secret(hs, sk_seed, layer, tree, leaf, i), 0, d, layer, tree, leaf, i)
                         for i, d in enumerate(_digits(hs.p, message)))
    path = b"".join(levels[j][(leaf >> j) ^ 1] for j in range(hs.p.hp))
    return signature + path, levels[-1][0]


def _xmss_root_from_signature(hs, leaf, signature, message, layer, tree) -> bytes:
    """The root an XMSS signature leads to (algorithm 11)."""
    p, n = hs.p, hs.n
    node = _wots_public_from_signature(hs, signature[:p.len * n], message, layer, tree, leaf)
    path, index = signature[p.len * n:], leaf
    for k in range(p.hp):
        sibling = path[k * n:(k + 1) * n]
        pair = node + sibling if index % 2 == 0 else sibling + node
        index //= 2
        node = hs.h(_address(layer, tree, TREE, 0, k + 1, index), pair)
    return node


def _fors_secret(hs, sk_seed, tree, keypair, index) -> bytes:
    return hs.f(_address(0, tree, FORS_PRF, keypair, 0, index), sk_seed)


def _fors_sign(hs, digest, sk_seed, tree, keypair) -> bytes:
    """A FORS signature (algorithm 16): for each of the k trees, one secret value and its path."""
    p = hs.p
    out = []
    for i, chosen in enumerate(_base_2b(digest, p.a, p.k)):
        first = i << p.a
        level = [hs.f(_address(0, tree, FORS_TREE, keypair, 0, first + j),
                      _fors_secret(hs, sk_seed, tree, keypair, first + j)) for j in range(1 << p.a)]
        out.append(_fors_secret(hs, sk_seed, tree, keypair, first + chosen))
        index = chosen
        for z in range(p.a):
            out.append(level[index ^ 1])
            offset = i << (p.a - z - 1)
            level = [hs.h(_address(0, tree, FORS_TREE, keypair, z + 1, offset + j), level[2 * j] + level[2 * j + 1])
                     for j in range(len(level) // 2)]
            index //= 2
    return b"".join(out)


def _fors_public_from_signature(hs, signature, digest, tree, keypair) -> bytes:
    """The FORS public key a signature belongs to (algorithm 17)."""
    p, n = hs.p, hs.n
    roots, position = [], 0
    for i, chosen in enumerate(_base_2b(digest, p.a, p.k)):
        index = (i << p.a) + chosen
        node = hs.f(_address(0, tree, FORS_TREE, keypair, 0, index), signature[position:position + n])
        position += n
        for z in range(p.a):
            sibling = signature[position:position + n]
            position += n
            pair = node + sibling if index % 2 == 0 else sibling + node
            index //= 2
            node = hs.h(_address(0, tree, FORS_TREE, keypair, z + 1, index), pair)
        roots.append(node)
    return hs.h(_address(0, tree, FORS_ROOTS, keypair), b"".join(roots))


def _message_digest(p, r, pk_seed, pk_root, message):
    """H_msg, split into the FORS digest, the tree index and the leaf index (algorithm 19, lines 5 to 10)."""
    digest = _mgf1(p.big, r + pk_seed + p.big(r + pk_seed + pk_root + message).digest(), p.m)
    fors_bytes = (p.k * p.a + 7) // 8
    tree_bytes = (p.h - p.hp + 7) // 8
    leaf_bytes = (p.hp + 7) // 8
    tree = int.from_bytes(digest[fors_bytes:fors_bytes + tree_bytes], "big") % (1 << (p.h - p.hp))
    leaf = int.from_bytes(digest[fors_bytes + tree_bytes:fors_bytes + tree_bytes + leaf_bytes], "big") % (1 << p.hp)
    return digest[:fors_bytes], tree, leaf


# ---------- the internal functions of the standard (section 9) ----------

def keygen_internal(p, sk_seed, sk_prf, pk_seed):
    """(secret key, public key) from the three seeds (algorithm 18)."""
    if not len(sk_seed) == len(sk_prf) == len(pk_seed) == p.n:
        raise ValueError(f"each seed is {p.n} bytes for {p.name}")
    root = _xmss_tree(_Hashes(p, pk_seed), sk_seed, p.d - 1, 0)[-1][0]
    return sk_seed + sk_prf + pk_seed + root, pk_seed + root


def sign_internal(p, message, secret, randomness=None) -> bytes:
    """Sign exactly these bytes (algorithm 19). `randomness` is n bytes; None gives the deterministic variant."""
    n = p.n
    if len(secret) != p.secret_bytes:
        raise ValueError(f"a {p.name} secret key is {p.secret_bytes} bytes")
    sk_seed, sk_prf, pk_seed, pk_root = (secret[i * n:(i + 1) * n] for i in range(4))
    hs = _Hashes(p, pk_seed)
    r = hmac.new(sk_prf, (pk_seed if randomness is None else randomness) + message, p.big).digest()[:n]
    digest, tree, leaf = _message_digest(p, r, pk_seed, pk_root, message)
    fors = _fors_sign(hs, digest, sk_seed, tree, leaf)
    node = _fors_public_from_signature(hs, fors, digest, tree, leaf)
    parts = [r, fors]
    for layer in range(p.d):                                  # the hypertree (algorithm 12)
        signature, node = _xmss_sign(hs, node, sk_seed, leaf, layer, tree)
        parts.append(signature)
        leaf, tree = tree & ((1 << p.hp) - 1), tree >> p.hp
    return b"".join(parts)


def verify_internal(p, message, signature, public) -> bool:
    """Check a signature over exactly these bytes (algorithm 20)."""
    n = p.n
    if len(signature) != p.signature_bytes or len(public) != p.public_bytes:
        return False
    pk_seed, pk_root = public[:n], public[n:]
    hs = _Hashes(p, pk_seed)
    r, fors_end = signature[:n], n * (1 + p.k * (1 + p.a))
    digest, tree, leaf = _message_digest(p, r, pk_seed, pk_root, message)
    node = _fors_public_from_signature(hs, signature[n:fors_end], digest, tree, leaf)
    size = n * (p.hp + p.len)
    for layer in range(p.d):                                  # the hypertree (algorithm 13)
        start = fors_end + layer * size
        node = _xmss_root_from_signature(hs, leaf, signature[start:start + size], node, layer, tree)
        leaf, tree = tree & ((1 << p.hp) - 1), tree >> p.hp
    return hmac.compare_digest(node, pk_root)


# ---------- what callers use (section 10: "pure" signing with a context string) ----------

def _framed(message, context) -> bytes:
    if len(context) > 255:
        raise ValueError("a context string is at most 255 bytes")
    return bytes([0, len(context)]) + context + message


def keygen(p=SHA2_256F, seed=None):
    """(secret key, public key). `seed`, if given, is 3n bytes and always yields the same pair."""
    seed = secrets.token_bytes(3 * p.n) if seed is None else seed
    if len(seed) != 3 * p.n:
        raise ValueError(f"a {p.name} key seed is {3 * p.n} bytes")
    return keygen_internal(p, seed[:p.n], seed[p.n:2 * p.n], seed[2 * p.n:])


def sign(secret, message, context=b"", p=SHA2_256F, deterministic=False) -> bytes:
    """Sign a message (algorithm 22). Hedged by default: fresh randomness goes into every signature."""
    return sign_internal(p, _framed(message, context), secret, None if deterministic else secrets.token_bytes(p.n))


def verify(public, message, signature, context=b"", p=SHA2_256F) -> bool:
    """True if `signature` is this key's signature on `message` under `context` (algorithm 24)."""
    if len(context) > 255:
        return False
    return verify_internal(p, _framed(message, context), signature, public)
