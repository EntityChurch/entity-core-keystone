#!/usr/bin/env python3
"""Generate the ed25519-strict known-answer corpus.

The verdicts come from the exact refusal set in core §7.3 as C DRAFT 5 item 7 rules it:
refuse S >= L; refuse a non-canonical encoding of A or R (y >= p, or x = 0 with the sign
bit set); refuse A or R of small order ([8]P is the identity); refuse when the cofactorless
equation [S]B = R + [k]A fails. Accept everything else.

Pure Python, RFC 8032 reference arithmetic, no dependencies, deterministic output.
Usage: ed25519_strict_gen.py > protocol-generator/shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json
       ed25519_strict_gen.py --check FILE   (regenerate and compare byte-for-byte)
"""
import hashlib
import json
import sys

p = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
d = (-121665 * pow(121666, p - 2, p)) % p
SQRT_M1 = pow(2, (p - 1) // 4, p)


def H(m):
    return hashlib.sha512(m).digest()


def inv(x):
    return pow(x, p - 2, p)


# Extended coordinates (X, Y, Z, T)
def add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % p
    C = 2 * P[3] * Q[3] * d % p
    D = 2 * P[2] * Q[2] % p
    E, F, G, Hh = B - A, D - C, D + C, B + A
    return (E * F % p, G * Hh % p, F * G % p, E * Hh % p)


def mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = add(Q, P)
        P = add(P, P)
        s >>= 1
    return Q


def neg(P):
    return ((-P[0]) % p, P[1], P[2], (-P[3]) % p)


def eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


IDENT = (0, 1, 1, 0)


def recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if (x & 1) != sign:
        x = p - x
    return x


def point(x, y):
    return (x, y, 1, x * y % p)


gy = 4 * inv(5) % p
B = point(recover_x(gy, 0), gy)


def encode(P):
    zi = inv(P[2])
    x, y = P[0] * zi % p, P[1] * zi % p
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def encode_raw(y, sign):
    """An encoding with an arbitrary (possibly >= p) y and sign bit."""
    return int.to_bytes(y | (sign << 255), 32, "little")


def decode_lenient(s):
    """Reduce y mod p and accept x = 0 with the sign bit: the lenient reading."""
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y = (y & ((1 << 255) - 1)) % p
    x2 = (y * y - 1) * inv(d * y * y + 1) % p
    if x2 == 0:
        return point(0, y)
    x = recover_x(y, sign)
    return None if x is None else point(x, y)


def k_of(Renc, Aenc, M):
    return int.from_bytes(H(Renc + Aenc + M), "little") % L


def secret(seed):
    h = H(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def sign(seed, M, Aenc=None):
    a, prefix = secret(seed)
    A = mul(a, B)
    Aenc = Aenc or encode(A)
    r = int.from_bytes(H(prefix + M), "little") % L
    Renc = encode(mul(r, B))
    S = (r + k_of(Renc, Aenc, M) * a) % L
    return Aenc, Renc + int.to_bytes(S, 32, "little")


# --- reference verifier implementing the exact set (used to self-check every vector) ---
def is_canonical(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= p:
        return False
    x = recover_x(y, sign)
    return x is not None


def small_order(P):
    return eq(mul(8, P), IDENT)


def strict_verify(Aenc, M, sig):
    Renc, S = sig[:32], int.from_bytes(sig[32:], "little")
    if S >= L:
        return False, "S_ge_L"
    for name, enc in (("A", Aenc), ("R", Renc)):
        if not is_canonical(enc):
            return False, "noncanonical_" + name
    A, R = decode_lenient(Aenc), decode_lenient(Renc)
    if small_order(A):
        return False, "small_order_A"
    if small_order(R):
        return False, "small_order_R"
    if not eq(mul(S, B), add(R, mul(k_of(Renc, Aenc, M), A))):
        return False, "equation"
    return True, "accept"


def lenient_cofactorless(Aenc, M, sig):
    """S < 2^256, decode leniently, cofactorless equation, nothing else."""
    Renc, S = sig[:32], int.from_bytes(sig[32:], "little")
    A, R = decode_lenient(Aenc), decode_lenient(Renc)
    if A is None or R is None:
        return False
    return eq(mul(S, B), add(R, mul(k_of(Renc, Aenc, M), A)))


def cofactored(Aenc, M, sig):
    Renc, S = sig[:32], int.from_bytes(sig[32:], "little")
    A, R = decode_lenient(Aenc), decode_lenient(Renc)
    if A is None or R is None:
        return False
    lhs = mul(8 * S, B)
    rhs = mul(8, add(R, mul(k_of(Renc, Aenc, M), A)))
    return eq(lhs, rhs)


# --- small-order points: the 8-torsion subgroup ---
def torsion8():
    """An order-8 point, computed: [L]P lies in the 8-torsion subgroup for any point P."""
    for y in range(2, 1000):
        x = recover_x(y, 0)
        if x is None:
            continue
        T = mul(L, point(x, y))
        if not eq(mul(4, T), IDENT):
            return [mul(i, T) for i in range(8)], T
    raise SystemExit("no order-8 point found")


SMALL, T8 = torsion8()

SEED = bytes(range(32))
MSG = b"entity-core ed25519-strict"


def h(b):
    return b.hex()


def vec(name, Aenc, M, sig, expect, refusal, why):
    ok, reason = strict_verify(Aenc, M, sig)
    assert ok == (expect == "accept"), (name, reason)
    assert reason == ("accept" if ok else refusal), (name, reason, refusal)
    return {
        "name": name,
        "public_key": h(Aenc),
        "message": h(M),
        "signature": h(sig),
        "expect": expect,
        "refusal": None if ok else refusal,
        "lenient_cofactorless_accepts": lenient_cofactorless(Aenc, M, sig),
        "cofactored_accepts": cofactored(Aenc, M, sig),
        "why": why,
    }


def build():
    out = []
    Aenc, sig = sign(SEED, MSG)
    out.append(vec("valid", Aenc, MSG, sig, "accept", None, "Control: a deterministic RFC 8032 signature."))

    S = int.from_bytes(sig[32:], "little")
    assert S + L < 2**256
    out.append(vec("s_plus_l", Aenc, MSG, sig[:32] + int.to_bytes(S + L, 32, "little"), "refuse", "S_ge_L",
                   "S replaced by S + L (F175): computable by anyone from public bytes."))

    a, prefix = secret(SEED)
    # small-order R: R = identity (canonical), S = k*a. The cofactorless equation holds.
    Renc = encode(IDENT)
    S = k_of(Renc, Aenc, MSG) * a % L
    out.append(vec("small_order_R", Aenc, MSG, Renc + int.to_bytes(S, 32, "little"), "refuse", "small_order_R",
                   "Genuine key; R is the identity point (canonical) and S = k*a, so the cofactorless equation holds."))

    # non-canonical R: the identity with y = p + 1 (y >= p). Same construction.
    Renc = encode_raw(p + 1, 0)
    S = k_of(Renc, Aenc, MSG) * a % L
    out.append(vec("noncanonical_R", Aenc, MSG, Renc + int.to_bytes(S, 32, "little"), "refuse", "noncanonical_R",
                   "Genuine key; R is the identity encoded with y = p + 1. A lenient decoder reduces it and the equation holds."))

    # non-canonical R by sign bit: identity with x = 0 and the sign bit set.
    Renc = encode_raw(1, 1)
    S = k_of(Renc, Aenc, MSG) * a % L
    out.append(vec("noncanonical_R_sign_bit", Aenc, MSG, Renc + int.to_bytes(S, 32, "little"), "refuse", "noncanonical_R",
                   "Genuine key; R is the identity encoded with x = 0 and the sign bit set."))

    # small-order A and R, S = 0: find M such that R = -[k]A for some small-order R.
    A8 = SMALL[1]
    A8enc = encode(A8)
    found = None
    for i in range(10000):
        M = MSG + b"/small-order-A/" + str(i).encode()
        for Rp in SMALL:
            Renc = encode(Rp)
            if eq(add(Rp, mul(k_of(Renc, A8enc, M), A8)), IDENT):
                found = (M, Renc)
                break
        if found:
            break
    M, Renc = found
    out.append(vec("small_order_A", A8enc, M, Renc + bytes(32), "refuse", "small_order_A",
                   "A is a point of order 8, R a small-order point and S = 0, chosen so the cofactorless equation holds."))

    Ienc = encode(IDENT)
    out.append(vec("identity_A_and_R_S0", Ienc, MSG, Ienc + bytes(32), "refuse", "small_order_A",
                   "F181: the identity point as A and as R, S = 0. libsodium refuses and ed25519-dalek's verify accepts."))

    # non-canonical A: the identity with y = p + 1, R identity, S = 0. Equation holds leniently.
    Anc = encode_raw(p + 1, 0)
    out.append(vec("noncanonical_A", Anc, MSG, Ienc + bytes(32), "refuse", "noncanonical_A",
                   "A is the identity encoded with y = p + 1; R is the identity and S = 0. A lenient decoder accepts."))

    # mixed-order A: A' = A + T8. Sign with a, hash with A'. Only cofactored verifies unless 8 | k.
    Amixed = add(mul(a, B), T8)
    Amenc = encode(Amixed)
    r = int.from_bytes(H(prefix + MSG + b"/mixed"), "little") % L
    Renc = encode(mul(r, B))
    accept_case = refuse_case = None
    for i in range(10000):
        M = MSG + b"/mixed-order-A/" + str(i).encode()
        k = k_of(Renc, Amenc, M)
        S = (r + k * a) % L
        sig = Renc + int.to_bytes(S, 32, "little")
        if k % 8 == 0 and accept_case is None:
            accept_case = (M, sig)
        if k % 8 != 0 and refuse_case is None:
            refuse_case = (M, sig)
        if accept_case and refuse_case:
            break
    M, sig = refuse_case
    out.append(vec("mixed_order_A_cofactored_only", Amenc, M, sig, "refuse", "equation",
                   "A = genuine key + an order-8 point; verifies under the cofactored equation only."))
    M, sig = accept_case
    out.append(vec("mixed_order_A_k_multiple_of_8", Amenc, M, sig, "accept", None,
                   "A = genuine key + an order-8 point, k = 0 mod 8, so the cofactorless equation holds. A is not small "
                   "order and is canonical, so the exact set ACCEPTS it. A verifier that also checks prime-order subgroup "
                   "membership refuses it, and refusing more than the set is non-conformant."))

    # mixed-order R: R' = [r]B + T8. Never verifies cofactorless.
    Rm = add(mul(r, B), T8)
    Rmenc = encode(Rm)
    S = (r + k_of(Rmenc, Aenc, MSG) * a) % L
    out.append(vec("mixed_order_R", Aenc, MSG, Rmenc + int.to_bytes(S, 32, "little"), "refuse", "equation",
                   "R = [r]B + an order-8 point; verifies under the cofactored equation only."))
    return out


def render():
    doc = {
        "corpus": "ed25519-strict",
        "rule": "core §7.3 strict verification, as ruled by post-0.8.3.30 C DRAFT 5 item 7 (not yet folded)",
        "refusals": ["S_ge_L", "noncanonical_A", "noncanonical_R", "small_order_A", "small_order_R", "equation"],
        "note": "refusal names the FIRST failing check in the order S, encodings (A then R), small order (A then R), "
                "equation. The rule itself is unordered; every refused vector is refused whichever check runs first. "
                "lenient_cofactorless_accepts and cofactored_accepts are diagnostics, not verdicts.",
        "vectors": build(),
    }
    return json.dumps(doc, indent=2) + "\n"


if __name__ == "__main__":
    text = render()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        cur = open(sys.argv[2]).read()
        if cur != text:
            sys.exit("ed25519-strict: committed corpus differs from the generator's output")
        print("ed25519-strict: corpus matches the generator")
    else:
        sys.stdout.write(text)
