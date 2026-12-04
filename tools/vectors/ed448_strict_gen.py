#!/usr/bin/env python3
"""Generate the ed448-strict known-answer corpus.

The verdicts come from the exact refusal set in core §7.3 as C DRAFT 9 item 7 rules it for
Ed448: pure Ed448 with an empty context (RFC 8032 §5.2, not Ed448ph); refuse S >= L; refuse an
encoding of A or R that is not canonical (a low bit of its last octet set, y >= p, or x = 0
with the sign bit set) or that decodes to no point; refuse A or R of small order ([4]P is the
identity: (0, 1), (0, -1), (1, 0), (-1, 0)); refuse when the cofactorless equation
[S]B = R + [k]A fails. Accept everything else. A mixed-order A is not refused for its order.

Pure Python, RFC 8032 reference arithmetic, no dependencies, deterministic output. The signer
reproduces RFC 8032 §7.4's first Ed448 test, checked at every run.
Usage: ed448_strict_gen.py > protocol-generator/shared/test-vectors/ed448-strict/ed448-strict-vectors.json
       ed448_strict_gen.py --check FILE   (regenerate and compare byte-for-byte)
"""
import hashlib
import json
import sys

p = 2**448 - 2**224 - 1
L = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885
d = -39081 % p
NB = 57  # octets in an encoded point or scalar


def shake(m):
    return hashlib.shake_256(m).digest(114)


def dom4(f, c):
    return b"SigEd448" + bytes([f, len(c)]) + c


DOM = dom4(0, b"")  # pure Ed448, empty context: the only variant the rule admits


def inv(x):
    return pow(x, p - 2, p)


# Projective coordinates (X, Y, Z); RFC 8032 §5.2.4, complete for edwards448 (a = 1).
IDENT = (0, 1, 1)


def add(P, Q):
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    A = Z1 * Z2 % p
    Bq = A * A % p
    C = X1 * X2 % p
    D = Y1 * Y2 % p
    E = d * C * D % p
    F = (Bq - E) % p
    G = (Bq + E) % p
    Hh = (X1 + Y1) * (X2 + Y2) % p
    return (A * F * (Hh - C - D) % p, A * G * (D - C) % p, F * G % p)


def mul(s, P):
    Q = IDENT
    while s > 0:
        if s & 1:
            Q = add(Q, P)
        P = add(P, P)
        s >>= 1
    return Q


def eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % p == 0


def point(x, y):
    return (x % p, y % p, 1)


def on_curve(x, y):
    return (x * x + y * y - 1 - d * x * x * y * y) % p == 0


def recover_x(y, sign):
    """RFC 8032 §5.2.3 step 2-4. None when no point (or x = 0 with the sign bit set)."""
    if y >= p:
        return None
    u = (y * y - 1) % p
    v = (d * y * y - 1) % p
    x = u**3 * v * pow(u**5 * v**3 % p, (p - 3) // 4, p) % p
    if (v * x * x - u) % p != 0:
        return None
    if x == 0:
        return None if sign else 0
    if (x & 1) != sign:
        x = p - x
    return x


B = point(
    224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
    298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660,
)
assert on_curve(B[0], B[1]) and eq(mul(L, B), IDENT) and not eq(B, IDENT)


def encode(P):
    zi = inv(P[2])
    x, y = P[0] * zi % p, P[1] * zi % p
    return int.to_bytes(y, NB - 1, "little") + bytes([(x & 1) << 7])


def encode_raw(y, sign, low_bits=0):
    """An encoding with an arbitrary y < 2^448, sign bit, and low seven bits of the last octet."""
    return int.to_bytes(y, NB - 1, "little") + bytes([(sign << 7) | low_bits])


def decode_strict(s):
    if len(s) != NB or s[-1] & 0x7F:
        return None
    y = int.from_bytes(s[:-1], "little")
    x = recover_x(y, s[-1] >> 7)
    return None if x is None else point(x, y)


def decode_lenient(s):
    """Ignore the last octet's low bits, reduce y mod p, accept x = 0 with the sign bit."""
    y = int.from_bytes(s[:-1], "little") % p
    sign = s[-1] >> 7
    if (y * y - 1) % p == 0:
        return point(0, y)
    x = recover_x(y, sign)
    return None if x is None else point(x, y)


def k_of(Renc, Aenc, M, dom=DOM):
    return int.from_bytes(shake(dom + Renc + Aenc + M), "little") % L


def secret(seed):
    h = bytearray(shake(seed))
    h[0] &= 0xFC
    h[55] |= 0x80
    h[56] = 0
    return int.from_bytes(h[:57], "little"), bytes(h[57:])


def sign(seed, M, dom=DOM):
    a, prefix = secret(seed)
    Aenc = encode(mul(a, B))
    r = int.from_bytes(shake(dom + prefix + M), "little") % L
    Renc = encode(mul(r, B))
    S = (r + k_of(Renc, Aenc, M, dom) * a) % L
    return Aenc, Renc + int.to_bytes(S, NB, "little")


def scalar(S):
    return int.to_bytes(S, NB, "little")


# RFC 8032 §7.4, "-----Blank": the signer is RFC 8032's, or nothing here is.
_RFC_SK = bytes.fromhex(
    "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b")
_RFC_PK = bytes.fromhex(
    "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180")
_RFC_SIG = bytes.fromhex(
    "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd39"
    "80ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600")
assert sign(_RFC_SK, b"") == (_RFC_PK, _RFC_SIG), "signer does not reproduce RFC 8032 §7.4 test 1"


# --- reference verifier implementing the exact set (used to self-check every vector) ---
def strict_verify(Aenc, M, sig):
    Renc, S = sig[:NB], int.from_bytes(sig[NB:], "little")
    if len(sig) != 2 * NB or len(Aenc) != NB:
        return False, "length"
    if S >= L:
        return False, "S_ge_L"
    for name, enc in (("A", Aenc), ("R", Renc)):
        if decode_strict(enc) is None:
            return False, "noncanonical_" + name
    A, R = decode_strict(Aenc), decode_strict(Renc)
    if eq(mul(4, A), IDENT):
        return False, "small_order_A"
    if eq(mul(4, R), IDENT):
        return False, "small_order_R"
    if not eq(mul(S, B), add(R, mul(k_of(Renc, Aenc, M), A))):
        return False, "equation"
    return True, "accept"


def lenient_cofactorless(Aenc, M, sig):
    Renc, S = sig[:NB], int.from_bytes(sig[NB:], "little")
    A, R = decode_lenient(Aenc), decode_lenient(Renc)
    if A is None or R is None:
        return False
    return eq(mul(S, B), add(R, mul(k_of(Renc, Aenc, M), A)))


def cofactored(Aenc, M, sig):
    Renc, S = sig[:NB], int.from_bytes(sig[NB:], "little")
    A, R = decode_lenient(Aenc), decode_lenient(Renc)
    if A is None or R is None:
        return False
    return eq(mul(4 * S, B), mul(4, add(R, mul(k_of(Renc, Aenc, M), A))))


# --- the small-order points: the 4-torsion subgroup, cyclic, generated by (1, 0) ---
T4 = point(1, 0)
SMALL = [mul(i, T4) for i in range(4)]  # (0,1), (1,0), (0,-1), (-1,0)
assert eq(SMALL[2], point(0, -1)) and eq(SMALL[3], point(-1, 0))
assert not eq(SMALL[2], IDENT) and eq(mul(4, T4), IDENT)
SMALL_NAMES = ["identity", "order4_x1", "order2", "order4_xm1"]
SMALL_COORDS = ["(0, 1)", "(1, 0)", "(0, -1)", "(-1, 0)"]

SEED = bytes(range(57))
MSG = b"entity-core ed448-strict"


def no_point_y():
    for y in range(2, 1000):
        if recover_x(y, 0) is None:
            return y
    raise SystemExit("no off-curve y found")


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


def search(tag, pred):
    for i in range(100000):
        M = MSG + b"/" + tag + b"/" + str(i).encode()
        if pred(M):
            return M
    raise SystemExit("search failed: " + tag.decode())


def build():
    out = []
    a, prefix = secret(SEED)
    Aenc, sig = sign(SEED, MSG)
    out.append(vec("valid", Aenc, MSG, sig, "accept", None,
                   "Control: a deterministic RFC 8032 pure-Ed448 signature, empty context."))

    S = int.from_bytes(sig[NB:], "little")
    out.append(vec("s_plus_l", Aenc, MSG, sig[:NB] + scalar(S + L), "refuse", "S_ge_L",
                   "S replaced by S + L: computable by anyone from public bytes."))

    # Non-canonical encodings of the identity, each a lenient decoder reads as (0, 1).
    Ienc = encode(IDENT)
    nonc = [
        ("last_octet_low_bit", encode_raw(1, 0, 0x01), "the identity with a low bit of the last octet set"),
        ("y_ge_p", encode_raw(p + 1, 0), "the identity encoded with y = p + 1"),
        ("sign_bit", encode_raw(1, 1), "the identity encoded with x = 0 and the sign bit set"),
    ]
    for tag, Renc, what in nonc:
        S = k_of(Renc, Aenc, MSG) * a % L
        out.append(vec("noncanonical_R_" + tag, Aenc, MSG, Renc + scalar(S), "refuse", "noncanonical_R",
                       "Genuine key; R is " + what + " and S = k*a. A lenient decoder reads R as the identity "
                       "and the cofactorless equation holds."))
    for tag, Anc, what in nonc:
        out.append(vec("noncanonical_A_" + tag, Anc, MSG, Ienc + scalar(0), "refuse", "noncanonical_A",
                       "A is " + what + "; R is the identity and S = 0. A lenient decoder accepts."))

    y0 = no_point_y()
    Rnp = encode_raw(y0, 0)
    S = k_of(Rnp, Aenc, MSG) * a % L
    out.append(vec("no_point_R", Aenc, MSG, Rnp + scalar(S), "refuse", "noncanonical_R",
                   "Genuine key; R has y = %d, below p, which decodes to no point on the curve." % y0))
    out.append(vec("no_point_A", encode_raw(y0, 0), MSG, Ienc + scalar(0), "refuse", "noncanonical_A",
                   "A has y = %d, below p, which decodes to no point on the curve; R is the identity, S = 0." % y0))

    # Each small-order point as A: R = [r]B, S = r, and a message with [k]A the identity, so the
    # cofactorless equation holds and only the small-order refusal catches it.
    r = int.from_bytes(shake(DOM + prefix + MSG + b"/small-order-A"), "little") % L
    Renc = encode(mul(r, B))
    for T, nm, xy in zip(SMALL, SMALL_NAMES, SMALL_COORDS):
        Tenc = encode(T)
        M = search(b"small-order-A-" + nm.encode(), lambda M: eq(mul(k_of(Renc, Tenc, M), T), IDENT))
        out.append(vec("small_order_A_" + nm, Tenc, M, Renc + scalar(r), "refuse", "small_order_A",
                       "A is %s, R = [r]B and S = r, with a message whose k makes [k]A the identity, so the "
                       "cofactorless equation holds." % xy))

    out.append(vec("identity_A_and_R_S0", Ienc, MSG, Ienc + scalar(0), "refuse", "small_order_A",
                   "The identity point as A and as R, S = 0 (the Ed448 twin of F181). S = 0 is not a refusal of "
                   "its own; this is refused because A and R are small-order."))

    # Each small-order point as R. The identity: genuine A, S = k*a. The other three cannot satisfy the
    # cofactorless equation with a prime-order A, so A = [a]B + (1, 0), mixed-order and not refused for it,
    # and a message with R = -[k](1, 0).
    Amixed = add(mul(a, B), T4)
    Amenc = encode(Amixed)
    for T, nm, xy in zip(SMALL, SMALL_NAMES, SMALL_COORDS):
        Tenc = encode(T)
        if nm == "identity":
            S = k_of(Tenc, Aenc, MSG) * a % L
            out.append(vec("small_order_R_" + nm, Aenc, MSG, Tenc + scalar(S), "refuse", "small_order_R",
                           "Genuine key; R is %s and S = k*a, so the cofactorless equation holds." % xy))
            continue
        M = search(b"small-order-R-" + nm.encode(),
                   lambda M: eq(add(T, mul(k_of(Tenc, Amenc, M), T4)), IDENT))
        S = k_of(Tenc, Amenc, M) * a % L
        out.append(vec("small_order_R_" + nm, Amenc, M, Tenc + scalar(S), "refuse", "small_order_R",
                       "R is %s. A = [a]B + (1, 0), mixed-order, which the set does not refuse; S = k*a and the "
                       "message makes R + [k](1, 0) the identity, so the cofactorless equation holds." % xy))

    # Mixed-order A: sign with a, hash with A' = [a]B + T. Cofactorless holds iff [k]T is the identity.
    rm = int.from_bytes(shake(DOM + prefix + MSG + b"/mixed"), "little") % L
    Rm = encode(mul(rm, B))

    def mixed(T, tag, want_ok):
        Ae = encode(add(mul(a, B), T))
        M = search(b"mixed-order-A-" + tag,
                   lambda M: eq(mul(k_of(Rm, Ae, M), T), IDENT) == want_ok)
        return Ae, M, Rm + scalar((rm + k_of(Rm, Ae, M) * a) % L)

    Ae, M, sg = mixed(T4, b"order4-accept", True)
    out.append(vec("mixed_order_A_order4_k_multiple_of_4", Ae, M, sg, "accept", None,
                   "THE ROW THAT TELLS THE TWO READINGS APART. A = genuine key + (1, 0), an order-4 point; k = 0 "
                   "mod 4, so the cofactorless equation holds. A is canonical and not small-order, so the exact "
                   "set ACCEPTS it. A verifier that also tests prime-order subgroup membership refuses it, and "
                   "refusing more than the set is non-conformant."))
    Ae, M, sg = mixed(SMALL[2], b"order2-accept", True)
    out.append(vec("mixed_order_A_order2_k_even", Ae, M, sg, "accept", None,
                   "A = genuine key + (0, -1), an order-2 point; k is even, so the cofactorless equation holds. "
                   "Accepted for the same reason."))
    Ae, M, sg = mixed(T4, b"order4-refuse", False)
    out.append(vec("mixed_order_A_cofactored_only", Ae, M, sg, "refuse", "equation",
                   "A = genuine key + (1, 0); k is not 0 mod 4, so it verifies under the cofactored equation only."))

    Rmix = encode(add(mul(rm, B), T4))
    S = (rm + k_of(Rmix, Aenc, MSG) * a) % L
    out.append(vec("mixed_order_R", Aenc, MSG, Rmix + scalar(S), "refuse", "equation",
                   "R = [r]B + (1, 0); verifies under the cofactored equation only."))

    # The context rows: genuine signatures over the same bytes under another variant.
    _, sig_ctx = sign(SEED, MSG, dom4(0, b"entity-core"))
    out.append(vec("context_nonempty", Aenc, MSG, sig_ctx, "refuse", "equation",
                   "A genuine Ed448 signature over the same message with context \"entity-core\". The rule is "
                   "pure Ed448 with an empty context, so this does not verify."))
    _, sig_ph = sign(SEED, hashlib.shake_256(MSG).digest(64), dom4(1, b""))
    out.append(vec("ed448ph", Aenc, MSG, sig_ph, "refuse", "equation",
                   "A genuine Ed448ph signature (SHAKE256-64 prehash, empty context) of the same message. "
                   "Ed448ph is not the variant the rule admits."))
    return out


def render():
    doc = {
        "corpus": "ed448-strict",
        "rule": "core §7.3 strict verification for Ed448, as ruled by post-0.8.3.30 C DRAFT 9 item 7 (not yet folded)",
        "variant": "pure Ed448, empty context (RFC 8032 §5.2); public key 57 octets, signature 114 octets",
        "refusals": ["S_ge_L", "noncanonical_A", "noncanonical_R", "small_order_A", "small_order_R", "equation"],
        "note": "refusal names the FIRST failing check in the order S, encodings (A then R), small order (A then R), "
                "equation. The rule itself is unordered; every refused vector is refused whichever check runs first. "
                "noncanonical_* covers an encoding that decodes to no point. lenient_cofactorless_accepts and "
                "cofactored_accepts are diagnostics, not verdicts.",
        "vectors": build(),
    }
    return json.dumps(doc, indent=2) + "\n"


if __name__ == "__main__":
    text = render()
    if len(sys.argv) == 3 and sys.argv[1] == "--check":
        cur = open(sys.argv[2]).read()
        if cur != text:
            sys.exit("ed448-strict: committed corpus differs from the generator's output")
        print("ed448-strict: corpus matches the generator")
    else:
        sys.stdout.write(text)
