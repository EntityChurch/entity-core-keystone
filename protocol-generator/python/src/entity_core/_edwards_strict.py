"""The exact strict-verification refusal set (ENTITY-CORE-PROTOCOL 0.8.4.11 §7.3 *Strict verification*).

§7.3 obliges, at every verification of a signature this protocol defines, exactly these refusals:
``S ≥ L``; an encoding of ``A`` or ``R`` that is not canonical or decodes to no point; ``A`` or ``R``
of small order; and a failed cofactorless equation ``[S]B = R + [k]A``. The set is exact: refusing
more (e.g. a prime-order subgroup test, which refuses a mixed-order ``A``) is as non-conformant as
refusing less.

The ``cryptography`` (OpenSSL) verifier decides only the last of the four, so this module decides
the first three before it is called. For Ed448 it does not decide even that one as the set needs:
OpenSSL's Ed448 equation is cofactored (it accepts a mixed-order ``A`` or ``R`` the cofactorless
equation refuses; measured against ``ed448-strict``), so Ed448 is decided here whole. Plain RFC 8032 affine arithmetic over Python ints: the inputs
are public bytes, so nothing here needs to be constant-time.
"""

from __future__ import annotations

import hashlib

# ── Ed25519: -x² + y² = 1 + d·x²·y², cofactor 8 ──────────────────────────────
_P25519 = 2**255 - 19
_D25519 = (-121665 * pow(121666, -1, _P25519)) % _P25519
_SQRT_M1 = pow(2, (_P25519 - 1) // 4, _P25519)
L25519 = 2**252 + 27742317777372353535851937790883648493


def _decode25519(b: bytes) -> tuple[int, int] | None:
    """RFC 8032 §5.1.3, refusing every non-canonical form: ``y ≥ p``, no square root (no point),
    and ``x = 0`` with the sign bit set."""
    n = int.from_bytes(b, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= _P25519:
        return None
    p = _P25519
    u, v = (y * y - 1) % p, (_D25519 * y * y + 1) % p
    x2 = u * pow(v, -1, p) % p
    if x2 == 0:
        return None if sign else (0, y)
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * _SQRT_M1 % p
    if (x * x - x2) % p:
        return None
    if x & 1 != sign:
        x = p - x
    return x, y


def _add25519(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    p = _P25519
    (x1, y1), (x2, y2) = a, b
    t = _D25519 * x1 * x2 * y1 * y2 % p
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, p) % p,
            (y1 * y2 + x1 * x2) * pow(1 - t, -1, p) % p)


def ed25519_refused(public_key: bytes, signature: bytes) -> bool:
    """True iff §7.3's set refuses on everything but the equation (the caller decides that)."""
    if len(public_key) != 32 or len(signature) != 64:
        return True
    if int.from_bytes(signature[32:], "little") >= L25519:
        return True
    for enc in (public_key, signature[:32]):
        pt = _decode25519(enc)
        if pt is None:
            return True
        for _ in range(3):                       # [8]P
            pt = _add25519(pt, pt)
        if pt == (0, 1):                         # small order
            return True
    return False


# ── Ed448: x² + y² = 1 + d·x²·y², d = −39081, cofactor 4 ──────────────────────
_P448 = 2**448 - 2**224 - 1
_D448 = -39081 % _P448
L448 = 2**446 - 13818066809895115352007386748515426880336692474882178609894547503885


def _decode448(b: bytes) -> tuple[int, int] | None:
    """RFC 8032 §5.2.3, refusing every non-canonical form: any low seven bits of the last octet,
    ``y ≥ p``, no square root (no point), and ``x = 0`` with the sign bit set."""
    if b[56] & 0x7F:
        return None
    sign = b[56] >> 7
    y = int.from_bytes(b[:56], "little")
    p = _P448
    if y >= p:
        return None
    u, v = (y * y - 1) % p, (_D448 * y * y - 1) % p
    x2 = u * pow(v, -1, p) % p
    if x2 == 0:
        return None if sign else (0, y)
    x = pow(x2, (p + 1) // 4, p)
    if (x * x - x2) % p:
        return None
    if x & 1 != sign:
        x = p - x
    return x, y


def _add448(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    p = _P448
    (x1, y1), (x2, y2) = a, b
    t = _D448 * x1 * x2 * y1 * y2 % p
    return ((x1 * y2 + x2 * y1) * pow(1 + t, -1, p) % p,
            (y1 * y2 - x1 * x2) * pow(1 - t, -1, p) % p)


def ed448_refused(public_key: bytes, signature: bytes) -> bool:
    """True iff §7.3's set, stated for Ed448, refuses on everything but the equation."""
    if len(public_key) != 57 or len(signature) != 114:
        return True
    if int.from_bytes(signature[57:], "little") >= L448:
        return True
    for enc in (public_key, signature[:57]):
        pt = _decode448(enc)
        if pt is None:
            return True
        for _ in range(2):                       # [4]P
            pt = _add448(pt, pt)
        if pt == (0, 1):                         # small order
            return True
    return False


_B448 = (224580040295924300187604334099896036246789641632564134246125461686950415467406032909029192869357953282578032075146446173674602635247710,
         298819210078481492676017930443930673437544040154080242095928241372331506189835876003536878655418784733982303233503462500531545062832660)


def _mul448(k: int, pt: tuple[int, int]) -> tuple[int, int]:
    acc = (0, 1)
    while k:
        if k & 1:
            acc = _add448(acc, pt)
        pt = _add448(pt, pt)
        k >>= 1
    return acc


def ed448_verify_strict(public_key: bytes, signature: bytes, message: bytes) -> bool:
    """Pure Ed448, empty context (RFC 8032 §5.2.7), under §7.3's exact set: the three refusals,
    then the COFACTORLESS equation ``[S]B = R + [k]A``."""
    if ed448_refused(public_key, signature):
        return False
    a, r = _decode448(public_key), _decode448(signature[:57])
    s = int.from_bytes(signature[57:], "little")
    dom4 = b"SigEd448" + bytes([0, 0])               # phflag 0, empty context
    k = int.from_bytes(hashlib.shake_256(dom4 + signature[:57] + public_key + message).digest(114),
                       "little") % L448
    return _mul448(s, _B448) == _add448(r, _mul448(k, a))
