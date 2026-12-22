"""The `ecs` channel binding (ENTITY-CHANNEL-ECS 1.3) and the transport messages of
ENTITY-CORE-PROTOCOL §4.0 (0.8.4.11).

Native, over the one pinned runtime dependency (``cryptography``): X25519, ML-KEM-768
(FIPS 203, OpenSSL's), ChaCha20-Poly1305 and SHA-256/HMAC. No codec C-ABI, no new
dependency.

Layers, bottom up:

* :class:`Handshake` — Noise (revision 34) ``NNhfs`` with the KEM tokens ``e1`` /
  ``ekem1`` exactly as ENTITY-CHANNEL-ECS §2 defines them (that document is the
  authority for the KEM tokens)::

      -> e, e1            M1 = e.pub ‖ ek                         (32 + 1,184)
      <- e, ee, ekem1     M2 = e.pub ‖ Enc(ct) ‖ Enc(empty)       (32 + 1,088+16 + 16)

  Every message ends with an empty payload processed by ``EncryptAndHash``.
  The final ``h`` is the channel's binding value (§4.0 C-0, C-3).
* :class:`CipherState` — one direction of transport messages (ECS §3):
  ``T = len16 ‖ ChaCha20-Poly1305(k, n, "", type ‖ body)``, nonce = the count of
  messages in that direction. A ``CLOSE`` ends that direction (§4.0).
* :class:`EcsChannel` — the two flights over a socket, then a byte-stream face
  (``recv`` / ``sendall``) over the ``DATA`` bodies, so the §1.6 frame reader runs on
  it unchanged and a frame MAY span transport messages (§4.0 C-5).

Every failure is :class:`SessionFailed`: the session ends with **no byte** (§4.0
*"No byte"*; ECS §2 *"closed with no byte"*).
"""

from __future__ import annotations

import hashlib
import hmac
import socket
import struct
import threading
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

#: ECS §2 *The suite* — the 44 ASCII bytes of the protocol name.
SUITE = b"Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
#: ECS §2 — ``"ECS" 0x01`` names this protocol and session-layer version.
OFFER_PREFIX = b"ECS\x01"
#: ECS §2 *prologue* ``P = "entity-core-session/1" ‖ offer``.
PROLOGUE_LABEL = b"entity-core-session/1"
#: The binding's registered name (core §4.0a).
CHANNEL = "ecs"

DHLEN = 32
HASHLEN = 32
TAGLEN = 16
MLKEM_EK_LEN = 1184
MLKEM_CT_LEN = 1088
MLKEM_Q = 3329
#: ECS §2 *Lengths*.
M1_LEN = DHLEN + MLKEM_EK_LEN                          # 1,216
M2_LEN = DHLEN + MLKEM_CT_LEN + TAGLEN + TAGLEN        # 1,152
#: ECS §3 — ``17 ≤ ciphertext length ≤ 65,535``, tag included.
MIN_CT = 1 + TAGLEN
MAX_CT = 0xFFFF
#: ECS §1 *Largest DATA body* — 65,535 less the tag and the type byte.
MAX_BODY = MAX_CT - MIN_CT                             # 65,518
#: Nonce 2⁶⁴ − 1 is never used (ECS §3).
NONCE_MAX = (1 << 64) - 1

#: Core §4.0 *Transport messages*.
DATA = 0x01
CLOSE = 0x02

OFFER_MAX_N = 16
OFFER_MAX_NAME = 64


class SessionFailed(Exception):
    """The session is dead: end it with no byte (core §4.0)."""


# ── the flight-1 offer (ECS §2) ───────────────────────────────────────────────
def encode_offer(names: list[bytes]) -> bytes:
    if not 1 <= len(names) <= OFFER_MAX_N:
        raise ValueError("offer: n outside 1-16")
    out = bytearray(OFFER_PREFIX)
    out.append(len(names))
    seen: set[bytes] = set()
    for nm in names:
        if not 1 <= len(nm) <= OFFER_MAX_NAME or any(b < 0x21 or b > 0x7E for b in nm) or nm in seen:
            raise ValueError("offer: malformed suite name")
        seen.add(nm)
        out.append(len(nm))
        out += nm
    return bytes(out)


# ── Noise SymmetricState / CipherState over SHA-256 + ChaChaPoly ──────────────
def _nonce12(n: int) -> bytes:
    """Noise ChaChaPoly nonce: 32 zero bits, then the 64-bit counter little-endian."""
    return b"\x00\x00\x00\x00" + struct.pack("<Q", n)


def _hkdf2(ck: bytes, ikm: bytes) -> tuple[bytes, bytes]:
    """Noise HKDF with two outputs (HMAC-SHA-256)."""
    temp = hmac.new(ck, ikm, hashlib.sha256).digest()
    o1 = hmac.new(temp, b"\x01", hashlib.sha256).digest()
    o2 = hmac.new(temp, o1 + b"\x02", hashlib.sha256).digest()
    return o1, o2


class _Symmetric:
    def __init__(self, prologue: bytes) -> None:
        # InitializeSymmetric: the name is longer than HASHLEN, so h = HASH(name).
        self.h = hashlib.sha256(SUITE).digest()
        self.ck = self.h
        self.k: bytes | None = None
        self.n = 0
        # Initialize(): MixHash(prologue). NN has no pre-messages.
        self.mix_hash(prologue)

    def mix_hash(self, data: bytes) -> None:
        self.h = hashlib.sha256(self.h + data).digest()

    def mix_key(self, ikm: bytes) -> None:
        self.ck, self.k = _hkdf2(self.ck, ikm)
        self.n = 0

    def encrypt_and_hash(self, pt: bytes) -> bytes:
        if self.k is None:
            out = pt
        else:
            out = ChaCha20Poly1305(self.k).encrypt(_nonce12(self.n), pt, self.h)
            self.n += 1
        self.mix_hash(out)
        return out

    def decrypt_and_hash(self, ct: bytes) -> bytes:
        if self.k is None:
            pt = ct
        else:
            try:
                pt = ChaCha20Poly1305(self.k).decrypt(_nonce12(self.n), ct, self.h)
            except Exception as exc:  # noqa: BLE001 — InvalidTag and friends
                raise SessionFailed("handshake tag") from exc
            self.n += 1
        self.mix_hash(ct)
        return pt

    def split(self) -> tuple[bytes, bytes]:
        return _hkdf2(self.ck, b"")


def mlkem_ek_modulus_ok(ek: bytes) -> bool:
    """FIPS 203 §7.2's encapsulation-key check, as ECS §2 *ekem1* states it:
    ``ek`` is 1,184 bytes and ``ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`` —
    every 12-bit coefficient below q. Done here rather than trusted to the library's
    import, so the rule the binding names is the rule this peer runs."""
    if len(ek) != MLKEM_EK_LEN:
        return False
    for i in range(0, 1152, 3):
        b0, b1, b2 = ek[i], ek[i + 1], ek[i + 2]
        if (b0 | ((b1 & 0x0F) << 8)) >= MLKEM_Q or ((b1 >> 4) | (b2 << 4)) >= MLKEM_Q:
            return False
    return True


def _x25519_pub(priv: X25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _dh(priv: X25519PrivateKey, pub: bytes) -> bytes:
    """X25519 with ECS §2's abort on an all-zero output."""
    try:
        out = priv.exchange(X25519PublicKey.from_public_bytes(pub))
    except Exception as exc:  # noqa: BLE001 — OpenSSL refuses the all-zero output itself
        raise SessionFailed("x25519") from exc
    if out == bytes(DHLEN):
        raise SessionFailed("x25519 all-zero output")
    return out


def _default_encaps(ek: bytes) -> tuple[bytes, bytes]:
    """``ML-KEM.Encaps(ek)`` → ``(ct, ss)``, fresh randomness (OpenSSL)."""
    ss, ct = MLKEM768PublicKey.from_public_bytes(ek).encapsulate()
    return ct, ss


INITIATOR = "initiator"
RESPONDER = "responder"


class Handshake:
    """One ``NNhfs`` handshake. Ephemerals are fresh on every construction (ECS §2
    *single-use*); the keyword seeds exist for the known-answer replay only."""

    def __init__(
        self,
        role: str,
        prologue: bytes,
        *,
        x25519_private: bytes | None = None,
        mlkem_seed: bytes | None = None,
        encaps: Callable[[bytes], tuple[bytes, bytes]] | None = None,
    ) -> None:
        self.role = role
        self._ss = _Symmetric(prologue)
        self._e = (X25519PrivateKey.from_private_bytes(x25519_private)
                   if x25519_private is not None else X25519PrivateKey.generate())
        self._mlkem_seed = mlkem_seed
        self._encaps = encaps or _default_encaps
        self._dk: MLKEM768PrivateKey | None = None
        self._re: bytes | None = None
        self._rek: bytes | None = None
        self.h_after_m1: bytes | None = None
        self.binding: bytes | None = None
        self.k1: bytes | None = None  # initiator → responder
        self.k2: bytes | None = None  # responder → initiator

    def _finish(self) -> None:
        self.binding = self._ss.h
        self.k1, self.k2 = self._ss.split()

    # initiator ------------------------------------------------------------
    def write_m1(self) -> bytes:
        assert self.role == INITIATOR
        ss = self._ss
        e_pub = _x25519_pub(self._e)
        ss.mix_hash(e_pub)                                   # e
        self._dk = (MLKEM768PrivateKey.from_seed_bytes(self._mlkem_seed)
                    if self._mlkem_seed is not None else MLKEM768PrivateKey.generate())
        ek = self._dk.public_key().public_bytes_raw()
        out = e_pub + ss.encrypt_and_hash(ek)                 # e1 (no key: clear, into h)
        out += ss.encrypt_and_hash(b"")                       # empty payload
        if len(out) != M1_LEN:
            raise SessionFailed("m1 length")
        self.h_after_m1 = ss.h
        return out

    def read_m2(self, m2: bytes) -> None:
        assert self.role == INITIATOR and self._dk is not None
        if len(m2) != M2_LEN:
            raise SessionFailed("m2 length")
        ss = self._ss
        re = m2[:DHLEN]
        ss.mix_hash(re)                                       # e
        ss.mix_key(_dh(self._e, re))                          # ee
        ct = ss.decrypt_and_hash(m2[DHLEN:DHLEN + MLKEM_CT_LEN + TAGLEN])  # ekem1
        try:
            shared = self._dk.decapsulate(ct)
        except Exception as exc:  # noqa: BLE001
            raise SessionFailed("decaps") from exc
        ss.mix_key(shared)
        ss.decrypt_and_hash(m2[DHLEN + MLKEM_CT_LEN + TAGLEN:])  # payload: a 16-byte tag
        self._finish()

    # responder ------------------------------------------------------------
    def read_m1(self, m1: bytes) -> None:
        assert self.role == RESPONDER
        if len(m1) != M1_LEN:
            raise SessionFailed("m1 length")
        ss = self._ss
        self._re = m1[:DHLEN]
        ss.mix_hash(self._re)                                 # e
        self._rek = ss.decrypt_and_hash(m1[DHLEN:])           # e1 (no key: clear)
        if not mlkem_ek_modulus_ok(self._rek):
            raise SessionFailed("ek modulus")
        ss.decrypt_and_hash(b"")                              # empty payload, no key
        self.h_after_m1 = ss.h

    def write_m2(self) -> bytes:
        assert self.role == RESPONDER and self._re is not None and self._rek is not None
        ss = self._ss
        e_pub = _x25519_pub(self._e)
        ss.mix_hash(e_pub)                                    # e
        ss.mix_key(_dh(self._e, self._re))                    # ee
        try:
            ct, shared = self._encaps(self._rek)              # ekem1
        except Exception as exc:  # noqa: BLE001
            raise SessionFailed("encaps") from exc
        out = e_pub + ss.encrypt_and_hash(ct)
        ss.mix_key(shared)                                    # THEN MixKey(ss)
        out += ss.encrypt_and_hash(b"")                       # empty payload
        if len(out) != M2_LEN:
            raise SessionFailed("m2 length")
        self._finish()
        return out


class CipherState:
    """One direction of transport messages (ECS §3, core §4.0)."""

    def __init__(self, key: bytes) -> None:
        self._aead = ChaCha20Poly1305(key)
        self.n = 0
        self.closed = False

    def seal(self, typ: int, body: bytes) -> bytes:
        if self.closed or typ not in (DATA, CLOSE) or (typ == CLOSE and body) or len(body) > MAX_BODY:
            raise SessionFailed("seal: misuse")
        if self.n >= NONCE_MAX:
            raise SessionFailed("nonce exhausted")
        ct = self._aead.encrypt(_nonce12(self.n), bytes([typ]) + body, b"")
        self.n += 1
        if typ == CLOSE:
            self.closed = True
        return struct.pack(">H", len(ct)) + ct

    def open(self, ct: bytes) -> tuple[int, bytes]:
        """Open one message's ciphertext (its ``len16`` already read). Anything after a
        ``CLOSE``, a length outside 17–65,535, a tag failure, an unknown type and a
        ``CLOSE`` with a body all end the session with no byte (§4.0)."""
        if self.closed or not MIN_CT <= len(ct) <= MAX_CT or self.n >= NONCE_MAX:
            raise SessionFailed("open: malformed")
        try:
            pt = self._aead.decrypt(_nonce12(self.n), ct, b"")
        except Exception as exc:  # noqa: BLE001
            raise SessionFailed("open: tag") from exc
        typ, body = pt[0], pt[1:]
        if typ not in (DATA, CLOSE) or (typ == CLOSE and body):
            raise SessionFailed("open: malformed message")
        self.n += 1
        if typ == CLOSE:
            self.closed = True
        return typ, body


# ── the channel over a socket ─────────────────────────────────────────────────
class EcsChannel:
    """An established ``ecs`` channel, presented as a byte stream of ``DATA`` bodies.

    ``recv`` delivers plaintext as each transport message's tag verifies — never a byte
    of a message before its tag (ECS §1 *Read whole*) — and reads the socket one message
    at a time, so nothing past the unit carrying the last byte asked for is held
    (core §4.2). It returns ``b""`` at a received ``CLOSE`` (``close_received``) or at
    the transport's end without one (``truncated``). ``sendall`` splits a write into
    ``DATA`` messages of at most 65,518 bytes, sealed and written under one lock in nonce
    order (ECS §3; core §6.11 (a′)).

    ``in_bytes`` counts every byte read from the socket from the first, the binding's own
    exchange included; with ``in_limit`` set, a read that would pass it fails the session
    (core §4.10 (g), before establishment). The caller clears ``in_limit`` once the
    session is established.
    """

    channel = CHANNEL

    def __init__(self, sock: socket.socket, in_limit: int | None = None) -> None:
        self.sock = sock
        self.in_bytes = 0
        self.in_limit = in_limit
        self.binding = b""
        self.suite = SUITE.decode()
        self._send: CipherState | None = None
        self._recv: CipherState | None = None
        self._buf = bytearray()
        self._wlock = threading.Lock()
        self.close_received = False
        self.truncated = False

    # raw socket reads, counted --------------------------------------------
    def _raw_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            want = n - len(buf)
            if self.in_limit is not None and self.in_bytes + want > self.in_limit:
                # Read only up to the bound; one byte past it is the failure.
                want = self.in_limit - self.in_bytes + 1
            chunk = self.sock.recv(want)
            if not chunk:
                raise EOFError(len(buf))
            self.in_bytes += len(chunk)
            if self.in_limit is not None and self.in_bytes > self.in_limit:
                raise SessionFailed("pre-establishment byte bound (4.10 g)")
            buf += chunk
        return bytes(buf)

    def _raw(self, n: int) -> bytes:
        try:
            return self._raw_exact(n)
        except EOFError as exc:
            raise SessionFailed("transport ended during the exchange") from exc

    # the exchange (ECS §2) --------------------------------------------------
    @classmethod
    def accept(cls, sock: socket.socket, in_limit: int | None = None) -> "EcsChannel":
        """The responder's half of the exchange."""
        ch = cls(sock, in_limit)
        # The offer, checked byte by byte: a stream that is not this protocol is refused
        # at the first byte that differs from "ECS" 0x01.
        for want in OFFER_PREFIX:
            if ch._raw(1)[0] != want:
                raise SessionFailed("not ECS 0x01")
        n = ch._raw(1)[0]
        if not 1 <= n <= OFFER_MAX_N:
            raise SessionFailed("offer n")
        offer = bytearray(OFFER_PREFIX + bytes([n]))
        names: list[bytes] = []
        for _ in range(n):
            ln = ch._raw(1)[0]
            if not 1 <= ln <= OFFER_MAX_NAME:
                raise SessionFailed("offer name length")
            nm = ch._raw(ln)
            if any(b < 0x21 or b > 0x7E for b in nm) or nm in names:
                raise SessionFailed("offer name")
            names.append(nm)
            offer += bytes([ln]) + nm
        prologue = PROLOGUE_LABEL + bytes(offer)
        if names[0] != SUITE:
            # Unsupported offer[0]: skip M1 by its len16, then retry under the first
            # offered suite we support, or 0xFF and close.
            (skip,) = struct.unpack(">H", ch._raw(2))
            ch._raw(skip)
            k = next((i for i, nm in enumerate(names) if nm == SUITE), None)
            if k is None:
                ch._write_raw(b"\xff")
                raise SessionFailed("no offered suite is supported")
            ch._write_raw(bytes([k]))
            prologue += bytes([k])
        (m1_len,) = struct.unpack(">H", ch._raw(2))
        if m1_len != M1_LEN:
            raise SessionFailed("m1 length")
        hs = Handshake(RESPONDER, prologue)
        hs.read_m1(ch._raw(M1_LEN))
        m2 = hs.write_m2()
        ch._write_raw(b"\x00" + struct.pack(">H", len(m2)) + m2)
        ch._established(hs, initiator=False)
        return ch

    @classmethod
    def connect(cls, sock: socket.socket) -> "EcsChannel":
        """The initiator's half of the exchange: one suite offered, never narrowed."""
        ch = cls(sock)
        offer = encode_offer([SUITE])
        hs = Handshake(INITIATOR, PROLOGUE_LABEL + offer)
        m1 = hs.write_m1()
        ch._write_raw(offer + struct.pack(">H", len(m1)) + m1)
        status = ch._raw(1)[0]
        if status != 0x00:
            # A retry to a k we did not offer (we offer one suite), 0xFF, or any other
            # byte: abort.
            raise SessionFailed(f"responder answered {status:#04x}")
        (m2_len,) = struct.unpack(">H", ch._raw(2))
        if m2_len != M2_LEN:
            raise SessionFailed("m2 length")
        hs.read_m2(ch._raw(M2_LEN))
        ch._established(hs, initiator=True)
        return ch

    def _established(self, hs: Handshake, *, initiator: bool) -> None:
        assert hs.binding is not None and hs.k1 is not None and hs.k2 is not None
        self.binding = hs.binding
        self._send = CipherState(hs.k1 if initiator else hs.k2)
        self._recv = CipherState(hs.k2 if initiator else hs.k1)

    def _write_raw(self, b: bytes) -> None:
        try:
            self.sock.sendall(b)
        except OSError as exc:
            raise SessionFailed("write") from exc

    # transport messages -------------------------------------------------------
    def read_message(self) -> tuple[int, bytes] | None:
        """One whole transport message, or ``None`` when the transport ends cleanly at
        a message boundary. A transport that ends inside a message is a truncation."""
        assert self._recv is not None
        if self.in_limit is not None and self.in_bytes > self.in_limit:
            # §4.10 (g): the bound is already passed by what this frame needed; a whole
            # transport message is the unit read before judging, never more.
            raise SessionFailed("pre-establishment byte bound (4.10 g)")
        limit, self.in_limit = self.in_limit, None
        try:
            return self._read_message_whole()
        finally:
            self.in_limit = limit

    def _read_message_whole(self) -> tuple[int, bytes] | None:
        assert self._recv is not None
        try:
            hdr = self._raw_exact(2)
        except EOFError:
            return None
        (ln,) = struct.unpack(">H", hdr)
        if ln < MIN_CT:
            raise SessionFailed("message length")
        try:
            ct = self._raw_exact(ln)
        except EOFError:
            return None
        return self._recv.open(ct)

    def send_message(self, typ: int, body: bytes = b"") -> None:
        assert self._send is not None
        with self._wlock:
            self._write_raw(self._send.seal(typ, body))

    @property
    def buffered(self) -> int:
        """Delivered plaintext not yet consumed by the frame reader."""
        return len(self._buf)

    # the byte-stream face (what the §1.6 frame reader sees) -------------------
    def recv(self, n: int) -> bytes:
        while not self._buf:
            if self.close_received or self.truncated:
                return b""
            msg = self.read_message()
            if msg is None:
                self.truncated = True
                return b""
            typ, body = msg
            if typ == CLOSE:
                self.close_received = True
                return b""
            self._buf += body  # an empty DATA body is well-formed; loop for more
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def sendall(self, data: bytes) -> None:
        """Write ``data`` as consecutive ``DATA`` messages, all under one hold of the
        write lock so a frame's messages are contiguous. ``OSError`` on a dead or closed
        direction, which is what a frame writer already handles."""
        assert self._send is not None
        with self._wlock:
            if self._send.closed:
                raise OSError("session direction closed")
            mv = memoryview(data)
            try:
                for i in range(0, max(len(data), 1), MAX_BODY):
                    self._write_raw(self._send.seal(DATA, bytes(mv[i:i + MAX_BODY])))
            except SessionFailed as exc:
                raise OSError(str(exc)) from exc

    def send_close(self) -> None:
        """Send ``CLOSE`` (ends this direction; idempotent)."""
        assert self._send is not None
        with self._wlock:
            if self._send.closed:
                return
            try:
                self._write_raw(self._send.seal(CLOSE, b""))
            except SessionFailed:
                pass

    @property
    def send_closed(self) -> bool:
        return self._send is not None and self._send.closed

    # socket passthroughs ------------------------------------------------------
    def setsockopt(self, *a) -> None:
        self.sock.setsockopt(*a)

    def settimeout(self, t: float | None) -> None:
        self.sock.settimeout(t)

    def shutdown(self, how: int) -> None:
        self.sock.shutdown(how)

    def close(self) -> None:
        self.sock.close()


__all__ = [
    "SUITE", "CHANNEL", "DATA", "CLOSE", "M1_LEN", "M2_LEN", "MAX_BODY",
    "SessionFailed", "Handshake", "CipherState", "EcsChannel",
    "encode_offer", "mlkem_ek_modulus_ok", "INITIATOR", "RESPONDER",
]
