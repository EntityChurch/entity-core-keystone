"""Replay of the shared session known-answer corpus
(``protocol-generator/shared/test-vectors/session/session-vectors.json``) against this
peer's native ``ecs`` binding (``entity_core.peer.session``), from both ends.

Every ephemeral is fixed by the corpus's ``inputs``. The initiator side is replayed
whole: its X25519 key and its ML-KEM-768 seed ``d ‖ z`` go in, and ``M1``, ``h`` after
``M1``, ``M2`` processing, ``h`` and both split keys must come out byte for byte.

The responder side has one input the library cannot take: the encapsulation randomness
``m``. OpenSSL's ``encapsulate()`` draws its own, and ``cryptography`` exposes no seeded
encapsulation. So the responder replay injects ``ML-KEM.Encaps`` as the corpus's own
``(ct, ss)`` — ``ct`` read out of the corpus ``M2`` by the initiator replay, ``ss`` from
``Decaps`` under the seeded key — and asserts everything the responder computes around
it, ``M2`` included, byte for byte. What that leaves unreplayed is the library's
``Encaps`` itself, which the live round trip below exercises against our ``Decaps``.
"""

from __future__ import annotations

import json
import socket
import struct
import threading
from pathlib import Path

import pytest

from entity_core.peer.session import (
    CLOSE,
    DATA,
    INITIATOR,
    M1_LEN,
    M2_LEN,
    MAX_BODY,
    PROLOGUE_LABEL,
    RESPONDER,
    SUITE,
    CipherState,
    EcsChannel,
    Handshake,
    SessionFailed,
    encode_offer,
    mlkem_ek_modulus_ok,
)

CORPUS = Path(__file__).resolve().parents[3] / "shared" / "test-vectors" / "session" / "session-vectors.json"
V = json.loads(CORPUS.read_text())
I = {k: bytes.fromhex(v) if k != "suite" else v for k, v in V["inputs"].items()}


def h(x: str) -> bytes:
    return bytes.fromhex(x)


def _initiator(prologue: bytes) -> Handshake:
    return Handshake(INITIATOR, prologue, x25519_private=I["initiator_x25519_private"],
                     mlkem_seed=I["initiator_mlkem768_seed_d_z"])


def _ct_and_ss(prologue: bytes, m2: bytes) -> tuple[bytes, bytes]:
    """The corpus's (ct, ss), recovered by the initiator replay: ct is what its
    ekem1 field decrypts to, ss what Decaps under the seeded key answers."""
    hi = _initiator(prologue)
    hi.write_m1()
    real = hi._dk
    seen: dict = {}

    class _Recording:
        def decapsulate(self, ct: bytes) -> bytes:
            seen["ct"], seen["ss"] = ct, real.decapsulate(ct)
            return seen["ss"]

    hi._dk = _Recording()
    hi.read_m2(m2)
    return seen["ct"], seen["ss"]


@pytest.mark.parametrize("case", ["handshake", "retry_k1"])
def test_initiator_replays_the_corpus(case: str) -> None:
    c = V[case]
    assert h(c["prologue"]) == PROLOGUE_LABEL + I["offer"] + (b"\x01" if case == "retry_k1" else b"")
    hs = _initiator(h(c["prologue"]))
    m1 = hs.write_m1()
    assert len(m1) == M1_LEN and m1 == h(c["m1"])
    assert hs.h_after_m1 == h(c["h_after_m1"])
    hs.read_m2(h(c["m2"]))
    assert len(h(c["m2"])) == M2_LEN
    assert hs.binding == h(c["h"])
    assert (hs.k1, hs.k2) == (h(c["k1"]), h(c["k2"]))


@pytest.mark.parametrize("case", ["handshake", "retry_k1"])
def test_responder_replays_the_corpus(case: str) -> None:
    c = V[case]
    prologue = h(c["prologue"])
    # The initiator replay supplies (ct, ss) — see the module docstring.
    ct, shared = _ct_and_ss(prologue, h(c["m2"]))

    seen_ek: list[bytes] = []

    def encaps(ek: bytes) -> tuple[bytes, bytes]:
        seen_ek.append(ek)
        return ct, shared

    hr = Handshake(RESPONDER, prologue, x25519_private=I["responder_x25519_private"], encaps=encaps)
    hr.read_m1(h(c["m1"]))
    assert hr.h_after_m1 == h(c["h_after_m1"])
    m2 = hr.write_m2()
    assert seen_ek == [h(c["m1"])[32:]], "Encaps ran on the ek the initiator sent"
    assert m2 == h(c["m2"])
    assert hr.binding == h(c["h"])
    assert (hr.k1, hr.k2) == (h(c["k1"]), h(c["k2"]))


def test_offer_encoding_matches_the_corpus() -> None:
    assert I["suite"].encode() == SUITE and len(SUITE) == 44
    assert encode_offer([SUITE]) == I["offer"]


@pytest.mark.parametrize("from_end", ["initiator", "responder"])
def test_transport_messages_replay_from_both_ends(from_end: str) -> None:
    """Seven messages in order: each end seals its own direction to the corpus's bytes
    and opens the other's, per-direction nonces counting from zero."""
    k1, k2 = h(V["handshake"]["k1"]), h(V["handshake"]["k2"])
    mine = "i2r" if from_end == "initiator" else "r2i"
    send = CipherState(k1 if from_end == "initiator" else k2)
    recv = CipherState(k2 if from_end == "initiator" else k1)
    for row in V["transport"]:
        t, body = h(row["t"]), h(row["body"])
        if row["dir"] == mine:
            assert send.seal(row["type"], body) == t
        else:
            (ln,) = struct.unpack(">H", t[:2])
            assert ln == len(t) - 2
            assert recv.open(t[2:]) == (row["type"], body)
    assert send.closed and recv.closed, "each direction ended with its CLOSE"


def test_transport_refusals_end_the_session() -> None:
    """§4.0: a tag failure, anything after CLOSE, a CLOSE with a body — each fails."""
    k1 = h(V["handshake"]["k1"])
    rows = [h(r["t"]) for r in V["transport"] if r["dir"] == "i2r"]
    r = CipherState(k1)
    bad = bytearray(rows[0][2:]); bad[-1] ^= 1
    with pytest.raises(SessionFailed):
        r.open(bytes(bad))
    r = CipherState(k1)
    with pytest.raises(SessionFailed):
        r.open(rows[1][2:])          # out of order: nonce 0 expected
    s = CipherState(k1)
    with pytest.raises(SessionFailed):
        s.seal(CLOSE, b"x")          # a CLOSE carries no body
    r = CipherState(k1)
    for t in rows:
        r.open(t[2:])
    with pytest.raises(SessionFailed):
        r.open(rows[0][2:])          # anything after CLOSE


def test_ek_modulus_check() -> None:
    ek = h(V["handshake"]["m1"])[32:]
    assert mlkem_ek_modulus_ok(ek)
    bad = bytearray(ek); bad[0] = 0xFF; bad[1] |= 0x0F   # first coefficient 0xFFF >= q
    assert not mlkem_ek_modulus_ok(bytes(bad))
    assert not mlkem_ek_modulus_ok(ek[:-1])


def test_live_exchange_and_a_frame_spanning_messages() -> None:
    """Both halves over a real socket pair with fresh ephemerals: the same binding
    value at both ends, and a write larger than one DATA body arriving whole."""
    a, b = socket.socketpair()
    box: dict = {}

    def responder() -> None:
        box["r"] = EcsChannel.accept(b)

    t = threading.Thread(target=responder)
    t.start()
    ci = EcsChannel.connect(a)
    t.join(5)
    cr = box["r"]
    assert ci.binding == cr.binding and len(ci.binding) == 32
    payload = bytes(range(256)) * ((2 * MAX_BODY) // 256 + 3)
    ci.sendall(payload)
    got = bytearray()
    while len(got) < len(payload):
        got += cr.recv(len(payload) - len(got))
    assert bytes(got) == payload
    ci.send_close()
    assert cr.recv(1) == b"" and cr.close_received
    a.close(); b.close()


def test_responder_refuses_a_stream_that_is_not_ecs() -> None:
    a, b = socket.socketpair()
    a.sendall(b"ECX")
    with pytest.raises(SessionFailed):
        EcsChannel.accept(b)
    a.settimeout(1)
    a.shutdown(socket.SHUT_WR)
    b.close()
    assert a.recv(10) == b"", "closed with no byte"
    a.close()


def test_retry_then_0xff() -> None:
    """An unsupported offer[0] is skipped by its len16 and answered with a retry to the
    first supported suite; an offer with none is answered 0xFF."""
    a, b = socket.socketpair()
    offer = encode_offer([b"Noise_Other", SUITE])
    a.sendall(offer + struct.pack(">H", 3) + b"xyz")
    box: dict = {}
    t = threading.Thread(target=lambda: box.update(r=_try_accept(b)))
    t.start()
    a.settimeout(5)
    assert a.recv(1) == b"\x01"
    hs = Handshake(INITIATOR, PROLOGUE_LABEL + offer + b"\x01")
    m1 = hs.write_m1()
    a.sendall(struct.pack(">H", len(m1)) + m1)
    assert a.recv(1) == b"\x00"
    (ln,) = struct.unpack(">H", _recv_exact(a, 2))
    hs.read_m2(_recv_exact(a, ln))
    t.join(5)
    assert box["r"].binding == hs.binding
    a.close(); b.close()

    a, b = socket.socketpair()
    a.sendall(encode_offer([b"Noise_Other"]) + struct.pack(">H", 1) + b"z")
    with pytest.raises(SessionFailed):
        EcsChannel.accept(b)
    a.settimeout(1)
    assert a.recv(1) == b"\xff"
    a.close(); b.close()


def _try_accept(sock):
    return EcsChannel.accept(sock)


def _recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        assert c
        buf += c
    return buf
