"""The session above the `ecs` channel, over a real socket (core 0.8.4.11 §4.0–§4.2,
§4.6, §4.7, §3.13). Each refusal case carries its control: the same channel setup that
is refused here is accepted in ``test_established_session_records_its_channel``."""

from __future__ import annotations

import struct
import time

import pytest

from entity_core.peer import Identity, Peer, listen, response_result, response_status
from entity_core.peer.handshake import (
    FirstFrameRefused,
    authenticate_params,
    check_responder_first_frame,
    session_proof,
)
from entity_core.peer.model import Entity, Envelope
from entity_core.peer.session import CLOSE
from entity_core.peer.wire import envelope_of_frame, frame_of_envelope, make_execute, read_frame, write_frame
from tests.peer._session_client import INITIATOR_SEED, authenticate_frame, established, open_channel

LOCAL_SEED = bytes([0x5C] * 32)


@pytest.fixture(scope="module")
def peer_and_port():
    p = Peer(LOCAL_SEED)
    ln = listen(p, 0)
    try:
        yield p, ln.port
    finally:
        ln.close()


def _no_byte_then_end(ch) -> None:
    """The responder sent no transport message and the transport ended."""
    assert ch.read_message() is None


def test_established_session_records_its_channel(peer_and_port) -> None:
    p, port = peer_and_port
    ch = established(port)
    remote = Identity.of_seed(INITIATOR_SEED).peer_id
    prefix = "/" + p.local_peer + "/system/connection/" + remote + "/"
    rows = p.store.listing(prefix)
    assert len(rows) == 1, "one system/connection record while the session lives"
    rec = p.store.get_at(prefix + rows[0].segment)
    assert rec is not None and rec.type == "system/connection"
    assert rec.field("parameters")["channel"] == "ecs"
    assert rec.text("peer_id") == remote
    # §4.0 Close: our CLOSE is answered with the responder's own.
    ch.send_close()
    assert ch.read_message() == (CLOSE, b"")
    for _ in range(50):
        if not p.store.listing(prefix):
            break
        time.sleep(0.02)
    assert not p.store.listing(prefix), "the record ends with its session"


def test_a_frame_before_authenticate_that_is_not_one_ends_with_no_byte(peer_and_port) -> None:
    _, port = peer_and_port
    ch, _ = open_channel(port)
    env = Envelope.of(make_execute("x-1", "system/tree", "get", Entity.make("primitive/any", {})))
    write_frame(ch, frame_of_envelope(env))
    _no_byte_then_end(ch)


def test_a_close_before_authenticate_ends_with_no_byte(peer_and_port) -> None:
    _, port = peer_and_port
    ch, _ = open_channel(port)
    ch.send_close()
    _no_byte_then_end(ch)


def test_a_refused_authenticate_is_answered_then_closed(peer_and_port) -> None:
    """§4.6 step 1: a proof over another binding value — coded 401, then CLOSE."""
    _, port = peer_and_port
    ch, _ = open_channel(port)
    ident = Identity.of_seed(INITIATOR_SEED)
    auth = authenticate_params(ident)
    proof, sig = session_proof(ident, "initiator", bytes(32), ch.channel, auth)
    env = Envelope.of(make_execute("a-1", "system/protocol/connect", "authenticate", auth),
                      ident.peer_entity, proof, sig)
    write_frame(ch, frame_of_envelope(env))
    resp = envelope_of_frame(read_frame(ch))
    assert response_status(resp) == 401
    assert response_result(resp).text("code") == "authentication_failed"
    assert resp.root.text("request_id") == "a-1"
    assert ch.recv(1) == b"" and ch.close_received, "CLOSE follows the refusal"


def test_a_close_mid_frame_ends_with_no_byte(peer_and_port) -> None:
    _, port = peer_and_port
    ch = established(port)
    ch.sendall(struct.pack(">I", 100) + b"\xa1")
    ch.send_close()
    _no_byte_then_end(ch)


def test_an_unimplemented_connect_operation_is_501_on_a_session(peer_and_port) -> None:
    _, port = peer_and_port
    ch = established(port)
    env = Envelope.of(make_execute("op-1", "system/protocol/connect", "ping", Entity.make("primitive/any", {})))
    write_frame(ch, frame_of_envelope(env))
    resp = envelope_of_frame(read_frame(ch))
    assert (response_status(resp), response_result(resp).text("code")) == (501, "unsupported_operation")
    ch.send_close()


def test_the_initiator_refuses_a_first_frame_for_another_binding(peer_and_port) -> None:
    _, port = peer_and_port
    ch, first = open_channel(port)
    check_responder_first_frame(first, ch.binding, ch.channel, None)          # control
    with pytest.raises(FirstFrameRefused):
        check_responder_first_frame(first, bytes(32), ch.channel, None)
    with pytest.raises(FirstFrameRefused):
        check_responder_first_frame(first, ch.binding, "plain", None)
    with pytest.raises(FirstFrameRefused):
        check_responder_first_frame(first, ch.binding, ch.channel, Identity.of_seed(bytes(32)).peer_id)
    # finish politely so the responder is not left on its (f) timer
    write_frame(ch, authenticate_frame(ch))
    ch.send_close()


def test_a_frame_past_the_depth_bound_before_authenticate_ends_with_no_byte(peer_and_port) -> None:
    """§4.2 / §4.10 (d): judged before uri and operation can be read, whatever the frame."""
    from entity_core import _cbor
    from entity_core.peer.handshake import nesting_exceeds, peek_frame

    _, port = peer_and_port
    ch, _ = open_channel(port)
    deep: object = 0
    for _ in range(70):
        deep = [deep]
    ident = Identity.of_seed(INITIATOR_SEED)
    auth = authenticate_params(ident)
    env = Envelope.of(make_execute("d-1", "system/protocol/connect", "authenticate",
                                   Entity.make("primitive/any", {"x": deep})))
    payload = _cbor.encode(env.to_cbor())
    assert nesting_exceeds(payload)
    assert peek_frame(payload) == ("", "", "", ""), "a frame past the bound is read no further"
    write_frame(ch, payload)
    _no_byte_then_end(ch)
    # control: the honest authenticate on a fresh session is within the bound
    assert not nesting_exceeds(frame_of_envelope(Envelope.of(
        make_execute("c-1", "system/protocol/connect", "authenticate", auth))))


def test_peek_reads_a_non_canonical_authenticate() -> None:
    """§4.2: a frame is an `authenticate` when its uri and operation say so — canonical
    form is not asked. Map keys out of order and a non-minimal head still read."""
    from entity_core.peer.handshake import peek_frame

    def t(s: str) -> bytes:
        b = s.encode()
        return bytes([0x60 | len(b)]) + b

    data = b"\xa3" + t("uri") + t("system/protocol/connect") + t("operation") + t("authenticate") \
        + t("request_id") + b"\x78\x02" + b"r1"          # non-minimal text head
    root = b"\xa2" + t("type") + t("system/protocol/execute") + t("data") + data
    payload = b"\xa1" + t("root") + root
    assert peek_frame(payload) == ("system/protocol/execute", "system/protocol/connect", "authenticate", "r1")
    assert peek_frame(b"\xff") == ("", "", "", "")
