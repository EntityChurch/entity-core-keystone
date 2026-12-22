"""A raw initiator for wire tests: the `ecs` exchange, the responder's first frame
checked (§4.7), and `authenticate` accepted — then the bare channel, so a test can
write any bytes onto the established session's frame stream and read frames back."""

from __future__ import annotations

import socket

from entity_core.peer import Identity
from entity_core.peer.handshake import authenticate_params, check_responder_first_frame, session_proof
from entity_core.peer.model import Envelope
from entity_core.peer.session import EcsChannel
from entity_core.peer.wire import (
    envelope_of_frame,
    frame_of_envelope,
    make_execute,
    read_frame,
    response_status,
    write_frame,
)

INITIATOR_SEED = bytes([0x2A] * 32)


def open_channel(port: int, timeout: float = 5.0) -> tuple[EcsChannel, Envelope]:
    """The exchange and the responder's first frame, not yet authenticated."""
    sock = socket.create_connection(("127.0.0.1", port))
    sock.settimeout(timeout)
    ch = EcsChannel.connect(sock)
    first = envelope_of_frame(read_frame(ch))
    check_responder_first_frame(first, ch.binding, ch.channel, None)
    return ch, first


def authenticate_frame(ch: EcsChannel, seed: bytes = INITIATOR_SEED, request_id: str = "auth-1") -> bytes:
    ident = Identity.of_seed(seed)
    auth = authenticate_params(ident)
    proof, sig = session_proof(ident, "initiator", ch.binding, ch.channel, auth)
    env = Envelope.of(
        make_execute(request_id, "system/protocol/connect", "authenticate", auth),
        ident.peer_entity, proof, sig,
    )
    return frame_of_envelope(env)


def established(port: int, timeout: float = 5.0) -> EcsChannel:
    ch, _ = open_channel(port, timeout)
    write_frame(ch, authenticate_frame(ch))
    resp = envelope_of_frame(read_frame(ch))
    assert response_status(resp) == 200, "authenticate accepted"
    return ch
