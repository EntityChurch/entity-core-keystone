"""§6.11(c) / §6.12 / §4.0 (origination row ``a_send_the_transport_breaks_under_answers_503_and_is_not_resent``,
keystone -09-c K-09c-2): a transport that ends under an outstanding request ends that request's wait.

Measured 2026-12-21 at the 97833e33 oracle, 3 of 3 runs: the dialed session's reader returned when harness peer B
broke the transport, nothing marked the connection ended, and ``TransportIO.outbound`` waited forever -- the validator
read no answer within 20 s. The caller answers ``503 connection_broken`` when ``outbound`` returns None.
"""
from __future__ import annotations

import socket
import threading

from entity_core.peer.model import Envelope
from entity_core.peer.transport import TransportIO
from entity_core.peer.wire import empty_params, make_execute, read_frame


def test_a_transport_that_breaks_under_an_outstanding_request_ends_its_wait() -> None:
    a, b = socket.socketpair()
    tio = TransportIO(a, max_frame_bytes=1 << 20)
    reader = threading.Thread(target=tio.read_loop, args=(lambda env: None,), daemon=True)
    reader.start()
    got: list[object] = []
    done = threading.Event()

    def call() -> None:
        got.append(tio.outbound(Envelope.of(make_execute("q-1", "system/validate/echo", "echo", empty_params()))))
        done.set()

    threading.Thread(target=call, daemon=True).start()
    try:
        b.settimeout(10)
        read_frame(b, 1 << 20)  # the request reached the far end ...
        b.shutdown(socket.SHUT_RDWR)  # ... which breaks the transport: no CLOSE, no answer
        b.close()
        assert done.wait(5), "the outstanding request still waits after its transport ended"
        assert got == [None]
    finally:
        a.close()
