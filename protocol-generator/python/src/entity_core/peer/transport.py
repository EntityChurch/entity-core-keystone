"""Transport (L4): TCP listener + thread-per-connection reader-demux (§1.6
framing, §4.8 inbound concurrency, §6.11 reentry) + the client dialer/handshake
that drives the two-peer loopback.

CONCURRENCY MODEL (profile [async].style = threaded, thread-per-connection):
one reader thread per connection demuxes inbound frames (§6.11).  An
EXECUTE_RESPONSE routes to its awaiting outbound caller by request_id through a
per-conn pending-map + a single :class:`threading.Condition` (the threaded-peer
reader-thread + condvar shape, same as the OCaml / Ruby cohort).  An inbound
EXECUTE is dispatched on ITS OWN thread (§4.8) so a handler that originates an
outbound EXECUTE (§6.11 reentry) and awaits its response does NOT block the
reader.  Writes are serialized by a Lock.  CPython releases the GIL during
blocking socket IO + inside the cryptography/hashlib C extensions, so this is
genuinely concurrent for the IO-bound peer workload (A-PY-007).

TCP_NODELAY (profile [async].tcp_nodelay = true): set on EVERY accepted/dialed
socket from day one — Nagle + delayed-ACK on small req/resp frames is THE §7b
throughput killer.
"""

from __future__ import annotations

import socket
import threading
from typing import Callable

from .model import Entity, Envelope
from .wire import (
    MAX_FRAME,
    frame_of_envelope,
    make_execute,
    make_response,
    read_frame,
    response_result,
    response_status,
    write_frame,
)
from .peer import Conn, Peer
from .identity import Identity, peer_id_of_public_key
from .session import EcsChannel, SessionFailed
from .wire import TruncatedFrameError


def _set_nodelay(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass


class TransportIO:
    """A per-connection IO endpoint shared by server + client."""

    def __init__(self, sock: socket.socket, max_frame_bytes: int = MAX_FRAME, signer=None,
                 remote_peer_of: Callable[[], "Entity | None"] | None = None) -> None:
        _set_nodelay(sock)
        self.sock = sock
        #: The identity that signs every response this end writes (§3.3).
        self.signer = signer
        #: §3.3: responses a caller discarded (counted, never answered).
        self.discarded = 0
        #: The §4.10(a) bound this connection ENFORCES.  It is the same value a
        #: handler body reads back through ``DispatchCtx.frame_budget()`` — the
        #: accessor would be a lie if the reader and the enforcer could differ.
        self.max_frame_bytes = max_frame_bytes
        self._write_lock = threading.Lock()
        self._cond = threading.Condition()
        self._pending: dict[str, Envelope | None] = {}  # request_id -> response
        #: request_id -> the §3.3 name of the envelope this caller wrote under it.
        self._waiting: dict[str, bytes] = {}
        #: The session's peer (its `system/peer`), read when a response arrives: §3.3's
        #: caller test verifies the response's signature under its identity key.
        self._remote_peer_of = remote_peer_of
        self._closed = False
        #: The reader has stopped: the transport ended (or the session failed), so no response
        #: can arrive. Every waiter in :meth:`outbound` returns None (§6.11(c), §6.12: the caller
        #: answers 503 connection_broken). BEFORE (until 2026-12-21): only :meth:`close` woke a
        #: waiter, and a dialed session's reader returned without one, so a request whose
        #: transport broke waited forever (origination row
        #: a_send_the_transport_breaks_under_answers_503_and_is_not_resent, 3 of 3 runs).
        self._read_ended = False
        #: Admitted EXECUTEs not yet answered (§4.0 *Close*: answer what was admitted).
        self.inflight = 0
        #: The session ended on a rule that sends no byte (§4.0).
        self.no_byte = False

    def write_framed(self, env: Envelope) -> None:
        payload = frame_of_envelope(env)
        with self._write_lock:
            write_frame(self.sock, payload)

    def write_response(self, env: Envelope, req_name: bytes | None) -> None:
        """Seal (sign; name the request when it passed the boundary) and write one
        EXECUTE_RESPONSE (§3.3)."""
        from .wire import seal_response

        self.write_framed(seal_response(env, req_name, self.signer))

    def _accepts(self, env: Envelope, name: bytes) -> bool:
        """§3.3's caller test (0.8.4.11): accepted only when its signature over the
        RESPONSE ROOT verifies under the identity key of the session's peer, AND its
        `request` names the envelope this caller wrote under that `request_id`."""
        from .identity import verify_signature

        named = env.root.bytes_("request")
        if named is None or bytes(named) != name:
            return False
        remote = self._remote_peer_of() if self._remote_peer_of is not None else None
        if remote is None:
            return False
        for e in env.included.values():
            if (e.type == "system/signature" and e.bytes_("target") == bytes(env.root.hash)
                    and e.bytes_("signer") == bytes(remote.hash) and verify_signature(e, remote)):
                return True
        return False

    def _route_response(self, env: Envelope) -> None:
        """§3.3: routed by `request_id`, accepted only by :meth:`_accepts`. Anything else
        is DISCARDED and counted, and the call it claims to answer waits on — a forged
        response must not end a wait it could not answer. BEFORE (until 2026-12-10): any
        response under a waiting `request_id` was taken."""
        request_id = env.root.text("request_id") or ""
        with self._cond:
            name = self._waiting.get(request_id)
            if name is None or request_id in self._pending or not self._accepts(env, name):
                self.discarded += 1
                return
            self._pending[request_id] = env
            self._cond.notify_all()

    def outbound(self, req: Envelope) -> Envelope | None:
        """Send a request envelope and await its correlated EXECUTE_RESPONSE
        (§6.11 demux).  Returns None if the connection closes first."""
        request_id = req.root.text("request_id") or ""
        with self._cond:
            if self._closed or self._read_ended:
                return None
            self._waiting[request_id] = req.name()
        try:
            self.write_framed(req)
        except OSError:
            with self._cond:
                self._waiting.pop(request_id, None)
            return None
        with self._cond:
            while request_id not in self._pending and not self._closed and not self._read_ended:
                self._cond.wait()
            self._waiting.pop(request_id, None)
            return self._pending.pop(request_id, None)

    def close(self) -> None:
        with self._cond:
            if self._closed:
                return
            self._closed = True
            self._cond.notify_all()
        try:
            self.sock.close()
        except OSError:
            pass

    @staticmethod
    def _salvage_request_id(payload: bytes) -> str:
        """The ``request_id`` read from a frame the strict boundary refused, if it is
        text, else ``""`` (§3.3). Nothing else is read out of the frame."""
        from .handshake import peek_frame

        return peek_frame(payload)[3]

    @staticmethod
    def _root_reads_as_response(payload: bytes) -> bool:
        """A refused frame whose root ``type`` reads as an EXECUTE_RESPONSE is
        discarded and counted, never answered (§3.3)."""
        from .handshake import peek_frame

        return peek_frame(payload)[0] == "system/protocol/execute/response"

    def _refuse_pre_admission(self, request_id: str, status: int, code: str, message: str,
                              req_name: bytes | None = None, root: "Entity | None" = None) -> None:
        """§4.11's coded, signed refusal: naming the envelope only when it passed the
        receive boundary; otherwise no ``request`` (the best-effort form). ``root`` is the
        request, given from member types on (§3.3 *The responder's identity*)."""
        from .model import Envelope
        from .wire import error_result, make_response

        try:
            resp = Envelope.of(make_response(request_id, status, error_result(code, message)))
            if root is not None and self.signer is not None:
                remote = self._remote_peer_of() if self._remote_peer_of is not None else None
                add_responder_identity(resp, root, remote, self.signer.peer_entity)
            self.write_response(resp, req_name)
        except Exception:  # noqa: BLE001 — a dead socket, not a protocol decision
            return

    def read_loop(self, on_execute: Callable[[Envelope], None]) -> None:
        """§6.11 demux: EXECUTE_RESPONSE -> route; EXECUTE -> member types, then
        dispatch on its own thread (§4.8); anything else -> 400 invalid_request.
        When it returns, every outstanding :meth:`outbound` wait ends (``_read_ended``)."""
        try:
            self._read_loop(on_execute)
        finally:
            with self._cond:
                self._read_ended = True
                self._cond.notify_all()

    def _read_loop(self, on_execute: Callable[[Envelope], None]) -> None:
        from .member_types import member_types_refusal
        from .wire import FrameTooLargeError, discard_exact, envelope_of_frame, framing_refusal, pre_admission_refusal

        while True:
            try:
                payload = read_frame(self.sock, self.max_frame_bytes)
            except Exception as exc:  # noqa: BLE001 — OSError/ConnectionError included
                # §4.0: a frame cut by a CLOSE and any failure of the binding's
                # protection end the session with NO byte.
                if isinstance(exc, SessionFailed) or (
                    isinstance(exc, TruncatedFrameError)
                    and getattr(self.sock, "close_received", False)
                ):
                    self.no_byte = True
                    return
                # §4.11 (0.8.4.11): an OVERSIZE frame's prefix COMPLETED, so the stream is still
                # synchronized: the coded frame, then its declared body is discarded and the
                # session keeps serving — "Continuing is therefore the only disposition that is
                # conformant on every connection" (with an admitted request in flight the peer
                # MUST NOT close). A TRUNCATED frame leaves no next boundary: the coded frame,
                # then the loop ends. BEFORE (until 2026-12-10): both ended the loop.
                if framing_refusal(exc):
                    status, code, message = pre_admission_refusal(exc)
                    self._refuse_pre_admission("", status, code, message)
                    if isinstance(exc, FrameTooLargeError) and discard_exact(self.sock, exc.declared):
                        continue
                return
            try:
                env = envelope_of_frame(payload)
            except Exception as exc:  # noqa: BLE001 — every boundary fault is a refusal
                if self._root_reads_as_response(payload):
                    self.discarded += 1
                    continue
                status, code, message = pre_admission_refusal(exc)
                self._refuse_pre_admission(self._salvage_request_id(payload), status, code, message)
                continue
            rtype = env.root.type
            if rtype == "system/protocol/execute/response":
                self._route_response(env)
            elif rtype == "system/protocol/execute":
                code = member_types_refusal(env.root)
                if code is not None:
                    rid = env.root.field("request_id")
                    self._refuse_pre_admission(rid if isinstance(rid, str) else "", 400,
                                               code, "member types", env.name(), root=env.root)
                    continue
                with self._cond:
                    self.inflight += 1
                threading.Thread(target=self._run_execute, args=(on_execute, env), daemon=True).start()
            else:
                rid = env.root.field("request_id")
                self._refuse_pre_admission(rid if isinstance(rid, str) else "", 400, "invalid_request",
                                           "root entity is neither EXECUTE nor EXECUTE_RESPONSE", env.name())

    def _run_execute(self, on_execute: Callable[[Envelope], None], env: Envelope) -> None:
        try:
            on_execute(env)
        finally:
            with self._cond:
                self.inflight -= 1
                self._cond.notify_all()

    def wait_idle(self, timeout: float) -> None:
        """Wait (bounded) until every admitted request has been answered."""
        import time as _t

        end = _t.monotonic() + timeout
        with self._cond:
            while self.inflight > 0:
                left = end - _t.monotonic()
                if left <= 0:
                    return
                self._cond.wait(left)




# ── server: the responder (§4.0–§4.2, §4.10 (f)–(g)) ──────────────────────────
#: §4.10 (g) — bytes received before establishment, the binding's exchange included.
PRE_ESTABLISHMENT_BYTES = 64 * 1024
#: §4.10 (f) — time from accept to the decision on the session's first `authenticate`.
AUTHENTICATE_DEADLINE_S = 10.0
#: §4.2 — the declared deadline that ends a refused session's drain, counted from the
#: decision on the `authenticate`, the refusal's write and the `CLOSE` included.
REFUSED_DRAIN_DEADLINE_S = 10.0
#: §4.0 *Close* — how long an ending session waits to answer what it admitted.
CLOSE_DRAIN_S = 30.0

_CONNECT = "system/protocol/connect"


class Listener:
    """A running TCP listener for a peer; every accepted connection is an `ecs`
    responder (core §4.0a: a listening peer accepts `ecs` over TCP)."""

    def __init__(self, peer: Peer, port: int, host: str = "127.0.0.1") -> None:
        self.peer = peer
        self.host = host
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self._sock = socket.socket(family, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((host, port))
        self._sock.listen(64)
        #: What the socket is ACTUALLY bound to, read back from the kernel — not the
        #: requested value — so a readiness record built from it cannot echo a flag the
        #: listener ignored.
        self.host, self.port = self._sock.getsockname()[:2]
        self._session_seq = 0
        self._seq_lock = threading.Lock()
        self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self._accept_thread.start()

    def _accept_loop(self) -> None:
        while True:
            try:
                conn_sock, addr = self._sock.accept()
            except OSError as exc:
                # A transient accept() error must not end the accept loop; only a
                # closed listening socket does.
                if self._sock.fileno() < 0:
                    return
                if isinstance(exc, (ConnectionAbortedError, InterruptedError)) or exc.errno in (
                    getattr(__import__("errno"), "EMFILE", -1),
                    getattr(__import__("errno"), "ENFILE", -1),
                    getattr(__import__("errno"), "ECONNABORTED", -1),
                ):
                    continue
                return
            threading.Thread(target=self._serve, args=(conn_sock, addr), daemon=True).start()

    def _serve(self, raw: socket.socket, addr=None) -> None:
        _set_nodelay(raw)
        state = {"decided": False, "expired": False}
        lock = threading.Lock()

        def expire() -> None:  # §4.10 (f): met at the DECISION, not at the drain
            with lock:
                if state["decided"]:
                    return
                state["expired"] = True
            try:
                raw.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        timer = threading.Timer(AUTHENTICATE_DEADLINE_S, expire)
        timer.daemon = True
        timer.start()
        try:
            self._serve_session(raw, addr, state, lock)
        finally:
            timer.cancel()
            try:
                raw.close()
            except OSError:
                pass

    def _serve_session(self, raw: socket.socket, addr, state: dict, lock) -> None:
        from .member_types import member_types_refusal
        from .wire import NestingError, envelope_of_frame, error_result, pre_admission_refusal

        try:
            ch = EcsChannel.accept(raw, in_limit=PRE_ESTABLISHMENT_BYTES)
        except (SessionFailed, OSError):
            return  # closed with no byte
        cn = Conn()
        tio = TransportIO(ch, self.peer.max_frame_bytes, signer=self.peer.identity,
                          remote_peer_of=lambda: cn.remote_peer)
        cn.on_session = True
        cn.binding = ch.binding
        cn.channel = ch.channel
        cn.outbound = tio.outbound  # wire the §6.11 reentry seam to this conn
        cn.max_frame_bytes = tio.max_frame_bytes

        # §4.1: as soon as the channel is established, the responder's first frame.
        from .handshake import peek_frame, responder_first_frame

        try:
            tio.write_framed(responder_first_frame(self.peer.identity, ch.binding, ch.channel))
        except OSError:
            return

        # §4.2: before establishment the responder answers ONE frame, the session's
        # first `authenticate`; every other frame, and a CLOSE, ends with no byte. A
        # frame refused for its size ends the session with no byte, whatever it is.
        try:
            payload = read_frame(ch, self.peer.max_frame_bytes)
        except Exception:  # noqa: BLE001 — oversize, truncated, CLOSE, (g), protection
            return
        # §4.10 (g): count through the transport message carrying the frame's last
        # byte, less the bytes of later frames that message carries.
        if ch.in_bytes - ch.buffered > PRE_ESTABLISHMENT_BYTES:
            return
        resp: Envelope | None = None
        req_name: bytes | None = None
        try:
            env = envelope_of_frame(payload)
        except Exception as exc:  # noqa: BLE001
            # Nesting depth, a refused response, or anything not an `authenticate`
            # ends the session with no byte; a refused `authenticate` is answered with
            # its cause's code and no `request`, then closed.
            if isinstance(exc, NestingError):
                return
            rtype, uri, op, rid = peek_frame(payload)
            if rtype != "system/protocol/execute" or not self.peer.is_connect_uri(uri) or op != "authenticate":
                return
            status, code, message = pre_admission_refusal(exc)
            resp = Envelope.of(make_response(rid, status, error_result(code, message)))
            env = None
        if env is not None:
            root = env.root
            if (root.type != "system/protocol/execute" or not isinstance(root.field("uri"), str)
                    or not self.peer.is_connect_uri(root.text("uri") or "")
                    or root.field("operation") != "authenticate"):
                return
            req_name = env.name()
            rid = root.field("request_id")
            rid = rid if isinstance(rid, str) else ""
            mt = member_types_refusal(root)
            if mt is not None:
                resp = Envelope.of(make_response(rid, 400, error_result(mt, "member types")))
            else:
                try:
                    resp = self.peer.dispatch(cn, env)
                except Exception:  # noqa: BLE001
                    resp = Envelope.of(make_response(rid, 500, error_result("internal_error")))
        with lock:
            if state["expired"]:
                return
            state["decided"] = True
        if cn.established:
            ch.in_limit = None
            record = self._record_session(cn, addr)
            try:
                try:
                    tio.write_response(resp, req_name)  # type: ignore[arg-type]
                except OSError:
                    return
                self._serve_established(tio, ch, cn)
            finally:
                self._drop_record(record)
            return
        # A refused `authenticate`: the coded refusal, then CLOSE, then drain — by
        # transport message, assembling no frame — to a declared deadline (§4.2).
        import time as _t

        end = _t.monotonic() + REFUSED_DRAIN_DEADLINE_S
        try:
            tio.write_response(resp, req_name)  # type: ignore[arg-type]
        except OSError:
            return
        ch.in_limit = None
        ch.send_close()
        try:
            while True:
                left = end - _t.monotonic()
                if left <= 0:
                    return
                raw.settimeout(left)
                msg = ch.read_message()
                if msg is None or msg[0] == 0x02:
                    return
        except Exception:  # noqa: BLE001 — timeout, protection failure, reset
            return

    def _serve_established(self, tio: TransportIO, ch: EcsChannel, cn: Conn) -> None:
        def on_execute(env: Envelope) -> None:
            # per-request isolation (§4.9 no-crash; §3.3 every EXECUTE gets a response).
            name = env.name()
            try:
                resp = self.peer.dispatch(cn, env)
                if resp is not None:
                    add_responder_identity(resp, env.root, cn.remote_peer, self.peer.identity.peer_entity)
                    tio.write_response(resp, name)
            except Exception:
                from .wire import error_result

                rid = env.root.field("request_id")
                try:
                    resp = Envelope.of(make_response(
                        rid if isinstance(rid, str) else "", 500, error_result("internal_error")))
                    add_responder_identity(resp, env.root, cn.remote_peer, self.peer.identity.peer_entity)
                    tio.write_response(resp, name)
                except OSError:
                    pass

        tio.read_loop(on_execute)
        if tio.no_byte:
            tio.close()
            return
        # §4.0 *Close*: answer what was admitted, then send our own CLOSE.
        tio.wait_idle(CLOSE_DRAIN_S)
        ch.send_close()
        tio.close()

    def _record_session(self, cn: Conn, addr) -> str | None:
        """§3.13: a `system/connection` record lives exactly as long as its session, and
        carries `parameters.channel`."""
        with self._seq_lock:
            self._session_seq += 1
            seq = self._session_seq
        if not cn.remote_peer_id:
            return None
        path = "/" + self.peer.local_peer + "/system/connection/" + cn.remote_peer_id + "/s" + str(seq)
        address = ""
        if isinstance(addr, tuple) and len(addr) >= 2:
            address = f"{addr[0]}:{addr[1]}"
        rec = Entity.make("system/connection", {
            "peer_id": cn.remote_peer_id,
            "transport": "tcp",
            "address": address,
            "status": "active",
            "established_at": self.peer.now_millis(),
            "parameters": {
                "channel": cn.channel,
                "suite": "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256",
                "protocol_version": "entity-core/1.0",
                "hash_format": "ecfv1-sha256",
            },
        })
        try:
            self.peer.store.bind(path, rec)
        except Exception:  # noqa: BLE001
            return None
        return path

    def _drop_record(self, path: str | None) -> None:
        if path is None:
            return
        try:
            self.peer.store.unbind(path)
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        # shutdown() first: close() alone does not wake a thread blocked in accept(), and
        # the port must stop accepting when the listener is closed (run.stop).
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


def listen(peer: Peer, port: int = 0, host: str = "127.0.0.1") -> Listener:
    """Bind ``host:port`` (port 0 = auto-assign; host defaults to 127.0.0.1) and start
    accepting."""
    return Listener(peer, port, host)


# ══════════════════════════════════════════════════════════════════════════════
# Client side — the initiator (§4.1, §4.7, §4.10 (i))
# ══════════════════════════════════════════════════════════════════════════════
#: §4.10 (i) — a dialer's time to a verified `authenticate` response, the transport's
#: connect and the channel's exchange included, as ONE absolute deadline.
DIAL_DEADLINE_S = 10.0


class HandshakeError(Exception):
    def __init__(self, step: str, status: int = 0, code: str = "") -> None:
        super().__init__(f"{step} failed: status {status} {code}")
        self.step = step
        self.status = status
        self.code = code


class ClientConnection:
    """An initiator-side session over `ecs`: the channel exchange, the responder's
    first frame checked (§4.7), then `authenticate` and authenticated EXECUTEs."""

    def __init__(self, host: str, port: int, peer_id: str | None = None) -> None:
        import time as _t

        self._deadline = _t.monotonic() + DIAL_DEADLINE_S
        sock = socket.create_connection((host, port), timeout=DIAL_DEADLINE_S)
        _set_nodelay(sock)
        try:
            sock.settimeout(max(0.01, self._deadline - _t.monotonic()))
            self._ch = EcsChannel.connect(sock)
            first = read_frame(self._ch)
        except Exception as exc:  # noqa: BLE001
            sock.close()
            raise HandshakeError("channel", 0, "connection_broken") from exc
        from .handshake import FirstFrameRefused, check_responder_first_frame
        from .wire import envelope_of_frame

        try:
            hello_env = envelope_of_frame(first)
            self.remote_peer = check_responder_first_frame(
                hello_env, self._ch.binding, self._ch.channel, peer_id)
        except (FirstFrameRefused, Exception) as exc:  # noqa: BLE001 — no byte
            sock.close()
            raise HandshakeError("first_frame", 0, "authentication_failed") from exc
        self.remote_peer_id = hello_env.root.text("peer_id") or ""
        self.remote_hello = hello_env.root
        self._io = TransportIO(self._ch, remote_peer_of=lambda: self.remote_peer)
        self._req_counter = 0
        self.capability: Entity | None = None
        self._granter_peer: Entity | None = None
        self._cap_sig: Entity | None = None
        #: Set by a SERVING dialer (§4.1: the session it dialed is served like any other):
        #: an inbound EXECUTE is handed to it. Unset, an inbound EXECUTE is not served.
        self.serve: Callable[[Envelope], None] | None = None
        threading.Thread(target=self._io.read_loop,
                         args=(lambda env: self.serve(env) if self.serve is not None else None,),
                         daemon=True).start()

    @property
    def binding(self) -> bytes:
        return self._ch.binding

    @property
    def channel(self) -> EcsChannel:
        return self._ch

    def _next_request_id(self) -> str:
        self._req_counter += 1
        return "req-" + str(self._req_counter)

    def _send(self, req: Envelope) -> Envelope | None:
        return self._io.outbound(req)

    def send_raw_frame(self, payload: bytes) -> None:
        """Write raw frame bytes onto the session (tests drive malformed frames)."""
        from .wire import write_frame

        write_frame(self._ch, payload)

    def close(self) -> None:
        try:
            self._ch.send_close()
        except Exception:  # noqa: BLE001
            pass
        self._io.close()

    # ── initiator handshake (§4.1, §4.6) ─────────────────────────────────────
    def handshake(self, local: Identity, grant: "tuple[Entity, Entity] | None" = None) -> None:
        """``grant``: (token, its signature) a SERVING dialer minted for the responder (§4.4)."""
        import time as _t

        from .handshake import authenticate_params, session_proof

        auth = authenticate_params(local, grant[0].hash if grant is not None else None)
        proof, proof_sig = session_proof(local, "initiator", self._ch.binding, self._ch.channel, auth)
        req = Envelope.of(
            make_execute(self._next_request_id(), _CONNECT, "authenticate", auth),
            local.peer_entity, proof, proof_sig, *(grant if grant is not None else ()),
        )
        try:
            self._ch.settimeout(max(0.01, self._deadline - _t.monotonic()))
        except OSError:
            pass
        r2 = self._send(req)
        if r2 is None:
            raise HandshakeError("authenticate", 0, "connection_broken")
        self._require_ok(r2, "authenticate")
        try:
            self._ch.settimeout(None)
        except OSError:
            pass
        grant = response_result(r2)
        if grant is None:
            raise HandshakeError("authenticate", code="bad_grant")
        token_h = grant.bytes_("token")
        token = r2.included.get_by_hash(token_h)
        if token is None:
            raise HandshakeError("authenticate", code="missing_token")
        granter_h = token.bytes_("granter")
        granter_peer = r2.included.get_by_hash(granter_h)
        cap_sig = _find_signature(token.hash, r2.included)
        if granter_peer is None or cap_sig is None:
            raise HandshakeError("authenticate", code="missing_grant_authority")
        self.capability = token
        self._granter_peer = granter_peer
        self._cap_sig = cap_sig

    def _require_ok(self, env: Envelope, step: str) -> None:
        status = response_status(env)
        if status == 200:
            return
        code = ""
        res = response_result(env)
        if res is not None:
            code = res.text("code") or ""
        raise HandshakeError(step, status, code)

    def execute_raw(self, env: Envelope) -> Envelope | None:
        """Send an already-built envelope and await its response."""
        return self._send(env)

    # ── authenticated EXECUTE (§5.8 full authority chain in `included`) ──────
    def execute(self, local: Identity, uri: str, operation: str, params: Entity, resource=None) -> Envelope | None:
        if self.capability is None:
            raise RuntimeError("execute before handshake")
        exec_e = make_execute(
            self._next_request_id(), uri, operation, params,
            author=local.identity_hash,
            capability=self.capability.hash,
            resource=resource,
            audience=self.remote_peer_id,
        )
        exec_sig = local.sign_entity(exec_e)
        env = Envelope.of(
            exec_e, self.capability, self._granter_peer, local.peer_entity, self._cap_sig, exec_sig
        )
        return self._send(env)


def _find_signature(target: bytes, included) -> Entity | None:
    from .capability import find_signature

    return find_signature(target, included)


def dial(host: str, port: int, peer_id: str | None = None) -> ClientConnection:
    """Dial ``host:port`` over `ecs`. With ``peer_id`` the responder must prove that
    identity (§4.7); without it the dial is a discovery dial and the caller accepts the
    received ``peer_id``."""
    return ClientConnection(host, port, peer_id)


def add_responder_identity(resp, root, session_peer, me) -> None:
    """core 0.8.4.20 §3.3 *The responder's identity* (``-M``): a response that carries ``request`` and
    answers a request whose ``author`` is not the session's peer carries the responder's identity
    entity in ``included`` — the ``202``, and every refusal from member types on. A refusal judged
    before member types is the session peer's own. The responder decides from its own state: a
    request with no readable ``author``, or a session with no peer yet, is not another author's."""
    author = root.field("author")
    if isinstance(author, (bytes, bytearray)) and session_peer is not None and bytes(author) != bytes(session_peer.hash):
        resp.included.add(me)

