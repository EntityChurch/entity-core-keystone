"""The session above the channel (ENTITY-CORE-PROTOCOL 0.8.4.11 §3.8, §4.1, §4.6, §4.7):
the responder's first frame, the initiator's ``authenticate``, and the session proofs
both carry.

A session proof is a ``system/protocol/connect/session-proof`` entity
``{role, peer_id, binding, channel, declarations}`` signed by its peer's identity key over
its content hash; it travels in ``included`` beside the signer's ``system/peer`` and the
``system/signature`` (§4.6). ``declarations`` is the content hash of the declaration it is
sent with — the responder's ``hello`` or the initiator's ``authenticate`` params.
"""

from __future__ import annotations

import time

from .capability import VALIDITY_SKEW_MS
from .identity import Identity, peer_entity_of_public_key, peer_id_of_public_key
from .model import Entity, Envelope

PROOF_TYPE = "system/protocol/connect/session-proof"
HELLO_TYPE = "system/protocol/connect/hello"
AUTH_TYPE = "system/protocol/connect/authenticate"
PROTOCOL = "entity-core/1.0"
HASH_FORMAT = "ecfv1-sha256"
KEY_TYPE = "ed25519"


def now_ms() -> int:
    return int(time.time() * 1000)


def session_proof(identity: Identity, role: str, binding: bytes, channel: str,
                  declarations: Entity) -> tuple[Entity, Entity]:
    """The proof and its signature (§4.6)."""
    proof = Entity.make(PROOF_TYPE, {
        "role": role,
        "peer_id": identity.peer_id,
        "binding": bytes(binding),
        "channel": channel,
        "declarations": bytes(declarations.hash),
    })
    return proof, identity.sign_entity(proof)


def responder_first_frame(identity: Identity, binding: bytes, channel: str) -> Envelope:
    """§4.1: the responder's first frame — root its ``hello``, ``included`` its
    ``system/peer``, its ``session-proof`` (role ``responder``) and the signature."""
    hello = Entity.make(HELLO_TYPE, {
        "peer_id": identity.peer_id,
        "protocols": [PROTOCOL],
        "timestamp": now_ms(),
        "hash_formats": [HASH_FORMAT],
        "key_types": [KEY_TYPE],
        "skew_ms": VALIDITY_SKEW_MS,  # §5.5: this verifier's declared S
    })
    proof, sig = session_proof(identity, "responder", binding, channel, hello)
    return Envelope.of(hello, identity.peer_entity, proof, sig)


def authenticate_params(identity: Identity, grant_token: bytes | None = None) -> Entity:
    """``grant_token``: §4.4 *"A serving peer that dials sends `grant`"* — the hash of the
    token it minted for the responder (the token and its signature ride in ``included``)."""
    data = {
        "peer_id": identity.peer_id,
        "public_key": bytes(identity.public_key),
        "key_type": KEY_TYPE,
        "protocols": [PROTOCOL],
        "timestamp": now_ms(),
        "hash_formats": [HASH_FORMAT],
        "key_types": [KEY_TYPE],
    }
    if grant_token is not None:
        data["grant"] = {"token": bytes(grant_token)}
    return Entity.make(AUTH_TYPE, data)


def proofs_in(included) -> list[Entity]:
    return [e for e in included.values() if e.type == PROOF_TYPE]


def _signature_verifies(proof: Entity, peer_entity: Entity, included) -> bool:
    """Some ``system/signature`` in ``included`` targets the proof, names this identity
    entity as ``signer``, and verifies against its key (``signature_verifies``, §5.2)."""
    from ..signature import verify_ed25519

    pub = peer_entity.bytes_("public_key")
    if pub is None or len(pub) != 32:
        return False
    for e in included.values():
        if e.type != "system/signature":
            continue
        if e.bytes_("target") != bytes(proof.hash) or e.bytes_("signer") != bytes(peer_entity.hash):
            continue
        sb = e.bytes_("signature")
        if sb is not None and verify_ed25519(pub, sb, proof.hash):
            return True
    return False


def proof_signed_by_key(proof: Entity, public_key: bytes, included) -> bool:
    """§4.6 step 2 against ``authenticate.public_key``: the signer is the content hash
    of the identity built from ``{public_key, key_type}``."""
    return _signature_verifies(proof, peer_entity_of_public_key(public_key), included)


class FirstFrameRefused(Exception):
    """The initiator's §4.7 check failed: end the session with no byte."""


def check_responder_first_frame(env: Envelope, binding: bytes, channel: str,
                                dialed_peer_id: str | None) -> Entity:
    """§4.7 — the initiator authenticates the responder from its first frame before it
    identifies itself. Returns the identity entity the session records as its peer.
    ``dialed_peer_id`` ``None`` is a discovery dial: the caller accepts the received
    ``peer_id`` (trust on first use)."""
    from ..peer_id import parse_peer_id

    hello = env.root
    if hello.type != HELLO_TYPE:
        raise FirstFrameRefused("root is not a hello")
    proofs = proofs_in(env.included)
    if len(proofs) != 1:
        raise FirstFrameRefused("not exactly one session-proof")
    proof = proofs[0]
    pid = proof.text("peer_id")
    if not pid or (dialed_peer_id is not None and pid != dialed_peer_id):
        raise FirstFrameRefused("proof names another peer")
    # One candidate must satisfy all three: floor-hash identity entity, derives pid,
    # verifiable key_type, and a signature over the proof by THAT entity.
    candidate = None
    for e in env.included.values():
        if e.type != "system/peer":
            continue
        pub, kt = e.bytes_("public_key"), e.text("key_type")
        if pub is None or kt != KEY_TYPE:
            continue
        floor = peer_entity_of_public_key(pub)
        if bytes(floor.hash) != bytes(e.hash) or peer_id_of_public_key(pub) != pid:
            continue
        if _signature_verifies(proof, e, env.included):
            candidate = e
            break
    if candidate is None:
        raise FirstFrameRefused("no identity entity both derives the peer and signs the proof")
    if (proof.text("role") != "responder" or proof.bytes_("binding") != bytes(binding)
            or proof.text("channel") != channel
            or proof.bytes_("declarations") != bytes(hello.hash)):
        raise FirstFrameRefused("proof does not bind this session")
    if hello.text("peer_id") != pid:
        raise FirstFrameRefused("hello names another peer")
    try:
        from ..peer_id import format_peer_id

        parts = parse_peer_id(pid)
        if format_peer_id(parts.key_type, parts.hash_type, parts.digest) != pid:
            raise ValueError
    except Exception as exc:  # noqa: BLE001
        raise FirstFrameRefused("peer_id is not canonical") from exc
    protos = hello.field("protocols")
    if not isinstance(protos, list) or not isinstance(hello.field("timestamp"), int):
        raise FirstFrameRefused("hello lacks a required member")
    return candidate


# ── §4.2: is this frame the `authenticate`? ───────────────────────────────────
class _Malformed(Exception):
    pass


class _TooDeep(_Malformed):
    pass


#: §4.10 (d) — the received nesting depth this peer declares, before establishment.
MAX_NESTING = 64


def _wf_item(buf: bytes, pos: int, depth: int):
    """One RFC 8949 §3 well-formed item → ``(value, next pos)``. Canonical form is NOT
    required (any key order, non-minimal heads, indefinite lengths, tags skipped):
    §4.2 asks only whether the frame's ``uri`` and ``operation`` can be read and are
    text. Text that is not valid UTF-8 reads as ``None`` (not text). Depth-bounded."""
    if pos >= len(buf):
        raise _Malformed
    ib = buf[pos]; pos += 1
    major, info = ib >> 5, ib & 0x1F
    if major in (4, 5, 6) and depth > MAX_NESTING:
        # Each array, map and tag head counts; the outermost item is depth 1.
        raise _TooDeep

    def arg(pos: int, info: int):
        if info < 24:
            return info, pos
        n = {24: 1, 25: 2, 26: 4, 27: 8}.get(info)
        if n is None or pos + n > len(buf):
            raise _Malformed
        return int.from_bytes(buf[pos:pos + n], "big"), pos + n

    if major in (0, 1):
        v, pos = arg(pos, info)
        return (v if major == 0 else -1 - v), pos
    if major in (2, 3):
        if info == 31:
            chunks = bytearray()
            while True:
                if pos >= len(buf):
                    raise _Malformed
                if buf[pos] == 0xFF:
                    pos += 1
                    break
                c, pos = _wf_item(buf, pos, depth + 1)
                if not isinstance(c, (bytes, str)):
                    raise _Malformed
                chunks += c if isinstance(c, bytes) else c.encode()
            raw = bytes(chunks)
        else:
            n, pos = arg(pos, info)
            if pos + n > len(buf):
                raise _Malformed
            raw, pos = buf[pos:pos + n], pos + n
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            return None, pos
    if major in (4, 5):
        out_l: list = []
        out_m: dict = {}
        if info == 31:
            while True:
                if pos >= len(buf):
                    raise _Malformed
                if buf[pos] == 0xFF:
                    pos += 1
                    break
                k, pos = _wf_item(buf, pos, depth + 1)
                if major == 5:
                    v, pos = _wf_item(buf, pos, depth + 1)
                    if isinstance(k, str):
                        out_m[k] = v
                else:
                    out_l.append(k)
        else:
            n, pos = arg(pos, info)
            for _ in range(n):
                k, pos = _wf_item(buf, pos, depth + 1)
                if major == 5:
                    v, pos = _wf_item(buf, pos, depth + 1)
                    if isinstance(k, str):
                        out_m[k] = v
                else:
                    out_l.append(k)
        return (out_m if major == 5 else out_l), pos
    if major == 6:
        _, pos = arg(pos, info)
        return _wf_item(buf, pos, depth + 1)
    # major 7: simple values and floats
    if info < 24:
        return None, pos
    _, pos = arg(pos, info) if info in (24, 25, 26, 27) else (None, pos)
    if info >= 28:
        raise _Malformed
    return None, pos


def wf_check(payload: bytes) -> str:
    """``"ok"``, ``"malformed"`` (not one RFC 8949 well-formed item) or ``"deep"``
    (past :data:`MAX_NESTING`), judged by one walk that tolerates non-canonical form."""
    try:
        _v, end = _wf_item(bytes(payload), 0, 1)
    except _TooDeep:
        return "deep"
    except (_Malformed, RecursionError):
        return "malformed"
    return "ok" if end == len(payload) else "malformed"


def nesting_exceeds(payload: bytes) -> bool:
    """Whether a frame nests past :data:`MAX_NESTING`, judged before any other walk."""
    try:
        _wf_item(bytes(payload), 0, 1)
    except _TooDeep:
        return True
    except (_Malformed, RecursionError):
        return False
    return False


def peek_frame(payload: bytes) -> tuple[str, str, str, str]:
    """``(root type, uri, operation, request_id)`` read from any WELL-FORMED frame,
    canonical or not; ``""`` for a member that cannot be read or is not text."""
    try:
        v, end = _wf_item(bytes(payload), 0, 1)
        if end != len(payload) or not isinstance(v, dict):
            raise _Malformed
        root = v.get("root")
        data = root.get("data") if isinstance(root, dict) else None
        data = data if isinstance(data, dict) else {}
        vals = (root.get("type") if isinstance(root, dict) else None,
                data.get("uri"), data.get("operation"), data.get("request_id"))
    except (_Malformed, RecursionError):
        return "", "", "", ""
    return tuple(x if isinstance(x, str) else "" for x in vals)  # type: ignore[return-value]


__all__ = [
    "PROOF_TYPE", "HELLO_TYPE", "AUTH_TYPE", "PROTOCOL", "HASH_FORMAT", "KEY_TYPE",
    "session_proof", "responder_first_frame", "authenticate_params", "proofs_in",
    "proof_signed_by_key", "check_responder_first_frame", "FirstFrameRefused", "peek_frame", "nesting_exceeds",
]
