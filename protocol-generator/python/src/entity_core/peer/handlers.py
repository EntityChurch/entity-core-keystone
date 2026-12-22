"""The four MUST system handlers (connect / tree / capability / handlers) + the
§7a conformance handlers (echo / dispatch-outbound).

Dispatch idiom: each handler is a class with a ``handle_op(op, ctx)`` method
whose per-operation ``if/elif`` ladder is the idiomatic Python single-dispatch
(contrast the Go method-table / the Common-Lisp CLOS multiple dispatch).  An
unknown operation falls to the default 501 arm.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .capability import (
    HASH_MALFORMED,
    HASH_UNRUN,
    HASH_WRONG_WIDTH,
    GrantRec,
    _link_granter_peer,
    _non_canonical_peer_segment,
    cap_resolve,
    classify_hash,
    collect_chain,
    is_canonical_peer_id,
    peer_id_decodes,
    peer_id_of,
    path_rules_hold,
    _canon,
    _grant_subset,
    _grants_of_token,
    canonicalize,
    check_outbound_sub_dispatch,
    check_path_permission,
    extract_peer,
    NO_PEER,
    NEVER_MATCH,
    grant_path_for,
    is_peer_id,
    matches_pattern,
    peer_relative_of,
)
from .capability import effective_targets as _cap_effective_targets
from .capability import MintCarry, collect_chain, mint_caveats
from .._varint import decode_varint
from ..content_hash import content_hash
from .identity import verify_signature
from .model import Entity, Included
from .store import ExecContext
from .wire import (
    MAX_FRAME,
    empty_params,
    error_result,
    resource_target,
)


def op501(op: str) -> "Outcome":
    return Outcome.err(501, "unsupported_operation", op)


# ── handler result + dispatch context ─────────────────────────────────────────
@dataclass(frozen=True, slots=True)
class Outcome:
    """A handler result: a status, a result entity, and included entities."""

    status: int
    result: Entity
    included: tuple[Entity, ...] = ()

    @staticmethod
    def ok(result: Entity, *included: Entity) -> "Outcome":
        return Outcome(200, result, tuple(included))

    @staticmethod
    def err(status: int, code: str, message: str = "") -> "Outcome":
        return Outcome(status, error_result(code, message))


@dataclass(slots=True)
class DispatchCtx:
    """The §6.6 HandlerContext threaded into a handler."""

    exec: Entity
    conn: Any
    included: dict
    caller_cap: Entity | None = None
    has_cap: bool = False
    #: The resolved peer-relative handler pattern for this dispatch (e.g.
    #: ``"system/tree"``), and the grant the handler itself runs under.  Both are
    #: §6.8a execution-context fields; see :meth:`exec_context`.
    handler_pattern: str = ""
    handler_grant: Entity | None = None
    #: The peer's configured frame bound, used only when this context carries no
    #: connection.  Never read it directly — call :meth:`frame_budget`.
    peer_max_frame: int = MAX_FRAME
    #: The frame the presented capability is evaluated in (its granter's peer_id) and
    #: the grant entry dispatch MATCHED (-G G4), which a handler applies.
    granter_peer: str = ""
    matched: Any = None

    def exec_context(self) -> ExecContext:
        """The §6.8a execution context for a §6.10 tree-change event.

        Built from what this dispatch actually holds (SYSTEM-COMPOSITION §1.4 field
        inventory).  Slots a core request does not carry stay ``None`` — they are read
        from the wire, never invented.

        WHY IT EXISTS.  ``TreeEvent`` had no context field at all, so every tree-change
        event reached a consumer contextless.  That is not a neutral absence:
        EXTENSION-HISTORY §2.1 defines the AUTONOMOUS case exactly, so a contextless
        event is indistinguishable from an autonomous write and a conforming recorder
        attributes a REMOTE caller's write to the local peer.  §7.2 calls ``capability``
        the answer to "under what authority?", and the answer was always "its own".
        Routed by ``entity-system-generator`` (H8) out of building HISTORY v1.7; the
        four ``history`` oracle checks over these fields are PRESENCE checks, so a peer
        scores on them either way.
        """
        e = self.exec
        return ExecContext(
            request_id=e.text("request_id") or "",
            handler_pattern=self.handler_pattern,
            operation=e.text("operation") or "",
            author=e.bytes_("author"),
            caller_capability=e.bytes_("capability"),
            handler_grant=bytes(self.handler_grant.hash) if self.handler_grant is not None else None,
            chain_id=e.text("chain_id"),
            parent_chain_id=e.text("parent_chain_id"),
            cascade_depth=e.uint("cascade_depth"),
            bounds=e.field("bounds"),
        )

    def frame_budget(self) -> int:
        """The §4.10(a) inbound frame bound IN FORCE for this request, in bytes.

        A handler that must size a response against the connection's limit reads it
        here.  The value is the one the transport is enforcing on *this* connection,
        falling back to the peer's configured default when the context was built off
        the serving path (an in-process call, where no frame exists at all).

        It is deliberately NOT the module constant: a body that hardcodes 16 MiB, or
        reads :data:`~entity_core.peer.wire.MAX_FRAME`, answers with a number that a
        peer configured or negotiated otherwise is not enforcing.
        """
        conn_budget = getattr(self.conn, "max_frame_bytes", None)
        if isinstance(conn_budget, int):
            return conn_budget
        return self.peer_max_frame


UINT64_MAX = (1 << 64) - 1


def _duration_term(created_at: int, ttl: int | None) -> int | None:
    """Convert a DURATION term (``ttl_ms``) to an absolute timestamp, reporting whether
    it contributes a ceiling at all (§5.6 MIN_DEFINED rule 1 + rule 3).

    Overflow DROPS the term — treated as absent, exactly as a null term is. It MUST NOT
    wrap and MUST NOT saturate: saturation encodes differently from absence and
    manufactures ``expires_at == 2**64-1``, a finite bound no reader can distinguish from
    a deliberate one. Python ints are unbounded, so this is a DELIBERATE range check
    rather than an overflow trap — a bignum language that "just does the arithmetic"
    silently never fires rule 3 at all.

    ``ttl == 0`` is NOT special-cased, deliberately: rule 2 makes 0 a DEFINED value
    yielding ``created_at`` (expire immediately). Letting it fall out of the arithmetic
    is what keeps it from collapsing into the absent/null "no bound" spelling — and that
    collapse is exactly what ``ttl_zero_and_overflow`` caught here.
    """
    if ttl is None:
        return None
    total = created_at + ttl
    return None if total > UINT64_MAX else total


def _params_entity(exec_e: Entity) -> Entity | None:
    return exec_e.sub_entity("params")


def _str_array(exec_e: Entity, key: str) -> list[str] | None:
    params = _params_entity(exec_e)
    if params is None:
        return None
    v = params.field(key)
    if not isinstance(v, list):
        return None
    return [x for x in v if isinstance(x, str)]


def _effective_targets(local_peer: str, exec_e: Entity) -> list[str] | None:
    """§5.2 effective targets — the ONE derivation the authorizer and the handler share
    (:func:`capability.effective_targets`). ``None`` is the absent case, kept distinct
    from an empty list (§3.3's two empties)."""
    return _cap_effective_targets(local_peer, exec_e)


def _is_pattern_path(t: str) -> bool:
    """A §5.4 PATTERN rather than a concrete path. A resource-requiring operation
    takes a concrete path (0.8.2.20); a trailing "/" is a LISTING request, not a
    pattern — only a ``*`` makes it one."""
    return "*" in t


def _exec_resource_target(exec_e: Entity) -> str | None:
    r = exec_e.field("resource")
    if not isinstance(r, dict):
        return None
    targets = r.get("targets")
    if not isinstance(targets, list) or not targets or not isinstance(targets[0], str):
        return None
    return targets[0]


def _path_flex_ok(target: str) -> bool:
    """Validate a caller-supplied resource target (§1.4 / §5.4): §1.4's path rules (no
    control character, no empty segment), a peer-id first segment in its declared form
    when absolute, and no ``.``/``..`` segment."""
    if not path_rules_hold(target):
        return False
    segs = target.split("/")
    if target.startswith("/"):
        if len(segs) >= 2 and segs[0] == "":
            if not is_peer_id(segs[1]) or _non_canonical_peer_segment(target):
                return False
            body = segs[1:]
        else:
            return False
    else:
        body = segs
    if body and body[-1] == "":
        body = body[:-1]
    for s in body:
        if s in ("", ".", ".."):
            return False
    return True


def _all_hex_lower(s: str) -> bool:
    return all(c in "0123456789abcdef" for c in s)


# ── connect handler (§4.1, §4.6) ──────────────────────────────────────────────
class ConnectHandler:
    """`system/protocol/connect` (§4.2, §4.6, §4.7). Its one implemented operation is
    `authenticate`; the responder's declaration is its first frame (§4.1), not an
    operation."""

    #: The connect operations this peer implements (§4.7 step 2).
    OPERATIONS = ("authenticate", "renew")

    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        """§4.7's order on a connect operation (member types, step 1a, ran at the
        transport): an absent operation name -> 400; 2 — an operation this peer does
        not implement -> 501, in any state; then the operation's own steps."""
        if op == "":
            return Outcome.err(400, "invalid_request", "connect: operation absent")
        if op == "authenticate":
            return self._authenticate(ctx)
        if op == "renew":
            return self._renew(ctx)
        return op501(op)

    @staticmethod
    def _structure(exec_e: Entity) -> Outcome | None:
        """§4.7 step 4 on the EXECUTE's own members: a connect operation is the
        session's own and carries no `author`, `capability`, `audience` or
        `expires_at` (`once` is an unknown member and ignored)."""
        d = exec_e.data if isinstance(exec_e.data, dict) else {}
        for k in ("author", "capability", "audience", "expires_at"):
            if k in d:
                return Outcome.err(400, "invalid_request", f"a connect operation carries no {k}")
        return None

    def _renew(self, ctx: DispatchCtx) -> Outcome:
        """`connect:renew` (§4.4): on an established session only, returning what the
        `authenticate` exchange would deliver now, minted as the handshake mints. A
        mint revokes nothing. Its params are empty and not evaluated."""
        p, c = self.p, ctx.conn
        if not c.established or c.remote_peer is None:
            return Outcome.err(401, "authentication_failed")
        bad = self._structure(ctx.exec)
        if bad is not None:
            return bad
        token, sig = p.mint_handshake_token(c.remote_peer, c.remote_peer_id)
        return Outcome.ok(
            Entity.make("system/capability/grant", {"token": bytes(token.hash)}),
            token,
            p.identity.peer_entity,
            sig,
        )

    def _authenticate(self, ctx: DispatchCtx) -> Outcome:
        from ..peer_id import format_peer_id, parse_peer_id
        from .handshake import AUTH_TYPE, PROOF_TYPE, proof_signed_by_key
        from .identity import KEY_TYPE_ED25519, peer_entity_of_public_key, peer_id_of_public_key

        p, c, exec_e = self.p, ctx.conn, ctx.exec
        # 3 — session state: a second `authenticate` (params not evaluated).
        if c.established:
            return Outcome.err(409, "connection_already_established")
        # 4 — structure. A connect EXECUTE carries none of author / capability /
        # audience / expires_at (§4.2a).
        bad = self._structure(exec_e)
        if bad is not None:
            return bad
        auth = _params_entity(exec_e)
        if auth is None or auth.type != AUTH_TYPE:
            return Outcome.err(400, "invalid_request", "authenticate: params is not an authenticate")
        d = auth.data if isinstance(auth.data, dict) else {}

        def is_text_list(v: Any) -> bool:
            return isinstance(v, list) and all(isinstance(x, str) for x in v)

        pid, pub, kt = d.get("peer_id"), d.get("public_key"), d.get("key_type")
        protos, ts = d.get("protocols"), d.get("timestamp")
        if not isinstance(pid, str) or not isinstance(pub, bytes) or not isinstance(kt, str):
            return Outcome.err(400, "invalid_request", "authenticate: a required member is absent or mistyped")
        if not is_text_list(protos) or not protos:
            return Outcome.err(400, "invalid_request", "authenticate: protocols absent or empty")
        if not isinstance(ts, int) or isinstance(ts, bool) or ts < 0:
            return Outcome.err(400, "invalid_request", "authenticate: timestamp absent or not a uint")
        for k in ("hash_formats", "key_types"):
            if k in d and not is_text_list(d[k]):
                return Outcome.err(400, "invalid_request", f"authenticate: {k} is not a text array")
        if "grant" in d:
            # §3.8: a system/capability/grant RECORD, {token: system/hash} — not an
            # entity wrapper, and its token a hash that decodes (§1.2).
            g = d["grant"]
            tok = g.get("token") if isinstance(g, dict) else None
            if not isinstance(tok, bytes) or len(tok) != 33 or tok[0] != 0x00:
                return Outcome.err(400, "invalid_request", "authenticate: grant is not a system/capability/grant")
            received_grant = g
        else:
            received_grant = None
        if auth.hash[:1] != b"\x00":
            # §4.5a item 1b: authored under a supported format other than the floor.
            return Outcome.err(400, "invalid_request", "authenticate: not authored under the floor format")
        try:
            parts = parse_peer_id(pid)
        except Exception:  # noqa: BLE001 — decode_peer_id cannot decode it
            return Outcome.err(400, "invalid_request", "authenticate: peer_id does not decode")
        # 5 — protocols.
        if "entity-core/1.0" not in protos:
            return Outcome.err(400, "incompatible_protocol")
        # 6 — hash_formats (absent: the floor).
        if "ecfv1-sha256" not in d.get("hash_formats", ["ecfv1-sha256"]):
            return Outcome.err(400, "incompatible_hash_format")
        # 7 — key types: the key type the peer_id encodes and its form (§1.5), the
        # accept-set (mutual verifiability), and authenticate.key_type itself.
        canonical = False
        try:
            canonical = format_peer_id(parts.key_type, parts.hash_type, parts.digest) == pid
        except Exception:  # noqa: BLE001
            pass
        if (parts.key_type != KEY_TYPE_ED25519 or parts.hash_type != 0x00 or len(parts.digest) != 32
                or not canonical):
            return Outcome.err(400, "unsupported_key_type")
        if "ed25519" not in d.get("key_types", ["ed25519"]):
            return Outcome.err(400, "unsupported_key_type")
        if kt != "ed25519" or len(pub) != 32:
            return Outcome.err(400, "unsupported_key_type")
        # §4.6 step 1 — session binding: exactly one session-proof, bound to this session.
        proofs = [e for e in ctx.included.values() if e.type == PROOF_TYPE]
        if len(proofs) != 1:
            return Outcome.err(401, "authentication_failed", "not exactly one session-proof")
        proof = proofs[0]
        if (proof.text("role") != "initiator" or proof.text("peer_id") != pid
                or proof.bytes_("binding") != bytes(c.binding) or not c.binding
                or proof.text("channel") != c.channel
                or proof.bytes_("declarations") != bytes(auth.hash)):
            return Outcome.err(401, "authentication_failed", "session-proof does not bind this session")
        # step 2 — proof of possession.
        if not proof_signed_by_key(proof, pub, ctx.included):
            return Outcome.err(401, "authentication_failed")
        # step 3 — identity binding.
        if pid != peer_id_of_public_key(pub):
            return Outcome.err(401, "identity_mismatch")
        # success: mint the §4.4 / §6.9a initial capability for the remote, recorded.
        remote_peer = peer_entity_of_public_key(pub)
        token, sig = p.mint_handshake_token(remote_peer, pid)
        c.established = True
        c.remote_peer_id = pid
        c.remote_peer = remote_peer
        c.received_grant = received_grant
        return Outcome.ok(
            Entity.make("system/capability/grant", {"token": bytes(token.hash)}),
            token,
            p.identity.peer_entity,
            sig,
        )


def _find_sig(target: bytes, included: dict) -> Entity | None:
    from .capability import find_signature

    return find_signature(target, included)


# ── §6.3 put admission (0.8.2.11) ─────────────────────────────────────────────
def _hash_digest_len(format_code: int) -> int | None:
    """Digest byte length for a ``content_hash_format`` code (§1.2 seed table),
    or ``None`` when this peer cannot VERIFY that code.

    The total wire length is this plus the varint prefix, which is not a
    constant of the code (§7.3): codes >= 0x80 occupy more than one byte. This
    peer computes SHA-256 only.
    """
    return {0x00: 32}.get(format_code)


def _admit_put(v: Any) -> Entity | Outcome:
    """§6.3's ``put`` admission ladder (normative, 0.8.2.11).

    ``put`` is a RECEIPT path: the submitter authors the entity, the peer
    validates what it received (§1.8 item 1) and MUST NOT author a submitted
    entity's ``content_hash`` on the submitter's behalf. Two ordered steps:

    1. STRUCTURE — a map carrying a non-empty text ``type``, a PRESENT ``data``
       (any CBOR value; null is a legal payload), and a ``content_hash`` that is
       a well-formed ``system/hash`` whose total byte length matches its format
       code (§1.2). Any failure -> 400 ``invalid_request``. A well-formed hash
       naming a format code this peer cannot verify is the separate §1.2
       ingest-dispatch case -> 400 ``unsupported_content_hash_format``.
    2. HASH — carried ``content_hash`` vs ``content_hash({type, data})``.
       Disagreement -> 400 ``hash_mismatch``.

    Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
    inputs are exactly what step 1 establishes, so a submission that is both
    malformed and mis-hashed is step 1's and answers ``invalid_request``.

    Structural admission is not semantic validation: ``data`` is never checked
    against the type named by ``type``.

    Returns the admitted ``Entity``, or the ``Outcome`` it was refused with.
    """
    def refuse(code: str, message: str) -> Outcome:
        return Outcome.err(400, code, message)

    if not isinstance(v, dict):
        return refuse("invalid_request", "put: entity is not a map")
    typ = v.get("type")
    if not isinstance(typ, str) or typ == "":
        return refuse("invalid_request", "put: entity.type absent, empty or not a text string")
    if "data" not in v:
        return refuse("invalid_request", "put: entity.data absent")
    data = v["data"]
    carried = v.get("content_hash")
    if not isinstance(carried, (bytes, bytearray)) or len(carried) == 0:
        return refuse("invalid_request", "put: entity.content_hash absent or not a byte string")
    carried = bytes(carried)
    try:
        format_code, n = decode_varint(carried)
    except Exception:
        return refuse("invalid_request", "put: entity.content_hash is not a well-formed system/hash")
    if n >= len(carried):
        # A format code with no digest does not decode (malformed wins, §6.3 put step 1).
        return refuse("invalid_request", "put: entity.content_hash is not a well-formed system/hash")
    digest_len = _hash_digest_len(format_code)
    if digest_len is None:
        # §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it.
        # NOT invalid_request: the shape is fine, the algorithm is what we lack.
        return refuse("unsupported_content_hash_format", "put: unsupported content_hash_format")
    if len(carried) != n + digest_len:
        return refuse("invalid_request", "put: content_hash length does not match its format code")
    if content_hash(typ, data, format_code) != carried:
        return refuse("hash_mismatch", "put: content_hash does not match content_hash({type, data})")
    # The carried hash IS the entity's address; recomputing it into the store
    # would be the authoring arm §6.3 forbids.
    return Entity(type=typ, data=data, hash=carried)


# ── tree handler (§6.3) ───────────────────────────────────────────────────────
def check_caller_path(local_peer: str, principal_frame: str, operation: str, path: str,
                      principal: Entity, ceiling: list, handler_pattern: str) -> bool:
    """§6.3 check_caller_path: the principal's capability (its patterns in its
    granter's frame) AND the handler's serve bound (local frame) both cover ``path``."""
    if not check_path_permission(operation, path, principal, handler_pattern, local_peer,
                                 grant_frame=principal_frame):
        return False
    bound = Entity.make("system/capability/token", {"grants": ceiling})
    return check_path_permission(operation, path, bound, handler_pattern, local_peer)


def _caller_excludes(exec_e: Entity) -> list[str]:
    r = exec_e.field("resource")
    if not isinstance(r, dict):
        return []
    x = r.get("exclude")
    return [t for t in x if isinstance(t, str)] if isinstance(x, list) else []


def _covered_by_caller_exclude(local_peer: str, path: str, excl: list[str]) -> bool:
    cp = _canon(local_peer, path)
    return any(matches_pattern(cp, _canon(local_peer, x)) for x in excl)


class TreeHandler:
    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        if op == "get":
            return self._get(ctx)
        if op == "put":
            return self._put(ctx)
        return op501(op)

    def _caller_path_allowed(self, ctx: DispatchCtx | None, operation: str, path: str) -> bool:
        """§6.3 / §6.8 row 1: the caller's capability and the serve bound."""
        if ctx is None or not ctx.has_cap or ctx.caller_cap is None:
            return True
        p = self.p
        bound = p.serve_bound(ctx.handler_pattern)
        if bound is None:
            return False
        frame, ok = _link_granter_peer(cap_resolve(ctx.included, p.store), p.local_peer, ctx.caller_cap)
        if not ok or not frame:
            return False
        return check_caller_path(p.local_peer, frame, operation, path, ctx.caller_cap, bound, ctx.handler_pattern)

    def _entry_visible(self, ctx: DispatchCtx | None, dir_path: str, segment: str) -> bool:
        if ctx is None:
            return True
        child = dir_path if dir_path.endswith("/") else dir_path + "/"
        child += segment
        if _covered_by_caller_exclude(self.p.local_peer, child, _caller_excludes(ctx.exec)):
            return False
        return self._caller_path_allowed(ctx, "get", child)

    def _build_listing(self, path: str, ctx: DispatchCtx | None = None) -> Outcome:
        """A directory listing FILTERED per §6.3 (each entry checked; ``count`` is the
        filtered count), paged by ``limit``/``offset``. An entry is the bare
        ``system/tree/listing-entry`` map, never wrapped as an entity (NTS §2.8)."""
        limit: int | None = None
        offset = 0
        if ctx is not None:
            params = _params_entity(ctx.exec)
            d = params.data if params is not None and isinstance(params.data, dict) else {}
            for k in ("limit", "offset"):
                v = d.get(k)
                if v is None:
                    continue
                if not (isinstance(v, int) and not isinstance(v, bool) and v >= 0):
                    return Outcome.err(400, "invalid_params", "get: " + k + " is a primitive/uint")
                if k == "limit":
                    limit = v
                else:
                    offset = v
        entries: dict[str, Any] = {}
        count = 0
        for row in self.p.store.listing(path):
            if not self._entry_visible(ctx, path, row.segment):
                continue
            if row.hash:
                data = {"has_children": row.has_children, "hash": bytes.fromhex(row.hash)}
            else:
                data = {"has_children": row.has_children}
            idx = count
            count += 1
            if idx < offset or (limit is not None and idx - offset >= limit):
                continue
            entries[row.segment] = data
        return Outcome.ok(Entity.make("system/tree/listing", {
            "path": path,
            "entries": entries,
            "count": count,
            "offset": offset,
        }))

    def _get(self, ctx: DispatchCtx) -> Outcome:
        p, exec_e = self.p, ctx.exec
        eff = _effective_targets(p.local_peer, exec_e)
        if eff is None:
            # BROAD-RESULT (EXTENSION-TREE §2.2a): the absent case is the root listing,
            # checked on its prefix, the root, as naming it is.
            root = "/" + p.local_peer + "/"
            if not self._caller_path_allowed(ctx, "get", root):
                return Outcome.err(403, "capability_denied", root)
            return self._build_listing(root, ctx)
        if len(eff) == 0:
            return Outcome.err(400, "path_required", "tree: effective target list is empty")
        if len(eff) > 1:
            return Outcome.err(400, "ambiguous_resource", "tree: more than one effective target")
        target = eff[0]
        if not _path_flex_ok(target):
            return Outcome.err(400, "invalid_path", target)
        if target == "" or target.endswith("/"):
            c = canonicalize(p.local_peer, target) or target
            return self._build_listing(c, ctx)
        if _is_pattern_path(target):
            return Outcome.err(400, "malformed_resource", target)
        path = canonicalize(p.local_peer, target) or target
        if not self._caller_path_allowed(ctx, "get", path):
            return Outcome.err(403, "capability_denied", path)
        mode = "entity"
        params = _params_entity(exec_e)
        d = params.data if params is not None and isinstance(params.data, dict) else {}
        if d.get("mode") is not None:
            v = d["mode"]
            if v not in ("entity", "hash"):
                return Outcome.err(400, "invalid_params", 'get: mode is "entity" or "hash"')
            mode = v
        e = p.store.get_at(path)
        if e is None:
            return Outcome.err(404, "not_found", path)
        if mode == "hash":
            return Outcome.ok(Entity.make("system/hash", bytes(e.hash)))
        return Outcome.ok(e)

    def _put(self, ctx: DispatchCtx) -> Outcome:
        p, exec_e = self.p, ctx.exec
        eff = _effective_targets(p.local_peer, exec_e)
        if eff is None or len(eff) == 0:
            return Outcome.err(400, "path_required", "tree: put requires a resource target")
        if len(eff) > 1:
            return Outcome.err(400, "ambiguous_resource", "tree: more than one effective target")
        target = eff[0]
        if not _path_flex_ok(target):
            return Outcome.err(400, "invalid_path", target)
        if _is_pattern_path(target) or target.endswith("/"):
            return Outcome.err(400, "malformed_resource", target)
        path = canonicalize(p.local_peer, target) or target
        if not self._caller_path_allowed(ctx, "put", path):
            return Outcome.err(403, "capability_denied", path)
        params = _params_entity(exec_e)
        d = params.data if params is not None and isinstance(params.data, dict) else {}
        raw_entity = d.get("entity")
        removal = raw_entity is None
        entity: Entity | None = None
        if not removal:
            admitted = _admit_put(raw_entity)
            if isinstance(admitted, Outcome):
                return admitted
            entity = admitted
        current = p.store.hash_at(path)
        if "expected_hash" in d:
            ev = d["expected_hash"]
            create = False
            if ev is None:
                create = True
            elif not isinstance(ev, (bytes, bytearray)):
                return Outcome.err(400, "invalid_params", "put: expected_hash is not a system/hash")
            elif bytes(ev) == bytes(33):
                create = True
            else:
                c = classify_hash(ev)
                if c in (HASH_MALFORMED, HASH_WRONG_WIDTH):
                    return Outcome.err(400, "invalid_params", "put: expected_hash is not a well-formed system/hash")
                if c == HASH_UNRUN:
                    return Outcome.err(400, "unsupported_content_hash_format", "put: expected_hash")
            if create and current != "":
                return Outcome.err(409, "hash_mismatch", path)
            if not create and (current == "" or current != bytes(ev).hex()):
                return Outcome.err(409, "hash_mismatch", path)
        if removal:
            if current == "":
                return Outcome.err(404, "not_found", path)
            p.store.unbind(path, ctx.exec_context())
            return Outcome.ok(_put_result(ZERO_HASH_BYTES))
        assert entity is not None
        p.store.bind(path, entity, ctx.exec_context())
        return Outcome.ok(_put_result(bytes(entity.hash)))


# ── capability handler (§6.2) ─────────────────────────────────────────────────
def _is_zero_hash(h: bytes) -> bool:
    return all(b == 0 for b in h)


def _mint_readability_refusal(grants: Any) -> Outcome | None:
    """§3.6 rule 1 at mint: a requested grant any of whose dimensions is unreadable, or
    whose ``constraints``/``allowances`` is present, not null and not a map -> 400."""
    def bad(why: str) -> Outcome:
        return Outcome.err(400, "invalid_request", why)

    if not isinstance(grants, list):
        return bad("grants: absent or not an array")
    for g in grants:
        if not isinstance(g, dict):
            return bad("grant is not a map")
        r = GrantRec(g)
        if r.handlers.ill_typed:
            return bad("handlers: unreadable scope")
        if r.resources.ill_typed:
            return bad("resources: unreadable scope")
        if r.operations.ill_typed:
            return bad("operations: unreadable scope")
        if r.peers is not None and r.peers.ill_typed:
            return bad("peers: unreadable scope")
        for k in ("constraints", "allowances"):
            if g.get(k) is not None and not isinstance(g[k], dict):
                return bad(k + ": not a map")
    return None


def _mint_never_match_refusal(local_peer: str, grants: Any) -> Outcome | None:
    """§5.4 (0.8.4.11): a capability any of whose ``handlers`` or ``resources`` scope patterns
    canonicalizes to NEVER_MATCH is INVALID, refused ``400 invalid_path`` at an authoring
    surface (§6.2 ``request`` / ``delegate``)."""
    for g in grants if isinstance(grants, list) else []:
        if not isinstance(g, dict):
            continue
        for dim in ("handlers", "resources"):
            sc = g.get(dim)
            if not isinstance(sc, dict):
                continue
            for side in ("include", "exclude"):
                vs = sc.get(side)
                for v in vs if isinstance(vs, list) else []:
                    if isinstance(v, str) and _canon(local_peer, v) == NEVER_MATCH:
                        return Outcome.err(400, "invalid_path", f"{dim}: {v} canonicalizes to NEVER_MATCH")
    return None


def _mint_peers_refusal(grants: Any) -> Outcome | None:
    """A ``peers`` value that is not ``*`` and not a canonical peer-id: 400
    unsupported_key_type when it decodes in a form §1.5 does not admit, else 400
    invalid_request."""
    for g in grants if isinstance(grants, list) else []:
        pv = g.get("peers") if isinstance(g, dict) else None
        if not isinstance(pv, dict):
            continue
        for side in ("include", "exclude"):
            if side not in pv or (side == "exclude" and pv[side] is None):
                continue
            vs = pv[side]
            if not isinstance(vs, list):
                return Outcome.err(400, "invalid_request", "peers: " + side + " is not an array")
            for v in vs:
                if not isinstance(v, str):
                    return Outcome.err(400, "invalid_request", "peers: not a text value")
                if v == "*" or is_canonical_peer_id(v):
                    continue
                if not peer_id_decodes(v):
                    return Outcome.err(400, "invalid_request", "peers: " + v)
                return Outcome.err(400, "unsupported_key_type", "peers: " + v)
    return None


def _grants_within_framed(local_peer: str, parent_frame: str, grants: Any, parent_grants: list) -> bool:
    for cg in grants if isinstance(grants, list) else []:
        c = GrantRec(cg)
        if not any(_grant_subset(local_peer, local_peer, parent_frame, c, pg) for pg in parent_grants):
            return False
    return True


def _grants_within_capability(local_peer: str, grants: Any, caller_cap: Entity | None, resolve) -> bool:
    if caller_cap is None:
        return False
    frame, ok = _link_granter_peer(resolve, local_peer, caller_cap)
    if not ok:
        return False
    return _grants_within_framed(local_peer, frame, grants, _grants_of_token(caller_cap))


def _own_put(p, ctx: DispatchCtx, path: str) -> bool:
    """§6.8 row 2: a write the handler makes on its own behalf is covered by its own
    grant (a handler with no grant covers nothing)."""
    if ctx is None or not ctx.has_cap:
        return True
    g = ctx.handler_grant
    return g is not None and check_path_permission("put", path, g, "system/tree", p.local_peer)


def _retain_chain(p, ctx: DispatchCtx) -> bool:
    """Persist the presented authority's chain links, so an entry minted under it
    resolves its authority later (§6.2 rule 3). False when the chain does not collect."""
    if not ctx.has_cap or ctx.caller_cap is None:
        return True
    chain = collect_chain(ctx.caller_cap, cap_resolve(ctx.included, p.store))
    if chain is None:
        return False
    for link in chain:
        p.store.put_entity(link)
    return True


def _presented_carry(p, ctx: DispatchCtx, presented: Entity, created_at: int) -> MintCarry:
    """§5.7 ``mint_caveats`` over the PRESENTED capability's chain (§5.5), resolved through the
    request's view (a chain that does not resolve was refused at verify; read as the leaf alone
    here, which can only under-count a caveat). Shared by request, configure and register."""
    chain = collect_chain(presented, cap_resolve(ctx.included, p.store)) or [presented]
    return mint_caveats(chain, created_at)


class CapabilityHandler:
    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        if op == "request":
            return self._request(ctx)
        if op == "delegate":
            return self._delegate(ctx)
        if op == "revoke":
            return self._revoke(ctx)
        if op == "configure":
            return self._configure(ctx)
        return op501(op)

    @staticmethod
    def _req_grants(params: Entity | None) -> Any:
        return params.field("grants") if params is not None else None

    def _mint_bounded(self, ctx: DispatchCtx, req_grants: Any, grantee_hash: bytes, parent: bytes | None,
                      ceiling: tuple[list, Entity | None] | None, within, parent_term: int | None) -> Outcome:
        """§6.2 rule 2/3, §5.6 MIN_DEFINED: refuse an unreadable grant (400), a grant
        beyond the caller's capability or its policy entry (403 scope_exceeds_authority);
        clamp the expiry to MIN_DEFINED of every defined term; refuse an already-empty
        interval on a root (403 capability_expired); record a root."""
        p = self.p
        bad = (_mint_readability_refusal(req_grants) or _mint_peers_refusal(req_grants)
               or _mint_never_match_refusal(p.local_peer, req_grants))
        if bad is not None:
            return bad
        # core 0.8.4.18 `request` step 2a (§6.2 rule 4): judged as a delegation from the presented
        # capability, before step 3; a denying chain is 403 capability_denied unless the ask is
        # empty (minted, depth 0). `delegate` (a parent) is bounded by its parent link.
        created_at = p.now_millis()
        carry = (_presented_carry(self.p, ctx, ctx.caller_cap, created_at)
                 if parent is None and ctx.has_cap and ctx.caller_cap is not None else None)
        if carry is not None and carry.denied and isinstance(req_grants, list) and req_grants:
            return Outcome.err(403, "capability_denied", "request: the presented chain forbids the mint (rule 4)")
        if not ctx.has_cap or not within(req_grants):
            return Outcome.err(403, "scope_exceeds_authority")
        if ceiling is not None and not _grants_within_framed(p.local_peer, p.local_peer, req_grants, ceiling[0]):
            return Outcome.err(403, "scope_exceeds_authority")
        params = _params_entity(ctx.exec)
        terms = [parent_term, ctx.caller_cap.uint("expires_at") if ctx.caller_cap is not None else None]
        # step 4's fourth term: created_at + ttl_in_force (rule 4), dropped where not representable.
        terms.append(_duration_term(created_at, carry.ttl) if carry is not None else None)
        entry = ceiling[1] if ceiling is not None else None
        if entry is not None and entry.type == "system/capability/policy-entry" and p.policy_entry_live(entry):
            terms.append(_duration_term(created_at, entry.uint("ttl_ms")))
            terms.append(entry.uint("expires_at"))
        terms.append(_duration_term(created_at, params.uint("ttl_ms") if params is not None else None))
        defined = [t for t in terms if t is not None]
        expires_at = min(defined) if defined else None
        if parent is None and expires_at is not None and expires_at <= created_at:
            return Outcome.err(403, "capability_expired", "request: the minted interval is empty")
        token, sig = p.mint_token(grantee_hash, req_grants, parent, created_at, expires_at,
                                  record=parent is None,
                                  carried_depth=carry.depth if carry is not None else None)
        return Outcome.ok(
            Entity.make("system/capability/grant", {"token": bytes(token.hash)}),
            token,
            p.identity.peer_entity,
            sig,
        )

    def _request_ceiling(self, ctx: DispatchCtx, author: bytes) -> tuple[list, Entity | None] | None:
        p = self.p
        sp = cap_resolve(ctx.included, p.store)(author)
        who = sp if sp is not None and sp.type == "system/peer" else Entity(type="", data=None, hash=author)
        pid = peer_id_of(sp) if sp is not None and sp.type == "system/peer" else ""
        entry, matched = p.matched_policy_entry(who, pid or "")
        if not matched:
            return None
        g = p._seed_entry_grants(entry)
        return [GrantRec(x) for x in g] if isinstance(g, list) else [], entry

    def _request(self, ctx: DispatchCtx) -> Outcome:
        p, exec_e = self.p, ctx.exec
        params = _params_entity(exec_e)
        author = exec_e.bytes_("author")
        if author is None:
            return Outcome.err(403, "capability_denied")
        resolve = cap_resolve(ctx.included, p.store)

        def within(g: Any) -> bool:
            return _grants_within_capability(p.local_peer, g, ctx.caller_cap, resolve)

        return self._mint_bounded(ctx, self._req_grants(params), author, None,
                                  self._request_ceiling(ctx, author), within, None)

    def _delegate(self, ctx: DispatchCtx) -> Outcome:
        p, exec_e = self.p, ctx.exec
        params = _params_entity(exec_e)
        author = exec_e.bytes_("author")
        ph = params.bytes_("parent") if params is not None else None
        if ph is None:
            return Outcome.err(400, "unexpected_params", "delegate: parent required")
        if _is_zero_hash(ph):
            return Outcome.err(400, "unexpected_params", "delegate: zero parent")
        if author != p.identity.identity_hash:
            return Outcome.err(501, "unsupported_operation", "delegate: same-peer-only in v1")
        resolve = cap_resolve(ctx.included, p.store)
        parent = resolve(ph)
        if parent is None or parent.type != "system/capability/token":
            return Outcome.err(403, "capability_denied", "delegate: the parent does not resolve")
        if parent.bytes_("grantee") != author:
            return Outcome.err(403, "capability_denied", "delegate: the caller does not hold the parent")
        frame, ok = _link_granter_peer(resolve, p.local_peer, parent)
        if not ok or not frame:
            return Outcome.err(403, "capability_denied", "delegate: the parent's granter does not resolve")
        pgrants = _grants_of_token(parent)

        def within(g: Any) -> bool:
            return _grants_within_framed(p.local_peer, frame, g, pgrants)

        return self._mint_bounded(ctx, self._req_grants(params), author, ph, None, within,
                                  parent.uint("expires_at"))

    def _revoke(self, ctx: DispatchCtx) -> Outcome:
        """Authorized on the marker it writes (§6.2): check_grant_covers over
        ``system/capability/revocations/{hex}``; written under the handler's own grant."""
        p, exec_e = self.p, ctx.exec
        params = _params_entity(exec_e)
        token_h = params.bytes_("token") if params is not None else None
        if token_h is None:
            return Outcome.err(400, "unexpected_params", "revoke: missing token")
        if _is_zero_hash(token_h):
            return Outcome.err(400, "invalid_params", "revoke: zero token")  # -C Am. 5 row 59
        marker_rel = "system/capability/revocations/" + token_h.hex()
        if not p.check_grant_covers("system/capability", "revoke", resource_target(marker_rel),
                                    ctx.caller_cap if ctx.has_cap else None, cap_resolve(ctx.included, p.store)):
            return Outcome.err(403, "capability_denied", "revoke: the capability does not cover " + marker_rel)
        path = "/" + p.local_peer + "/" + marker_rel
        if not _own_put(p, ctx, path):
            return Outcome.err(403, "permission_denied", "revoke: outside the capability handler's own grant")
        if p.store.hash_at(path) == "":
            p.store.bind(path, Entity.make("system/capability/revocation", {
                "token": bytes(token_h),
                "revoked_at": p.now_millis(),
            }), ctx.exec_context())
        return Outcome.ok(empty_params())

    def _configure(self, ctx: DispatchCtx) -> Outcome:
        """§6.2 configure: a peer_pattern of one of §6.2's forms; authorized on the
        policy path it writes; the entry grants no more than the caller's capability,
        carries its expiry and ``minted_under`` (rule 3); written under the handler's own
        grant, the presented chain persisted."""
        p, exec_e = self.p, ctx.exec
        params = _params_entity(exec_e)
        pp = params.text("peer_pattern") if params is not None else None
        if pp is None:
            return Outcome.err(400, "unexpected_params", "configure: missing peer_pattern")
        if pp == "default" or is_canonical_peer_id(pp):
            pass
        elif pp != "" and _all_hex_lower(pp):
            if not (len(pp) == 66 and pp.startswith("00")):
                return Outcome.err(400, "invalid_request", "configure: a hex peer_pattern is 00 + 64 lowercase hex")
        else:
            if peer_id_decodes(pp):
                return Outcome.err(400, "unsupported_key_type", "configure: peer_pattern")
            return Outcome.err(400, "invalid_request", "configure: peer_pattern is none of section 6.2's forms")
        policy_rel = "system/capability/policy/" + pp
        resolve = cap_resolve(ctx.included, p.store)
        if not p.check_grant_covers("system/capability", "configure", resource_target(policy_rel),
                                    ctx.caller_cap if ctx.has_cap else None, resolve):
            return Outcome.err(403, "capability_denied", "configure: the capability does not cover " + policy_rel)
        g = self._req_grants(params)
        bad = _mint_readability_refusal(g) or _mint_peers_refusal(g)
        if bad is not None:
            return bad
        # core 0.8.4.18 configure's Order: classification, this path's 403, then rule 4 (403
        # capability_denied, an empty entry excepted), then scope_exceeds_authority. The entry
        # carries no caveats: a token minted under it reads them through `minted_under` (§4.4).
        if ctx.has_cap and ctx.caller_cap is not None:
            carry = _presented_carry(self.p, ctx, ctx.caller_cap, p.now_millis())
            if carry.denied and isinstance(g, list) and g:
                return Outcome.err(403, "capability_denied", "configure: the presented chain forbids the mint (rule 4)")
        if ctx.has_cap and not _grants_within_capability(p.local_peer, g, ctx.caller_cap, resolve):
            return Outcome.err(403, "scope_exceeds_authority",
                               "configure: the entry grants more than the caller's capability covers")
        data = {k: v for k, v in params.data.items() if k not in ("expires_at", "parent", "minted_under")}
        if ctx.has_cap and ctx.caller_cap is not None:
            ex = ctx.caller_cap.uint("expires_at")
            if ex is not None:
                if ex <= p.now_millis():
                    return Outcome.err(403, "capability_expired",
                                       "configure: the presented capability's expires_at is not later than the mint")
                data["expires_at"] = ex
            data["minted_under"] = bytes(ctx.caller_cap.hash)
        entry = Entity.make("system/capability/policy-entry", data)
        path = "/" + p.local_peer + "/" + policy_rel
        if not _retain_chain(p, ctx) or not _own_put(p, ctx, path):
            return Outcome.err(403, "permission_denied", "configure: outside the capability handler's own grant")
        p.store.bind(path, entry, ctx.exec_context())
        return Outcome.ok(empty_params())


# ── handlers handler (§6.2 / §6.13(a)) — register/unregister ──────────────────
class HandlersHandler:
    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        if op == "register":
            return self._register(ctx)
        if op == "unregister":
            return self._unregister(ctx)
        return op501(op)

    def _register_pattern(self, exec_e: Entity) -> tuple[str | None, Outcome | None]:
        """The install pattern is the resource's: one effective target, concrete,
        ``system/handler/{pattern}`` (§6.2)."""
        p = self.p
        eff = _effective_targets(p.local_peer, exec_e)
        if eff is None or len(eff) == 0:
            return None, Outcome.err(400, "path_required", "register/unregister require a resource target")
        if len(eff) > 1:
            return None, Outcome.err(400, "ambiguous_resource", "register/unregister require exactly one resource target")
        if _is_pattern_path(eff[0]) or eff[0].endswith("/"):
            return None, Outcome.err(400, "malformed_resource", eff[0])
        prefix = "/" + p.local_peer + "/system/handler/"
        target = canonicalize(p.local_peer, eff[0])
        if target is None or not target.startswith(prefix) or len(target) == len(prefix):
            return None, Outcome.err(400, "invalid_resource", "resource target MUST be system/handler/{pattern}")
        return target[len(prefix):], None

    @staticmethod
    def _is_reserved_system_pattern(pattern: str) -> bool:
        """§6.2: user-installed handlers MUST NOT register at system/* paths."""
        return pattern == "system" or pattern.startswith("system/")

    def _register(self, ctx: DispatchCtx) -> Outcome:
        p, exec_e = self.p, ctx.exec
        pattern, bad = self._register_pattern(exec_e)
        if bad is not None:
            return bad
        assert pattern is not None
        if self._is_reserved_system_pattern(pattern):
            return Outcome.err(403, "forbidden_pattern",
                               "section 6.2: user-installed handlers MUST NOT register at system/* paths: " + pattern)
        req = _params_entity(exec_e)
        if req is None:
            return Outcome.err(400, "unexpected_params", "register: missing params")
        if req.type != "system/handler/register-request":
            return Outcome.err(400, "unexpected_params", "register expects register-request, got " + req.type)

        def absp(rel: str) -> str:
            return "/" + p.local_peer + "/" + rel

        interface_rel = "system/handler/" + pattern
        manifest = req.field("manifest")
        manifest = manifest if isinstance(manifest, dict) else {}
        mp = manifest.get("pattern")
        if mp is not None and mp != pattern:
            return Outcome.err(400, "manifest_pattern_mismatch",
                               "register: manifest.pattern is not the resource's pattern " + pattern)
        name = manifest["name"] if isinstance(manifest.get("name"), str) else pattern
        operations = manifest.get("operations", {})
        expr_path = manifest.get("expression_path")
        has_internal = "internal_scope" in manifest
        internal_scope = manifest.get("internal_scope")
        max_scope = manifest.get("max_scope")
        rs = req.field("requested_scope")
        if isinstance(rs, list):
            grant_scope = rs
        elif isinstance(internal_scope, list):
            grant_scope = internal_scope
        else:
            grant_scope = []
        authority = ctx.caller_cap if ctx.has_cap else None
        if authority is None:
            return Outcome.err(403, "capability_denied", "register: a mint at no authority")
        # core 0.8.4.18 register's pseudocode (rule 4, §5.7): judged as a delegation from the
        # authority this access runs under, before scope; an empty grant scope is never refused
        # for a caveat. The grant carries no delegation_caveats of its own.
        created_at = p.now_millis()
        carry = _presented_carry(self.p, ctx, authority, created_at)
        if carry.denied and grant_scope:
            return Outcome.err(403, "capability_denied", "register: the presented chain forbids the mint (rule 4)")
        if not _grants_within_capability(p.local_peer, grant_scope, authority, cap_resolve(ctx.included, p.store)):
            return Outcome.err(403, "scope_exceeds_authority",
                               "register: the handler's grant exceeds the authority of this access")
        # rules 2 and 4: MIN_DEFINED(presented.expires_at, now + ttl in force), overflow dropped.
        expiry_terms = [t for t in (authority.uint("expires_at"), _duration_term(created_at, carry.ttl)) if t is not None]
        expiry = min(expiry_terms) if expiry_terms else None
        if expiry is not None and expiry <= created_at:
            return Outcome.err(403, "capability_expired",
                               "register: the presented capability's expires_at is not later than the mint")
        # A `register` at a caller's request always performs all five writes (§6.2): the
        # grant's `minted_under` is the link back to the token that authorized it.
        token, sig = p.mint_token(p.identity.identity_hash, grant_scope, authority.hash, created_at, expiry,
                                  link_key="minted_under")
        writes = [absp(pattern), absp(interface_rel), absp("system/capability/grants/" + pattern)]
        types = req.field("types")
        if isinstance(types, dict):
            writes += [absp("system/type/" + k) for k in types if isinstance(k, str)]
        if not _retain_chain(p, ctx) or not all(_own_put(p, ctx, w) for w in writes):
            return Outcome.err(403, "permission_denied", "register: outside the handlers handler's own grant")
        ec = ctx.exec_context()
        handler_data: dict[str, Any] = {"interface": interface_rel}
        if isinstance(expr_path, str):
            handler_data["expression_path"] = expr_path
            # core -J (§6.2 process_registration): the hash of the expression bound at
            # expression_path WHEN register ran; absent when nothing is bound there.
            bound = p.store.get_at(canonicalize(p.local_peer, expr_path) or expr_path)
            if bound is not None:
                handler_data["expression"] = bytes(bound.hash)
        if has_internal:
            handler_data["internal_scope"] = internal_scope
        if isinstance(max_scope, list):
            handler_data["max_scope"] = max_scope
        if isinstance(manifest.get("constraint_keys"), list):
            handler_data["constraint_keys"] = manifest["constraint_keys"]
        p.store.bind(absp(pattern), Entity.make("system/handler", handler_data), ec)
        if isinstance(types, dict):
            for tname, tval in types.items():
                if not isinstance(tname, str):
                    continue
                data = tval if isinstance(tval, dict) else {"def": tval}
                p.store.bind(absp("system/type/" + tname), Entity.make("system/type", data), ec)
        p.store.bind(absp("system/capability/grants/" + pattern), token, ec)
        p.store.bind(absp("system/signature/" + token.hash.hex()), sig, ec)
        p.store.bind(absp(interface_rel), Entity.make("system/handler/interface", {
            "pattern": pattern,
            "name": name,
            "operations": operations,
        }), ec)
        return Outcome.ok(Entity.make("system/handler/register-result", {
            "pattern": pattern,
            "grant": token.data,
        }))

    def _unregister(self, ctx: DispatchCtx) -> Outcome:
        """Removes the handler, its interface and its grant; NOT the grant's signature
        (rev 5: unregister removes no signature)."""
        p, exec_e = self.p, ctx.exec
        pattern, bad = self._register_pattern(exec_e)
        if bad is not None:
            return bad
        assert pattern is not None

        def absp(rel: str) -> str:
            return "/" + p.local_peer + "/" + rel

        h = p.store.get_at(absp(pattern))
        if h is None or h.type != "system/handler":
            return Outcome.err(404, "not_registered", "unregister: no system/handler at " + pattern)
        paths = [absp("system/capability/grants/" + pattern), absp(pattern), absp("system/handler/" + pattern)]
        if not all(_own_put(p, ctx, w) for w in paths):
            return Outcome.err(403, "permission_denied", "unregister: outside the handlers handler's own grant")
        ec = ctx.exec_context()
        for w in paths:
            p.store.unbind(w, ec)
        return Outcome.ok(empty_params())


# ── §7a conformance handlers (system/validate namespace) ──────────────────────
class EchoHandler:
    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        if op != "echo":
            return op501(op)
        params = _params_entity(ctx.exec)
        if params is None:
            return Outcome.err(400, "invalid_params", "echo requires a params entity")
        return Outcome.ok(params)


class DispatchOutboundHandler:
    def __init__(self, p) -> None:
        self.p = p

    def handle_op(self, op: str, ctx: DispatchCtx) -> Outcome:
        if op != "dispatch":
            return op501(op)
        p = self.p
        params = _params_entity(ctx.exec)
        if params is None:
            return Outcome.err(400, "invalid_params", "dispatch-outbound requires params")
        target = params.text("target") or ""
        operation = params.text("operation") or ""
        value = params.field("value")
        capability = params.sub_entity("reentry_capability")
        # GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
        # single-granter case is an array of ONE. They were singular, which made
        # §1.4's multi-signature-root rule ungateable on the wire: driving it needs
        # two granter identities and two signatures, and a single-credential carrier
        # cannot express that input.
        granter_peers = params.sub_entities("reentry_granters")
        cap_sigs = params.sub_entities("reentry_cap_signatures")
        # ⚠ TRANSITIONAL: the SINGULAR spellings are still accepted, as a list of one,
        # because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned oracle is
        # what all 46 tracked reports are measured against and it sends the SINGULAR
        # names; a plural-only peer reads the triple as absent there, takes the ambient
        # arm and refuses — measured on the `go` vanguard as 2 of 778 severities moving
        # PASS -> FAIL. Accepting both keeps the cohort 0-FAIL at BOTH check sets.
        # ⛔ REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before: the exit
        # condition is that `tools/oracle-pin.env`'s `ref` names an oracle whose
        # dispatch-outbound probe sends the plural carriers.
        if granter_peers is None:
            one = params.sub_entity("reentry_granter")
            granter_peers = [one] if one is not None else None
        if cap_sigs is None:
            one = params.sub_entity("reentry_cap_signature")
            cap_sigs = [one] if one is not None else None
        if value is None:
            return Outcome.err(400, "invalid_params", "dispatch-outbound requires value")
        # The triple is ALL-OR-NONE (§7a.1): all three present selects the PRESENTED
        # arm, all three absent selects the AMBIENT arm, and a PARTIAL set is
        # 400 invalid_params — a partial credential is malformed, not ambient. An empty
        # array is partial, not present: it carries no credential.
        n_present = sum(1 for x in (capability, granter_peers, cap_sigs) if x)
        if n_present not in (0, 3):
            return Outcome.err(400, "invalid_params", "dispatch-outbound reentry authority is all-or-none")
        has_cred = n_present == 3
        # §7a.1: `reentry_ancestors` carries the credential's chain above the leaf (a
        # delegated target-minted credential); presented arm only.
        ancestors = params.sub_entities("reentry_ancestors")
        if params.field("reentry_ancestors") is not None and ancestors is None:
            return Outcome.err(400, "invalid_params", "reentry_ancestors must be an array of capability entities")
        if ancestors and not has_cred:
            return Outcome.err(400, "invalid_params", "reentry_ancestors belongs to the presented arm")
        ancestors = ancestors or []
        inner = Entity.make("primitive/any", value)
        # `target` arrives as any of §1.4's three spellings and the validator sends the
        # SCHEMED ABSOLUTE form. Both the handler-pattern dimension and the resource
        # target want the PEER-RELATIVE path — §1.4's PD-2 block says so for Dimension 1,
        # and a resource target carrying a scheme is not a path at all. Latent while
        # nothing consulted it.
        rel_target = peer_relative_of(p.local_peer, target)
        resource = resource_target("system/handler/" + rel_target)

        # §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer, all
        # four dimensions, on THIS handler's own grant — with a target-minted credential
        # relaxing Dimension 4 and nothing else. Consulting only the presented credential
        # here is the §6.8 confused-deputy bypass.
        # ctx.handler_grant is the grant §6.5 already resolved for this dispatch — use
        # it rather than re-reading the store, so the handler-level check runs against
        # the SAME authority the dispatch check resolved (recomputing invites the two to
        # drift). The store read is the fallback for a context constructed without one.
        own_grant = ctx.handler_grant
        if own_grant is None:
            own_grant = p.store.get_at(grant_path_for(p.local_peer, ctx.handler_pattern))
        if own_grant is None:
            # §6.8: a handler with no valid grant does not run. Fail closed rather than
            # falling back to the credential, which is the substitution §6.8 forbids.
            return Outcome.err(403, "capability_denied",
                               "no handler grant for " + ctx.handler_pattern)
        # §7a.2a: the presented arm verifies against a BUNDLE MERGED FROM THE PARENT
        # ENVELOPE'S `included`. The credential, its granters and its signatures arrive
        # NESTED IN PARAMS (ratified shape (a), in-band), so they are not in
        # ctx.included and a verifier handed that alone cannot resolve a single link —
        # every credential then reads as invalid and the legitimate reentry is refused.
        # ⚠ `Included` is keyed by content_hash HEX, not bytes — use .add(), never a
        # bare dict assignment. Keying by bytes puts entries in the map that
        # cap_resolve() cannot see, and the credential then reads as unresolvable: the
        # relaxation never happens and the legitimate reentry is refused. It passed the
        # wire probe anyway, because the validator ALSO carries the credential in the
        # envelope's included — so the mis-keyed additions were dead weight and the
        # gate was working off a copy we did not put there. A peer whose caller does
        # not double-carry would have been refused.
        bundle = Included(ctx.included)
        if has_cred:
            for e in [capability, *granter_peers, *cap_sigs, *ancestors]:
                bundle.add(e)
        # §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends the
        # absolute form, so the URI names the target. Where the uri is PEER-RELATIVE
        # there is no peer in it and the §6.11 seam's destination is the connection's
        # remote, so that is the fallback — without it Dimension 4 passes vacuously.
        target_peer = extract_peer(p.local_peer, target)
        if target_peer == NO_PEER:
            return Outcome.err(400, "invalid_path", target)
        if target_peer == p.local_peer and ctx.conn.remote_peer_id:
            target_peer = ctx.conn.remote_peer_id
        if not check_outbound_sub_dispatch(
            p.local_peer, target_peer, rel_target, operation,
            p.store, own_grant, resource, capability if has_cred else None, bundle,
        ):
            # §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
            # transport- or gateway-class code would launder an authorization verdict
            # into a route fault, and the ambient and presented branches would then
            # disagree about what the same gate decided.
            return Outcome.err(403, "capability_denied",
                               "outbound sub-dispatch not authorized by the handler grant")
        # §4.7 (0.8.4.15): a target naming a peer that is neither this peer nor the caller is
        # reached by DIALING it (Peer.dial_named_peer), never over the caller's session.
        # Decided after the gate: an unauthorized dispatch is 403 whatever is reachable.
        via = ctx.conn
        if target_peer not in (p.local_peer, ctx.conn.remote_peer_id):
            dialed, why = p.dial_named_peer(target_peer)
            if dialed is None:
                return Outcome.err(503, "service_unavailable", why)
            via = dialed
        # The outbound EXECUTE carries NO `resource` (as at the M1 peers, 2026-12-10): §3.2
        # makes it optional and `operation` on `target` names no data path; `resource` above
        # is this peer's §1.4 gate input, never a claim to the target, whose credential
        # (scoped to the handler it names) would not cover `system/handler/...`.
        env = p.outbound_dispatch(
            via, target, operation, inner, capability,
            [*ancestors, *granter_peers] if has_cred else [], cap_sigs if has_cred else [], None,
        )
        if env is None:
            if getattr(via, "outbound", None) is None:
                return Outcome.err(503, "service_unavailable", "no live section 6.11 reentry connection")
            return Outcome.err(503, "connection_broken", "the section 6.11 reentry connection closed before the response")
        status = env.root.uint("status")
        result_cbor = env.root.field("result")
        code_ok = isinstance(result_cbor, dict) and isinstance(result_cbor.get("data"), dict) \
            and isinstance(result_cbor["data"].get("code"), str)
        if status is None or not isinstance(result_cbor, dict) or not isinstance(env.root.field("request_id"), str) \
                or (status >= 400 and not code_ok):
            return Outcome.err(502, "protocol_error", "the reentry response is malformed")
        return Outcome.ok(Entity.make("primitive/any", {"status": status, "result": result_cbor}))


#: core 0.8.4.20 §1.2: 0x00 followed by 32 bytes of 0x00.
ZERO_HASH_BYTES = bytes(33)


def _put_result(bound: bytes) -> Entity:
    """core 0.8.4.20 §6.3 *put's result* (``-M``): a ``put`` that succeeds answers a ``system/hash``
    whose ``data`` IS the hash now bound at the path (a byte string, never a map carrying it): the
    written entity's ``content_hash``, or ``ZERO_HASH`` after a removal. BEFORE (until 2026-12-21):
    ``{hash: h}`` for a write and ``system/tree/put-result {removed: True}`` for a removal."""
    return Entity.make("system/hash", bound)

