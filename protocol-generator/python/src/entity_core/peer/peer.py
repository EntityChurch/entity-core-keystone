"""Peer assembly: bootstrap (§6.9 / §6.9a), the four MUST system handlers (§6.2),
the §6.5 dispatch chain, §6.6 resolution, the §6.9a peer-authority + seed-policy
bootstrap, the §6.11 reentrant-outbound seam, and per-connection state.
"""

from __future__ import annotations

import itertools
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import capability as capmod
from .capability import check_path_permission as _check_path_permission
from .capability import (
    ALLOW,
    AUTHN_FAIL,
    AUTHOR_UNSUPPORTED_FORMAT,
    UNSUPPORTED_KEY_TYPE,
    AUTHOR_UNSUPPORTED_KEY_TYPE,
    AUTHZ_DENY,
    CHAIN_TOO_DEEP,
    EXPIRED,
    NO_ISSUANCE_RECORD,
    NOT_YET_VALID,
    REVOKED,
    UNRESOLVABLE_GRANTEE,
    UNSUPPORTED_FORMAT,
    VALIDITY_SKEW_MS,
    _link_granter_peer,
    _temporal_fields_representable,
    cap_resolve,
    canonicalize,
    check_permission_match,
    dispatch_path,
    extract_peer,
    grant_path_for,
    holds_issuance_record,
    issued_path,
    normalize_uri,
    path_rules_hold,
    peer_id_of,
    validity_verdict,
    verify_request,
)
from .handlers import (
    op501,
    CapabilityHandler,
    ConnectHandler,
    DispatchCtx,
    DispatchOutboundHandler,
    EchoHandler,
    HandlersHandler,
    Outcome,
    TreeHandler,
)
from .identity import Identity, peer_id_of_public_key, verify_signature
from .model import Entity, Envelope
from .store import ExecContext, Store
from .typedefs import core_type_entities
from .seed_policy import (
    GrantSpec,
    SeedPolicy,
    _discovery_floor,
    _grants_cbor,
    _open_grants_scope,
    _scope_cbor,
)
from .wire import MAX_FRAME, error_result, make_execute, make_response

#: Maximum nesting of ``HandlerContext.dispatch_execute`` within one wire request — the
#: peer's own bound on an expression dispatching to a handler whose body dispatches again.
MAX_LOCAL_DISPATCH_DEPTH = 16


def _has_field(e: Entity, key: str) -> bool:
    return isinstance(e.data, dict) and key in e.data


def _resource_targets_admissible(local_peer: str, exec_e: Entity) -> bool:
    """§6.5 resource admission: no entry of ``resource.targets`` or ``resource.exclude``,
    normalized, breaks §1.4's path rules or canonicalizes to NEVER_MATCH -> 400
    invalid_path, before 404 and 403. The first segment is NOT tested here (scope)."""
    r = exec_e.field("resource")
    if not isinstance(r, dict):
        return True
    for key in ("targets", "exclude"):
        lv = r.get(key)
        for t in lv if isinstance(lv, list) else []:
            if not isinstance(t, str):
                continue
            n = normalize_uri(t)
            if not path_rules_hold(n) or canonicalize(local_peer, n) is None:
                return False
    return True


# ── per-connection state (§4.2) ───────────────────────────────────────────────
@dataclass(slots=True)
class Conn:
    established: bool = False
    #: The channel's binding value (§4.0 C-0) and the binding's registered name
    #: (§4.0a), stamped by the transport; every session proof is checked against them.
    binding: bytes = b""
    channel: str = ""
    #: The session's peer, recorded when `authenticate` is accepted (§4.6).
    remote_peer_id: str = ""
    #: Its identity entity (§4.6 step 3), and the grant its `authenticate` carried.
    remote_peer: Entity | None = None
    received_grant: Any = None
    #: True for a connection served over a session binding (§4.0); False for an
    #: in-process sub-dispatch.
    on_session: bool = False
    outbound: Callable[[Envelope], "Envelope | None"] | None = None
    out_counter: int = 0
    #: The §4.10(a) inbound frame bound IN FORCE on this connection, stamped by the
    #: transport from the peer's own value.  ``None`` means "this Conn was built
    #: outside the serving path", and a body reading the budget then falls back to
    #: the peer default rather than to a literal — see ``DispatchCtx.frame_budget``.
    max_frame_bytes: int | None = None


# ── grant construction (§4.4 / §5.4) ──────────────────────────────────────────
# The scopes and the grant-entry builder live in ``seed_policy`` (their single home, so
# the policy value and the peer cannot carry two copies of the discovery floor); they are
# re-exported here under their historical names.


class Peer:
    """A bootstrapped Entity Core peer."""

    def __init__(
        self,
        seed: bytes,
        *,
        open_grants: bool = False,
        seed_policy: SeedPolicy | None = None,
        conformance: bool = False,
        max_frame_bytes: int = MAX_FRAME,
    ) -> None:
        """``seed_policy`` is the §6.9a identity -> capability seed policy materialized at
        L0 and consulted at §4.6 authenticate (the ``with_seed_policy`` builder
        affordance; see :class:`SeedPolicy`).  When omitted, the conformant
        :meth:`SeedPolicy.standard` applies -- or, when ``open_grants`` is set,
        :meth:`SeedPolicy.debug_open` (``default -> *``).

        ``open_grants`` is DEPRECATED: it selects the degenerate ``default -> *`` policy
        (the retired ``--debug-open-grants`` behaviour, routed through the real §6.9a
        mechanism) and is IGNORED when ``seed_policy`` is supplied -- a declared policy
        wins.
        """
        self.identity = Identity.of_seed(seed)
        self.store = Store()
        self.local_peer = self.identity.peer_id
        self.open_grants = open_grants
        if seed_policy is not None:
            self.seed_policy = seed_policy
        elif open_grants:
            self.seed_policy = SeedPolicy.debug_open()
        else:
            self.seed_policy = SeedPolicy.standard()
        self.conformance = conformance
        #: §4.10(a): this peer's inbound frame bound.  The transport enforces it
        #: per connection and stamps it onto each :class:`Conn`, so the number a
        #: handler body reads back is the number actually in force.
        self.max_frame_bytes = max_frame_bytes
        #: Sessions this peer dialed for dispatch-outbound (§4.7), kept open and served.
        self._dialed: list = []
        self.handlers: dict[str, Any] = {}
        # ── keystone peer contract §4: the PRIVATE registration index behind
        # register_handler (pattern -> (generation, spec, body)), the evaluator seam, and the
        # local-dispatch request counter.  ``handlers`` above stays the public G-2 dict.
        self._registrations: dict[str, tuple[int, Any, Callable[..., Any]]] = {}
        self._registration_lock = threading.RLock()
        self._generation = itertools.count(1)
        self._local_counter = itertools.count(1)
        self._evaluator: Callable[..., Any] | None = None
        #: The operations each built-in declares (§6.5 operation existence) and the
        #: built-ins that declare no own scope (§6.8: they run with no grant).
        self._handler_ops: dict[str, set[str]] = {}
        self._no_grant: set[str] = set()
        self._bootstrap()

    # ── small utilities exposed to handlers ──────────────────────────────────
    @staticmethod
    def random_bytes(n: int) -> bytes:
        return os.urandom(n)

    @staticmethod
    def now_millis() -> int:
        return int(time.time() * 1000)

    # ── grants ───────────────────────────────────────────────────────────────
    def _owner_grants(self) -> list[GrantSpec]:
        return [GrantSpec(["*"], ["*"], ["*"], [self.local_peer])]

    # ── token mint (§4.4 / §6.9a) ────────────────────────────────────────────
    def mint_token(
        self,
        grantee_hash: bytes,
        grants: list,
        parent: bytes | None,
        created_at: int | None = None,
        expires_at: int | None = None,
        *,
        link_key: str = "parent",
        record: bool = False,
        carried_depth: int | None = None,
    ) -> tuple[Entity, Entity]:
        """Mint + sign a capability token. Every token carries a fresh ``nonce``
        (0.8.3.34). ``link_key`` is ``"parent"`` (a delegation) or ``"minted_under"``
        (a grant minted at a caller's request, §6.2 rule 3). ``record`` writes the
        root's issuance record at ``system/capability/issued/{hex(h)}`` (§5.2 step 4b)
        before the token is returned."""
        data: dict[str, Any] = {
            "granter": bytes(self.identity.identity_hash),
            "grantee": bytes(grantee_hash),
            "grants": grants,
            "created_at": self.now_millis() if created_at is None else created_at,
            "nonce": os.urandom(16),
        }
        if expires_at is not None:
            data["expires_at"] = expires_at
        if parent is not None:
            data[link_key] = bytes(parent)
        # core 0.8.4.18 §6.2 rule 4: a token minted at a caller's request carries the delegation
        # restrictions that remain, ``max_delegation_depth`` alone (§5.7 ``mint_caveats``).
        if carried_depth is not None:
            data["delegation_caveats"] = {"max_delegation_depth": carried_depth}
        token = Entity.make("system/capability/token", data)
        sig = self.identity.sign_entity(token)
        if record:
            self.record_issued(token)
        return token, sig

    def record_issued(self, root: Entity) -> None:
        self.store.bind(issued_path(self.local_peer, root.hash), root)

    def signature_at_pointer(self, target: bytes) -> bool:
        """§3.5: this peer's signature over ``target`` at its pointer, verifying."""
        from .identity import verify_signature

        sig = self.store.get_at("/" + self.local_peer + "/system/signature/" + bytes(target).hex())
        return (sig is not None and sig.bytes_("target") == bytes(target)
                and verify_signature(sig, self.identity.peer_entity))

    # ── stored authority (§6.8, §6.2 rule 3) ─────────────────────────────────
    @staticmethod
    def _stored_hop(e: Entity) -> tuple[bytes | None, bool]:
        """(hop, bad): the ``minted_under`` or ``parent`` a stored grant rests on."""
        d = e.data if isinstance(e.data, dict) else {}
        for k in ("minted_under", "parent"):
            v = d.get(k)
            if v is None:
                continue
            if not isinstance(v, (bytes, bytearray)):
                return None, True
            return bytes(v), False
        return None, False

    def stored_authority_verdict(self, e: Entity) -> str:
        now = capmod.now_millis()
        resolve = cap_resolve({}, self.store)
        visited: set[bytes] = set()
        current = e
        walk = [e]
        while True:
            if current.hash in visited:
                return REVOKED
            visited.add(current.hash)
            if not _temporal_fields_representable(current):
                return AUTHZ_DENY
            cr = current.uint("created_at")
            if cr is not None and cr > now + VALIDITY_SKEW_MS:
                return NOT_YET_VALID
            v = validity_verdict(current, now)
            if v != ALLOW:
                return v
            hop, bad = self._stored_hop(current)
            if bad:
                return AUTHZ_DENY
            if hop is None:
                break
            parent = resolve(hop)
            if parent is None:
                return REVOKED
            if parent.type != "system/capability/token":
                return AUTHZ_DENY
            walk.append(parent)
            current = parent
        for w in walk:
            if capmod.is_revoked(self.local_peer, self.store, w, {}):
                return REVOKED
        return ALLOW

    # ── §6.9a seed policy (authenticate-time grant derivation) ───────────────
    @staticmethod
    def policy_entry_decodes(e: Entity | None) -> bool:
        if e is None or not isinstance(e.data, dict):
            return False
        d = e.data

        def opt(name: str, pred) -> bool:
            return d.get(name) is None or pred(d[name])

        is_uint = lambda v: isinstance(v, int) and not isinstance(v, bool) and v >= 0  # noqa: E731
        is_bytes = lambda v: isinstance(v, (bytes, bytearray))  # noqa: E731
        if e.type == "system/capability/policy-entry":
            return (isinstance(d.get("grants"), list) and isinstance(d.get("peer_pattern"), str)
                    and opt("expires_at", is_uint) and opt("ttl_ms", is_uint) and opt("minted_under", is_bytes))
        if e.type == "system/capability/token":
            return opt("minted_under", is_bytes)
        return False

    def policy_entry_live(self, e: Entity | None) -> bool:
        if not self.policy_entry_decodes(e):
            return False
        assert e is not None
        if e.type == "system/capability/policy-entry":
            return self.stored_authority_verdict(e) == ALLOW
        if e.field("minted_under") is not None:
            return self.stored_authority_verdict(e) == ALLOW
        return True

    def _seed_entry_grants(self, e: Entity | None) -> list | None:
        if not self.policy_entry_live(e):
            return []  # a dead entry matches and grants nothing
        assert e is not None
        if e.type == "system/capability/token":
            if self.signature_at_pointer(e.hash):
                g = e.field("grants")
                if isinstance(g, list):
                    return g
        elif e.type == "system/capability/policy-entry":
            g = e.field("grants")
            if isinstance(g, list):
                return g
        return None

    def matched_policy_entry(self, remote_peer: Entity, remote_peer_id: str) -> tuple[Entity | None, bool]:
        base = "/" + self.local_peer + "/system/capability/policy/"
        for key in (remote_peer.hash.hex(), remote_peer_id, "default"):
            if not key:
                continue
            e = self.store.get_at(base + key)
            if e is not None:
                return e, True
            if self.store.hash_at(base + key) != "":
                return None, True  # bound, not held: matches, dead
        return None, False

    def policy_ttl_ms(self, grantee_hash: bytes) -> int | None:
        """The ``ttl_ms`` of the policy entry that ceilings THIS caller (§6.2 CAP-5),
        via the dual-form lookup (hex -> Base58 -> ``default``)."""
        peer_e = self.store.get_by_hash(grantee_hash)
        pid = peer_id_of(peer_e) or ""
        base = "/" + self.local_peer + "/system/capability/policy/"
        for key in (grantee_hash.hex(), pid, "default"):
            if not key:
                continue
            e = self.store.get_at(base + key)
            if e is not None:
                return e.uint("ttl_ms")
        return None

    def derive_seed_grants(self, remote_peer: Entity, remote_peer_id: str) -> list:
        """§6.9a dual-form lookup (hex -> Base58 -> default), UNION'd with the
        §4.4 discovery floor."""
        entry, found = self.matched_policy_entry(remote_peer, remote_peer_id)
        floor = _grants_cbor(*_discovery_floor())
        if not found:
            return floor
        policy_grants = self._seed_entry_grants(entry)
        if policy_grants is None:
            return floor
        return floor + list(policy_grants)

    def mint_handshake_token(self, remote_peer: Entity, remote_peer_id: str) -> tuple[Entity, Entity]:
        """authenticate's / renew's capability (§4.4 / §6.9a): the floor UNION the
        matched entry's grants, carrying the matched entry's lifetime
        (``MIN_DEFINED(created_at + ttl_ms, live entry's expires_at)``), recorded before
        it is returned. A mint revokes nothing."""
        entry, matched = self.matched_policy_entry(remote_peer, remote_peer_id)
        grants = self.derive_seed_grants(remote_peer, remote_peer_id)
        created_at = self.now_millis()
        expires_at = None
        carried_depth = None
        if matched and entry is not None and entry.type == "system/capability/policy-entry":
            terms = []
            ttl = entry.uint("ttl_ms")
            if ttl is not None and created_at + ttl <= capmod.UINT64_MAX:
                terms.append(created_at + ttl)
            if self.policy_entry_live(entry):
                if entry.uint("expires_at") is not None:
                    terms.append(entry.uint("expires_at"))
                # core 0.8.4.18 §4.4 (-N): bounded by the caveats of the chain the live entry
                # was minted under, renew included: the depth §5.7 gives with the token in the
                # child's place, the lifetime within the least max_delegation_ttl. A denial does
                # not refuse: depth 0. No `minted_under`: none. A dead entry bounds nothing.
                chain = self.stored_mint_chain_of(entry)
                if chain is not None:
                    carry = capmod.mint_caveats(chain, created_at)
                    if carry.ttl is not None and created_at + carry.ttl <= capmod.UINT64_MAX:
                        terms.append(created_at + carry.ttl)
                    carried_depth = carry.depth
            if terms:
                expires_at = min(terms)
        return self.mint_token(remote_peer.hash, grants, None, created_at, expires_at, record=True,
                               carried_depth=carried_depth)

    def stored_mint_chain_of(self, entry: Entity) -> list[Entity] | None:
        """The chain §6.2 rule 4 reads for a STORED entry (core 0.8.4.18, "a hop is a holder"):
        the token its ``minted_under`` names, then each hop -- ``minted_under`` where a link
        carries it, else §5.5's ``parent`` -- resolved from durable state. ``None`` with no
        ``minted_under``, or where a hop does not decode or resolve. Every hop (F370)."""
        resolve = cap_resolve({}, self.store)
        mu = entry.data.get("minted_under") if isinstance(entry.data, dict) else None
        if not isinstance(mu, (bytes, bytearray)):
            return None
        head = resolve(bytes(mu))
        if head is None:
            return None
        chain = [head]
        while len(chain) <= capmod.MAX_CHAIN_DEPTH + 1:
            hop, bad = self._stored_hop(chain[-1])
            if bad:
                return None
            if hop is None:
                return chain
            nxt = resolve(hop)
            if nxt is None:
                return None
            chain.append(nxt)
        return None

    # ── §6.11 handler-facing outbound dispatch ───────────────────────────────
    def outbound_dispatch(
        self, c: Conn, uri: str, operation: str, params: Entity,
        capability: Entity | None, granter_peers: list[Entity], cap_sigs: list[Entity],
        resource: Any,
    ) -> Envelope | None:
        """Send an outbound EXECUTE through the §6.11 reentry seam.

        granter_peers and cap_sigs are PLURAL (GUIDE-CONFORMANCE §7a.1, 0.8.2.19)
        so a K-of-N root can present every granter identity and every link
        signature; the ordinary single-granter case is a list of one. Every member
        goes into `included` because §5.5's chain walk resolves granters and signers
        BY HASH out of that map — a granter left out is a link the verifier cannot
        reach, which fails closed and reads as the peer refusing the credential form
        rather than as a carrier we truncated.

        The AMBIENT arm carries no credential (omitting the triple selects it), so
        the EXECUTE carries no `capability` field and the bundle carries no cap,
        granter or cap-signature. It still authenticates as this peer — §5.2a's auth
        class is a separate question from whether any capability covers the request.
        """
        if c.outbound is None:
            return None
        c.out_counter += 1
        request_id = "out-" + str(c.out_counter)
        ambient = not granter_peers and not cap_sigs
        exec_e = make_execute(
            request_id, uri, operation, params,
            author=self.identity.identity_hash,
            capability=None if ambient else capability.hash,
            resource=resource,
            audience=c.remote_peer_id or None,  # §3.2: required with author — the session's peer
        )
        exec_sig = self.identity.sign_entity(exec_e)
        carried: list[Entity] = []
        if not ambient:
            carried.append(capability)
            carried.extend(granter_peers)
            carried.extend(cap_sigs)
        carried.append(self.identity.peer_entity)
        carried.append(exec_sig)
        env = Envelope.of(exec_e, *carried)
        return c.outbound(env)

    # (No dispatcher-level signature ingestion: carrying persists nothing. What
    # `included` carries is the request's view for this dispatch, S-10 rev 9.)

    # ── handler resolution (§6.6) — backward tree-walk ───────────────────────
    def _resolve_handler(self, path: str) -> str | None:
        segs = path.split("/")
        for i in range(len(segs), 0, -1):
            prefix = "/".join(segs[:i])
            e = self.store.get_at(prefix)
            if e is not None and e.type == "system/handler":
                return prefix
        return None

    def _strip_local(self, pattern: str) -> str:
        prefix = "/" + self.local_peer + "/"
        if pattern.startswith(prefix):
            return pattern[len(prefix):]
        return pattern

    def declared_constraint_keys(self, pattern: str) -> list[str]:
        """The target handler's ``constraint_keys`` (S-13): a built-in declares none."""
        if self._strip_local(pattern) in self.handlers:
            return []
        he = self.store.get_at(pattern)
        v = he.field("constraint_keys") if he is not None else None
        return [x for x in v if isinstance(x, str)] if isinstance(v, list) else []

    def is_connect_uri(self, uri: str) -> bool:
        """This peer's connect handler in any §1.4 spelling."""
        if uri == "system/protocol/connect":
            return True
        c = canonicalize(self.local_peer, normalize_uri(uri))
        return c == "/" + self.local_peer + "/system/protocol/connect"

    def check_grant_covers(self, handler_path: str, operation: str, resource: Any,
                           capability: Entity | None, resolve) -> bool:
        """§5.2 check_grant_covers — the check §6.2 names for `revoke` and `configure`
        (authorized on the path they write). A capability absent or not a token denies;
        its frame is its granter's; the constraint keys are those of the handler
        ``handler_path`` resolves to here (none on another peer)."""
        if capability is None or capability.type != "system/capability/token":
            return False
        local = self.local_peer
        target_peer = extract_peer(local, handler_path)
        frame, ok = _link_granter_peer(resolve, local, capability)
        if not ok or not frame:
            return False
        declared: list[str] = []
        if target_peer == local:
            path = dispatch_path(local, handler_path)
            pattern = self._resolve_handler(path) if path is not None else None
            if pattern is not None:
                declared = self.declared_constraint_keys(pattern)
        return capmod.grants_cover_match(local, frame, operation, handler_path, target_peer, resource,
                                         isinstance(resource, dict), capability, declared) is not None

    # ── §6.8 the handler's own grant ─────────────────────────────────────────
    def _absent_grant_admitted(self, rel: str) -> bool:
        if rel in self.handlers or rel in self._registrations:
            return rel in self._no_grant
        he = self.store.get_at("/" + self.local_peer + "/" + rel)
        if he is None or he.type != "system/handler":
            return False
        if he.field("expression_path") is not None:
            return False

        def absent_or_empty(k: str) -> bool:
            v = he.field(k)
            return v is None or (isinstance(v, list) and len(v) == 0)

        return absent_or_empty("internal_scope") and absent_or_empty("requested_scope")

    def validate_own_grant_code(self, pattern: str) -> tuple[Entity | None, str]:
        """§6.8: the handler's grant exists at its path, is a token this peer granted,
        is signed at its §3.5 pointer, and its stored authority holds — else
        ``403 permission_denied``. A built-in declaring no scope runs with none."""
        g = self.store.get_at(grant_path_for(self.local_peer, pattern))
        if g is None:
            if self._absent_grant_admitted(self._strip_local(pattern)):
                return None, ""
            return None, "permission_denied"
        if g.type != "system/capability/token" or g.bytes_("granter") != self.identity.identity_hash:
            return None, "permission_denied"
        if not self.signature_at_pointer(g.hash):
            return None, "permission_denied"
        if self.stored_authority_verdict(g) != ALLOW:
            return None, "permission_denied"
        return g, ""

    # ── §6.2 *Withdrawal*: naming every root granted to an identity ─────────────
    def issued_roots_for(self, identity_hash: bytes) -> "RootsNaming":
        """§6.2 *Withdrawal* (normative): "an implementation MUST be able to name every
        unrevoked root whose grantee is a given remote identity and which it holds, through
        its issuance record or as a link of a chain a stored entry carrying `minted_under`
        persisted, whatever the state of that chain's other links". Ported from the M1
        peers' naming (go `IssuedRootsFor`): roots deduplicated by hash, and every record or
        stored entry it could not judge reported, so the naming is never read as complete
        when it is not. No reader's verdict on a stored entry filters it; only the ROOT is
        judged (its grantee, unrevoked)."""
        from .capability import cap_resolve, revocation_marker_exists

        n = RootsNaming()
        seen: set[bytes] = set()

        def name(root: Entity, where: str) -> None:
            g = root.bytes_("grantee")
            if g is None:
                n.unjudged.append(where)
                return
            if bytes(g) != bytes(identity_hash) or revocation_marker_exists(self.local_peer, self.store, root.hash):
                return
            if bytes(root.hash) not in seen:
                seen.add(bytes(root.hash))
                n.roots.append(root)

        # (a) the issuance records
        prefix = "/" + self.local_peer + "/system/capability/issued/"
        for row in self.store.listing(prefix):
            if not row.hash:
                continue
            path = prefix + row.segment
            e = self.store.get_at(path)
            if e is None or bytes(e.hash).hex() != row.segment:
                n.unjudged.append(path)  # bound and not held, or a record binding another root
                continue
            name(e, path)

        # (b) the roots stored `minted_under` entries rest on
        resolve = cap_resolve({}, self.store)
        for base in ("system/capability/grants/", "system/capability/policy/"):
            entries, unheld = self._bound_under("/" + self.local_peer + "/" + base)
            n.unjudged.extend(unheld)
            for path, e in entries:
                decodes = _stored_entry_decodes(e)
                if base == "system/capability/grants/":
                    decodes = decodes and e.type == "system/capability/token"
                hop, bad = _stored_hop(e)
                if hop is None and not bad:
                    if not decodes:
                        n.unjudged.append(path)
                    continue  # minted by the peer's own act: a root, named through (a)
                root = self._stored_chain_root(e, resolve)
                if root is None:
                    n.unjudged.append(path)  # a hop that does not decode, unresolvable, cycles
                    continue
                if not decodes:
                    n.unjudged.append(path)
                name(root, path)
        return n

    def _bound_under(self, prefix: str) -> "tuple[list[tuple[str, Entity]], list[str]]":
        out: list[tuple[str, Entity]] = []
        unheld: list[str] = []
        for row in self.store.listing(prefix):
            path = prefix + row.segment
            if row.hash:
                e = self.store.get_at(path)
                if e is None:
                    unheld.append(path)
                else:
                    out.append((path, e))
            if row.has_children:
                deeper, du = self._bound_under(path + "/")
                out.extend(deeper)
                unheld.extend(du)
        return out, unheld

    @staticmethod
    def _stored_chain_root(e: Entity, resolve) -> "Entity | None":
        visited: set[bytes] = set()
        current = e
        while True:
            if bytes(current.hash) in visited:
                return None
            visited.add(bytes(current.hash))
            hop, bad = _stored_hop(current)
            if bad:
                return None
            if hop is None:
                return current
            nxt = resolve(hop)
            if nxt is None:
                return None
            current = nxt

    # ── §4.7 a dial that names a peer: dispatch-outbound to a THIRD peer ─────────
    # The contract the five M1 peers share (keystone, 2026-12-10; go's `-10-h` confirms the
    # row means it): a target naming a peer P that is not the caller is reached by DIALING P
    # through P's transport profiles in THIS peer's tree, system/peer/transport/{h}/ ({h}: hex
    # of P's identity entity's content hash), ordered (priority asc, profile-id lex), each
    # dialed expecting P until one establishes; §4.7's initiator checks run in the handshake.
    # None usable, or none established: 503 service_unavailable. The dialed session is SERVED
    # by this peer and stays open after the answer (the peer it reached renews down it).
    _PROFILE_REQUIRED = ("peer_id", "transport_type", "endpoint", "supported_ops", "freshness",
                         "nonce_required", "cap_flow")

    def transport_profiles_of(self, peer_id: str) -> list[tuple[str, int, str, int]]:
        """(profile-id, priority, host, port) for each `tcp` profile this peer can dial."""
        from ..peer_id import parse_peer_id
        from .identity import HASH_TYPE_IDENTITY, KEY_TYPE_ED25519, peer_entity_of_public_key

        try:
            parts = parse_peer_id(peer_id)
        except Exception:  # noqa: BLE001
            return []
        if parts.key_type != KEY_TYPE_ED25519 or parts.hash_type != HASH_TYPE_IDENTITY or len(parts.digest) != 32:
            return []
        h = bytes(peer_entity_of_public_key(bytes(parts.digest)).hash).hex()
        base = "/" + self.local_peer + "/system/peer/transport/" + h
        out = []
        for row in self.store.listing(base):
            if not row.hash:
                continue
            e = self.store.get_at(base + "/" + row.segment)
            if e is None or not e.type.startswith("system/peer/transport/"):
                continue
            d = e.data if isinstance(e.data, dict) else {}
            suffix = e.type[len("system/peer/transport/"):]
            if any(k not in d for k in self._PROFILE_REQUIRED) or d.get("transport_type") != suffix:
                continue  # §6.5.1a D5: a transport_type that does not match its type is rejected
            if suffix != "tcp" or d.get("channel", "ecs") != "ecs":
                continue  # the one transport and binding this peer dials
            ep = d.get("endpoint")
            url = ep.get("url") if isinstance(ep, dict) else None
            if not isinstance(url, str) or not url.startswith("tcp://"):
                continue
            host, _, port = url[len("tcp://"):].rpartition(":")
            if not host or not port.isdigit():
                continue
            prio = d.get("priority", 0 if row.segment == "primary" else 100)
            if not (isinstance(prio, int) and not isinstance(prio, bool) and prio >= 0):
                continue
            out.append((row.segment, prio, host, int(port)))
        out.sort(key=lambda r: (r[1], r[0]))
        return out

    def dial_named_peer(self, peer_id: str) -> "tuple[Conn | None, str]":
        """Establish a SERVED session with ``peer_id`` through its profiles, or say why not."""
        from .transport import HandshakeError, dial
        from .wire import make_response, error_result

        profiles = self.transport_profiles_of(peer_id)
        if not profiles:
            return None, "no usable transport profile for " + peer_id + " under system/peer/transport/"
        why = []
        for pid_, _prio, host, port in profiles:
            try:
                cc = dial(host, port, peer_id)
            except Exception as exc:  # noqa: BLE001 — refused, unreachable, §4.7 refusal: no byte
                why.append(f"{pid_}: {exc}")
                continue
            try:
                remote = cc.remote_peer
                cc.handshake(self.identity, grant=self.mint_handshake_token(remote, peer_id))
            except (HandshakeError, Exception) as exc:  # noqa: BLE001
                why.append(f"{pid_}: {exc}")
                try:
                    cc.close()
                except Exception:  # noqa: BLE001
                    pass
                continue
            cn = Conn()
            cn.established = True
            cn.on_session = True
            cn.binding = cc.binding
            cn.channel = cc.channel.channel
            cn.remote_peer_id = peer_id
            cn.remote_peer = remote
            cn.outbound = cc._io.outbound
            cn.max_frame_bytes = self.max_frame_bytes
            cc._io.signer = self.identity  # responses on a served session are signed (§3.3)

            def serve(env: Envelope, cc=cc, cn=cn) -> None:
                name = env.name()
                try:
                    resp = self.dispatch(cn, env)
                    if resp is not None:
                        cc._io.write_response(resp, name)
                except Exception:  # noqa: BLE001 — §3.3: every EXECUTE gets a response
                    rid = env.root.field("request_id")
                    try:
                        cc._io.write_response(Envelope.of(make_response(
                            rid if isinstance(rid, str) else "", 500, error_result("internal_error"))), name)
                    except OSError:
                        pass

            cc.serve = serve
            self._dialed.append(cc)  # kept open after the answer; never pooled for reuse
            return cn, ""
        return None, "no session with " + peer_id + " established (" + "; ".join(why) + ")"

    # ── entity-native dispatch (§6.13(a)) ────────────────────────────────────
    def _entity_native_dispatch(self, handler_path: str, ctx: Any = None) -> Outcome:
        """§6.1 *No runnable body*: no expression_path, one naming nothing, or an
        expression this peer cannot evaluate answers ``501 unsupported_operation``."""
        he = self.store.get_at(handler_path)
        if he is None:
            return Outcome.err(404, "handler_not_found", handler_path)
        expr_path = he.text("expression_path")
        if expr_path is None:
            return Outcome.err(501, "unsupported_operation", "no runnable body: " + handler_path)
        abs_path = canonicalize(self.local_peer, expr_path) or expr_path
        expr = self.store.get_at(abs_path)
        if expr is None:
            return Outcome.err(501, "unsupported_operation", "expression_path names nothing")
        # core -J (§6.1 step 2): run only the expression `register` recorded. Another hash
        # bound there, or none recorded, is 403 permission_denied, the evaluator not invoked.
        recorded = he.bytes_("expression")
        if recorded is None or bytes(recorded) != bytes(expr.hash):
            return Outcome.err(403, "permission_denied", "the expression bound is not the one register recorded")
        if expr.type == "compute/literal":
            if _has_field(expr, "value"):
                return Outcome.ok(Entity.make("compute/result", {
                    "value": expr.data["value"],
                    "expression": bytes(expr.hash),
                }))
            return Outcome.err(400, "unexpected_params", "compute/literal missing value")
        evaluator = self._evaluator
        if evaluator is not None and ctx is not None:
            from .extension import ExpressionRequest

            try:
                answered = evaluator(ExpressionRequest(expr_path, expr, he), ctx)
            except Exception:  # noqa: BLE001 — third-party code: a status, never a crash
                return Outcome.err(500, "internal_error", "expression evaluator raised")
            if isinstance(answered, Outcome):
                return answered
        return Outcome.err(501, "unsupported_operation", "unsupported expression kind: " + expr.type)

    # ── dispatch chain (§6.5) ────────────────────────────────────────────────
    def dispatch(self, c: Conn, env: Envelope) -> Envelope | None:
        """Run the §6.5 dispatch chain, returning the (unsealed) EXECUTE_RESPONSE
        envelope; the transport signs it and names the request (§3.3)."""
        exec_e = env.root
        request_id = exec_e.text("request_id") or ""
        if exec_e.type != "system/protocol/execute":
            return Envelope.of(make_response(
                request_id, 400,
                error_result("invalid_request", "root entity is neither EXECUTE nor EXECUTE_RESPONSE"),
            ))
        uri = exec_e.text("uri") or ""
        oc = self._run_chain(c, env, exec_e, uri)
        resp = make_response(request_id, oc.status, oc.result)
        return Envelope.of(resp, *oc.included)

    def _run_chain(self, c: Conn, env: Envelope, exec_e: Entity, uri: str) -> Outcome:
        """§6.5 / §5.2's order: the address (invalid_path, foreign namespace, audience)
        → structure (expires_at) → the session rules (§4.2a) → the signature (401) →
        the author's deadline (403 request_expired) → the chain → resource admission
        (400 invalid_path) → handler resolution (404) → scope (403) → the deferred
        validity / revocation / issuance verdicts → the handler's grant (403
        permission_denied) → operation existence (501) → the handler."""
        operation = exec_e.text("operation") or ""
        if self.is_connect_uri(uri):
            h = self.handlers["system/protocol/connect"]
            return h.handle_op(operation, DispatchCtx(
                exec=exec_e, conn=c, included=env.included,
                peer_max_frame=self.max_frame_bytes,
            ))
        addr = dispatch_path(self.local_peer, uri)
        if addr is None:
            return Outcome.err(400, "invalid_path", uri)
        if extract_peer(self.local_peer, addr) != self.local_peer:
            return Outcome.err(400, "invalid_request", "not local peer")
        author = exec_e.bytes_("author")
        d = exec_e.data if isinstance(exec_e.data, dict) else {}
        has_aud = isinstance(d.get("audience"), str)
        if "audience" in d and not has_aud:
            return Outcome.err(400, "invalid_request", "audience")
        if (has_aud and d["audience"] != self.local_peer) or (c.on_session and author is not None and not has_aud):
            return Outcome.err(400, "invalid_request", "audience")
        expires_at = None
        if "expires_at" in d:
            v = d["expires_at"]
            if not (isinstance(v, int) and not isinstance(v, bool) and v >= 0):
                return Outcome.err(400, "invalid_request", "expires_at")
            expires_at = v
        if (c.on_session and author is not None and expires_at is None
                and (c.remote_peer is None or author != c.remote_peer.hash)):
            return Outcome.err(400, "invalid_request", "a carried request carries expires_at")
        if c.on_session and author is None:
            return Outcome.err(401, "authentication_failed")
        if not c.established:
            return Outcome.err(401, "authentication_failed")

        verdict = verify_request(self.local_peer, self.store, env)
        if verdict == AUTHN_FAIL:
            return Outcome.err(401, "authentication_failed")
        if verdict == AUTHOR_UNSUPPORTED_FORMAT:
            return Outcome.err(400, "unsupported_content_hash_format", "author")
        if verdict == AUTHOR_UNSUPPORTED_KEY_TYPE:
            return Outcome.err(400, "unsupported_key_type", "author")
        if expires_at is not None and capmod.now_millis() >= expires_at + VALIDITY_SKEW_MS:
            return Outcome.err(403, "request_expired")
        deferred: Outcome | None = None
        if verdict == UNRESOLVABLE_GRANTEE:
            return Outcome.err(401, "unresolvable_grantee")
        if verdict == AUTHZ_DENY:
            return Outcome.err(403, "capability_denied")
        if verdict == CHAIN_TOO_DEEP:
            return Outcome.err(400, "chain_depth_exceeded")
        if verdict == UNSUPPORTED_FORMAT:
            return Outcome.err(400, "unsupported_content_hash_format")
        if verdict == UNSUPPORTED_KEY_TYPE:
            return Outcome.err(400, "unsupported_key_type", "a granter in the chain")
        if verdict == EXPIRED:
            deferred = Outcome.err(403, "capability_expired")
        elif verdict == NOT_YET_VALID:
            deferred = Outcome.err(403, "capability_not_yet_valid")
        elif verdict == REVOKED:
            deferred = Outcome.err(403, "capability_revoked")
        elif verdict == NO_ISSUANCE_RECORD:
            deferred = Outcome.err(403, "capability_denied")
        elif verdict != ALLOW:
            return Outcome.err(403, "capability_denied")
        if not _resource_targets_admissible(self.local_peer, exec_e):
            return Outcome.err(400, "invalid_path", "resource target")
        cap_h = exec_e.bytes_("capability")
        return self._route(c, env, exec_e, addr, lambda: env.included.get_by_hash(cap_h), 0, deferred)

    def _route(
        self, c: Conn, env: Envelope, exec_e: Entity, path: str,
        caller_cap_of: Callable[[], "Entity | None"], depth: int,
        deferred: Outcome | None = None,
    ) -> Outcome:
        """§6.6 resolution -> §5.2 check_permission -> the deferred verdicts -> the
        handler's grant -> operation existence -> body selection.  The wire chain and
        ``HandlerContext.dispatch_execute`` share it."""
        operation = exec_e.text("operation") or ""
        pattern = self._resolve_handler(path)
        if pattern is None:
            return Outcome.err(404, "handler_not_found", path)
        caller_cap = caller_cap_of()
        if caller_cap is None:
            return Outcome.err(403, "capability_denied")
        resolve = cap_resolve(env.included, self.store)
        granter_peer, frame_ok = _link_granter_peer(resolve, self.local_peer, caller_cap)
        if not frame_ok or not granter_peer:
            return Outcome.err(403, "capability_denied")
        matched = check_permission_match(self.local_peer, granter_peer, exec_e, caller_cap, pattern,
                                         self.declared_constraint_keys(pattern))
        if matched is None:
            return Outcome.err(403, "capability_denied")
        if deferred is not None:
            return deferred
        handler_grant, code = self.validate_own_grant_code(pattern)
        if code:
            return Outcome.err(403, code)
        stripped = self._strip_local(pattern)
        with self._registration_lock:
            reg = self._registrations.get(stripped)
        if reg is not None:
            ops = {o.name for o in reg[1].operation_specs()}
            if operation not in ops:
                return op501(operation)
            ctx = self._handler_context(c, env, exec_e, path, pattern, stripped,
                                        caller_cap, handler_grant, depth)
            try:
                out = reg[2](ctx)
            except Exception:  # noqa: BLE001 — third-party code: a status, never a crash
                return Outcome.err(500, "internal_error", "handler body raised")
            if not isinstance(out, Outcome):
                return Outcome.err(500, "internal_error", "handler body returned no Outcome")
            return out
        inst = self.handlers.get(stripped)
        if inst is not None:
            ops = self._handler_ops.get(stripped)
            if ops is not None and operation not in ops:
                return op501(operation)
            return inst.handle_op(operation, DispatchCtx(
                exec=exec_e, conn=c, included=env.included,
                caller_cap=caller_cap, has_cap=True,
                handler_pattern=stripped, handler_grant=handler_grant,
                peer_max_frame=self.max_frame_bytes,
                granter_peer=granter_peer, matched=matched,
            ))
        ctx = self._handler_context(c, env, exec_e, path, pattern, stripped,
                                    caller_cap, handler_grant, depth)
        return self._entity_native_dispatch(pattern, ctx)

    def _handler_context(
        self, c: Conn, env: Envelope, exec_e: Entity, path: str, pattern: str, stripped: str,
        caller_cap: Entity | None, handler_grant: Entity | None, depth: int,
    ) -> Any:
        from .extension import _DISPATCHER, HandlerContext

        return HandlerContext(
            _DISPATCHER, peer=self, envelope=env, exec_entity=exec_e, pattern=stripped,
            suffix=path[len(pattern):].lstrip("/"), caller_capability=caller_cap,
            handler_grant=handler_grant, conn=c, depth=depth,
        )

    def _exec_context(self, exec_e: Entity, handler_pattern: str) -> ExecContext:
        """The §6.8a execution context of a request answered by ``handler_pattern``."""
        grant = self.store.get_at(
            "/" + self.local_peer + "/system/capability/grants/" + handler_pattern
        )
        return ExecContext(
            request_id=exec_e.text("request_id") or "",
            handler_pattern=handler_pattern,
            operation=exec_e.text("operation") or "",
            author=exec_e.bytes_("author"),
            caller_capability=exec_e.bytes_("capability"),
            handler_grant=bytes(grant.hash) if grant is not None else None,
            chain_id=exec_e.text("chain_id"),
            parent_chain_id=exec_e.text("parent_chain_id"),
            cascade_depth=exec_e.uint("cascade_depth"),
            bounds=exec_e.field("bounds"),
        )

    # ── context.dispatch — local EXECUTE under a given capability ─────────────
    def _dispatch_local(
        self, parent: Any, uri: str, operation: str, params: Entity,
        resource: Any, capability: Entity | None,
    ) -> Outcome:
        depth = parent._depth + 1
        if depth > MAX_LOCAL_DISPATCH_DEPTH:
            return Outcome.err(429, "bounds_exceeded", "local dispatch depth exceeds the peer's bound")
        # core 0.8.4.20 §6.2 / §5.2 state (b) / §6.8 (-C row 64): the sub-dispatch's authority is
        # the capability the dispatching handler supplied, else its own grant -- never the
        # propagated caller capability. No grant and nothing supplied is state (c): 403.
        # BEFORE (until 2026-12-21): nothing supplied fell back to the caller's capability.
        cap = capability if capability is not None else parent.handler_grant
        if cap is None:
            return Outcome.err(403, "capability_denied", "no capability for local dispatch")
        if not self._local_capability_admissible(parent, cap):
            return Outcome.err(
                403, "capability_denied",
                "local dispatch capability is not the caller's, the handler's grant, "
                "or a valid token this peer issued",
            )
        path = canonicalize(self.local_peer, normalize_uri(uri))
        if path is None:
            return Outcome.err(400, "invalid_path", uri)
        if extract_peer(self.local_peer, path) != self.local_peer:
            return Outcome.err(
                400, "invalid_request",
                "local dispatch targets the local peer only; a foreign namespace is the outbound seam",
            )
        if self._strip_local(path) == "system/protocol/connect":
            return Outcome.err(400, "invalid_request", "the connect handler serves a connection, not a local dispatch")
        # core 0.8.4.20 §6.1, §6.8 row 1 (-C row 70): an entity-native handler acting on its
        # caller's behalf (it supplied the caller's capability) is ceilinged by ITS serve bound --
        # max_scope when declared, else its own grant -- on every path the act names, in the
        # local frame, never type-tested (row 65). BEFORE (until 2026-12-21): only the caller's
        # capability bounded it.
        cc = parent.caller_capability
        if cc is not None and cc.hash == cap.hash and self._is_entity_native(parent.pattern):
            bound = self.serve_bound(parent.pattern)
            if bound is None:
                return Outcome.err(403, "capability_denied", "the handler has no serve bound")
            target_pattern = self._strip_local(self._resolve_handler(path) or "")
            targets = resource.get("targets") if isinstance(resource, dict) else None
            paths = [t for t in targets if isinstance(t, str)] if isinstance(targets, list) else []
            if not all(grants_allow(operation, t, bound, target_pattern, self.local_peer) for t in paths or [path]):
                return Outcome.err(403, "capability_denied", "outside the handler's serve bound")
        request_id = f"{parent.request_id}/local-{next(self._local_counter)}"
        author = parent.author if parent.author is not None else self.identity.identity_hash
        exec_e = make_execute(
            request_id, uri, operation, params,
            author=author, capability=cap.hash, resource=resource,
        )
        pc = parent._conn
        sub_conn = Conn(
            established=True,
            outbound=getattr(pc, "outbound", None),
            max_frame_bytes=getattr(pc, "max_frame_bytes", None),
        )
        try:
            return self._route(sub_conn, parent.envelope, exec_e, path, lambda: cap, depth)
        except Exception:  # noqa: BLE001 — a status, never a crash
            return Outcome.err(500, "internal_error", "local dispatch raised")

    def _local_capability_admissible(self, parent: Any, cap: Entity) -> bool:
        """The caller's verified capability and the handler's own grant are admissible by
        identity; any other token must be one THIS peer issued, signed at the §3.5 pointer,
        inside its temporal bounds (CAP-6a: unrepresentable is refused), and unrevoked."""
        cc, hg = parent.caller_capability, parent.handler_grant
        if (cc is not None and cc.hash == cap.hash) or (hg is not None and hg.hash == cap.hash):
            return True
        if cap.type != "system/capability/token" or cap.bytes_("granter") != self.identity.identity_hash:
            return False
        if not cap.content_hash_holds():
            return False
        sig = self.store.get_at("/" + self.local_peer + "/system/signature/" + cap.hash.hex())
        if sig is None or not verify_signature(sig, self.identity.peer_entity):
            return False
        if not _temporal_fields_representable(cap):
            return False
        now = self.now_millis()
        ex, nb = cap.uint("expires_at"), cap.uint("not_before")
        if (ex is not None and now > ex) or (nb is not None and now < nb):
            return False
        revoked = "/" + self.local_peer + "/system/capability/revocations/" + cap.hash.hex()
        return self.store.get_at(revoked) is None

    # ── install.handler / install.remove / install.evaluator ──────────────────
    def register_handler(self, spec: Any, body: Callable[..., Outcome]) -> Any:
        """Install a language-native handler body (keystone peer contract ``install.handler``;
        ``SDK-OPERATIONS`` §11.6, §11.6.1, §12.5).

        Performs the core §6.13(a) writes — types at ``system/type/{name}``, the handler
        entity at the pattern, the handler's grant (minted from ``spec.internal_scope``,
        ``None`` -> a grant covering nothing) with its signature at the §3.5 pointer, and the
        interface at ``system/handler/{pattern}`` — and binds ``body`` in the peer's private
        registration index.  ``body(ctx: HandlerContext) -> Outcome``.

        Raises :class:`~entity_core.peer.extension.RegisterError` BEFORE writing anything:
        ``409 pattern_collision`` when a handler (built-in, ``handlers`` dict, registered,
        or wire-registered) is already bound at the pattern; ``400 invalid_handler_spec``
        for a non-concrete pattern, no operations, a bad operation/type name, a non-list
        ``internal_scope`` or a non-callable body.  ``system/*`` is NOT refused
        (``SDK-OPERATIONS`` v1.13).

        Returns a :class:`~entity_core.peer.extension.HandlerHandle`; the ``handlers`` dict
        is untouched.
        """
        from .extension import _DISPATCHER, HandlerHandle, HandlerSpec, RegisterError, is_concrete_pattern

        def invalid(msg: str) -> RegisterError:
            return RegisterError(400, "invalid_handler_spec", msg)

        if not isinstance(spec, HandlerSpec):
            raise invalid("spec is not a HandlerSpec")
        pattern = spec.pattern
        if not is_concrete_pattern(pattern):
            raise invalid(f"pattern {pattern!r} is not a concrete peer-relative path")
        if not callable(body):
            raise invalid(f"{pattern!r}: body is not callable")
        if not isinstance(spec.name, str):
            raise invalid(f"{pattern!r}: name is not text")
        ops = spec.operation_specs()
        if not ops:
            raise invalid(f"{pattern!r} declares no operations")
        for o in ops:
            if not isinstance(o.name, str) or o.name == "":
                raise invalid(f"{pattern!r}: an operation has no name")
        if spec.internal_scope is not None and not isinstance(spec.internal_scope, list):
            raise invalid(f"{pattern!r}: internal_scope must be a list of grant entries or None")
        types = spec.types or {}
        if not isinstance(types, dict) or any(not isinstance(k, str) or k == "" for k in types):
            raise invalid(f"{pattern!r}: types must map non-empty type names to definitions")

        local = self.local_peer

        def absp(rel: str) -> str:
            return "/" + local + "/" + rel

        with self._registration_lock:
            bound = self.store.get_at(absp(pattern))
            if (
                pattern in self._registrations
                or pattern in self.handlers
                or (bound is not None and bound.type == "system/handler")
            ):
                raise RegisterError(409, "pattern_collision", pattern)
            generation = next(self._generation)
            self._registrations[pattern] = (generation, spec, body)

        # Bound after claiming: until the handler entity exists the pattern does not
        # resolve, so the claimed body is unreachable rather than half-installed.
        interface_rel = "system/handler/" + pattern
        handler_data: dict[str, Any] = {"interface": interface_rel}
        if spec.internal_scope is not None:
            handler_data["internal_scope"] = list(spec.internal_scope)
        self.store.bind(absp(pattern), Entity.make("system/handler", handler_data))
        for tname, tdef in types.items():
            data = tdef if isinstance(tdef, dict) else {"def": tdef}
            self.store.bind(absp("system/type/" + tname), Entity.make("system/type", data))
        token, sig = self.mint_token(self.identity.identity_hash, list(spec.internal_scope or []), None)
        self.store.bind(absp("system/capability/grants/" + pattern), token)
        self.store.bind(absp("system/signature/" + token.hash.hex()), sig)
        iface: dict[str, Any] = {
            "pattern": pattern,
            "name": spec.name,
            "operations": {o.name: o.to_cbor() for o in ops},
        }
        if spec.description:
            iface["description"] = spec.description
        self.store.bind(absp(interface_rel), Entity.make("system/handler/interface", iface))
        return HandlerHandle(_DISPATCHER, self, pattern, generation)

    def _close_registration(self, pattern: str, generation: int) -> bool:
        """§11.6.2: dispatch index first, tree second — only if the live registration at
        ``pattern`` is still the one ``generation`` names."""
        with self._registration_lock:
            reg = self._registrations.get(pattern)
            if reg is None or reg[0] != generation:
                return False
            del self._registrations[pattern]
        self._unbind_handler_entities(pattern)
        return True

    def unregister_handler(self, pattern: str) -> bool:
        """Remove whatever registered body is installed at ``pattern`` and the entities it
        bound (types stay).  ``False`` when none was — a ``handlers``-dict or wire-registered
        handler is not touched.  Prefer ``HandlerHandle.close``."""
        with self._registration_lock:
            if self._registrations.pop(pattern, None) is None:
                return False
        self._unbind_handler_entities(pattern)
        return True

    def has_registered_handler(self, pattern: str) -> bool:
        """Whether a :meth:`register_handler` body is installed at ``pattern``."""
        with self._registration_lock:
            return pattern in self._registrations

    def _unbind_handler_entities(self, pattern: str) -> None:
        local = self.local_peer
        grant_path = "/" + local + "/system/capability/grants/" + pattern
        # NOT the grant's signature, as the wire `unregister` (core §6.13(a): "removes no
        # signature") and the peer contract's install.remove say: two grants of identical
        # content share one hash and one signature path, so removing it at one close left the
        # other grant unsigned (403 permission_denied). BEFORE (until 2026-12-21): unbound here.
        if self.store.get_at(grant_path) is not None:
            self.store.unbind(grant_path)
        self.store.unbind("/" + local + "/" + pattern)
        self.store.unbind("/" + local + "/system/handler/" + pattern)

    def set_expression_evaluator(self, evaluator: Callable[..., Any] | None) -> None:
        """``install.evaluator`` (MODULE): install, or clear with ``None``, the evaluator for
        entity-native (§6.13(a)) handler bodies: ``evaluator(ExpressionRequest,
        HandlerContext) -> Outcome | None``.  The built-in ``compute/literal`` floor answers
        FIRST; the evaluator only sees bodies the peer would otherwise refuse with
        ``501 unsupported_expression``, and ``None`` declines."""
        self._evaluator = evaluator

    # ── bootstrap (§6.9 / §6.9a) ─────────────────────────────────────────────
    _CORE_SPECS = [
        ("system/tree", "Tree", [("get", "", ""), ("put", "", "")], TreeHandler),
        ("system/handler", "Handlers", [
            ("register", "system/handler/register-request", "system/handler/register-result"),
            ("unregister", "primitive/any", ""),
        ], HandlersHandler),
        ("system/capability", "Capability", [
            ("request", "system/capability/request", "system/capability/grant"),
            ("revoke", "system/capability/revoke-request", ""),
            ("configure", "system/capability/policy-entry", ""),
            ("delegate", "system/capability/delegate-request", "system/capability/grant"),
        ], CapabilityHandler),
        ("system/protocol/connect", "Connect", [
            ("authenticate", "system/protocol/connect/authenticate", "system/capability/grant"),
            ("renew", "", "system/capability/grant"),
        ], ConnectHandler),
    ]
    _CONFORMANCE_SPECS = [
        ("system/validate/echo", "validate-echo", [("echo", "", "")], EchoHandler),
        ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [("dispatch", "", "")], DispatchOutboundHandler),
    ]

    def _op_spec_cbor(self, in_t: str, out_t: str) -> dict:
        d: dict[str, Any] = {}
        if in_t:
            d["input_type"] = in_t
        if out_t:
            d["output_type"] = out_t
        return d

    # A handler's OWN grant (§6.8): the authority it spends when it acts onward.
    # A handler declaring none runs with none (no grant is bound). ⛔ NARROW BY DESIGN
    # for `dispatch-outbound` (GUIDE-CONFORMANCE §7a.1): with a wide grant the
    # confused-deputy discriminator cannot fire.
    _OWN_GRANTS: dict[str, list[dict]] = {
        "system/handler": [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["put"]},
            "resources": {"include": ["*"]},
        }],
        "system/capability": [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["put"]},
            "resources": {"include": ["system/capability/policy/*", "system/capability/revocations/*"]},
        }],
        "system/validate/dispatch-outbound": [{
            "handlers": {"include": ["system/validate/echo"]},
            "operations": {"include": ["echo"]},
            "resources": {"include": ["system/handler/system/validate/echo"]},
        }],
    }
    #: The serve bound a handler's entity declares (§6.3 `max_scope`).
    _MAX_SCOPE: dict[str, list[dict]] = {
        "system/tree": [{
            "handlers": {"include": ["system/tree"]},
            "operations": {"include": ["get", "put"]},
            "resources": {"include": ["*", "/*/*"]},
        }],
    }

    def _bootstrap_handler_entities(self, pattern: str, name: str, ops: list) -> None:
        local = self.local_peer
        self._handler_ops[pattern] = {op for op, _i, _o in ops}
        op_map = {op: self._op_spec_cbor(in_t, out_t) for op, in_t, out_t in ops}
        hdata: dict[str, Any] = {"interface": "system/handler/" + pattern}
        if pattern in self._MAX_SCOPE:
            hdata["max_scope"] = self._MAX_SCOPE[pattern]
        self.store.bind("/" + local + "/" + pattern, Entity.make("system/handler", hdata))
        self.store.bind("/" + local + "/system/handler/" + pattern, Entity.make("system/handler/interface", {
            "pattern": pattern,
            "name": name,
            "operations": op_map,
        }))
        grants = self._OWN_GRANTS.get(pattern, [])
        if not grants:
            self._no_grant.add(pattern)
            self.store.unbind("/" + local + "/system/capability/grants/" + pattern)
            return
        token, sig = self.mint_token(self.identity.identity_hash, grants, None, record=True)
        self.store.bind("/" + local + "/system/capability/grants/" + pattern, token)
        self.store.bind("/" + local + "/system/signature/" + token.hash.hex(), sig)

    def _is_entity_native(self, pattern: str) -> bool:
        """§6.1: a handler whose body is an expression the peer evaluates -- its entity names
        an ``expression_path`` and no language-native body is installed for it."""
        rel = self._strip_local(pattern)
        if rel in self.handlers or rel in self._registrations:
            return False
        he = self.store.get_at("/" + self.local_peer + "/" + rel)
        return he is not None and he.field("expression_path") is not None

    def serve_bound(self, pattern: str) -> list | None:
        """§6.3's serve bound: the handler entity's ``max_scope``, else its own grant's
        ``grants``; ``None`` when neither exists."""
        rel = self._strip_local(pattern)
        h = self.store.get_at("/" + self.local_peer + "/" + rel)
        if h is not None and isinstance(h.field("max_scope"), list):
            return h.field("max_scope")
        g = self.store.get_at(grant_path_for(self.local_peer, rel))
        if g is None or not isinstance(g.field("grants"), list):
            return None
        return g.field("grants")

    def _bootstrap(self) -> None:
        # local identity entity in the store (root-granter resolution).
        self.store.put_entity(self.identity.peer_entity)

        for pattern, name, ops, cls in self._CORE_SPECS:
            self.handlers[pattern] = cls(self)
            self._bootstrap_handler_entities(pattern, name, ops)

        # §9.5 core type-registry floor (system/type/{name}).
        for tname, entity in core_type_entities():
            self.store.bind("/" + self.local_peer + "/system/type/" + tname, entity)

        # §6.9a Peer Authority Bootstrap: the self-owner capability, recorded.
        policy_base = "/" + self.local_peer + "/system/capability/policy/"
        owner_token, owner_sig = self.mint_token(
            self.identity.identity_hash, _grants_cbor(*self._owner_grants()), None, record=True
        )
        self.store.bind(policy_base + self.identity.identity_hash.hex(), owner_token)
        self.store.bind(
            "/" + self.local_peer + "/system/signature/" + owner_token.hash.hex(), owner_sig
        )

        default_entry = Entity.make("system/capability/policy-entry", {
            "peer_pattern": "default",
            "grants": list(self.seed_policy.default_grants),
        })
        self.store.bind(policy_base + "default", default_entry)
        for named in self.seed_policy.named_entries:
            self.store.bind(policy_base + named.key, Entity.make("system/capability/policy-entry", {
                "peer_pattern": named.key,
                "grants": list(named.grants),
            }))

        # §7a conformance handlers — only under --validate.
        if self.conformance:
            for pattern, name, ops, cls in self._CONFORMANCE_SPECS:
                self.handlers[pattern] = cls(self)
                self._bootstrap_handler_entities(pattern, name, ops)


@dataclass
class RootsNaming:
    """§6.2 *Withdrawal*'s answer: the roots judged, and the paths it could not judge. A
    withdrawal is complete only when ``complete`` and every root is revoked."""

    roots: list = field(default_factory=list)
    unjudged: list = field(default_factory=list)

    @property
    def complete(self) -> bool:
        return not self.unjudged


def _stored_hop(e: Entity) -> "tuple[bytes | None, bool]":
    """(hop, bad): a stored entry's `minted_under`, else its `parent`. Present and not a
    byte string names no entity and is not absence: bad. A present null is absent."""
    d = e.data if isinstance(e.data, dict) else {}
    for k in ("minted_under", "parent"):
        v = d.get(k)
        if v is None:
            continue
        if not isinstance(v, (bytes, bytearray)):
            return None, True
        return bytes(v), False
    return None, False


def _stored_entry_decodes(e: Entity) -> bool:
    """A stored policy entry or grant decodes only if its `data` is a map with its shape."""
    d = e.data
    if not isinstance(d, dict):
        return False

    def opt(k, typ):
        return d.get(k) is None or isinstance(d[k], typ)

    def uint(v):
        return v is None or (isinstance(v, int) and not isinstance(v, bool) and v >= 0)

    if e.type == "system/capability/policy-entry":
        return (isinstance(d.get("grants"), list) and isinstance(d.get("peer_pattern"), str)
                and uint(d.get("expires_at")) and uint(d.get("ttl_ms")) and opt("minted_under", (bytes, bytearray)))
    if e.type == "system/capability/token":
        return opt("minted_under", (bytes, bytearray))
    return False


def grants_allow(operation: str, path: str, grants: list, handler_pattern: str, local_peer: str) -> bool:
    """§6.3 ``grants_allow`` (row 65): ``grants`` matched in the local frame, never type-tested."""
    return _check_path_permission(operation, path, Entity.make("system/capability/token", {"grants": grants}),
                                  handler_pattern, local_peer)
