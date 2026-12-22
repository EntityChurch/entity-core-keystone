"""Capability system (L3): the §5 verification core, ENTITY-CORE-PROTOCOL 0.8.4.11.

Pattern matching (§5.4), request verification (§5.2 verify-request /
check-permission), delegation-chain verification (§5.5), attenuation (§5.6),
delegation caveats (§5.7), §3.6 K-of-N multi-sig roots, and §1.4's PD-2 outbound gate.

Translated from the M1 ``go`` peer's ``capability.go`` / ``peer_scope.go`` (the
0.8.4.11 behaviour); the authority for every rule is the vendored spec text.

The verdict is one of the constants below (§5.10). The dispatcher maps:

    AUTHN_FAIL                 -> 401 authentication_failed
    AUTHOR_UNSUPPORTED_FORMAT  -> 400 unsupported_content_hash_format (before the deadline)
    UNRESOLVABLE_GRANTEE       -> 401 unresolvable_grantee
    AUTHZ_DENY                 -> 403 capability_denied
    CHAIN_TOO_DEEP             -> 400 chain_depth_exceeded
    UNSUPPORTED_FORMAT         -> 400 unsupported_content_hash_format
    EXPIRED / NOT_YET_VALID / REVOKED / NO_ISSUANCE_RECORD
                               -> DEFERRED 403s, answered only after scope passes:
                                  capability_expired / capability_not_yet_valid /
                                  capability_revoked / capability_denied
"""

from __future__ import annotations

from dataclasses import dataclass

import time
from typing import Any, Callable

from .. import _cbor
from ..peer_id import parse_peer_id
from .identity import peer_id_of_public_key, verify_signature
from .model import (  # noqa: F401 — re-exported for the handlers
    HASH_OK,
    HASH_MALFORMED,
    HASH_UNRUN,
    HASH_WRONG_WIDTH,
    Entity,
    classify_hash,
)
from .store import Store

#: §4.10(b) finite max capability-chain depth (64, the informative default).
MAX_CHAIN_DEPTH = 64

# ── verdicts (§5.2 / §5.10) ───────────────────────────────────────────────────
ALLOW = "ALLOW"
AUTHN_FAIL = "AUTHN_FAIL"
AUTHZ_DENY = "AUTHZ_DENY"
CHAIN_TOO_DEEP = "CHAIN_TOO_DEEP"
UNRESOLVABLE_GRANTEE = "UNRESOLVABLE_GRANTEE"
EXPIRED = "EXPIRED"
NOT_YET_VALID = "NOT_YET_VALID"
REVOKED = "REVOKED"
NO_ISSUANCE_RECORD = "NO_ISSUANCE_RECORD"
UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
AUTHOR_UNSUPPORTED_FORMAT = "AUTHOR_UNSUPPORTED_FORMAT"
#: core -L (0.8.4.14, §1.5 *Where this binds*): an author, or a single-sig granter at its
#: link, whose `key_type` this peer does not verify -> 400 unsupported_key_type.
UNSUPPORTED_KEY_TYPE = "UNSUPPORTED_KEY_TYPE"
AUTHOR_UNSUPPORTED_KEY_TYPE = "AUTHOR_UNSUPPORTED_KEY_TYPE"

#: The key types this peer VERIFIES (§7.3). Ed448 is refused whole (OpenSSL's Ed448 is
#: cofactored and accepted the strict corpus's mixed-order vectors; A-PY strict).
VERIFIED_KEY_TYPES = frozenset({"ed25519"})


def verifies_key_type(peer: Entity) -> bool:
    """§5.2 `verifies_key_type(author.data.key_type)`, read as the M1 peers read it (go's
    A-GO-0815-1): §1.5 binds the 400 to *"a key_type string"*, so only a `key_type` that is
    TEXT and not one this peer verifies is refused; an entity naming no `key_type` string
    keeps the site's earlier answer (401 at the author, 403 at a granter). The pseudocode
    alone would refuse it 400 (rust read it so first, A-RUST-019); routed as F368.
    BEFORE (2026-12-10, same day): judged by the entity's type, not by its `key_type`."""
    kt = peer.field("key_type")
    return not isinstance(kt, str) or kt in VERIFIED_KEY_TYPES

Verdict = str
ResolveFn = Callable[[Any], "Entity | None"]

# ── §5.5 validity: one predicate, on the verifier's clock ─────────────────────
#: S, this peer's declared skew (RECOMMENDED 30 s), and the protocol's S_MAX.
VALIDITY_SKEW_MS = 30_000
S_MAX_MS = 300_000
assert VALIDITY_SKEW_MS <= S_MAX_MS
#: R, the discard record, held constant: this peer discards nothing.
DISCARD_RECORD_MS = 1_791_417_600_000

UINT64_MAX = (1 << 64) - 1


def now_millis() -> int:
    return int(time.time() * 1000)


def _is_uint(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= UINT64_MAX


def _has(e: Entity, key: str) -> bool:
    return isinstance(e.data, dict) and key in e.data


def validity_verdict(e: Entity, f: int) -> Verdict:
    """§5.5's predicate: valid iff start < end ∧ start − S ≤ F ∧ max(F, R) < end + S,
    start = not_before if present else created_at, end = expires_at (absent: none).
    An empty interval is valid at no instant and answers expired."""
    start = e.uint("not_before")
    if start is None:
        start = e.uint("created_at")
    end = e.uint("expires_at")
    if start is not None and end is not None and start >= end:
        return EXPIRED
    if start is not None and f + VALIDITY_SKEW_MS < start:
        return NOT_YET_VALID
    if end is not None and max(f, DISCARD_RECORD_MS) >= end + VALIDITY_SKEW_MS:
        return EXPIRED
    return ALLOW


# ── scope / grant parse (§5.2 scope_readable, grant_readable) ─────────────────
def _text_elems(v: Any) -> list[str]:
    if not isinstance(v, list):
        return []
    return [x for x in v if isinstance(x, str)]


def _text_array(v: Any) -> list[str] | None:
    if not isinstance(v, list) or any(not isinstance(x, str) for x in v):
        return None
    return list(v)


class Scope:
    """One grant dimension. ``ill_typed``: not a map, ``include`` absent or not a text
    array, or ``exclude`` present, not null and not a text array — such a scope
    satisfies nothing at every matcher."""

    __slots__ = ("incl", "excl", "ill_typed")

    def __init__(self, incl: list[str], excl: list[str], ill_typed: bool = False) -> None:
        self.incl = incl
        self.excl = excl
        self.ill_typed = ill_typed


def _parse_scope(v: Any) -> Scope:
    if not isinstance(v, dict):
        return Scope([], [], True)
    incl = _text_array(v.get("include")) if "include" in v else None
    s = Scope(incl or [], [], incl is None)
    if "exclude" in v and v["exclude"] is not None:
        excl = _text_array(v["exclude"])
        s.excl = excl or []
        s.ill_typed = s.ill_typed or excl is None
    return s


class GrantRec:
    """A grant entry. The three required dimensions absent → unreadable; ``peers``
    optional (null is absent); ``constraints`` / ``allowances`` kept raw (absent or
    null → ``{}``) so a non-map survives to be refused."""

    __slots__ = ("handlers", "resources", "operations", "peers", "constraints", "allowances")

    def __init__(self, v: Any) -> None:
        d = v if isinstance(v, dict) else {}

        def sc(k: str) -> Scope:
            return _parse_scope(d[k]) if k in d else Scope([], [], True)

        self.handlers = sc("handlers")
        self.resources = sc("resources")
        self.operations = sc("operations")
        pv = d.get("peers")
        self.peers = _parse_scope(pv) if pv is not None else None
        c = d.get("constraints")
        a = d.get("allowances")
        self.constraints = {} if c is None else c
        self.allowances = {} if a is None else a


def _grants_of_token(token: Entity) -> list[GrantRec]:
    gv = token.field("grants")
    if not isinstance(gv, list):
        return []
    return [GrantRec(g) for g in gv]


# ── §1.4 / §5.4 paths and pattern matching ────────────────────────────────────
def normalize_uri(uri: str) -> str:
    """§1.4: strip the entity:// scheme to an absolute path."""
    if uri.startswith("entity://"):
        return "/" + uri[len("entity://"):]
    return uri


#: The unmatchable value (0.8.2.20): its first segment cannot be a peer_id.
NEVER_MATCH = "/never-match"


def canonicalize(local_peer: str, path: str) -> str | None:
    """§5.4 canonicalize (after §1.4 normalize): a peer-relative path is qualified to
    ``/{local}/...``; the reserved directory-relative and bare-wildcard forms answer
    ``None`` (NEVER_MATCH for the matchers, via :func:`_canon`)."""
    path = normalize_uri(path)
    if path.startswith("./") or path.startswith("../") or path.startswith("*/"):
        return None
    if path.startswith("/"):
        return path
    return "/" + local_peer + "/" + path


def _canon(local_peer: str, path: str) -> str:
    c = canonicalize(local_peer, path)
    return c if c is not None else NEVER_MATCH


def _exclude_is_unmatchable(frame: str, excl: list[str]) -> bool:
    return any(_canon(frame, p) == NEVER_MATCH for p in excl)


def matches_pattern(path: str, pattern: str) -> bool:
    """Whether (canonical, absolute) ``path`` matches ``pattern`` (§5.4)."""
    if path == NEVER_MATCH or pattern == NEVER_MATCH:
        return False
    if pattern == "*":
        return True
    if pattern.startswith("/*/"):
        i = path.find("/", 1)
        if i < 0:
            return False
        return matches_pattern(path[i + 1:], pattern[3:])
    if pattern.endswith("/*"):
        return path.startswith(pattern[:-1])
    return path == pattern


def matches_id_pattern(value: str, pattern: str) -> bool:
    """§5.2 id-scope match: bare ``*``, a trailing ``/*`` prefix, else equality."""
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return value.startswith(pattern[:-1])
    return value == pattern


def _covered(local_peer: str, value: str, pats: list[str], kind: str) -> bool:
    if kind == "id":
        return any(matches_id_pattern(value, p) for p in pats)
    cv = _canon(local_peer, value)
    return any(matches_pattern(cv, _canon(local_peer, p)) for p in pats)


def _matches_scope(local_peer: str, value: str, s: Scope, kind: str) -> bool:
    """§5.2 typed scope match; ``kind`` is ``"id"`` or ``"path"``."""
    if s.ill_typed:
        return False
    if kind == "path" and _exclude_is_unmatchable(local_peer, s.excl):
        return False
    return _covered(local_peer, value, s.incl, kind) and not _covered(
        local_peer, value, s.excl, kind
    )


# ── peer-id form (§1.5 canonical-form table; §5.2 is_canonical_peer_id) ───────
_BASE58_ALPHABET = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
_HASH_TYPE_IDENTITY, _HASH_TYPE_SHA256 = 0x00, 0x01
#: key_type -> (canonical hash_type, public-key size, allocated)
_CANONICAL_FORM = {
    0x01: (_HASH_TYPE_IDENTITY, 32, True),     # Ed25519
    0x02: (_HASH_TYPE_SHA256, 57, True),       # Ed448
    0x03: (_HASH_TYPE_SHA256, 1952, True),     # ML-DSA-65
    0x04: (_HASH_TYPE_IDENTITY, 32, False),
    0x05: (_HASH_TYPE_SHA256, 1312, False),
    0x06: (_HASH_TYPE_SHA256, 2592, False),
    0x07: (_HASH_TYPE_SHA256, 897, False),
    0x08: (_HASH_TYPE_SHA256, 48, False),
    0x09: (_HASH_TYPE_IDENTITY, 33, False),
    0x0A: (_HASH_TYPE_IDENTITY, 33, False),
    0xFE: (_HASH_TYPE_SHA256, 64, True),       # experimental-test
}


def _parse_pid(s: str):
    try:
        parts = parse_peer_id(s)
    except Exception:  # noqa: BLE001 — not Base58 / a malformed varint
        return None
    if len(parts.digest) == 0:
        return None
    return parts


def _allocated(key_type: int) -> bool:
    f = _CANONICAL_FORM.get(key_type)
    if f is not None:
        return f[2]
    return 0xF0 <= key_type <= 0xFD


def _in_declared_form(parts) -> bool:
    f = _CANONICAL_FORM.get(parts.key_type)
    if f is None or parts.hash_type != f[0]:
        return False
    want = f[1] if f[0] == _HASH_TYPE_IDENTITY else 32
    return len(parts.digest) == want


def is_canonical_peer_id(s: Any) -> bool:
    """§5.2 is_canonical_peer_id: decodes, key_type allocated, in its declared form."""
    if not isinstance(s, str):
        return False
    parts = _parse_pid(s)
    return parts is not None and _allocated(parts.key_type) and _in_declared_form(parts)


def peer_id_decodes(s: str) -> bool:
    return _parse_pid(s) is not None


def is_peer_id(seg: str) -> bool:
    return len(seg) >= 46 and all(c in _BASE58_ALPHABET for c in seg)


def first_segment(uri: str) -> str:
    if uri.startswith("/"):
        uri = uri[1:]
    i = uri.find("/")
    return uri[:i] if i >= 0 else uri


def _non_canonical_peer_segment(path: str) -> bool:
    if not path.startswith("/"):
        return False
    parts = _parse_pid(first_segment(path))
    if parts is None:
        return False
    return parts.key_type in _CANONICAL_FORM and not _in_declared_form(parts)


def path_rules_hold(path: str) -> bool:
    """§5.4 path_rules_hold (§1.4): no control character (U+0000–U+001F, U+007F) and
    no empty segment."""
    for ch in path:
        if ord(ch) <= 0x1F or ord(ch) == 0x7F:
            return False
    return "//" not in path


def valid_absolute_path(path: str) -> bool:
    """§5.4 validate_absolute_path."""
    if not path_rules_hold(path) or not path.startswith("/"):
        return False
    return is_peer_id(first_segment(path)) and not _non_canonical_peer_segment(path)


def dispatch_path(local_peer: str, uri: str) -> str | None:
    """§1.4 dispatch_path: normalize, canonicalize, validate_absolute_path. ``None`` is
    ``400 invalid_path``."""
    c = _canon(local_peer, normalize_uri(uri))
    return c if valid_absolute_path(c) else None


#: §5.2 NO_PEER: what extract_peer answers for a uri dispatch_path refuses.
NO_PEER = "<no-peer>"


def extract_peer(local_peer: str, uri: str) -> str:
    c = dispatch_path(local_peer, uri)
    return NO_PEER if c is None else first_segment(c)


def peers_scope_readable(s: Scope) -> bool:
    if s.ill_typed:
        return False
    return all(p == "*" or is_canonical_peer_id(p) for p in s.incl + s.excl)


def peers_match(local_peer: str, target_peer: str, s: Scope) -> bool:
    """Dimension 4: peers_scope_readable → is_canonical_peer_id(target) → id match."""
    if not peers_scope_readable(s):
        return False
    if not is_canonical_peer_id(target_peer):
        return False
    return _matches_scope(local_peer, target_peer, s, "id")


# ── §5.2 effective targets, check_resource_scope ──────────────────────────────
def _is_pattern_path(t: str) -> bool:
    return "*" in t


def effective_survivors(local_peer: str, targets: list[str], caller_excl: list[str]) -> list[str]:
    """§5.2 effective_targets' set — the ONE derivation the authorizer and the handler
    share. An unmatchable caller exclude covers every target. Survivors are returned
    normalized, otherwise as written."""
    if any(_canon(local_peer, x) == NEVER_MATCH for x in caller_excl):
        return []
    out: list[str] = []
    for t in targets:
        ct = _canon(local_peer, t)
        if any(matches_pattern(ct, _canon(local_peer, x)) for x in caller_excl):
            continue
        out.append(normalize_uri(t))
    return out


def effective_targets(local_peer: str, exec_e: Entity) -> list[str] | None:
    """§5.2 effective targets; ``None`` when no ``resource`` (or no ``targets``) is
    present — the absent case, kept distinct from an empty list (§3.3)."""
    r = exec_e.field("resource")
    if not isinstance(r, dict) or "targets" not in r:
        return None
    return effective_survivors(local_peer, _text_elems(r.get("targets")), _text_elems(r.get("exclude")))


def _after_peer(p: str) -> str:
    if p in ("*", "/*"):
        return "*"
    if not p:
        return ""
    i = p.find("/", 1)
    if i < 0:
        return ""
    return p[i + 1:]


def patterns_overlap(a: str, b: str) -> bool:
    """§5.2 patterns_overlap — may answer true more often than the spec's, never false."""
    if not _is_pattern_path(a):
        return matches_pattern(a, b)
    if not _is_pattern_path(b):
        return matches_pattern(b, a)
    if a.startswith("/*/") or b.startswith("/*/"):
        return patterns_overlap(_after_peer(a), _after_peer(b))

    def strip(p: str) -> str:
        if p == "*":
            return ""
        return p[:-2] if p.endswith("/*") else p

    pa, pb = strip(a), strip(b)
    return pa.startswith(pb) or pb.startswith(pa)


def _check_resource_scope(local_peer: str, granter_peer: str, resource: Any, s: Scope) -> bool:
    """§5.2 check_resource_scope over effective_targets. Grant patterns read in the
    granter's frame; the caller's targets and excludes in the local frame."""
    if s.ill_typed:
        return False
    r = resource if isinstance(resource, dict) else {}
    targets = _text_elems(r.get("targets"))
    caller_excl = _text_elems(r.get("exclude"))

    def covered_local(pats: list[str], v: str) -> bool:
        return any(matches_pattern(v, _canon(local_peer, p)) for p in pats)

    def covered_grant(pats: list[str], v: str) -> bool:
        return any(matches_pattern(v, _canon(granter_peer, p)) for p in pats)

    for tgt in effective_survivors(local_peer, targets, caller_excl):
        ct = _canon(local_peer, tgt)
        if not _is_pattern_path(ct) and not valid_absolute_path(ct):
            return False
        if not covered_grant(s.incl, ct):
            return False
        if _is_pattern_path(ct):
            for ge in s.excl:
                cge = _canon(granter_peer, ge)
                if cge == NEVER_MATCH:
                    return False
                if not patterns_overlap(ct, cge):
                    continue
                if not covered_local(caller_excl, cge):
                    return False
        else:
            if any(_canon(granter_peer, ge) == NEVER_MATCH for ge in s.excl):
                return False
            if covered_grant(s.excl, ct):
                return False
    return True


def grant_readable(g: GrantRec) -> bool:
    """§5.2 grant_readable — called before any dimension is matched."""
    if g.handlers.ill_typed or g.resources.ill_typed or g.operations.ill_typed:
        return False
    if not isinstance(g.constraints, dict) or not isinstance(g.allowances, dict):
        return False
    return g.peers is None or peers_scope_readable(g.peers)


def constraints_declared(g: GrantRec, declared: list[str] | None) -> bool:
    """Every ``constraints`` key is one the target handler declares (§5.6)."""
    decl = declared or []
    return all(isinstance(k, str) and k in decl for k in g.constraints)


def _default_peers(local_peer: str, g: GrantRec) -> Scope:
    return g.peers if g.peers is not None else Scope([local_peer], [])


def grants_cover_match(
    local_peer: str, granter_peer: str, operation: str, handler_pattern: str, target_peer: str,
    resource: Any, has_resource: bool, token: Entity, declared: list[str] | None,
) -> GrantRec | None:
    """The scope-matching inner loop check_permission and check_grant_covers share: the
    FIRST entry of ``grants`` passing all four dimensions."""
    for g in _grants_of_token(token):
        if not grant_readable(g):
            continue
        if not constraints_declared(g, declared):
            continue
        if not _matches_scope(local_peer, operation, g.operations, "id"):
            continue
        if not _matches_scope(local_peer, handler_pattern, g.handlers, "path"):
            continue
        if not peers_match(local_peer, target_peer, _default_peers(local_peer, g)):
            continue
        if has_resource and not _check_resource_scope(local_peer, granter_peer, resource, g.resources):
            continue
        return g
    return None


def check_permission_match(
    local_peer: str, granter_peer: str, exec_e: Entity, token: Entity, handler_pattern: str,
    declared: list[str] | None = None,
) -> GrantRec | None:
    operation = exec_e.text("operation") or ""
    uri = exec_e.text("uri") or ""
    resource = exec_e.field("resource")
    return grants_cover_match(
        local_peer, granter_peer, operation, handler_pattern, extract_peer(local_peer, uri),
        resource, isinstance(resource, dict), token, declared,
    )


def check_permission(
    local_peer: str, granter_peer: str, exec_e: Entity, token: Entity, handler_pattern: str,
    declared: list[str] | None = None,
) -> bool:
    """§5.2 dispatch-time authorization gate."""
    return check_permission_match(local_peer, granter_peer, exec_e, token, handler_pattern, declared) is not None


# ── resolution ────────────────────────────────────────────────────────────────
def cap_resolve(included: dict, store: Store) -> ResolveFn:
    """Resolve a content_hash to an entity (included-first, then store)."""

    def resolve(h: Any) -> Entity | None:
        if not isinstance(h, (bytes, bytearray)):
            return None
        e = included.get(bytes(h).hex())
        if e is not None:
            return e
        return store.get_by_hash(bytes(h))

    return resolve


def carried_resolve(included: dict) -> ResolveFn:
    """Resolve from what the request CARRIES and nowhere else (§6.5, §6.8)."""

    def resolve(h: Any) -> Entity | None:
        if not isinstance(h, (bytes, bytearray)):
            return None
        return included.get(bytes(h).hex())

    return resolve


def find_signature(target: bytes, included: dict) -> Entity | None:
    """A system/signature in ``included`` whose target == ``target`` (no verification;
    used only where the caller verifies or merely carries it)."""
    for e in included.values():
        if e.type == "system/signature" and e.bytes_("target") == bytes(target):
            return e
    return None


def peer_id_of(peer: Entity | None) -> str | None:
    """§7.4 peer_id_of: DERIVED from (public_key, key_type) — ``ed25519`` with a 32-byte
    key, nothing else."""
    if peer is None or peer.text("key_type") != "ed25519":
        return None
    pk = peer.bytes_("public_key")
    if pk is None or len(pk) != 32:
        return None
    return peer_id_of_public_key(pk)


def signature_verifies(target: bytes, signer_id: bytes, signer: Entity | None, included: dict) -> Entity | None:
    """§5.2 signature_verifies: ANY system/signature in ``included`` whose ``target`` is
    ``target`` and ``signer`` is ``signer_id`` that verifies under ``signer``'s key.
    Returns the satisfying candidate. Never selects one candidate and then judges it."""
    if signer is None or bytes(signer.hash) != bytes(signer_id):
        return None
    if signer.text("key_type") != "ed25519":
        return None
    for e in included.values():
        if e.type != "system/signature":
            continue
        if e.bytes_("target") != bytes(target) or e.bytes_("signer") != bytes(signer_id):
            continue
        if verify_signature(e, signer):
            return e
    return None


def find_signature_by_signer(target: bytes, signer: bytes, included: dict) -> Entity | None:
    for e in included.values():
        if e.type == "system/signature" and e.bytes_("target") == bytes(target) and e.bytes_("signer") == bytes(signer):
            return e
    return None


def resolve_granter_peer_id(resolve: ResolveFn, cap: Entity) -> str:
    gh = cap.bytes_("granter")
    if gh is None:
        return ""
    return peer_id_of(resolve(gh)) or ""


def _link_granter_peer(resolve: ResolveFn, local_peer: str, cap: Entity) -> tuple[str, bool]:
    """§5.5a per-link frame = the granter's peer_id; a multi-sig root (no granter hash)
    is the local frame; an unresolvable granter fails."""
    gh = cap.bytes_("granter")
    if gh is None:
        return local_peer, True
    pid = peer_id_of(resolve(gh))
    if pid is None:
        return "", False
    return pid, True


link_granter_peer = _link_granter_peer


# ── §5.6 attenuation ──────────────────────────────────────────────────────────
def _pattern_covers(outer: str, inner: str, kind: str, outer_frame: str, inner_frame: str) -> bool:
    if kind == "id":
        return matches_id_pattern(inner, outer)
    return matches_pattern(_canon(inner_frame, inner), _canon(outer_frame, outer))


def _scope_subset(child_peer: str, parent_peer: str, child: Scope, parent: Scope, kind: str) -> bool:
    if child.ill_typed or parent.ill_typed:
        return False
    for cp in child.incl:
        if not any(_pattern_covers(pp, cp, kind, parent_peer, child_peer) for pp in parent.incl):
            return False
    for pe in parent.excl:
        if not any(_pattern_covers(ce, pe, kind, child_peer, parent_peer) for ce in child.excl):
            return False
    return True


def _enc(v: Any) -> bytes | None:
    try:
        return _cbor.encode(v)
    except Exception:  # noqa: BLE001
        return None


def _map_keys_contained(sub: dict, sup: dict) -> bool:
    """Every key of ``sub`` is a key of ``sup`` with a byte-equal (ECF) value."""
    sup_enc = {}
    for k, v in sup.items():
        ek = _enc(k)
        if ek is not None:
            sup_enc[ek] = _enc(v)
    for k, v in sub.items():
        ek, ev = _enc(k), _enc(v)
        if ek is None or ev is None or ek not in sup_enc or sup_enc[ek] != ev:
            return False
    return True


def _grant_subset(local_peer: str, child_peer: str, parent_peer: str, child: GrantRec, parent: GrantRec) -> bool:
    if not grant_readable(child) or not grant_readable(parent):
        return False
    if not _scope_subset(local_peer, local_peer, child.handlers, parent.handlers, "path"):
        return False
    if not _scope_subset(local_peer, local_peer, child.operations, parent.operations, "id"):
        return False
    if not _scope_subset(child_peer, parent_peer, child.resources, parent.resources, "path"):
        return False
    if not _scope_subset(local_peer, local_peer, _default_peers(local_peer, child),
                         _default_peers(local_peer, parent), "id"):
        return False
    if not isinstance(child.constraints, dict) or not isinstance(parent.constraints, dict):
        return False
    if not _map_keys_contained(parent.constraints, child.constraints):
        return False
    if not isinstance(child.allowances, dict) or not isinstance(parent.allowances, dict):
        return False
    return _map_keys_contained(child.allowances, parent.allowances)


def _is_attenuated(local_peer: str, child_peer: str, parent_peer: str, child: Entity, parent: Entity) -> bool:
    pg = _grants_of_token(parent)
    for c in _grants_of_token(child):
        if not any(_grant_subset(local_peer, child_peer, parent_peer, c, p) for p in pg):
            return False
    pe, ce = parent.uint("expires_at"), child.uint("expires_at")
    if pe is not None and ce is None:
        return False
    if pe is not None and ce is not None:
        return ce <= pe
    return True


def _temporal_fields_representable(cap: Entity) -> bool:
    """§6.2 CAP-6a: every temporal field present is a primitive/uint."""
    for key in ("expires_at", "not_before", "created_at"):
        if _has(cap, key) and not _is_uint(cap.data[key]):
            return False
    return True


def delegation_caveats_readable(link: Entity) -> bool:
    """S-13: ``delegation_caveats``, when present and not null, is a map whose every key
    is one this peer implements, each of its type (null reads as absent)."""
    if not _has(link, "delegation_caveats"):
        return True
    cav = link.data["delegation_caveats"]
    if cav is None:
        return True
    if not isinstance(cav, dict):
        return False
    for k, v in cav.items():
        if k not in ("no_delegation", "max_delegation_depth", "max_delegation_ttl"):
            return False
        if v is None:
            continue
        if k == "no_delegation" and not isinstance(v, bool):
            return False
        if k != "no_delegation" and not _is_uint(v):
            return False
    return True


def _check_delegation_caveats(parent: Entity, child: Entity, depth: int, f: int | None = None,
                              as_sender: bool = False) -> bool:
    if f is None:
        f = now_millis()
    cav = parent.field("delegation_caveats")
    if not isinstance(cav, dict):
        return True
    if cav.get("no_delegation") is True:
        return False
    m = cav.get("max_delegation_depth")
    if _is_uint(m) and depth >= m:
        return False
    mt = cav.get("max_delegation_ttl")
    if _is_uint(mt):
        ex = child.uint("expires_at")
        if ex is None:
            return False
        frm = f + VALIDITY_SKEW_MS
        cr = child.uint("created_at")
        if as_sender:
            if cr is None:
                return False
            frm = cr
        elif cr is not None and cr < frm:
            frm = cr
        if ex > frm and ex - frm > mt:
            return False
    return True


@dataclass(frozen=True)
class MintCarry:
    """§5.7 ``mint_caveats`` (core 0.8.4.18, -N): whether the chain denies a mint in the
    presented leaf's child's place, the least ``max_delegation_ttl`` in force (clamps the
    minted lifetime; never carried), and the ``max_delegation_depth`` a token minted under it
    carries (0 on a denial: "nothing more than 0")."""
    denied: bool
    ttl: int | None
    depth: int | None


def _caveat_uint(link: Entity, k: str) -> int | None:
    c = link.field("delegation_caveats")
    v = c.get(k) if isinstance(c, dict) else None
    return v if _is_uint(v) else None


def mint_caveats(chain: list[Entity], created_at: int, f: int | None = None) -> MintCarry:
    """§5.7 ``mint_caveats(chain, created_at)``: ``chain`` is ``[leaf, ..., root]`` (the
    presented capability's, or for stored authority the chain §6.2 rule 4 reads). Each link is
    the minted authority's parent at depth ``j``; a caveat not understood denies.

    OURS, F372 (2026-12-21): where ``created_at + ttl`` is not representable the synthetic
    child's ``expires_at`` saturates, so the ttl test passes ("The ttl test passes by
    construction"). The minted token's own ``expires_at`` drops the term (rule 4). As every M1
    peer, rust and entity-core-go."""
    f = created_at if f is None else f
    ttls = [t for t in (_caveat_uint(l, "max_delegation_ttl") for l in chain) if t is not None]
    ttl = min(ttls) if ttls else None
    data: dict[str, Any] = {"created_at": created_at}
    if ttl is not None:
        data["expires_at"] = min(created_at + ttl, UINT64_MAX)
    child = Entity.make("system/capability/token", data)
    if not all(delegation_caveats_readable(l) and _check_delegation_caveats(l, child, j, f)
               for j, l in enumerate(chain)):
        return MintCarry(True, ttl, 0)
    # Admitted: j + 1 <= max_delegation_depth wherever present, so no term is negative.
    depths = [d - (j + 1) for j, d in enumerate(_caveat_uint(l, "max_delegation_depth") for l in chain)
              if d is not None]
    return MintCarry(False, ttl, min(depths) if depths else None)


# ── §5.5 chain collection ─────────────────────────────────────────────────────
def collect_chain(cap: Entity, resolve: ResolveFn) -> list[Entity] | None:
    """Walk to the root via parent hashes over ``resolve``; ``None`` on over-depth or an
    unreachable parent."""
    chain: list[Entity] = []
    current: Entity | None = cap
    depth = 0
    while current is not None:
        if depth > MAX_CHAIN_DEPTH:
            return None
        chain.append(current)
        ph = current.bytes_("parent")
        if ph is None:
            return chain
        current = resolve(ph)
        if current is None:
            return None
        depth += 1
    return chain


def collect_carried_chain(cap: Entity, included: dict) -> tuple[list[Entity] | None, Verdict]:
    """The ONE collection over what the request carries: a ``parent`` that does not
    decode → 403; under an unrun format → 400 unsupported; past the depth bound → 400
    chain_depth_exceeded; not carried → 403, whatever the store holds."""
    chain = [cap]
    current = cap
    depth = 1
    while True:
        if not _has(current, "parent"):
            return chain, ALLOW
        pv = current.data["parent"]
        if not isinstance(pv, (bytes, bytearray)):
            return None, AUTHZ_DENY
        c = classify_hash(pv)
        if c == HASH_UNRUN:
            return None, UNSUPPORTED_FORMAT
        if c in (HASH_MALFORMED, HASH_WRONG_WIDTH):
            return None, AUTHZ_DENY
        if depth > MAX_CHAIN_DEPTH:
            return None, CHAIN_TOO_DEEP
        parent = included.get(bytes(pv).hex())
        if parent is None:
            return None, AUTHZ_DENY
        chain.append(parent)
        current = parent
        depth += 1


def _chain_has_unrun_address(chain: list[Entity]) -> bool:
    def unrun(v: Any) -> bool:
        return isinstance(v, (bytes, bytearray)) and classify_hash(v) == HASH_UNRUN

    for i, link in enumerate(chain):
        g = link.field("granter")
        if isinstance(g, (bytes, bytearray)):
            if unrun(g):
                return True
        elif isinstance(g, dict):
            sv = g.get("signers")
            if isinstance(sv, list) and any(unrun(s) for s in sv):
                return True
        if i > 0 and unrun(link.field("grantee")):
            return True
    return False


def is_zero_hash_value(h: Any) -> bool:
    return isinstance(h, (bytes, bytearray)) and bytes(h) == bytes(33)


# ── §3.6 multi-granter roots (M3/M4/M6) ───────────────────────────────────────
def _granter_is_multi(cap: Entity) -> bool:
    return isinstance(cap.field("granter"), dict)


def _multisig_shape(root: Entity) -> tuple[list[bytes], int] | None:
    g = root.field("granter")
    if not isinstance(g, dict):
        return None
    sv, tv = g.get("signers"), g.get("threshold")
    if not isinstance(sv, list) or not _is_uint(tv):
        return None
    if any(not isinstance(s, (bytes, bytearray)) for s in sv):
        return None
    signers = [bytes(s) for s in sv]
    if _has(root, "parent") and isinstance(root.data["parent"], (bytes, bytearray)):
        return None
    n = len(signers)
    if n < 2 or tv < 2 or tv > n or len(set(signers)) != n:
        return None
    return signers, tv


def m3_valid(token: Entity) -> bool:
    return _multisig_shape(token) is not None


def _multisig_signed(resolve: ResolveFn, root: Entity, signer: bytes, included: dict) -> bool:
    s = resolve(signer)
    # core -L (§1.5, §5.5 multi-granter): a signer whose key_type this peer does not verify
    # is not counted, and nothing is refused for it — `signature_verifies` holds only for
    # an ed25519 signer.
    return s is not None and signature_verifies(root.hash, signer, s, included) is not None


def _multisig_root_ok(local_peer: str, resolve: ResolveFn, root: Entity, included: dict) -> bool:
    sh = _multisig_shape(root)
    if sh is None:
        return False
    signers, threshold = sh
    local_signed = False
    for s in signers:
        if peer_id_of(resolve(s)) != local_peer:
            continue
        if _multisig_signed(resolve, root, s, included):
            local_signed = True
            break
    if not local_signed:
        return False
    return sum(1 for s in signers if _multisig_signed(resolve, root, s, included)) >= threshold


# ── §5.5 per-link verification ────────────────────────────────────────────────
def _carries_minted_under(link: Entity) -> bool:
    return _has(link, "minted_under") and link.data["minted_under"] is not None


def _link_has_unmatchable_path_scope(local_peer: str, link: Entity) -> bool:
    grants = link.field("grants")
    for g in grants if isinstance(grants, list) else []:
        if not isinstance(g, dict):
            continue
        for dim in ("handlers", "resources"):
            sc = g.get(dim)
            if not isinstance(sc, dict):
                continue
            for side in ("include", "exclude"):
                for p in _text_elems(sc.get(side)):
                    if _canon(local_peer, p) == NEVER_MATCH:
                        return True
    return False


def chain_structurally_valid(local_peer: str, chain: list[Entity]) -> bool:
    """§5.2's FIRST pass over every link (core -K K2, 0.8.4.13): the type (-H H1), M3 (a
    multi-granter link's shape, §3.6), and a path-scope pattern that canonicalizes to
    NEVER_MATCH (§5.4) — all before the format pass. BEFORE (until 2026-12-10): M3 was
    judged in the link walk, after the format pass, so a threshold-1 root over a link
    under an unrun format answered 400 where 403 is owed."""
    if any(link.type != "system/capability/token" for link in chain):
        return False
    if any(_granter_is_multi(link) and not m3_valid(link) for link in chain):
        return False
    return not any(_link_has_unmatchable_path_scope(local_peer, link) for link in chain)


def verify_collected_chain(local_peer: str, root_peer: str, chain: list[Entity],
                           resolve: ResolveFn, included: dict) -> Verdict:
    """§5.5 per-link verification over a collected chain (leaf..root). Returns ALLOW,
    AUTHZ_DENY, UNRESOLVABLE_GRANTEE, or a deferred EXPIRED / NOT_YET_VALID."""
    if not chain_structurally_valid(local_peer, chain):
        return AUTHZ_DENY
    root = chain[-1]
    if _granter_is_multi(root):
        if root_peer != local_peer:
            return AUTHZ_DENY
        if not _multisig_root_ok(local_peer, resolve, root, included):
            return AUTHZ_DENY
    else:
        gh = root.bytes_("granter")
        if gh is None or peer_id_of(resolve(gh)) != root_peer:
            return AUTHZ_DENY
    as_sender = root_peer != local_peer
    now = now_millis()
    temporal = ALLOW
    n = len(chain)
    for i, current in enumerate(chain):
        if _carries_minted_under(current):
            return AUTHZ_DENY
        gh = current.bytes_("granter")
        if gh is not None:
            granter = resolve(gh)
            if granter is None or bytes(granter.hash) != gh:
                return AUTHZ_DENY
            if not verifies_key_type(granter):
                return UNSUPPORTED_KEY_TYPE  # core -L, §5.2 pass 4: named at that link
            if signature_verifies(current.hash, gh, granter, included) is None:
                return AUTHZ_DENY
        elif not _granter_is_multi(current):
            return AUTHZ_DENY
        geh = current.bytes_("grantee")
        if geh is None or resolve(geh) is None:
            return UNRESOLVABLE_GRANTEE
        if not _temporal_fields_representable(current):
            return AUTHZ_DENY
        # core -K K1 (§5.7): a link's own unreadable caveats do not deny it; they are read
        # when a link is delegated FROM it (below). BEFORE (until 2026-12-10): the carrier.
        if temporal == ALLOW:
            cr = current.uint("created_at")
            if cr is not None and cr > now + VALIDITY_SKEW_MS:
                temporal = NOT_YET_VALID
            else:
                temporal = validity_verdict(current, now)
        if i < n - 1:
            parent = chain[i + 1]
            child_peer, cok = _link_granter_peer(resolve, local_peer, current)
            parent_peer, pok = _link_granter_peer(resolve, local_peer, parent)
            if not cok or not pok:
                return AUTHZ_DENY
            pg, cg = parent.bytes_("grantee"), current.bytes_("granter")
            if (pg is None or cg is None or pg != cg
                    or not delegation_caveats_readable(parent)
                    or not _is_attenuated(local_peer, child_peer, parent_peer, current, parent)
                    or not _check_delegation_caveats(parent, current, i, now, as_sender)):
                return AUTHZ_DENY
    return temporal


def verify_capability_chain_rooted_at(local_peer: str, root_peer: str, store: Store,
                                      capability: Entity, included: dict) -> Verdict:
    """§5.5 with the expected ROOT granter named separately (§1.4 PD-2's target-minted
    arm); a multi-signature root is only ever valid locally."""
    resolve = cap_resolve(included, store)
    chain = collect_chain(capability, resolve)
    if chain is None:
        return AUTHZ_DENY
    return verify_collected_chain(local_peer, root_peer, chain, resolve, included)


def verify_capability_chain(local_peer: str, store: Store, capability: Entity, included: dict) -> Verdict:
    return verify_capability_chain_rooted_at(local_peer, local_peer, store, capability, included)


# ── revocation and issuance records ───────────────────────────────────────────
def revocation_marker_path(local_peer: str, h: bytes) -> str:
    return "/" + local_peer + "/system/capability/revocations/" + bytes(h).hex()


def revocation_marker_exists(local_peer: str, store: Store, h: bytes) -> bool:
    return store.get_at(revocation_marker_path(local_peer, h)) is not None


def issued_path(local_peer: str, h: bytes) -> str:
    return "/" + local_peer + "/system/capability/issued/" + bytes(h).hex()


def holds_issuance_record(local_peer: str, store: Store, h: bytes) -> bool:
    return store.hash_at(issued_path(local_peer, h)) == bytes(h).hex()


def _is_revoked(local_peer: str, store: Store, capability: Entity, included: dict) -> bool:
    """§5.1 is_revoked: a marker on ANY link; an unresolvable link or a cycle is revoked."""
    resolve = cap_resolve(included, store)
    visited: set[bytes] = set()
    current = capability
    while True:
        if current.hash in visited:
            return True
        visited.add(current.hash)
        if revocation_marker_exists(local_peer, store, current.hash):
            return True
        ph = current.bytes_("parent")
        if ph is None:
            return False
        parent = resolve(ph)
        if parent is None:
            return True
        current = parent


is_revoked = _is_revoked


# ── §5.2 verify-request ───────────────────────────────────────────────────────
def verify_request(local_peer: str, store: Store, env) -> Verdict:
    """§5.2 verdict over the request envelope, in the text's order: the author and its
    signature, the capability, the leaf's grantee (before anything resolves), the ONE
    carried collection, minted_under, the structural loop, unrun addresses, every other
    link test, then (deferred) validity, revocation and the root's issuance record."""
    exec_e = env.root
    included = env.included
    author_h = exec_e.bytes_("author")
    if author_h is None:
        return AUTHN_FAIL
    if classify_hash(author_h) == HASH_UNRUN:
        return AUTHOR_UNSUPPORTED_FORMAT
    author = included.get_by_hash(author_h)
    if author is None:
        return AUTHN_FAIL
    if not verifies_key_type(author):
        return AUTHOR_UNSUPPORTED_KEY_TYPE  # core -L (§1.5, §5.2 step 2): 400, before the signature
    if signature_verifies(exec_e.hash, author_h, author, included) is None:
        return AUTHN_FAIL
    cap_h = exec_e.bytes_("capability")
    if cap_h is None:
        return AUTHZ_DENY
    if classify_hash(cap_h) == HASH_UNRUN:
        return UNSUPPORTED_FORMAT
    cap = included.get_by_hash(cap_h)
    if cap is None:
        return AUTHZ_DENY
    leaf_grantee = cap.bytes_("grantee")
    if leaf_grantee is None or classify_hash(leaf_grantee) == HASH_MALFORMED or is_zero_hash_value(leaf_grantee):
        return UNRESOLVABLE_GRANTEE
    c = classify_hash(leaf_grantee)
    if c == HASH_UNRUN:
        return UNSUPPORTED_FORMAT
    if c == HASH_WRONG_WIDTH:
        return UNRESOLVABLE_GRANTEE
    if leaf_grantee != author_h:
        return AUTHZ_DENY
    chain, v = collect_carried_chain(cap, included)
    if chain is None:
        return v
    if any(_carries_minted_under(link) for link in chain):
        return AUTHZ_DENY
    if not chain_structurally_valid(local_peer, chain):
        return AUTHZ_DENY
    if _chain_has_unrun_address(chain):
        return UNSUPPORTED_FORMAT
    v = verify_collected_chain(local_peer, local_peer, chain, carried_resolve(included), included)
    if v in (AUTHZ_DENY, UNRESOLVABLE_GRANTEE, UNSUPPORTED_KEY_TYPE):
        return v
    if v in (EXPIRED, NOT_YET_VALID):
        return v
    if v != ALLOW:
        return AUTHZ_DENY
    if any(revocation_marker_exists(local_peer, store, link.hash) for link in chain):
        return REVOKED
    if not holds_issuance_record(local_peer, store, chain[-1].hash):
        return NO_ISSUANCE_RECORD
    return ALLOW


# ── §6.3 check_path_permission ────────────────────────────────────────────────
def check_path_permission(
    operation: str, path: str, token: Entity, handler_pattern: str, local_peer: str,
    grant_frame: str | None = None,
) -> bool:
    """§6.3's path check: handlers, operations, peers (against the local peer) and
    resources, on ONE grant. ``grant_frame`` is the frame for ``grant.resources`` — a
    principal capability's granter; the local peer for the serve bound and a handler's
    own grant."""
    if token is None or token.type != "system/capability/token":
        return False
    frame = grant_frame or local_peer
    cp = _canon(local_peer, path)
    for g in _grants_of_token(token):
        if not grant_readable(g):
            continue
        if not constraints_declared(g, None):
            continue
        if not _matches_scope(local_peer, handler_pattern, g.handlers, "path"):
            continue
        if not _matches_scope(local_peer, operation, g.operations, "id"):
            continue
        if not peers_match(local_peer, local_peer, _default_peers(local_peer, g)):
            continue
        if not _matches_scope(frame, cp, g.resources, "path"):
            continue
        return True
    return False


def identity_in_authority_chain(
    included: dict, store: Store, local_peer: str, cap_hash: bytes | None, identity_hash: bytes | None
) -> bool:
    """``SDK-OPERATIONS`` §11.3 SEC-3: is ``identity_hash`` a GRANTER in the VERIFIED
    authority chain of the capability ``cap_hash``?"""
    if cap_hash is None or identity_hash is None:
        return False
    resolve = cap_resolve(included, store)
    cap = resolve(bytes(cap_hash))
    if cap is None or cap.type != "system/capability/token":
        return False
    if verify_capability_chain(local_peer, store, cap, included) != ALLOW:
        return False
    chain = collect_chain(cap, resolve)
    if chain is None:
        return False
    want = bytes(identity_hash)
    return any(link.bytes_("granter") == want for link in chain)


# ── §1.4 PD-2: outbound sub-dispatch authorization ────────────────────────────
def peer_relative_of(local_peer: str, uri: str) -> str:
    """Strip the scheme and a leading peer_id segment, answering the peer-relative path."""
    p = normalize_uri(uri)
    if not p.startswith("/"):
        return p
    segs = p.split("/")
    if len(segs) >= 3 and segs[0] == "" and is_peer_id(segs[1]):
        return "/".join(segs[2:])
    if len(segs) >= 2 and segs[0] == "":
        return "/".join(segs[1:])
    return p


def grant_path_for(local_peer: str, pattern: str) -> str:
    """Store key of a handler's OWN grant (§6.8), tolerant of either pattern form."""
    prefix = "/" + local_peer + "/"
    if pattern.startswith(prefix):
        pattern = pattern[len(prefix):]
    return "/" + local_peer + "/system/capability/grants/" + pattern


def target_minted_peers_relaxation(
    local_peer: str, target_peer: str, store: Store, cred: Entity, included: dict
) -> Scope | None:
    """§1.4 presented authority (-I): the chain verifies (temporal verdicts relax), its
    root is a single-signature root granted by the TARGET, its leaf grantee is the local
    peer — then Dimension 4 relaxes to THE TARGET and nothing wider. Grants, expiry and
    revocation are the target's to decide on arrival."""
    if target_peer == local_peer:
        return None
    if verify_capability_chain_rooted_at(local_peer, target_peer, store, cred, included) not in (
        ALLOW, EXPIRED, NOT_YET_VALID,
    ):
        return None
    geh = cred.bytes_("grantee")
    if geh is None:
        return None
    if peer_id_of(cap_resolve(included, store)(geh)) != local_peer:
        return None
    return Scope([target_peer], [])


def check_outbound_sub_dispatch(
    local_peer: str,
    target_peer: str,
    handler_pattern: str,
    operation: str,
    store: Store,
    handler_grant: Entity,
    resource: Any,
    cred: Entity | None,
    included: dict,
) -> bool:
    """§1.4's PD-2 gate: the executing handler's grant decides all four dimensions in
    the local frame; a target-minted credential relaxes Dimension 4 and only that."""
    relax_to: Scope | None = None
    if cred is not None:
        relax_to = target_minted_peers_relaxation(local_peer, target_peer, store, cred, included)
    for g in _grants_of_token(handler_grant):
        if not grant_readable(g):
            continue
        if not _matches_scope(local_peer, handler_pattern, g.handlers, "path"):
            continue
        if not _matches_scope(local_peer, operation, g.operations, "id"):
            continue
        if not _check_resource_scope(local_peer, local_peer, resource, g.resources):
            continue
        if peers_match(local_peer, target_peer, _default_peers(local_peer, g)):
            return True
        if relax_to is not None and peers_match(local_peer, target_peer, relax_to):
            return True
    return False
