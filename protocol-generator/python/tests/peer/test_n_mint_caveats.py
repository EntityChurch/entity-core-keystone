"""core 0.8.4.18 folds -N: "a mint at a caller's request passes on no more than the capability could".
Read as text in protocol-generator/shared/spec-data/v0.8.4.18/ENTITY-CORE-PROTOCOL.md: §5.7 ``mint_caveats``,
§6.2 *Mints at a caller's request* rule 4, ``request`` steps 2a and 4, ``configure``'s Order, ``register``'s
pseudocode, §4.4's handshake paragraph. The same rows as rust's ``n_*`` tests (catch-up, 2026-12-21).

  U  capmod.mint_caveats itself, F372's overflow row included (ours: admitted).
  R  ``request`` step 2a: a denying chain is 403 capability_denied before step 3, unless the ask is
     empty (minted, depth 0); an admitted chain's token carries what remains, within the ttl.
  G  ``register`` and ``configure`` under a denying chain; the grant carries no caveats, clamped by the ttl.
  H  the handshake under an entry configured under a depth-2 chain carries depth 1.

PLANTS (src/ edit, this module run, src/ restored): P-N-OFF0, P-N-DEN0, P-N-REQ, P-N-EMPTY, P-N-REGD, P-N-HS.
"""
from __future__ import annotations

from entity_core.peer import capability as capmod
from entity_core.peer.handlers import DispatchCtx
from entity_core.peer.identity import Identity
from entity_core.peer.model import Entity
from entity_core.peer.peer import Peer
from entity_core.peer.wire import make_execute

MAX = (1 << 64) - 1


def _scope(v: str) -> dict:
    return {"include": [v]}


def _grant(h: str, r: str) -> dict:
    return {"handlers": _scope(h), "resources": _scope(r), "operations": _scope("*")}


EVERYTHING = _grant("*", "*")


def _caveated(p: Peer, caveats: dict, grants: list) -> Entity:
    d = {"granter": bytes(p.identity.identity_hash), "grantee": bytes(p.identity.identity_hash),
         "grants": grants, "created_at": p.now_millis() - 1000}
    if caveats:
        d["delegation_caveats"] = caveats
    return Entity.make("system/capability/token", d)


def _run(p: Peer, caller: Entity, uri: str, op: str, params: Entity, resource=None):
    exec_e = make_execute("n", uri, op, params, author=p.identity.identity_hash, capability=caller.hash,
                          resource=resource)
    pattern = "system/handler" if uri == "system/handler" else "system/capability"
    grant, _ = p.validate_own_grant_code(pattern)
    ctx = DispatchCtx(exec=exec_e, conn=None, included={}, caller_cap=caller, has_cap=True,
                      handler_pattern=pattern, handler_grant=grant)
    return p.handlers[pattern].handle_op(op, ctx)


def _ask(p: Peer, caller: Entity, grants: list):
    return _run(p, caller, "system/capability", "request",
                Entity.make("system/capability/request", {"grants": grants}))


def _code(o) -> str | None:
    r = o.result
    return r.field("code") if r is not None else None


def _minted(o) -> Entity | None:
    th = o.result.field("token") if o.result is not None else None
    for e in getattr(o, "included", []) or []:
        if th is not None and e.hash == th:
            return e
    return None


def _depth(t: Entity | None) -> int | None:
    c = t.field("delegation_caveats") if t is not None else None
    return c.get("max_delegation_depth") if isinstance(c, dict) else None


def _link(**caveats) -> Entity:
    d = {"created_at": 1}
    if caveats:
        d["delegation_caveats"] = caveats
    return Entity.make("system/capability/token", d)


def test_n_u_mint_caveats() -> None:
    def carry(chain):
        c = capmod.mint_caveats(chain, 10**12)
        return (c.denied, c.ttl, c.depth)

    assert carry([_link(), _link()]) == (False, None, None)
    assert carry([_link(max_delegation_depth=2), _link()]) == (False, None, 1)
    assert carry([_link(max_delegation_depth=1), _link()]) == (False, None, 0)
    assert carry([_link(max_delegation_depth=0)]) == (True, None, 0)
    assert carry([_link(), _link(max_delegation_depth=2), _link()]) == (False, None, 0)
    assert carry([_link(), _link(max_delegation_depth=3), _link()]) == (False, None, 1)
    assert carry([_link(), _link(max_delegation_depth=1), _link()]) == (True, None, 0)
    assert carry([_link(max_delegation_depth=5), _link(max_delegation_depth=2)]) == (False, None, 0)
    assert carry([_link(no_delegation=True)]) == (True, None, 0)
    assert carry([_link(max_delegation_ttl=60000), _link(max_delegation_ttl=30000)]) == (False, 30000, None)
    assert carry([_link(no_delegation=True, max_delegation_ttl=5000)]) == (True, 5000, 0)
    assert carry([_link(x_unknown=True)]) == (True, None, 0)
    assert carry([_link(max_delegation_ttl=MAX)]) == (False, MAX, None), "F372: overflow admitted"


def test_n_r_request() -> None:
    p = Peer(bytes([0x52] * 32))
    narrow, held = _grant("app/*", "app/*"), [_grant("app/*", "app/*")]
    o = _ask(p, _caveated(p, {"no_delegation": True}, held), [_grant("other/*", "other/*")])
    assert (o.status, _code(o)) == (403, "capability_denied"), "ORDER: 2a precedes step 3"
    o = _ask(p, _caveated(p, {"no_delegation": True}, held), [narrow])
    assert (o.status, _code(o)) == (403, "capability_denied")
    assert _minted(o) is None
    o = _ask(p, _caveated(p, {"no_delegation": True}, held), [])
    assert o.status == 200 and _depth(_minted(o)) == 0, "an empty ask is minted, depth 0"
    o = _ask(p, _caveated(p, {"max_delegation_depth": 2}, held), [narrow])
    assert o.status == 200 and _depth(_minted(o)) == 1
    o = _ask(p, _caveated(p, {"max_delegation_ttl": 60000}, held), [narrow])
    t = _minted(o)
    assert t is not None and t.uint("expires_at") is not None and t.uint("expires_at") <= t.uint("created_at") + 60000
    o = _ask(p, _caveated(p, {"max_delegation_ttl": 0}, held), [narrow])
    assert (o.status, _code(o)) == (403, "capability_expired")
    o = _ask(p, _caveated(p, {}, held), [narrow])
    assert o.status == 200 and _depth(_minted(o)) is None, "CONTROL"


def _reg(p: Peer, caller: Entity, pattern: str, scope: list):
    req = Entity.make("system/handler/register-request", {
        "manifest": {"name": pattern, "operations": {"run": {}}}, "requested_scope": scope})
    return _run(p, caller, "system/handler", "register", req, {"targets": ["system/handler/" + pattern]})


def test_n_g_register_and_configure() -> None:
    p = Peer(bytes([0x53] * 32))
    tget = _grant("system/tree", "app/*")
    denying = _caveated(p, {"max_delegation_depth": 0}, [EVERYTHING])
    o = _reg(p, denying, "app/n/g1", [tget])
    assert (o.status, _code(o)) == (403, "capability_denied")
    assert p.store.get_at("/" + p.local_peer + "/system/handler/app/n/g1") is None
    o = _reg(p, denying, "app/n/g2", [])
    assert o.status == 200, o.result
    o = _reg(p, _caveated(p, {"max_delegation_ttl": 60000}, [EVERYTHING]), "app/n/g3", [tget])
    assert o.status == 200, o.result
    g = p.store.get_at("/" + p.local_peer + "/system/capability/grants/app/n/g3")
    assert g is not None and g.field("delegation_caveats") is None
    assert g.uint("expires_at") is not None and g.uint("expires_at") <= g.uint("created_at") + 60000

    def conf(caller, grants):
        return _run(p, caller, "system/capability", "configure",
                    Entity.make("system/capability/policy-entry", {"peer_pattern": "default", "grants": grants}))

    o = conf(denying, [tget])
    assert (o.status, _code(o)) == (403, "capability_denied")
    o = conf(denying, [])
    assert o.status == 200, o.result


def test_n_h_handshake_carries_the_configured_chain() -> None:
    p = Peer(bytes([0x54] * 32))
    y = Identity.of_seed(bytes([0x55] * 32))
    caller = _caveated(p, {"max_delegation_depth": 2}, [EVERYTHING])
    p.store.put_entity(caller)
    o = _run(p, caller, "system/capability", "configure",
             Entity.make("system/capability/policy-entry",
                         {"peer_pattern": y.peer_id, "grants": [_grant("system/tree", "app/*")]}))
    assert o.status == 200, o.result
    tok, _ = p.mint_handshake_token(y.peer_entity, y.peer_id)
    assert _depth(tok) == 1
