"""The five 0.8.4.11 rules python's catch-up had not built (2026-12-10).

Measured at go's `e76822a4` oracle, which carries rows the `227ca862` set did not: python
answered each of these wrong while reading `0F` at `227ca862`. Every case has a positive
control, and each rule was shown red here with its fix removed before this file was kept.

  1. §5.4    a grant pattern that canonicalizes to NEVER_MATCH -> 400 invalid_path at mint
  2. §3.2    request_id, uri, operation and params are not optional (member types)
  3. §4.11   an oversize prefix on an established session: 413, body discarded, keep serving
  4. §3.3    the caller accepts a response only signed by the session's peer and naming its request
  5. §7.3    a varint of more than nine bytes is malformed
"""

from __future__ import annotations

import socket
import struct
import threading

import pytest

from entity_core import NonCanonicalEcfError
from entity_core._varint import decode_varint
from entity_core.peer import Identity
from entity_core.peer.handlers import _mint_never_match_refusal
from entity_core.peer.member_types import execute_fields_typed
from entity_core.peer.model import Entity, Envelope
from entity_core.peer.transport import TransportIO
from entity_core.peer.wire import (
    discard_exact,
    empty_params,
    envelope_of_frame,
    error_result,
    frame_of_envelope,
    make_execute,
    make_response,
    read_frame,
    seal_response,
)

LOCAL = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"


# 1. §5.4 ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("dim", ["handlers", "resources"])
@pytest.mark.parametrize("side", ["include", "exclude"])
def test_never_match_pattern_is_400_invalid_path(dim: str, side: str) -> None:
    g = {dim: {side: ["*/x"]}}
    if side == "exclude":
        g[dim]["include"] = ["*"]
    out = _mint_never_match_refusal(LOCAL, [g])
    assert out is not None and out.status == 400
    assert out.result.field("code") == "invalid_path"


def test_never_match_control_a_matchable_pattern_passes() -> None:
    assert _mint_never_match_refusal(LOCAL, [{"resources": {"include": ["/" + LOCAL + "/x", "x/*"]}}]) is None


# 2. §3.2 ────────────────────────────────────────────────────────────────────
def _exec_without(member: str | None) -> Entity:
    e = make_execute("r-1", "system/validate/echo", "echo", empty_params())
    if member is None:
        return e
    data = {k: v for k, v in e.data.items() if k != member}
    return Entity.make(e.type, data)


@pytest.mark.parametrize("member", ["request_id", "uri", "operation", "params"])
def test_absent_required_member_fails_member_types(member: str) -> None:
    assert execute_fields_typed(_exec_without(member)) is False


def test_member_types_control_all_present() -> None:
    assert execute_fields_typed(_exec_without(None)) is True


# 3. §4.11 ───────────────────────────────────────────────────────────────────
def test_oversize_prefix_is_answered_discarded_and_the_session_continues() -> None:
    a, b = socket.socketpair()
    a.settimeout(10)
    b.settimeout(10)
    tio = TransportIO(a, max_frame_bytes=4096)
    got: list[Envelope] = []
    seen = threading.Event()

    def on_execute(env: Envelope) -> None:
        got.append(env)
        seen.set()

    t = threading.Thread(target=tio.read_loop, args=(on_execute,), daemon=True)
    t.start()
    try:
        b.sendall(struct.pack(">I", 4097) + bytes(4097))  # one over the bound, prefix AND body
        refusal = envelope_of_frame(read_frame(b, 1 << 20))
        assert refusal.root.field("status") == 413
        follow = Envelope.of(make_execute("after", "system/validate/echo", "echo", empty_params()))
        payload = frame_of_envelope(follow)
        b.sendall(struct.pack(">I", len(payload)) + payload)
        assert seen.wait(10), "the session stopped reading after the oversize refusal"
        assert got[0].root.field("request_id") == "after"
    finally:
        b.close()
        a.close()


def test_discard_exact_reports_a_stream_that_ends_early() -> None:
    class Short:
        def __init__(self) -> None:
            self.left = 5

        def recv(self, n: int) -> bytes:
            k, self.left = min(n, self.left), self.left - min(n, self.left)
            return bytes(k)

    assert discard_exact(Short(), 5) is True
    assert discard_exact(Short(), 6) is False


# 4. §3.3 ────────────────────────────────────────────────────────────────────
REMOTE = Identity.of_seed(bytes([0x22] * 32))
OTHER = Identity.of_seed(bytes([0x33] * 32))


def _io_waiting() -> tuple[TransportIO, Envelope]:
    a, _b = socket.socketpair()
    tio = TransportIO(a, remote_peer_of=lambda: REMOTE.peer_entity)
    req = Envelope.of(make_execute("q-1", "system/validate/echo", "echo", empty_params()))
    tio._waiting["q-1"] = req.name()
    return tio, req


def _resp(req: Envelope, signer, name: bytes | None) -> Envelope:
    return seal_response(Envelope.of(make_response("q-1", 200, error_result("x"))), name, signer)


@pytest.mark.parametrize("case", ["unsigned", "other_key", "names_another_request", "no_request"])
def test_caller_discards_a_response_that_fails_acceptance(case: str) -> None:
    tio, req = _io_waiting()
    env = {
        "unsigned": lambda: _resp(req, None, req.name()),
        "other_key": lambda: _resp(req, OTHER, req.name()),
        "names_another_request": lambda: _resp(req, REMOTE, bytes(33)),
        "no_request": lambda: _resp(req, REMOTE, None),
    }[case]()
    tio._route_response(env)
    assert "q-1" not in tio._pending and tio.discarded == 1


def test_caller_accepts_the_honest_response_after_a_forgery() -> None:
    tio, req = _io_waiting()
    tio._route_response(_resp(req, None, req.name()))
    tio._route_response(_resp(req, REMOTE, req.name()))
    assert "q-1" in tio._pending and tio.discarded == 1


# 5. §7.3 ────────────────────────────────────────────────────────────────────
def test_a_ten_byte_varint_is_malformed() -> None:
    with pytest.raises(NonCanonicalEcfError):
        decode_varint(b"\x80" * 9 + b"\x01")


def test_varint_control_nine_bytes_decode() -> None:
    assert decode_varint(b"\xff" * 8 + b"\x01") == ((1 << 57) - 1, 9)


def test_never_match_over_a_session_reaches_the_mint_path() -> None:
    """The refusal is wired into `request` itself, ahead of the scope test (the oracle saw
    `403 scope_exceeds_authority` when scope ran first). Control: the same request with a
    matchable pattern is 200."""
    from entity_core.peer import Peer, dial, listen, response_result, response_status

    responder = Peer(bytes([0x11] * 32))
    initiator = Identity.of_seed(bytes([0x22] * 32))
    ln = listen(responder, 0)
    try:
        cc = dial("127.0.0.1", ln.port)
        try:
            cc.handshake(initiator)
            remote = cc.remote_peer_id

            def request(pattern: str):
                params = Entity.make("system/capability/request", {"grants": [
                    {"handlers": {"include": ["system/tree"]}, "resources": {"include": [pattern]},
                     "operations": {"include": ["get"]}}]})
                return cc.execute(initiator, "/" + remote + "/system/capability", "request", params)

            bad = request("*/x")
            assert response_status(bad) == 400 and response_result(bad).field("code") == "invalid_path"
            assert response_status(request("system/type/*")) == 200
        finally:
            cc.close()
    finally:
        ln.close()


# ── 0.8.4.15: the §4.7 dial's profile selection ──────────────────────────────
def _profile(url: str, **extra) -> Entity:
    d = {"peer_id": "x", "transport_type": "tcp", "endpoint": {"url": url}, "supported_ops": ["EXECUTE"],
         "freshness": "live", "nonce_required": True, "cap_flow": "both"}
    d.update(extra)
    return Entity.make("system/peer/transport/tcp", d)


def test_transport_profiles_of_reads_orders_and_rejects() -> None:
    from entity_core.peer import Peer

    a = Peer(bytes([0x44] * 32))
    b = Identity.of_seed(bytes([0x55] * 32))
    base = "/" + a.local_peer + "/system/peer/transport/" + bytes(b.peer_entity.hash).hex() + "/"
    rows = {
        "zz": _profile("tcp://127.0.0.1:7", priority=7),
        "primary": _profile("tcp://127.0.0.1:1"),
        "b": _profile("tcp://127.0.0.1:3"),
        "mismatch": Entity.make("system/peer/transport/tcp", {**_profile("tcp://h:1").data, "transport_type": "ws"}),
        "plain": _profile("tcp://127.0.0.1:9", channel="plain"),
    }
    for seg, e in rows.items():
        a.store.bind(base + seg, e)
    got = [r[0] for r in a.transport_profiles_of(b.peer_id)]
    assert got == ["primary", "zz", "b"], got
    assert a.transport_profiles_of(a.local_peer) == []  # nothing on file for it


# ── 0.8.4.15: -L key types, -K K1/K2, -J (each red with its fix removed) ──────
from entity_core.peer.capability import (  # noqa: E402
    ALLOW,
    AUTHZ_DENY,
    UNSUPPORTED_KEY_TYPE,
    verifies_key_type,
    verify_capability_chain,
    verify_collected_chain,
)
from entity_core.peer.model import Included  # noqa: E402
from entity_core.peer.store import Store  # noqa: E402

_ALL = [{"handlers": {"include": ["*"]}, "resources": {"include": ["*"]}, "operations": {"include": ["*"]}}]


def _as_key_type(ident: Identity, key_type: str) -> tuple[Entity, callable]:
    """A `system/peer` declaring ``key_type`` over a real Ed25519 key, and a signer for it:
    its signatures VERIFY under Ed25519, so only the key-type test refuses them."""
    from entity_core.peer.identity import sign_ed25519

    pe = Entity.make("system/peer", {"public_key": bytes(ident.public_key), "key_type": key_type})

    def sign(target: Entity) -> Entity:
        return Entity.make("system/signature", {"target": bytes(target.hash), "signer": bytes(pe.hash),
                                                "signature": sign_ed25519(ident.seed, target.hash)})
    return pe, sign


def test_verifies_key_type() -> None:
    i = Identity.of_seed(bytes([0x61] * 32))
    assert verifies_key_type(i.peer_entity)
    assert not verifies_key_type(_as_key_type(i, "ml-dsa-65")[0])
    assert not verifies_key_type(_as_key_type(i, "ed448")[0])
    # no key_type string: not a key-type question (A-GO-0815-1, F368); the site's earlier answer stands
    assert verifies_key_type(Entity.make("system/peer", {"public_key": bytes(i.public_key)}))


def test_multigranter_signer_of_an_unverified_key_type_is_not_counted() -> None:
    local, s2 = Identity.of_seed(bytes([0x01] * 32)), Identity.of_seed(bytes([0x02] * 32))
    grantee = Identity.of_seed(bytes([0x04] * 32))
    fake, fake_sign = _as_key_type(s2, "ml-dsa-65")

    def run(second_pe: Entity, second_sign) -> str:
        inc = Included()
        for e in (local.peer_entity, second_pe, grantee.peer_entity):
            inc.add(e)
        cap = Entity.make("system/capability/token", {
            "granter": {"signers": [bytes(local.identity_hash), bytes(second_pe.hash)], "threshold": 2},
            "grantee": bytes(grantee.identity_hash), "grants": _ALL, "created_at": 1_000})
        inc.add(cap)
        inc.add(local.sign_entity(cap))
        inc.add(second_sign(cap))
        return verify_capability_chain(local.peer_id, Store(), cap, inc)

    assert run(s2.peer_entity, s2.sign_entity) == ALLOW  # control: both Ed25519
    assert run(fake, fake_sign) == AUTHZ_DENY  # the ml-dsa-65 signer does not count: 1 of 2


def _two_link(local: Identity, mid_pe: Entity, mid_sign, leaf_grantee: Identity, caveats=None):
    """root (local -> mid) and leaf (mid -> leaf_grantee); returns (chain leaf..root, included)."""
    inc = Included()
    for e in (local.peer_entity, mid_pe, leaf_grantee.peer_entity):
        inc.add(e)
    # absolute patterns: a link's scope is framed at its granter's peer, so a bare `*`
    # granted by `mid` is not within one granted by `local`
    here = "/" + local.peer_id + "/*"
    grants = [{"handlers": {"include": [here]}, "resources": {"include": [here]}, "operations": {"include": ["*"]}}]
    root_data = {"granter": bytes(local.identity_hash), "grantee": bytes(mid_pe.hash), "grants": grants,
                 "created_at": 1_000}
    if caveats is not None:
        root_data["delegation_caveats"] = caveats
    root = Entity.make("system/capability/token", root_data)
    leaf = Entity.make("system/capability/token", {
        "granter": bytes(mid_pe.hash), "grantee": bytes(leaf_grantee.identity_hash), "grants": grants,
        "created_at": 1_000, "parent": bytes(root.hash)})
    for e in (root, leaf, local.sign_entity(root), mid_sign(leaf)):
        inc.add(e)
    return [leaf, root], inc


def test_single_sig_granter_of_an_unverified_key_type_is_named_at_its_link() -> None:
    local, mid, leafg = (Identity.of_seed(bytes([b] * 32)) for b in (0x11, 0x12, 0x13))
    chain, inc = _two_link(local, mid.peer_entity, mid.sign_entity, leafg)
    assert verify_collected_chain(local.peer_id, local.peer_id, chain, inc.get_by_hash, inc) == ALLOW
    pe, sign = _as_key_type(mid, "ml-dsa-65")
    chain, inc = _two_link(local, pe, sign, leafg)
    assert verify_collected_chain(local.peer_id, local.peer_id, chain, inc.get_by_hash, inc) == UNSUPPORTED_KEY_TYPE


@pytest.mark.parametrize("caveats", [{"unknown": 1}, 5, {"no_delegation": 1}])
def test_k1_an_unreadable_caveat_denies_the_child_not_the_carrier(caveats) -> None:
    local, mid, leafg = (Identity.of_seed(bytes([b] * 32)) for b in (0x21, 0x22, 0x23))
    chain, inc = _two_link(local, mid.peer_entity, mid.sign_entity, leafg, caveats)
    root = chain[1]
    # the carrier presented alone is admitted...
    assert verify_collected_chain(local.peer_id, local.peer_id, [root], inc.get_by_hash, inc) == ALLOW
    # ...and a link delegated from it is denied
    assert verify_collected_chain(local.peer_id, local.peer_id, chain, inc.get_by_hash, inc) == AUTHZ_DENY


def test_k2_m3_is_structural_and_precedes_the_format_pass() -> None:
    from entity_core.peer.capability import chain_structurally_valid

    local, s2 = Identity.of_seed(bytes([0x31] * 32)), Identity.of_seed(bytes([0x32] * 32))
    m3_bad = Entity.make("system/capability/token", {
        "granter": {"signers": [bytes(local.identity_hash), bytes(s2.identity_hash)], "threshold": 1},
        "grantee": bytes(s2.identity_hash), "grants": _ALL, "created_at": 1_000})
    m3_ok = Entity.make("system/capability/token", {**m3_bad.data, "granter": {
        "signers": [bytes(local.identity_hash), bytes(s2.identity_hash)], "threshold": 2}})
    assert chain_structurally_valid(local.peer_id, [m3_bad]) is False
    assert chain_structurally_valid(local.peer_id, [m3_ok]) is True


def test_j_entity_native_dispatch_runs_only_the_recorded_expression() -> None:
    from entity_core.peer import Peer

    p = Peer(bytes([0x41] * 32))
    base = "/" + p.local_peer + "/"
    expr = Entity.make("compute/literal", {"value": 7})
    other = Entity.make("compute/literal", {"value": 8})
    p.store.bind(base + "app/expr", expr)

    def handler(recorded):
        d = {"interface": "app/iface", "expression_path": "app/expr"}
        if recorded is not None:
            d["expression"] = bytes(recorded.hash)
        p.store.bind(base + "app/h", Entity.make("system/handler", d))
        return p._entity_native_dispatch(base + "app/h")

    assert handler(expr).status == 200                      # control: the recorded one runs
    for recorded in (other, None):                          # another hash, or none recorded
        out = handler(recorded)
        assert out.status == 403 and out.result.field("code") == "permission_denied"


# ── §6.2 *Withdrawal*: naming every unrevoked root granted to an identity ─────
def test_withdrawal_names_every_unrevoked_root_of_an_identity() -> None:
    from entity_core.peer import Peer
    from entity_core.peer.capability import revocation_marker_path

    p = Peer(bytes([0x71] * 32))
    y, x = Identity.of_seed(bytes([0x72] * 32)), Identity.of_seed(bytes([0x73] * 32))
    r1, _ = p.mint_handshake_token(y.peer_entity, y.peer_id)
    r2, _ = p.mint_handshake_token(y.peer_entity, y.peer_id)
    rx, _ = p.mint_handshake_token(x.peer_entity, x.peer_id)
    n = p.issued_roots_for(y.identity_hash)
    assert n.complete and {bytes(e.hash) for e in n.roots} >= {bytes(r1.hash), bytes(r2.hash)}
    assert bytes(rx.hash) not in {bytes(e.hash) for e in n.roots}  # another identity's root
    # a revoked root is not named
    p.store.bind(revocation_marker_path(p.local_peer, r1.hash), Entity.make("primitive/any", {}))
    assert bytes(r1.hash) not in {bytes(e.hash) for e in p.issued_roots_for(y.identity_hash).roots}


def test_withdrawal_reaches_a_root_through_a_stored_minted_under_chain() -> None:
    from entity_core.peer import Peer

    p = Peer(bytes([0x74] * 32))
    y = Identity.of_seed(bytes([0x75] * 32))
    root, _ = p.mint_handshake_token(y.peer_entity, y.peer_id)
    # the issuance record is gone; a stored grant still rests on the root
    p.store.unbind("/" + p.local_peer + "/system/capability/issued/" + bytes(root.hash).hex())
    grant = Entity.make("system/capability/token", {"granter": bytes(p.identity.identity_hash),
                                                    "grantee": bytes(p.identity.identity_hash),
                                                    "grants": [], "created_at": 1, "minted_under": bytes(root.hash)})
    p.store.put_entity(root)  # the root itself stays held; only its record is gone
    p.store.bind("/" + p.local_peer + "/system/capability/grants/app/h", grant)
    n = p.issued_roots_for(y.identity_hash)
    assert bytes(root.hash) in {bytes(e.hash) for e in n.roots}, n


def test_withdrawal_reports_what_it_could_not_judge() -> None:
    from entity_core.peer import Peer

    p = Peer(bytes([0x76] * 32))
    y = Identity.of_seed(bytes([0x77] * 32))
    bad = Entity.make("system/capability/token", {"grantee": bytes(y.identity_hash), "minted_under": "x"})
    p.store.bind("/" + p.local_peer + "/system/capability/grants/app/bad", bad)
    n = p.issued_roots_for(y.identity_hash)
    assert not n.complete and any(u.endswith("/app/bad") for u in n.unjudged)
