"""Closing an in-process handler unbinds its handler, interface and grant, and NOT the grant's
signature (core §6.13(a): ``unregister`` "removes no signature"; the peer contract's
``install.remove``). Two grants of identical content share one hash and so one
``system/signature/{hash}``; removing it at one close left the other grant unsigned, its dispatch
``403 permission_denied`` (2026-12-21, found at the typescript peer, where it failed the peer
contract's install.consumer cases in about a third of runs)."""

from __future__ import annotations

from entity_core.peer import Entity, HandlerSpec, Outcome, Peer


def test_close_unbinds_the_grant_and_keeps_its_signature() -> None:
    p = Peer(bytes([0x6A] * 32), open_grants=True)
    local = p.local_peer
    scope = [{
        "handlers": {"include": ["system/tree"]},
        "resources": {"include": [f"/{local}/app/x/*"]},
        "operations": {"include": ["get"]},
    }]
    h = p.register_handler(
        HandlerSpec("app/closing", "closing", operations=["go"], internal_scope=scope),
        lambda ctx: Outcome.ok(Entity.make("primitive/any", {})),
    )
    grant_path = f"/{local}/system/capability/grants/app/closing"
    grant = p.store.get_at(grant_path)
    assert grant is not None, "precondition: a handler with a non-empty scope receives a grant"
    sig_path = f"/{local}/system/signature/{grant.hash.hex()}"
    assert p.store.get_at(sig_path) is not None, "precondition: the grant is signed"

    assert h.close() is True
    assert p.store.get_at(grant_path) is None, "the grant is unbound"
    assert p.store.get_at(f"/{local}/app/closing") is None, "the handler is unbound"
    assert p.store.get_at(sig_path) is not None, "the signature is kept: another grant may share its hash"
