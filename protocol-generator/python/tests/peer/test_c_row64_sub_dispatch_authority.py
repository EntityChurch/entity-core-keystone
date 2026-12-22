"""core 0.8.4.20 ``-C`` row 64 — the authority at an in-process sub-dispatch.

§6.2, §5.2 state (b), §6.8: a sub-dispatch runs under the capability the dispatching handler
supplied, else its own grant, and never the propagated caller capability. Read the other way a
handler whose grant does not cover a path acts there with its caller's authority — the
confused-deputy escalation §6.8 forbids, invisible on the wire.

The caller holds ``open_grants`` (it covers every put). The handler sub-dispatches a
``system/tree`` ``put``:

- (a) its grant covers nothing, it supplies nothing → ``403 capability_denied``, nothing written.
  PLANT: the pre-0.8.4.20 fallback to the caller's capability turns this 200.
- (a) control: its grant covers the path, it supplies nothing → 200.
- (b) its grant covers nothing, it supplies the caller's capability → 200.
"""

from __future__ import annotations

from entity_core.peer import (
    Entity,
    HandlerContext,
    HandlerSpec,
    Identity,
    Outcome,
    Peer,
    dial,
    empty_params,
    listen,
    response_status,
)


def _seed(b: int) -> bytes:
    return bytes([b] * 32)


def _sub_dispatch(seed: int, internal_scope: list | None, supply_caller: bool) -> tuple[int, bool]:
    """(the sub-dispatch's status, whether the put landed)."""
    responder = Peer(_seed(seed), open_grants=True)
    initiator = Identity.of_seed(_seed(seed + 1))
    target = "app/row64/out"
    seen: list[int] = []

    def body(ctx: HandlerContext) -> Outcome:
        put = Entity.make("system/tree/put-request",
                          {"entity": Entity.make("primitive/any", {"v": 1}).to_cbor()})
        out = ctx.dispatch_execute(
            "system/tree", "put", put, target=target,
            capability=ctx.caller_capability if supply_caller else None,
        )
        seen.append(out.status)
        return Outcome.ok(Entity.make("primitive/any", {}))

    responder.register_handler(
        HandlerSpec("app/row64", "row64", operations=["go"], internal_scope=internal_scope), body,
    )
    ln = listen(responder, 0)
    try:
        cc = dial("127.0.0.1", ln.port)
        try:
            cc.handshake(initiator)
            r = cc.execute(initiator, f"/{cc.remote_peer_id}/app/row64", "go", empty_params())
            assert r is not None and response_status(r) == 200, "the caller reaches the handler"
        finally:
            cc.close()
    finally:
        ln.close()
    assert len(seen) == 1
    landed = responder.store.get_at(f"/{responder.local_peer}/{target}") is not None
    return seen[0], landed


_COVERS = [{"handlers": {"include": ["system/tree"]},
            "resources": {"include": ["app/row64/*"]},
            "operations": {"include": ["put"]}}]


def test_row64_a_supplying_nothing_runs_under_the_handlers_grant_never_the_callers() -> None:
    assert _sub_dispatch(171, None, supply_caller=False) == (403, False)


def test_row64_a_control_the_handlers_grant_covers_it() -> None:
    assert _sub_dispatch(173, _COVERS, supply_caller=False) == (200, True)


def test_row64_b_a_supplied_caller_capability_is_the_sub_dispatchs_authority() -> None:
    assert _sub_dispatch(175, None, supply_caller=True) == (200, True)
