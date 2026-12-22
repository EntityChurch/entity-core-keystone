"""core 0.8.4.20 ``-C`` row 70 (with row 65) — the ceiling on an entity-native handler's
caller-behalf act.

§6.1, §6.8 row 1: an entity-native handler that acts on its caller's behalf (it supplies the
caller's capability) is bounded by the caller's capability AND by its serve bound: ``max_scope``
when declared, its own grant when not, matched on grants in the local frame, never type-tested.

Own grant G = ``app/g/*``, ``max_scope`` M = ``app/m/*``; the caller holds ``open_grants``.

1. a caller-behalf put inside M and outside G → admitted (200);
2. control: a path the caller covers and M does not → refused (403);
3. control: the same handler with no ``max_scope``, inside M → refused (the ceiling is G).

PLANT: without the ceiling, (2) and (3) answer 200.
"""

from __future__ import annotations

from entity_core.peer import (
    Entity,
    Identity,
    Outcome,
    Peer,
    dial,
    empty_params,
    listen,
    resource_target,
    response_result,
    response_status,
)


def _seed(b: int) -> bytes:
    return bytes([b] * 32)


def _evaluator(req, ctx):
    if req.expression.type != "test/put-as-caller":
        return None
    put = Entity.make("system/tree/put-request",
                      {"entity": Entity.make("primitive/any", {"v": 1}).to_cbor()})
    out = ctx.dispatch_execute("system/tree", "put", put, target=req.expression.text("target"),
                               capability=ctx.caller_capability)
    return Outcome.ok(Entity.make("primitive/any", {"status": out.status}))


def _grant(resource: str) -> dict:
    return {"handlers": {"include": ["system/tree"]}, "resources": {"include": [resource]},
            "operations": {"include": ["put"]}}


def test_row70_an_entity_native_handlers_caller_behalf_act_is_ceilinged_by_its_serve_bound() -> None:
    responder = Peer(_seed(181), open_grants=True)
    responder.set_expression_evaluator(_evaluator)
    initiator = Identity.of_seed(_seed(182))
    ln = listen(responder, 0)
    try:
        cc = dial("127.0.0.1", ln.port)
        try:
            cc.handshake(initiator)
            base = "/" + cc.remote_peer_id

            def exe(path: str, op: str, params: Entity, res=None):
                r = cc.execute(initiator, base + "/" + path, op, params, res)
                assert r is not None
                return r

            def register(pattern: str, at: str, max_scope: bool) -> None:
                body_path = "app/bodies/" + pattern.replace("/", "-")
                body = Entity.make("test/put-as-caller", {"target": at})
                put = Entity.make("system/tree/put-request", {"entity": body.to_cbor()})
                assert response_status(exe("system/tree", "put", put, resource_target(base + "/" + body_path))) == 200
                manifest = {"name": pattern, "expression_path": body_path, "internal_scope": [_grant("app/g/*")]}
                if max_scope:
                    manifest["max_scope"] = [_grant("app/m/*")]
                req = Entity.make("system/handler/register-request", {"manifest": manifest})
                r = exe("system/handler", "register", req, resource_target(base + "/system/handler/" + pattern))
                assert response_status(r) == 200, response_result(r)

            def sub(pattern: str):
                return response_result(exe(pattern, "run", empty_params())).field("status")

            register("app/r70in", "app/m/x", True)
            register("app/r70out", "app/c/x", True)
            register("app/r70nomax", "app/m/y", False)
            assert (sub("app/r70in"), sub("app/r70out"), sub("app/r70nomax")) == (200, 403, 403)
        finally:
            cc.close()
    finally:
        ln.close()
    local = responder.local_peer
    assert responder.store.get_at(f"/{local}/app/m/x") is not None
    assert responder.store.get_at(f"/{local}/app/c/x") is None
    assert responder.store.get_at(f"/{local}/app/m/y") is None
