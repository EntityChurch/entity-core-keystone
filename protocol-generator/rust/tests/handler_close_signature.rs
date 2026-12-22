//! Closing an in-process handler unbinds its handler, interface and grant, and NOT the
//! grant's signature (core §6.13(a): `unregister` *"removes no signature"*; the peer
//! contract's `install.remove`). Two grants of identical content share one hash and so one
//! `system/signature/{hash}`; removing it at one close left the other grant unsigned, its
//! dispatch `403 permission_denied` (2026-12-21, found at the typescript peer, where it
//! failed the peer contract's install.consumer cases in about a third of runs).

use std::sync::Arc;

use entity_core_protocol::peer::model::{self, hex, Entity};
use entity_core_protocol::peer::{
    CreateOptions, HandlerContext, HandlerResult, HandlerSpec, OperationSpec, Peer, PeerConfig,
    SeedPolicy,
};
use entity_core_protocol::value::Value;

#[test]
fn close_unbinds_the_grant_and_keeps_its_signature() {
    let p = Arc::new(Peer::create_with(
        CreateOptions { seed: [0x61; 32], ..Default::default() },
        PeerConfig::default().seed_policy(SeedPolicy::debug_open()),
    ));
    let local = p.local_peer.clone();
    let scope = vec![model::map(vec![
        ("handlers", model::map(vec![("include", model::text_array(&["system/tree"]))])),
        ("resources", model::map(vec![("include", Value::Array(vec![model::text(&format!("/{local}/app/x/*"))]))])),
        ("operations", model::map(vec![("include", model::text_array(&["get"]))])),
    ])];
    let h = p
        .register_handler(
            HandlerSpec::new("app/closing", "closing").operation(OperationSpec::named("go")).internal_scope(scope),
            |_ctx: &HandlerContext<'_>| HandlerResult::ok(Entity::make("primitive/any", model::map(vec![]))),
        )
        .unwrap();
    let grant_path = format!("/{local}/system/capability/grants/app/closing");
    let grant = p.store.get_at(&grant_path).expect("precondition: a handler with a non-empty scope receives a grant");
    let sig_path = format!("/{local}/system/signature/{}", hex(&grant.hash));
    assert!(p.store.get_at(&sig_path).is_some(), "precondition: the grant is signed");

    assert!(h.close());
    assert!(p.store.get_at(&grant_path).is_none(), "the grant is unbound");
    assert!(p.store.get_at(&format!("/{local}/app/closing")).is_none(), "the handler is unbound");
    assert!(p.store.get_at(&sig_path).is_some(), "the signature is kept: another grant may share its hash");
}
