(* Core proposal C DRAFTs 6 and 7 (post-0.8.3.30, 2026-10-26), the deltas from DRAFT 5 that
   test/m1_c5.ml (re-pointed in place) does not already drive. Read off the proposal's item
   3c and §6 text and core §6.3, never off the oracle or another peer.

     C6-HELD    §6 "Held is visible retention": T bound at a path, the binding deleted, then
                keep of a genuine signature over T -> 404 target_not_held, though T is still
                in the content store (§6.3: removal leaves the entity there). Control: T
                bound at a second path as well -> 200.
     C6-REMOVE  core §6.3: "When `entity` is absent or null: removes the binding at the
                path. The entity remains in the content store." -> 200 and a system/hash
                ZERO_HASH (0.8.4.20 §6.3, -M; system/tree/put-result {removed: true}
                until 2026-12-22), the binding gone, the entity still
                in the content store, a tree "deleted" event; an unbound path -> 404
                not_found (A-K41-1, the reference's reading). Controls: CAS
                (expected_hash) and the caller-path check still come first.
     C6-KT      item 3c step c: a key_type the peer cannot verify -> 400
                unsupported_key_type (ML-DSA-65, SLH-DSA-SHA2-128s; Ed448 is C5-SHAPE's
                row), nothing stored.
   RE-POINTED 2026-11-09 (0.8.3.32 X-2): C6-HELD and C6-KT ask the peer's OWN keep road
   (M1_c5.keep_call -> Peer.signature_keep_own), where held is still "bound at a path or
   retained" and any signer is kept. BEFORE (until 2026-11-09, X-2): over the wire, by a
   caller who is not the signer, with no resource -- the withdrawn remote rule. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row = M1_c5.row

(* ── C6-HELD ────────────────────────────────────────────────────────────────── *)
let c6_held ~check =
  let fx = M1_c5.setup ~meets:(Identity.of_seed (String.make 32 '\x93')) '\x91' in
  let p = M1_c5.p_of fx in
  let st = p.Peer.store in
  let s = Identity.of_seed (String.make 32 '\x93') in
  let t = Model.make ~typ:"test/c6-held" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let g = Identity.sign_entity s t in
  let a = "/" ^ p.Peer.local_peer ^ "/test/held-a/" ^ Model.hex t.Model.hash
  and b = "/" ^ p.Peer.local_peer ^ "/test/held-b/" ^ Model.hex t.Model.hash in
  Store.bind st ~path:a t;
  Store.unbind st ~path:a;
  check "C6-HELD ANTECEDENT: removing T's only binding left T in the content store"
    (Store.get_by_hash st t.Model.hash <> None);
  row ~check "C6-HELD keep after T's only binding was deleted (T still in the content store)"
    (fst (M1_c5.keep_of fx g s.Identity.peer_entity)) (404, "target_not_held");
  check "C6-HELD ... nothing at the pointer" (Store.hash_at st ~path:(M1_c5.ptr s.Identity.peer_id t) = None);
  Store.bind st ~path:a t;
  Store.bind st ~path:b t;
  Store.unbind st ~path:a;
  row ~check "C6-HELD control: T still bound at a second path" (fst (M1_c5.keep_of fx g s.Identity.peer_entity)) (200, "");
  check "C6-HELD control: ... the pointer holds it" (Store.hash_at st ~path:(M1_c5.ptr s.Identity.peer_id t) = Some g.Model.hash)

(* ── C6-REMOVE ──────────────────────────────────────────────────────────────── *)

(* One tree:put at [path] by C under [cap] with a system/tree/put-request whose data is
   [members]. *)
let put_req (p : Peer.t) (c : Identity.t) conn (cap, capsig) path members =
  let params = Model.make ~typ:"system/tree/put-request" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) members)) in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text "c6"); (Cbor.Text "uri", Cbor.Text "system/tree");
           (Cbor.Text "operation", Cbor.Text "put"); (Cbor.Text "author", Cbor.Bytes c.Identity.identity_hash);
           (Cbor.Text "audience", Cbor.Text p.Peer.local_peer);
           (Cbor.Text "capability", Cbor.Bytes cap.Model.hash);
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ path ]) ]);
           (Cbor.Text "params", Model.to_cbor params) ])
  in
  let esig = Identity.sign_entity c exec in
  let env =
    Peer.dispatch p conn
      { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] }
  in
  let removed =
    match env with
    | Some e -> (
        match Option.map Model.of_cbor (Model.field e.Model.root "result") with
        | Some r when r.Model.typ = "system/hash" -> r.Model.data = Cbor.Bytes (String.make 33 '\000')
        | _ -> false
        | exception _ -> false)
    | None -> false
  in
  (M1_rev4.status_code env, removed)

let c6_remove ~check =
  let p, c, conn, cap, capsig = M1_c.setup '\x95' M1_c.all in
  let st = p.Peer.store in
  let deleted = ref [] in
  Store.register_tree_consumer st (fun ev -> if ev.Store.event_type = "deleted" then deleted := ev.Store.path :: !deleted);
  let t = Model.make ~typ:"test/c6-remove" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let path = "/" ^ p.Peer.local_peer ^ "/test/remove/" ^ Model.hex t.Model.hash in
  List.iter
    (fun (name, members) ->
      Store.bind st ~path t;
      deleted := [];
      let ans, removed = put_req p c conn (cap, capsig) path members in
      row ~check ("C6-REMOVE put with entity " ^ name ^ " at a bound path") ans (200, "");
      check ("C6-REMOVE ... answers a system/hash ZERO_HASH (entity " ^ name ^ ")") removed;
      check ("C6-REMOVE ... the binding is gone (entity " ^ name ^ ")") (Store.hash_at st ~path = None);
      check ("C6-REMOVE ... the entity remains in the content store (entity " ^ name ^ ")")
        (Store.get_by_hash st t.Model.hash <> None);
      check ("C6-REMOVE ... a tree \"deleted\" event fired for the path (entity " ^ name ^ ")") (!deleted = [ path ]);
      row ~check ("C6-REMOVE the same removal at the now-unbound path (entity " ^ name ^ ")")
        (fst (put_req p c conn (cap, capsig) path members)) (404, "not_found"))
    [ ("absent", []); ("null", [ ("entity", Cbor.Null) ]) ];
  (* controls: CAS and the caller-path check come before the removal *)
  Store.bind st ~path t;
  row ~check "C6-REMOVE control: removal with a non-matching expected_hash"
    (fst (put_req p c conn (cap, capsig) path [ ("expected_hash", Cbor.Bytes ("\x00" ^ String.make 32 '\x01')) (* -41-A Z2: re-pointed to a well-formed 0x00 hash; 33 x 0x01 is an unrun format *) ])) (409, "hash_mismatch");
  check "C6-REMOVE control: ... the binding stays" (Store.hash_at st ~path = Some t.Model.hash);
  row ~check "C6-REMOVE control: removal with the matching expected_hash"
    (fst (put_req p c conn (cap, capsig) path [ ("expected_hash", Cbor.Bytes t.Model.hash) ])) (200, "");
  Store.bind st ~path t;
  let narrow =
    Peer.mint_token p ~grantee_hash:c.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/*" ] ] ()
  in
  row ~check "C6-REMOVE control: removal under a cap NOT covering the path"
    (fst (put_req p c conn narrow path [])) (403, "capability_denied");
  check "C6-REMOVE control: ... the binding stays" (Store.hash_at st ~path = Some t.Model.hash)

(* ── C6-KT ──────────────────────────────────────────────────────────────────── *)
let c6_kt ~check =
  let fx = M1_c5.setup '\x97' in
  let p = M1_c5.p_of fx in
  let st = p.Peer.store in
  let s = Identity.of_seed (String.make 32 '\x99') in
  let t = Model.make ~typ:"test/c6-kt" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  M1_c5.hold p t;
  let g = Identity.sign_entity s t in
  List.iter
    (fun kt ->
      let id = Model.make ~typ:"system/peer"
          (Cbor.Map [ (Cbor.Text "public_key", Cbor.Bytes s.Identity.public_key); (Cbor.Text "key_type", Cbor.Text kt) ]) in
      row ~check ("C6-KT keep with an identity of key_type " ^ kt ^ " (not verifiable here)")
        (fst (M1_c5.keep_of fx (M1_c5.relabel_field "signer" id.Model.hash g) id)) (400, "unsupported_key_type");
      check ("C6-KT ... nothing stored for it (" ^ kt ^ ")") (Store.get_by_hash st id.Model.hash = None))
    [ "ml-dsa-65"; "slh-dsa-sha2-128s" ];
  row ~check "C6-KT control: the same signature with its ed25519 identity"
    (fst (M1_c5.keep_of fx g s.Identity.peer_entity)) (200, "")

let c6 ~check =
  c6_held ~check;
  c6_remove ~check;
  c6_kt ~check
