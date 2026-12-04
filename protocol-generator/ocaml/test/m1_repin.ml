(* M1 re-pin to go 03e8b27 (2026-10-15): the three items go's oracle carries there.

   C-10 (core post-0.8.3.25 B, DRAFT 3, ruled): S-15's link is `minted_under`; `parent`
   keeps §5.5's meaning only; a presented capability that carries `minted_under` at ANY
   link is 403 capability_denied (§5.2 step 3).
   K-1 / K-2 (core channel proposal §3, DRAFT 3): the session proof names its binding
   (`channel`) and covers the declaration entity it is sent with (`declarations`). A
   mismatch is a failed proof; since the fold (0.8.3.27 §4.6) so is an ABSENT field (until
   then absence was accepted: A-79, emit first, enforce later).
     P-K1 accept an absent field again                          -> "K-1/K-2 absence is refused" rows

   PLANTS (each must redden a named row):
     C10  drop the minted_under arm from Capability.chain_verdict -> "C-10 leaf", "C-10 ancestor"
          (since PROPOSAL-POST-0.8.3.33-A DRAFT 1 the arm is Capability.walk_minted_under, and
          these two rows hold by its clause 3: some_hash is not held. Measured 2026-11-12: a
          plant that skips an unheld minted_under turns both red.)
     K1r  drop the channel test from proof_names_its_session      -> "K-1 responder refuses"
     K2r  drop the declarations test                              -> "K-2 responder refuses", "K-2 initiator ends" *)

open Entitycore_codec
open M1_rules

let row ~check name got want = check (name ^ " -> " ^ want) (String.equal got want)
let sc (st, code) = if st = 200 then "200" else Printf.sprintf "%d %s" st code
let h (i : Identity.t) = i.Identity.identity_hash
let lpe (p : Peer.t) = p.Peer.identity.Identity.peer_entity
let some_hash = "\x00" ^ String.make 32 '\x07'

let c10 ~check =
  let p = M1_rev14.fresh '\xc1' in
  let c = Identity.of_seed (String.make 32 '\xc2') in
  let cc = establish p c in
  let echo cap_l = sc (M1_rev11.wire p cc ~by:c ~cap_h:(List.hd cap_l).Model.hash (cap_l @ [ lpe p ])) in
  let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:all_grants () in
  row ~check "C-10 control: a token with no minted_under" (echo [ k; ks ]) "200";
  let km, kms = Peer.mint_token p ~grantee_hash:(h c) ~grants:all_grants ~minted_under:some_hash () in
  row ~check "C-10 leaf: a presented token carrying minted_under" (echo [ km; kms ]) "403 capability_denied";
  let child, childs = M1_rev11.tok ~parent:k c (h c) in
  row ~check "C-10 ancestor control: a delegated child of a plain root" (echo [ child; childs; k; ks ]) "200";
  let childm, childms = M1_rev11.tok ~parent:km c (h c) in
  row ~check "C-10 ancestor: a child whose ROOT carries minted_under" (echo [ childm; childms; km; kms ])
    "403 capability_denied";
  (* register within the caller's grant: the handler grant is minted_under that token, no parent. *)
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:M1_rev14.reg_grants () in
  check "C-10 register within the caller's grant -> 200"
    (M1_rev14.register p cc ~by:c ~cap:(tk, tks) "app/c10/a" = (200, ""));
  check "C-10 ... the handler grant's minted_under is the presented token, and it has no parent"
    (match M1_rev14.grant_entity p "app/c10/a" with
     | Some g -> Model.bytes_field g "minted_under" = Some tk.Model.hash && Model.field g "parent" = None
     | None -> false)

(* The initiator's authenticate, its proof built with the given K-1/K-2 fields. *)
let authenticate (p : Peer.t) (who : Identity.t) ?channel ~declarations () =
  let conn = Peer.new_conn () in
  let params = Sess.auth_params who in
  let exec = Sess.connect_exec "authenticate" params in
  let declarations = match declarations with `Own -> Some params.Model.hash | `Other -> Some some_hash | `Absent -> None in
  let pr = Peer.session_proof ?channel ?declarations ~role:"initiator" ~peer_id:who.Identity.peer_id ~binding:conn.Peer.binding () in
  let sg = Identity.sign_entity who pr in
  sc (Sess.code_of (Peer.connect_handler p conn exec ~included:(inc [ who.Identity.peer_entity; pr; sg ])))

(* A responder's first frame by [id] over [binding], its proof built with the given fields. *)
let first_frame (id : Identity.t) ~binding ?channel ~declarations () =
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         [ (Cbor.Text "peer_id", Cbor.Text id.Identity.peer_id);
           (Cbor.Text "protocols", Cbor.Array [ Cbor.Text "entity-core/1.0" ]);
           (Cbor.Text "timestamp", Cbor.Uint (Peer.now_ms ())) ])
  in
  let declarations = match declarations with `Own -> Some hello.Model.hash | `Other -> Some some_hash | `Absent -> None in
  let pr = Peer.session_proof ?channel ?declarations ~role:"responder" ~peer_id:id.Identity.peer_id ~binding () in
  { Model.root = hello; included = inc [ id.Identity.peer_entity; pr; Identity.sign_entity id pr ] }

let k12 ~check =
  let p = M1_rev14.fresh '\xc5' in
  let who = Identity.of_seed (String.make 32 '\xc6') in
  let ff = Peer.first_frame p (Peer.new_conn ()) in
  let proof = Peer.the_proof ff.Model.included in
  check "K-1 the responder's proof names its binding, channel = \"ecs\""
    (match proof with Some pr -> Model.field pr "channel" = Some (Cbor.Text "ecs") | None -> false);
  check "K-2 the responder's proof covers its hello, declarations = the hello's content hash"
    (match proof with Some pr -> Model.field pr "declarations" = Some (Cbor.Bytes ff.Model.root.Model.hash) | None -> false);
  row ~check "K-1/K-2 ANTECEDENT: authenticate naming ecs and covering its params"
    (authenticate p who ~channel:"ecs" ~declarations:`Own ()) "200";
  row ~check "K-1 responder refuses a proof naming another binding"
    (authenticate p who ~channel:"tls13" ~declarations:`Own ()) "401 authentication_failed";
  row ~check "K-2 responder refuses a proof covering other declarations"
    (authenticate p who ~channel:"ecs" ~declarations:`Other ()) "401 authentication_failed";
  (* Until the fold: "K-1/K-2 absence is accepted (A-79 not ruled) -> 200". The fold
     (§4.6, 0.8.3.27) refuses a proof without `channel` and `declarations`, on every
     binding, so the row is re-pointed and split by field. *)
  row ~check "K-1/K-2 absence is refused (the fold): no channel" (authenticate p who ~declarations:`Own ())
    "401 authentication_failed";
  row ~check "K-1/K-2 absence is refused (the fold): no declarations"
    (authenticate p who ~channel:"ecs" ~declarations:`Absent ()) "401 authentication_failed";
  row ~check "K-1/K-2 absence is refused (the fold): neither" (authenticate p who ~declarations:`Absent ())
    "401 authentication_failed";
  let b = String.make 32 'k' in
  let v env = match Peer.verify_first_frame ~expect:who.Identity.peer_id ~binding:b env with Ok _ -> "ok" | Error _ -> "end" in
  row ~check "K-1/K-2 initiator ANTECEDENT: a first frame naming ecs and covering its hello"
    (v (first_frame who ~binding:b ~channel:"ecs" ~declarations:`Own ())) "ok";
  row ~check "K-1 initiator ends on a proof naming another binding"
    (v (first_frame who ~binding:b ~channel:"tls13" ~declarations:`Own ())) "end";
  row ~check "K-2 initiator ends on a proof covering other declarations"
    (v (first_frame who ~binding:b ~channel:"ecs" ~declarations:`Other ())) "end";
  row ~check "K-1/K-2 initiator ends on absence (the fold): no channel"
    (v (first_frame who ~binding:b ~declarations:`Own ())) "end";
  row ~check "K-1/K-2 initiator ends on absence (the fold): no declarations"
    (v (first_frame who ~binding:b ~channel:"ecs" ~declarations:`Absent ())) "end";
  row ~check "K-1/K-2 initiator ends on absence (the fold): neither"
    (v (first_frame who ~binding:b ~declarations:`Absent ())) "end";
  (* The peer's own authenticate envelope emits both, and its own responder accepts it. *)
  let env = Peer.authenticate_envelope ~identity:who ~binding:"x" () in
  check "K-1/K-2 the peer's own authenticate proof names ecs and covers its params"
    (match Peer.the_proof env.Model.included, Peer.params_of env.Model.root with
     | Some pr, Some params ->
         Model.field pr "channel" = Some (Cbor.Text "ecs") && Model.field pr "declarations" = Some (Cbor.Bytes params.Model.hash)
     | _ -> false)

let repin ~check =
  c10 ~check;
  k12 ~check
