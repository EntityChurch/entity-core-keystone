(* Post-0.8.3.25 core proposal REVISIONS 5 + 6 (the proposal text at revision 6), the
   eight items of the rev 5/6 M1 build:

     V  (S-6 / L-18 / S-8)  validity codes: 403 capability_expired / capability_not_yet_valid
                            / capability_revoked; S-8's one predicate with the declared skew
                            S = 30 s (S <= S_MAX = 300 s) on max(F, R), R a build-time constant;
                            order: chain, scope, expiry BEFORE revocation.
     U  (rev 5 §6.2/§6.13)  unregister removes no signature.
     W  (rev 5/6 §3.6)      the withdrawal record {token, signer, revoked_at, expires_at?,
                            charged_to?}, readable by tree:get at its path (the A1 trace row).
     M  (S-7 rev 5/6)       a marker's expires_at is the EARLIEST on the target's chain; a
                            case-(b) marker carries charged_to (the root grantee).
     K  (S-9)               peer key revocation: accepted from any envelope's `included`,
                            retained by authority (bound / bounded cache), enforced at
                            authenticate (401), on requests (403), on chains
                            (capability_revoked) and on live sessions; grow-only subtree;
                            deny entries.
     G  (S-7 rev 6, M6)     a multi-granter root's `audience` (system/hash): required, a
                            member of signers, the local peer's system/peer, local signed.
     Q  (S-7 rev 5/6)       quota charged to the chain's ROOT GRANTEE (per-revoker sub-limit
                            kept); the held group at multi-granters/{hex}; a pre-threshold
                            withdrawal (root not valid HERE) needs the held group and is
                            charged to its constituent; counts rebuilt after a restart.
     N  (S-7 rev 6)         the K-of-N count is over the signatures in `included`.

   Every row drives the real section 6.5 chain through [Peer.dispatch] on an ESTABLISHED
   connection unless it names a function. *)

open Entitycore_codec
open M1_rules
open M1_rev4

let now () = Peer.now_ms ()

(* One signed EXECUTE by [by] over [conn]. *)
let wire (p : Peer.t) conn ~(by : Identity.t) ?(uri = "system/validate/echo") ?(op = "echo") ?params ?target ?cap_h
    (inc_l : Model.entity list) =
  let params = match params with Some e -> e | None -> Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]) in
  let resource = Option.map (fun t -> Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text t ]) ]) target in
  let exec =
    Wire.make_execute ~request_id:(Printf.sprintf "r56-%Ld" (now ())) ~uri ~operation:op ~params ?resource ~author:(h by)
      ?capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let tok ?parent ?(extra = []) ?(grants = all_grants) (granter : Identity.t) (grantee_h : string) =
  let t =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes (h granter)); (Cbor.Text "grantee", Cbor.Bytes grantee_h);
            (Cbor.Text "grants", Cbor.Array grants) ]
          @ (match parent with Some (p : Model.entity) -> [ (Cbor.Text "parent", Cbor.Bytes p.Model.hash) ] | None -> [])
          @ extra))
  in
  (t, Identity.sign_entity granter t)

let u64 k v = (Cbor.Text k, Cbor.Uint v)

let case_a_revoke (p : Peer.t) ?(included = []) (token : Model.entity) =
  ignore
    (Peer.capability_handler p ~included:(inc included)
       (Wire.make_execute ~request_id:"r56a" ~uri:"system/capability" ~operation:"revoke"
          ~params:(revoke_params token.Model.hash) ~author:(h p.Peer.identity) ())
       ~caller_cap:None)

(* ── V -- validity codes (S-6, L-18, S-8) ─────────────────────────────────────── *)
let v ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xb2') in
  let cc = establish p c in
  let use ?(g = all_grants) extra = let t, s = tok ~grants:g ~extra l (h c) in wire p cc ~by:c ~cap_h:t.Model.hash [ t; s; l.Identity.peer_entity ] in
  let n = now () in
  let expired = (403, "capability_expired") and nyv = (403, "capability_not_yet_valid") and revoked = (403, "capability_revoked") in
  row ~check "V1 ANTECEDENT: a valid capability (created now, expires +1h) -> echo 200" (use [ u64 "created_at" n; u64 "expires_at" (Int64.add n 3_600_000L) ]) ok200;
  row ~check "V2 expires_at 60 s ago (past end + S) -> 403 capability_expired" (use [ u64 "created_at" (Int64.sub n 120_000L); u64 "expires_at" (Int64.sub n 60_000L) ]) expired;
  row ~check "V3 expires_at 10 s ago (within S = 30 s) -> 200" (use [ u64 "created_at" (Int64.sub n 120_000L); u64 "expires_at" (Int64.sub n 10_000L) ]) ok200;
  row ~check "V4 created_at 120 s ahead (below start - S) -> 403 capability_not_yet_valid" (use [ u64 "created_at" (Int64.add n 120_000L) ]) nyv;
  row ~check "V5 not_before 120 s ahead -> 403 capability_not_yet_valid" (use [ u64 "created_at" n; u64 "not_before" (Int64.add n 120_000L) ]) nyv;
  row ~check "V6 created_at 10 s ahead (within S) -> 200" (use [ u64 "created_at" (Int64.add n 10_000L) ]) ok200;
  row ~check "V7 an empty interval (created_at = expires_at = now, ttl_ms 0) -> 403 capability_expired" (use [ u64 "created_at" n; u64 "expires_at" n ]) expired;
  let x = Identity.of_seed (String.make 32 '\xb3') in
  let root, rs = tok ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] l (h x) in
  let leaf, ls = tok ~parent:root ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] x (h c) in
  row ~check "V8 a delegated chain whose links expired -> 403 capability_expired"
    (wire p cc ~by:c ~cap_h:leaf.Model.hash [ root; rs; leaf; ls; l.Identity.peer_entity; x.Identity.peer_entity ]) expired;
  let rv, rvs = tok ~extra:[ u64 "created_at" (Int64.add n 1L) ] l (h c) in
  let use_rv () = wire p cc ~by:c ~cap_h:rv.Model.hash [ rv; rvs; l.Identity.peer_entity ] in
  row ~check "V9 ANTECEDENT: the capability serves before it is revoked" (use_rv ()) ok200;
  case_a_revoke p rv;
  row ~check "V9 the same capability after revoke -> 403 capability_revoked (L-18)" (use_rv ()) revoked;
  let narrow = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] in
  let os, oss = tok ~grants:narrow ~extra:[ u64 "created_at" (Int64.add n 2L) ] l (h c) in
  case_a_revoke p os;
  row ~check "V10 out of scope AND revoked -> 403 capability_denied (scope before revocation)"
    (wire p cc ~by:c ~cap_h:os.Model.hash [ os; oss; l.Identity.peer_entity ]) denied;
  let ex, exs = tok ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] l (h c) in
  case_a_revoke p ex;
  row ~check "V11 expired AND revoked -> 403 capability_expired (expiry before revocation)"
    (wire p cc ~by:c ~cap_h:ex.Model.hash [ ex; exs; l.Identity.peer_entity ]) expired;
  let r2, r2s = tok ~extra:[ u64 "created_at" (Int64.add n 3L) ] l (h x) in
  let lf, lfs = tok ~parent:r2 x (h c) in
  let use_lf () = wire p cc ~by:c ~cap_h:lf.Model.hash [ r2; r2s; lf; lfs; l.Identity.peer_entity; x.Identity.peer_entity ] in
  row ~check "V12 ANTECEDENT: the delegated leaf serves" (use_lf ()) ok200;
  case_a_revoke p r2;
  row ~check "V12 a marker on the ROOT link revokes the leaf -> 403 capability_revoked" (use_lf ()) revoked;
  let a = Identity.of_seed (String.make 32 '\xb4') and b = Identity.of_seed (String.make 32 '\xb5') in
  let gr, grs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:c ~extra:[ u64 "created_at" (Int64.add n 4L) ] [ l; a ] in
  let peers = [ l.Identity.peer_entity; a.Identity.peer_entity; b.Identity.peer_entity; c.Identity.peer_entity ] in
  let use_gr () = wire p cc ~by:c ~cap_h:gr.Model.hash (peers @ (gr :: grs)) in
  row ~check "V13 ANTECEDENT: the 2-of-3 root serves" (use_gr ()) ok200;
  row ~check "V13 A withdraws (case b)" (send p (establish p a) ~by:a ~cap_h:gr.Model.hash ~token_h:gr.Model.hash (peers @ (gr :: grs))) ok200;
  row ~check "V13 the root below threshold after the withdrawal -> 403 capability_revoked" (use_gr ()) revoked;
  (* S-8's predicate as a function, on explicit clocks (K-24). *)
  let s = Capability.skew_ms in
  check "V14 S = 30 s, S <= S_MAX = 300 s" (s = 30_000L && Capability.s_max_ms = 300_000L && Int64.compare s Capability.s_max_ms <= 0);
  check "V14 R's initial value is a build time, never 0" (Int64.compare Capability.r_initial_ms 1_700_000_000_000L > 0);
  let link_iv st en = Model.make ~typ:"system/capability/token" (Cbor.Map ([ u64 "created_at" st ] @ match en with Some e -> [ u64 "expires_at" e ] | None -> [])) in
  let at f r li = Capability.temporal_at ~f ~r li in
  let st = 2_000_000_000_000L and en = 2_000_000_600_000L in
  let li = link_iv st (Some en) in
  check "V15 F = end + S - 1 -> valid" (at (Int64.sub (Int64.add en s) 1L) 0L li = `Valid);
  check "V15 F = end + S -> expired" (at (Int64.add en s) 0L li = `Expired);
  check "V15 F = start - S - 1 -> not yet valid" (at (Int64.sub (Int64.sub st s) 1L) 0L li = `Not_yet_valid);
  check "V15 F = start - S -> valid" (at (Int64.sub st s) 0L li = `Valid);
  check "V15 R >= end + S expires a link whatever F says (max(F, R))" (at st (Int64.add en s) li = `Expired);
  check "V15 start = end (ttl_ms 0) -> expired at every F" (at st 0L (link_iv st (Some st)) = `Expired);
  check "V15 no expires_at -> never expired" (at Int64.max_int 0L (link_iv st None) = `Valid)

(* ── U -- unregister removes no signature (rev 5) ─────────────────────────────── *)
let u ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb6') ~open_grants:false ~conformance:true () in
  check "U0 ANTECEDENT: app/u registers" (register_demo p "app/u" [] = 200);
  let g = at p (grant_path p "app/u") in
  let sp = match g with Some g -> sig_path p g | None -> "" in
  check "U0 the grant and its signature are bound" (g <> None && at p sp <> None);
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "unregister");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "system/handler/app/u" ]) ]) ])
  in
  check "U1 unregister app/u -> 200" ((Peer.handlers_handler p exec).Peer.status = 200);
  check "U1 the manifest, the interface and the grant are unbound"
    (at p (abs p "app/u") = None && at p (abs p "system/handler/app/u") = None && at p (grant_path p "app/u") = None);
  check "U2 the grant's signature is STILL bound (unregister removes no signature)" (at p sp <> None)

(* ── W -- the withdrawal record, and the A1 trace ─────────────────────────────── *)
let wd ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb7') ~open_grants:true ~conformance:true () in
  let l = p.Peer.identity in
  let a, bb, g = match ids '\xb8' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; bb; g ] in
  let exp = Int64.add (now ()) 3_600_000L in
  let r, rsigs = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ u64 "expires_at" exp ] [ l; a ] in
  let ca = establish p a in
  row ~check "W1 A withdraws from a valid 2-of-3 root" (send p ca ~by:a ~cap_h:r.Model.hash ~token_h:r.Model.hash (peers @ (r :: rsigs))) ok200;
  (* A1: what a tree:get of that exact path answers, over the wire. *)
  let rel = "system/capability/withdrawals/" ^ Model.hex r.Model.hash ^ "/" ^ Model.hex (h a) in
  let reader = Identity.of_seed (String.make 32 '\xb9') in
  let cap, capsig = Peer.mint_token p ~grantee_hash:(h reader) ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  let exec =
    Wire.make_execute ~request_id:"w" ~uri:"system/tree" ~operation:"get" ~params:Wire.empty_params
      ~resource:(Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text rel ]) ]) ~author:(h reader) ~capability:cap.Model.hash ()
  in
  let got =
    match Peer.dispatch p (establish p reader)
            { Model.root = exec; included = inc [ cap; capsig; l.Identity.peer_entity; reader.Identity.peer_entity; Identity.sign_entity reader exec ] } with
    | Some env when Model.uint_field env.Model.root "status" = Some 200L -> Option.map Model.of_cbor (Model.field env.Model.root "result")
    | _ -> None
  in
  check "W2 (A1) tree:get of withdrawals/{hex root}/{hex signer} answers 200 a system/capability/withdrawal"
    (match got with Some e -> e.Model.typ = "system/capability/withdrawal" | None -> false);
  let f k = Option.bind got (fun e -> Model.field e k) in
  check "W2 its token is the root and its signer the withdrawing constituent"
    (f "token" = Some (Cbor.Bytes r.Model.hash) && f "signer" = Some (Cbor.Bytes (h a)) && (match f "revoked_at" with Some (Cbor.Uint _) -> true | _ -> false));
  check "W3 expires_at is the root's, copied by the handler" (f "expires_at" = Some (Cbor.Uint exp));
  check "W4 charged_to is the root grantee (a withdrawal from a root valid here)" (f "charged_to" = Some (Cbor.Bytes (h g)));
  let r2, r2s = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 9L ] [ l; a ] in
  row ~check "W5 A withdraws from a root with no expires_at" (send p ca ~by:a ~cap_h:r2.Model.hash ~token_h:r2.Model.hash (peers @ (r2 :: r2s))) ok200;
  check "W5 ... and the withdrawal carries no expires_at"
    (match at p (withdrawal_path p r2.Model.hash (h a)) with Some e -> Model.field e "expires_at" = None | None -> false)

(* ── M -- the marker's expires_at and charged_to ──────────────────────────────── *)
let m ~check =
  let p = Peer.create ~seed:(String.make 32 '\xba') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, z = match ids '\xbb' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let n = now () in
  let e1 = Int64.add n 3_600_000L and e2 = Int64.add n 7_200_000L in
  let root, rs = tok ~extra:[ u64 "created_at" n; u64 "expires_at" e1 ] l (h x) in
  (* l1 expires LATER than its parent: not attenuated, but case (b) does not read attenuation. *)
  let l1, s1 = tok ~parent:root ~extra:[ u64 "created_at" n; u64 "expires_at" e2 ] x (h y) in
  let l2, s2 = tok ~parent:l1 y (h z) in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity; root; rs; l1; s1; l2; s2 ] in
  let cx = establish p x in
  row ~check "M1 X revokes l1 (expires e2) under the root (expires e1 < e2)" (send p cx ~by:x ~cap_h:l1.Model.hash ~token_h:l1.Model.hash base) ok200;
  let mk th k = Option.bind (at p (marker_path p th)) (fun e -> Model.field e k) in
  check "M1 the marker's expires_at is the EARLIEST on the chain (e1, the root's)" (mk l1.Model.hash "expires_at" = Some (Cbor.Uint e1));
  row ~check "M2 X revokes l2 (no expires_at) under l1 and the root" (send p cx ~by:x ~cap_h:l2.Model.hash ~token_h:l2.Model.hash base) ok200;
  check "M2 a target with no expires_at under a chain that has one takes the chain's earliest" (mk l2.Model.hash "expires_at" = Some (Cbor.Uint e1));
  check "M3 a case-(b) marker records charged_to = the chain's ROOT grantee (X)" (mk l2.Model.hash "charged_to" = Some (Cbor.Bytes (h x)));
  let free, frees = tok ~extra:[ u64 "created_at" (Int64.add n 5L) ] l (h z) in
  case_a_revoke p ~included:[ free; frees ] free;
  check "M4 a case-(a) marker carries no charged_to" (at p (marker_path p free.Model.hash) <> None && mk free.Model.hash "charged_to" = None);
  check "M4 ... and no expires_at when no link has one" (mk free.Model.hash "expires_at" = None)

(* ── K -- peer key revocation (S-9) ───────────────────────────────────────────── *)
let rev_of ?(signer : Identity.t option) (k : Identity.t) =
  let r = Model.make ~typ:"system/peer/revocation" (Cbor.Map [ (Cbor.Text "peer", Cbor.Bytes (h k)); u64 "revoked_at" (now ()) ]) in
  let s = match signer with Some o -> Identity.sign_entity o r | None -> Identity.sign_entity k r in
  (r, s)

(* hello + authenticate through [Peer.dispatch]; answers the authenticate's status/code. *)
let auth (p : Peer.t) (who : Identity.t) =
  let conn = Peer.new_conn () in
  let ex op params =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "request_id", Cbor.Text op); (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
                  (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
  in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (Peer.random_bytes 32));
                  u64 "timestamp" (now ()); (Cbor.Text "peer_id", Cbor.Text who.Identity.peer_id) ])
  in
  ignore (Peer.dispatch p conn { Model.root = ex "hello" hello; included = [] });
  let a =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map [ (Cbor.Text "peer_id", Cbor.Text who.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes who.Identity.public_key);
                  (Cbor.Text "key_type", Cbor.Text "ed25519"); (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
  in
  status_code (Peer.dispatch p conn { Model.root = ex "authenticate" a; included = inc [ Identity.sign_entity who a; who.Identity.peer_entity ] })

let rev_path (p : Peer.t) k = abs p ("system/peer/revocations/" ^ Model.hex (h k))

let k ~check =
  let p = Peer.create ~seed:(String.make 32 '\xbc') ~open_grants:true ~conformance:true () in
  let l = p.Peer.identity in
  let fk, o, w = match ids '\xbd' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let pr401 = (401, "peer_revoked") and pr403 = (403, "peer_revoked") in
  row ~check "K1 ANTECEDENT: a fresh key authenticates" (auth p fk) ok200;
  (* A live session for F, with the close hook the transport sets. *)
  let fconn = establish p fk in
  let closed = ref false in
  fconn.Peer.close_session <- Some (fun () -> closed := true);
  let own, owns = Peer.mint_token p ~grantee_hash:(h fk) ~grants:all_grants () in
  let use_f () = wire p fconn ~by:fk ~cap_h:own.Model.hash [ own; owns; l.Identity.peer_entity ] in
  row ~check "K2 ANTECEDENT: F's request on its live session is served" (use_f ()) ok200;
  let bad, bads = rev_of ~signer:w fk in
  let oc = establish p o in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:all_grants () in
  let o_send extra = wire p oc ~by:o ~cap_h:ocap.Model.hash ([ ocap; ocaps; l.Identity.peer_entity ] @ extra) in
  ignore (o_send [ bad; bads; fk.Identity.peer_entity; w.Identity.peer_entity ]);
  row ~check "K3 a revocation of F signed by another key is ignored: F still authenticates" (auth p fk) ok200;
  check "K3 ... and F's session is untouched" (not !closed);
  (* O carries F's own revocation in the `included` of a request that is then REFUSED. *)
  let rv, rvs = rev_of fk in
  let refused = wire p oc ~by:o ~cap_h:(String.make 33 '\001') [ rv; rvs; fk.Identity.peer_entity ] in
  check "K4 ANTECEDENT: the carrying request is itself refused" (fst refused = 403);
  row ~check "K4 F's authenticate after its revocation rode in a REFUSED request -> 401 peer_revoked" (auth p fk) pr401;
  check "K5 F's live session was ended when the revocation was accepted" !closed;
  row ~check "K5 F's next request on that session is not served -> 403 peer_revoked" (use_f ()) pr403;
  check "K6 a floor-only key's revocation is NOT bound in the tree (bounded cache)" (at p (rev_path p fk) = None);
  (* Retention by authority: a key named in a policy entry -> bound. *)
  let pk = Identity.of_seed (String.make 32 '\xc0') in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ pk.Identity.peer_id))
    (Model.make ~typ:"system/capability/policy-entry" (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pk.Identity.peer_id); (Cbor.Text "grants", Cbor.Array []) ]));
  let prv, prvs = rev_of pk in
  ignore (o_send [ prv; prvs; pk.Identity.peer_entity ]);
  check "K7 a key named in a policy entry: its revocation is BOUND at system/peer/revocations/{hex}"
    (match at p (rev_path p pk) with Some e -> e.Model.hash = prv.Model.hash | None -> false);
  (* A key holding a STORED capability link (bound in this peer's tree) -> bound. *)
  let sk = Identity.of_seed (String.make 32 '\xc1') in
  let st, _ = Peer.mint_token p ~grantee_hash:(h sk) ~grants:all_grants () in
  Store.bind p.Peer.store ~path:(abs p "system/capability/grants/app/sk") st;
  let srv, srvs = rev_of sk in
  ignore (o_send [ srv; srvs; sk.Identity.peer_entity ]);
  check "K8 a key holding a stored link: its revocation is BOUND" (at p (rev_path p sk) <> None);
  (* Content-store presence is not storage. *)
  let ck = Identity.of_seed (String.make 32 '\xc2') in
  let ct, _ = Peer.mint_token p ~grantee_hash:(h ck) ~grants:all_grants () in
  Store.put_entity p.Peer.store ct;
  let crv, crvs = rev_of ck in
  ignore (o_send [ crv; crvs; ck.Identity.peer_entity ]);
  check "K9 a key whose link is only in the CONTENT STORE: not bound (cache)" (at p (rev_path p ck) = None);
  row ~check "K9 ... but still enforced: its authenticate -> 401 peer_revoked" (auth p ck) pr401;
  (* A cached key that GAINS authority here is bound ("bound if the key gains authority
     while cached"): a policy entry configured for it, or a stored link naming it. *)
  let cfg pp =
    Peer.capability_handler p
      (Wire.make_execute ~request_id:"k20" ~uri:"system/capability" ~operation:"configure"
         ~params:(Model.make ~typ:"system/capability/policy-entry"
                    (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array []) ]))
         ~author:(h l) ())
      ~caller_cap:None
  in
  check "K20 ANTECEDENT: configure a policy entry for the cached key CK -> 200" ((cfg ck.Identity.peer_id).Peer.status = 200);
  check "K20 ... and CK's cached revocation is now BOUND" (match at p (rev_path p ck) with Some e -> e.Model.hash = crv.Model.hash | None -> false);
  (* A revocation beside a chain rooted here that names the key -> bound, charged to the root grantee. *)
  let x = Identity.of_seed (String.make 32 '\xc3') and cz = Identity.of_seed (String.make 32 '\xc4') in
  let root, rs = tok l (h x) in
  let leaf, ls = tok ~parent:root x (h cz) in
  let czc = establish p cz in
  let xc = establish p x in   (* X's live session, opened BEFORE its revocation *)
  let use_leaf extra = wire p czc ~by:cz ~cap_h:leaf.Model.hash ([ root; rs; leaf; ls; l.Identity.peer_entity; x.Identity.peer_entity ] @ extra) in
  row ~check "K10 ANTECEDENT: CZ's delegated leaf (L -> X -> CZ) serves" (use_leaf []) ok200;
  let before_x = Store.counter p.Peer.store (Peer.quota_counter_grantee (h x)) in
  let xrv, xrvs = rev_of x in
  row ~check "K10 X's revocation beside the chain naming X: that request is refused 403 capability_revoked"
    (use_leaf [ xrv; xrvs ]) (403, "capability_revoked");
  check "K10 ... and the revocation is BOUND (it arrived beside a chain rooted here naming the key)" (at p (rev_path p x) <> None);
  check "K11 it counts against the root grantee's quota (X), in private state"
    (Store.counter p.Peer.store (Peer.quota_counter_grantee (h x)) = before_x + 1);
  check "K11 ... and the bound revocation carries no charged_to (the key's own signed statement)"
    (match at p (rev_path p x) with Some e -> Model.field e "charged_to" = None | None -> false);
  row ~check "K12 a request AUTHORED by a revoked key -> 403 peer_revoked"
    (wire p xc ~by:x ~cap_h:root.Model.hash [ root; rs; l.Identity.peer_entity ]) pr403;
  (* Grow-only: system/peer/revocations/. *)
  let ocap_tree, ocap_trees = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  let put ?(extra = []) target (e : Model.entity) =
    let params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor e) ]) in
    wire p oc ~by:o ~uri:"system/tree" ~op:"put" ~params ~target ~cap_h:ocap_tree.Model.hash ([ ocap_tree; ocap_trees; l.Identity.peer_entity ] @ extra)
  in
  let pd = (403, "permission_denied") in
  let junk = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) in
  row ~check "K13 ANTECEDENT: tree put at the sibling system/peer/revocationsX" (put "system/peer/revocationsX" junk) ok200;
  row ~check "K13 tree put OVER a bound peer revocation -> 403 permission_denied" (put ("system/peer/revocations/" ^ Model.hex (h pk)) junk) pd;
  check "K13 the bound revocation is unchanged" (match at p (rev_path p pk) with Some e -> e.Model.hash = prv.Model.hash | None -> false);
  row ~check "K14 tree put of an UNSIGNED entity at a new revocations/ path -> 403 permission_denied"
    (put ("system/peer/revocations/" ^ Model.hex (h w)) junk) pd;
  let wrv, wrvs = rev_of w in
  row ~check "K14 ANTECEDENT: W authenticates" (auth p w) ok200;
  row ~check "K14 tree put of W's own SIGNED revocation at its path (capability-checked) -> 200"
    (put ~extra:[ wrvs; w.Identity.peer_entity ] ("system/peer/revocations/" ^ Model.hex (h w)) wrv) ok200;
  row ~check "K14 ... and W is revoked: authenticate -> 401 peer_revoked" (auth p w) pr401;
  row ~check "K15 unregister at a pattern under system/peer/revocations -> 403 permission_denied"
    (wire p oc ~by:o ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params
       ~target:("system/handler/system/peer/revocations/" ^ Model.hex (h pk)) ~cap_h:ocap_tree.Model.hash
       [ ocap_tree; ocap_trees; l.Identity.peer_entity ]) pd;
  check "K15 the revocation survives" (at p (rev_path p pk) <> None);
  (* Deny entries: the operator's, through the normal capability check. *)
  let dk = Identity.of_seed (String.make 32 '\xc5') in
  let deny ?before k = Model.make ~typ:"system/peer/deny" (Cbor.Map ((Cbor.Text "peer", Cbor.Bytes (h k)) :: match before with Some b -> [ u64 "before" b ] | None -> [])) in
  row ~check "K16 ANTECEDENT: DK authenticates" (auth p dk) ok200;
  let dconn = establish p dk in
  let dclosed = ref false in
  dconn.Peer.close_session <- Some (fun () -> dclosed := true);
  row ~check "K16 the operator writes a deny entry without `before` -> 200" (put ("system/peer/deny/" ^ Model.hex (h dk)) (deny dk)) ok200;
  row ~check "K16 the denied key's authenticate -> 401 peer_revoked" (auth p dk) pr401;
  check "K16 the deny entry ended DK's live session" !dclosed;
  let bk = Identity.of_seed (String.make 32 '\xc6') in
  let n = now () in
  row ~check "K17 a deny entry WITH `before` -> 200" (put ("system/peer/deny/" ^ Model.hex (h bk)) (deny ~before:(Int64.sub n 1000L) bk)) ok200;
  row ~check "K17 a key denied only `before` still authenticates" (auth p bk) ok200;
  let bc = establish p bk in
  let old_l, old_s = tok ~extra:[ u64 "created_at" (Int64.sub n 5000L) ] l (h bk) in
  let new_l, new_s = tok ~extra:[ u64 "created_at" n ] l (h bk) in
  row ~check "K17 a link it holds created at or before `before` -> 403 capability_revoked"
    (wire p bc ~by:bk ~cap_h:old_l.Model.hash [ old_l; old_s; l.Identity.peer_entity ]) (403, "capability_revoked");
  row ~check "K17 a link it holds created after `before` -> 200" (wire p bc ~by:bk ~cap_h:new_l.Model.hash [ new_l; new_s; l.Identity.peer_entity ]) ok200;
  (* A multi-granter root: a revoked constituent's signature stops counting. *)
  let a = Identity.of_seed (String.make 32 '\xc7') and b = Identity.of_seed (String.make 32 '\xc8') and g = Identity.of_seed (String.make 32 '\xc9') in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let slack, slacks = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 1L ] [ l; a; b ] in
  let tight, tights = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 2L ] [ l; a ] in
  let gc = establish p g in
  let use_root (r : Model.entity) sigs = wire p gc ~by:g ~cap_h:r.Model.hash (peers @ (r :: sigs)) in
  row ~check "K18 ANTECEDENT: the tight root (L, A) serves" (use_root tight tights) ok200;
  let arv, arvs = rev_of a in
  ignore (o_send [ arv; arvs; a.Identity.peer_entity ]);
  row ~check "K18 A's key revoked: the root with slack (L, A, B at 2) still serves" (use_root slack slacks) ok200;
  row ~check "K18 ... the root signed by exactly threshold (L, A) -> 403 capability_revoked" (use_root tight tights) (403, "capability_revoked");
  (* The bounded cache. *)
  let size = Peer.peer_revocation_cache_size in
  check "K19 the cache size is a named constant (1024)" (size = 1024);
  let fresh = List.init (size + 1) (fun i -> Identity.of_seed (Printf.sprintf "%s%04d" (String.make 28 '\xca') i)) in
  List.iter (fun k -> let r, s = rev_of k in ignore (o_send [ r; s; k.Identity.peer_entity ])) fresh;
  row ~check "K19 the most recent floor-only revocation is enforced" (auth p (List.nth fresh size)) pr401;
  row ~check "K19 the oldest, past the cache's size, is evicted: that key authenticates again" (auth p (List.hd fresh)) ok200

(* ── G -- the multi-granter `audience` (rev 6) ────────────────────────────────── *)
let gg ~check =
  let p = Peer.create ~seed:(String.make 32 '\xcb') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, b, g = match ids '\xcc' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let gc = establish p g in
  let root ?audience n signed =
    let r =
      Model.make ~typ:"system/capability/token"
        (Cbor.Map
           [ (Cbor.Text "granter",
              Cbor.Map
                ([ (Cbor.Text "signers", Cbor.Array (List.map (fun i -> Cbor.Bytes (h i)) [ l; a; b ]));
                   (Cbor.Text "threshold", Cbor.Uint 2L) ]
                 @ match audience with Some au -> [ (Cbor.Text "audience", au) ] | None -> []));
             (Cbor.Text "grantee", Cbor.Bytes (h g)); (Cbor.Text "grants", Cbor.Array all_grants); u64 "created_at" n ])
    in
    (r, List.map (fun i -> Identity.sign_entity i r) signed)
  in
  let use ((r : Model.entity), s) = wire p gc ~by:g ~cap_h:r.Model.hash (peers @ (r :: s)) in
  (* Switch OFF (the default, held for go's revision-6 validator): `audience` is not read. *)
  row ~check "G7 switch off: a root with NO audience, L and A signed -> 200" (use (root 7L [ l; a ])) ok200;
  row ~check "G8 switch off: revision 5's system/peer-id audience (what go 7f10079 sends) -> 200"
    (use (root ~audience:(Cbor.Text p.Peer.local_peer) 8L [ l; a ])) ok200;
  row ~check "G9 switch off: M6 still binds -- the local peer listed but did not sign (A, B) -> 403 capability_denied"
    (use (root 9L [ a; b ])) denied;
  Capability.with_audience_rev6 @@ fun () ->
  row ~check "G1 ANTECEDENT: audience = the local peer's system/peer, L and A signed -> 200" (use (root ~audience:(Cbor.Bytes (h l)) 1L [ l; a ])) ok200;
  row ~check "G2 no audience -> 403 capability_denied" (use (root 2L [ l; a; b ])) denied;
  row ~check "G3 audience = another constituent (A) -> 403 capability_denied" (use (root ~audience:(Cbor.Bytes (h a)) 3L [ l; a; b ])) denied;
  let o = Identity.of_seed (String.make 32 '\xcd') in
  row ~check "G4 audience not a member of signers -> 403 capability_denied" (use (root ~audience:(Cbor.Bytes (h o)) 4L [ l; a; b ])) denied;
  row ~check "G5 audience in revision 5's form (a system/peer-id) -> 403 capability_denied (one form)"
    (use (root ~audience:(Cbor.Text p.Peer.local_peer) 5L [ l; a; b ])) denied;
  row ~check "G6 audience local, but the local peer did not sign (A, B) -> 403 capability_denied"
    (use (root ~audience:(Cbor.Bytes (h l)) 6L [ a; b ])) denied

(* ── Q -- the quota, the held group, the pre-threshold withdrawal ─────────────── *)
let group_entity (signers : Identity.t list) threshold =
  let sorted = List.sort String.compare (List.map h signers) in
  Model.make ~typ:"system/capability/multi-granter"
    (Cbor.Map [ (Cbor.Text "signers", Cbor.Array (List.map (fun s -> Cbor.Bytes s) sorted)); (Cbor.Text "threshold", Cbor.Uint threshold) ])

let group_path (p : Peer.t) (e : Model.entity) = abs p ("system/capability/multi-granters/" ^ Model.hex e.Model.hash)

let qq ~check =
  let p = Peer.create ~seed:(String.make 32 '\xce') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, y2 = match ids '\xcf' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let quota = Peer.case_b_quota_per_root_grantee in
  check "Q0 the root-grantee quota is a named constant (1024); the per-revoker sub-limit is kept"
    (quota = 1024 && Peer.case_b_quota_per_revoker = 1024);
  (* Root L -> X; X delegates to Y and Y2; Y and Y2 each mint links to Z and revoke them. *)
  let root, rs = tok l (h x) in
  let ly, lys = tok ~parent:root x (h y) and ly2, ly2s = tok ~parent:root x (h y2) in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; y2.Identity.peer_entity; root; rs; ly; lys; ly2; ly2s ] in
  let cy = establish p y and cy2 = establish p y2 in
  let z = Identity.of_seed (String.make 32 '\xd0') in
  let revoke_by (who : Identity.t) conn (par : Model.entity) i =
    let li, si = tok ~parent:par ~extra:[ u64 "created_at" (Int64.of_int i) ] who (h z) in
    (li, send p conn ~by:who ~cap_h:li.Model.hash ~token_h:li.Model.hash (base @ [ z.Identity.peer_entity; li; si ]))
  in
  let ok = ref true in
  for i = 1 to 600 do if snd (revoke_by y cy ly i) <> ok200 then ok := false done;
  for i = 601 to quota do if snd (revoke_by y2 cy2 ly2 i) <> ok200 then ok := false done;
  check (Printf.sprintf "Q1 Y and Y2 together write %d case-(b) markers under X's root -> all 200" quota) !ok;
  check "Q1 they are charged to the ROOT GRANTEE X" (Store.counter p.Peer.store (Peer.quota_counter_grantee (h x)) = quota);
  let lx, res = revoke_by y2 cy2 ly2 (quota + 1) in
  row ~check "Q2 one past X's quota -> 429 rate_limited (Y2's own sub-limit is far from full)" res (429, "rate_limited");
  check "Q2 nothing written past the quota" (at p (marker_path p lx.Model.hash) = None);
  (* The held group and the pre-threshold withdrawal. *)
  let p = Peer.create ~seed:(String.make 32 '\xd1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, b, g = match ids '\xd2' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let ca = establish p a in
  let grp = group_entity [ l; a; b ] 2L in
  let pre n = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" n ] [ a ] in
  let r1, r1s = pre 1L in
  row ~check "Q3 a pre-threshold withdrawal (only A signed) with NO held group -> 403 capability_denied"
    (send p ca ~by:a ~cap_h:r1.Model.hash ~token_h:r1.Model.hash (peers @ (r1 :: r1s))) denied;
  check "Q3 nothing written" (at p (withdrawal_path p r1.Model.hash (h a)) = None);
  Store.bind p.Peer.store ~path:(group_path p grp) (group_entity [ l; a; b ] 3L);
  row ~check "Q4 the group's path bound to a DIFFERENT entity is not the group -> 403"
    (send p ca ~by:a ~cap_h:r1.Model.hash ~token_h:r1.Model.hash (peers @ (r1 :: r1s))) denied;
  Store.unbind p.Peer.store ~path:(group_path p grp);
  let op_cap, op_caps = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  let lc = establish p l in
  row ~check "Q5 ANTECEDENT: the operator binds the group at multi-granters/{hex} by tree:put"
    (wire p lc ~by:l ~uri:"system/tree" ~op:"put"
       ~params:(Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor grp) ]))
       ~target:("system/capability/multi-granters/" ^ Model.hex grp.Model.hash) ~cap_h:op_cap.Model.hash [ op_cap; op_caps ]) ok200;
  let before_a = Store.counter p.Peer.store (Peer.quota_counter_grantee (h a)) in
  let before_g = Store.counter p.Peer.store (Peer.quota_counter_grantee (h g)) in
  row ~check "Q5 the pre-threshold withdrawal with the group held -> 200"
    (send p ca ~by:a ~cap_h:r1.Model.hash ~token_h:r1.Model.hash (peers @ (r1 :: r1s))) ok200;
  check "Q5 it is charged to the withdrawing constituent A (charged_to = A, A's count +1, G's unchanged)"
    ((match at p (withdrawal_path p r1.Model.hash (h a)) with Some e -> Model.field e "charged_to" = Some (Cbor.Bytes (h a)) | None -> false)
     && Store.counter p.Peer.store (Peer.quota_counter_grantee (h a)) = before_a + 1
     && Store.counter p.Peer.store (Peer.quota_counter_grantee (h g)) = before_g);
  let r1_l = Identity.sign_entity l r1 in
  let gc = establish p g in
  row ~check "Q6 the local peer signs r1 later (L, A at 2): A's withdrawn signature does not count -> 403 capability_revoked"
    (wire p gc ~by:g ~cap_h:r1.Model.hash (peers @ [ r1; r1_l ] @ r1s)) (403, "capability_revoked");
  (* THE READING: threshold OTHER constituents signed, the local peer did not -> not valid here. *)
  let r2, r2s = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 2L ] [ a; b ] in
  let before_a = Store.counter p.Peer.store (Peer.quota_counter_grantee (h a)) in
  row ~check "Q7 a root signed by threshold OTHERS (A, B), not by L: A's withdrawal is PRE-threshold here -> 200 (group held)"
    (send p ca ~by:a ~cap_h:r2.Model.hash ~token_h:r2.Model.hash (peers @ (r2 :: r2s))) ok200;
  check "Q7 ... charged to the constituent A, not to the root grantee G"
    ((match at p (withdrawal_path p r2.Model.hash (h a)) with Some e -> Model.field e "charged_to" = Some (Cbor.Bytes (h a)) | None -> false)
     && Store.counter p.Peer.store (Peer.quota_counter_grantee (h a)) = before_a + 1);
  let c = Identity.of_seed (String.make 32 '\xd3') in
  let r3, r3s = pre 3L in
  row ~check "Q8 a non-signer (C) revoking the pre-threshold root -> 403 capability_denied"
    (send p (establish p c) ~by:c ~cap_h:r3.Model.hash ~token_h:r3.Model.hash (c.Identity.peer_entity :: peers @ (r3 :: r3s))) denied;
  row ~check "Q8 a signer that did NOT sign (B) -> 403 capability_denied"
    (send p (establish p b) ~by:b ~cap_h:r3.Model.hash ~token_h:r3.Model.hash (peers @ (r3 :: r3s))) denied;
  let ra, ras = group_root ~audience:b ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 5L ] [ a ] in
  row ~check "Q8 (switch on) a pre-threshold root whose audience is not the local peer -> 403 capability_denied"
    (Capability.with_audience_rev6 (fun () -> send p ca ~by:a ~cap_h:ra.Model.hash ~token_h:ra.Model.hash (peers @ (ra :: ras)))) denied;
  let r4, r4s = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 4L ] [ l; a ] in
  row ~check "Q9 a withdrawal from a root VALID here (L, A) -> 200" (send p ca ~by:a ~cap_h:r4.Model.hash ~token_h:r4.Model.hash (peers @ (r4 :: r4s))) ok200;
  check "Q9 ... charged to the root grantee G" (match at p (withdrawal_path p r4.Model.hash (h a)) with Some e -> Model.field e "charged_to" = Some (Cbor.Bytes (h g)) | None -> false);
  let r5, r5s = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" 6L ] [ l; a ] in
  row ~check "Q10 the audience's own key (L) revoking the root carrying it -> case (a): L is not its grantee -> 403"
    (send p lc ~by:l ~cap_h:r5.Model.hash ~token_h:r5.Model.hash (peers @ (r5 :: r5s))) denied;
  check "Q10 no withdrawal for L was written" (at p (withdrawal_path p r5.Model.hash (h l)) = None);
  (* The count survives a restart: rebuilt from charged_to in the subtrees. *)
  let ga = Store.counter p.Peer.store (Peer.quota_counter_grantee (h a)) and gg_ = Store.counter p.Peer.store (Peer.quota_counter_grantee (h g)) in
  let p' = Peer.restart p in
  check "Q11 ANTECEDENT: the counts are non-zero before the restart" (ga > 0 && gg_ > 0);
  check "Q11 after a restart the root-grantee and constituent counts are rebuilt from charged_to"
    (Store.counter p'.Peer.store (Peer.quota_counter_grantee (h a)) = ga
     && Store.counter p'.Peer.store (Peer.quota_counter_grantee (h g)) = gg_);
  check "Q11 the restart kept the tree (the withdrawals are still bound)" (at p' (withdrawal_path p r4.Model.hash (h a)) <> None);
  check "Q12 no quota count is bound in the entity tree"
    (List.for_all (fun (seg, _, _) -> not (String.length seg >= 5 && String.sub seg 0 5 = "quota"))
       (Store.listing p.Peer.store ~prefix:(abs p "system/capability/")))

(* ── N -- the K-of-N count is over `included` (rev 6) ─────────────────────────── *)
let nn ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd4') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, b, g = match ids '\xd5' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let r, rsigs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g [ l; a ] in
  check "N1 ANTECEDENT: no signature over the root is in the store before its first use"
    (List.for_all (fun (s : Model.entity) -> Store.get_by_hash p.Peer.store s.Model.hash = None) rsigs);
  row ~check "N1 a valid 2-of-3 root on its FIRST use, its signatures only in `included` -> 200"
    (wire p (establish p g) ~by:g ~cap_h:r.Model.hash (peers @ (r :: rsigs))) ok200

(* ── L -- S-8's delegation edits (revision 5, section 5.7) ──────────────────────
   "a link is refused when its created_at is later than F + S, or its expires_at later
   than its parent's (compared exactly -- two fields, no clock); under a
   max_delegation_ttl caveat a link with no expires_at is refused, and child_ttl is
   measured from min(created_at, F + S). Outside that caveat, a link with no expires_at
   under a parent that has one is accepted ... The comparison with the parent's
   created_at is not made." *)
let ll ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xe2') and d = Identity.of_seed (String.make 32 '\xe3') in
  let cd = establish p d in
  let n = now () in
  let hr = 3_600_000L and mn = 60_000L in
  let chain ?(rx = []) rextra cextra =
    let r, rs = tok ~extra:(rextra @ rx) l (h c) in
    let ch, cs = tok ~parent:r ~extra:cextra c (h d) in
    wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  let pr = [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n hr) ] in
  row ~check "L1 ANTECEDENT: parent [-1h, +1h), child created now expiring +30m -> 200"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L2 child created_at 1 h BEFORE its parent's (no created_at comparison) -> 200"
    (chain [ u64 "created_at" n; u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L3 child not_before earlier than its parent's not_before (no window comparison) -> 200"
    (chain [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n hr); u64 "not_before" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L4 child with NO expires_at under a parent that has one, no caveat -> 200 (rev 5)"
    (chain pr [ u64 "created_at" n ]) ok200;
  row ~check "L5 child expires_at 1 ms later than its parent's -> 403 capability_denied"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add (Int64.add n hr) 1L) ]) denied;
  row ~check "L5b child expires_at EQUAL to its parent's -> 200"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add n hr) ]) ok200;
  row ~check "L6 child created_at 120 s ahead (> F + S), not_before in the past -> 403 capability_denied (future-dated)"
    (chain pr [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) denied;
  row ~check "L6b child created_at 10 s ahead (within S = 30 s) -> 200"
    (chain pr [ u64 "created_at" (Int64.add n 10_000L); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  let cav = [ (Cbor.Text "delegation_caveats", Cbor.Map [ (Cbor.Text "max_delegation_ttl", Cbor.Uint hr) ]) ] in
  row ~check "L7 under max_delegation_ttl 1h: child with no expires_at -> 403 capability_denied"
    (chain ~rx:cav pr [ u64 "created_at" n ]) denied;
  row ~check "L8 under max_delegation_ttl 1h: child with NO created_at, expiring +2h (ttl from F + S) -> 403 capability_denied"
    (chain ~rx:cav [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 3L hr)) ]
       [ u64 "expires_at" (Int64.add n (Int64.mul 2L hr)) ]) denied;
  row ~check "L9 under max_delegation_ttl 1h: child with NO created_at, expiring +30m -> 200"
    (chain ~rx:cav pr [ u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L10 under max_delegation_ttl 1h: child [-90m, +10m) (100 min) -> 403 capability_denied"
    (chain ~rx:cav [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n (Int64.mul 90L mn)); u64 "expires_at" (Int64.add n (Int64.mul 10L mn)) ]) denied

(* ── E -- go's authz.authz_expired_1, reproduced (fix-up D) ────────────────────
   The parent is the capability a FRESH connection receives (the census runs this peer
   with --debug-open-grants, so open_grants:true here); the child, signed by the
   connection's own identity, grants system/tree get on `*`, created 1 h 2 min ago
   (BEFORE its parent), not_before 1 h 1 min ago, expired 1 h ago; used against
   system/type/system/peer. *)
let ee ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe4') ~open_grants:true ~conformance:true () in
  let c = Identity.of_seed (String.make 32 '\xe5') in
  let conn = Peer.new_conn () in
  let exec op params =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
  in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (Peer.random_bytes 32));
           (Cbor.Text "timestamp", Cbor.Uint (now ())); (Cbor.Text "peer_id", Cbor.Text c.Identity.peer_id) ])
  in
  ignore (Peer.connect_handler p conn (exec "hello" hello) ~included:[]);
  let auth =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map
         [ (Cbor.Text "peer_id", Cbor.Text c.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes c.Identity.public_key);
           (Cbor.Text "key_type", Cbor.Text "ed25519");
           (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
  in
  let sg = Identity.sign_entity c auth in
  let o =
    Peer.connect_handler p conn (exec "authenticate" auth)
      ~included:[ (sg.Model.hash, sg); (c.Identity.peer_entity.Model.hash, c.Identity.peer_entity) ]
  in
  let parent = Option.bind (Model.bytes_field o.Peer.result "token") (fun t -> List.assoc_opt t o.Peer.included) in
  check "E1 ANTECEDENT: authenticate established the connection and returned its capability" (conn.Peer.established && parent <> None);
  match parent with
  | None -> ()
  | Some parent ->
      let psig = List.find (fun (_, (e : Model.entity)) -> String.equal e.Model.typ "system/signature") o.Peer.included |> snd in
      let n = now () in
      let hr = 3_600_000L and mn = 60_000L in
      let child ?(res = "*") ex =
        tok ~parent ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ res ] ]
          ~extra:([ u64 "created_at" (Int64.sub n (Int64.add hr (Int64.mul 2L mn))); u64 "not_before" (Int64.sub n (Int64.add hr mn)) ] @ ex)
          c (h c)
      in
      let use (ch, cs) =
        wire p conn ~by:c ~uri:"system/tree" ~op:"get" ~target:"system/type/system/peer" ~cap_h:ch.Model.hash
          [ parent; psig; ch; cs; p.Peer.identity.Identity.peer_entity ]
      in
      (* THE A1 TRACE (fix-up D). The chain walk ADMITS this child -- a child created
         before its parent is no attenuation failure here (L2) and a nil-expiry parent
         bounds nothing. What refuses it is check_permission: section 5.5a reads a
         link's resource patterns in its GRANTER's frame, and this child's granter is
         the connection's identity, so its `*` is /{connection peer}/* -- it does not
         cover /{local}/system/type/system/peer. The dispatcher answers expiry only
         after check_permission, so the scope refusal wins. The same child spelled
         `/*/*` (the local tree in any frame) is answered capability_expired. *)
      row ~check "E1 authz_expired_1 as go builds it (`*` in the connection identity's frame): scope fails first -> 403 capability_denied"
        (use (child [ u64 "expires_at" (Int64.sub n hr) ])) denied;
      row ~check "E1 the same child, unexpired: still out of scope (section 5.5a frame) -> 403 capability_denied"
        (use (child [ u64 "expires_at" (Int64.add n hr) ])) denied;
      row ~check "E2 ANTECEDENT: the child spelled `/*/*`, unexpired -> 200"
        (use (child ~res:"/*/*" [ u64 "expires_at" (Int64.add n hr) ])) ok200;
      row ~check "E2 the child spelled `/*/*`, expired 1 h ago (created before its parent) -> 403 capability_expired"
        (use (child ~res:"/*/*" [ u64 "expires_at" (Int64.sub n hr) ])) (403, "capability_expired")

let rev56 ~check =
  v ~check;
  u ~check;
  wd ~check;
  m ~check;
  k ~check;
  gg ~check;
  qq ~check;
  nn ~check;
  ll ~check;
  ee ~check
