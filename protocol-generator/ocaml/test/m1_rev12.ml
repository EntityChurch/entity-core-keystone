(* M1 to the core proposal at REVISION 12 (2026-10-11): delete what it withdraws, build
   its two small changes, confirm what it keeps.

   Authority, in order: proposal revision 12 (section 0.3, 0.4, S-6, S-7, S-8, S-10,
   S-13, S-15); landed core 0.8.3.25 where revision 12 has no Edit (section 5.5 M3-M7,
   section 6.2 revoke / register / unregister, section 3.6 types). The rule that governs
   everything: a token grants what it grants.

     X1  S-9 (peer-key revocation) is WITHDRAWN: a carried or bound self-revocation, a
         deny entry, a live session -- none of them refuses anything any more; a
         tree:put under system/peer/ is an ordinary authorized write.
     X2  the marker's revoker field is WITHDRAWN; its optional expires_at stays, and the
         type registry carries it (this peer's render, test/type_registry.ml).
     X3  the multi-granter addressee is WITHDRAWN: the landed shape {signers, threshold},
         accepted where the local peer is a signer and its signature verifies (M6).
     X4  no revocation opt-out, no ancestor short-circuit, no cache (asserted by grep).
     C1  revoke's scope refusal is 403 capability_denied, never scope_exceeds_authority.
     C2  unregister removes no signature (test/m1_rev56.ml U1-U2; one row here on the wire).
     C3  a handshake token minted under ttl_ms 0 is EXPIRED (S-8's empty interval).
     C4  the delegate lead: a parent that resolves nowhere drops the parent-expiry term
         at the mint, and the minted link is refused by every verifier (no fail-open).

   RED first: every X row and C3 were run against the revision-11 tree before any source
   changed (see run-s2.sh's floor note). *)

open Entitycore_codec
open M1_rules
open M1_rev4

let u64 k v = (Cbor.Text k, Cbor.Uint v)
let wire = M1_rev11.wire
let wide = M1_rev11.wide

(* A self-revocation in the withdrawn S-9 shape, signed by the key itself. Built here
   only to show nothing reads it any more. *)
let self_revocation (k : Identity.t) =
  let r = Model.make ~typ:"system/peer/revocation" (Cbor.Map [ (Cbor.Text "peer", Cbor.Bytes (h k)); u64 "revoked_at" (Peer.now_ms ()) ]) in
  (r, Identity.sign_entity k r)

(* ── X1 -- S-9 withdrawn ───────────────────────────────────────────────────────── *)
let x1 ~check =
  List.iter
    (fun needle ->
      let hits = M1_rev11.src_mentions needle in
      check (Printf.sprintf "X1 no src/ file mentions %S (%s)" needle (String.concat "," hits)) (hits = []))
    [ "peer_revoked"; "any_key_revoked"; "system/peer/deny"; "system/peer/revocation"; "key_revoked"; "depends_on_key";
      "retain_peer_revocations"; "end_sessions"; "close_session"; "live_signers" ];
  let p = Peer.create ~seed:(String.make 32 '\x71') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let k = Identity.of_seed (String.make 32 '\x72') in
  let krv, krvs = self_revocation k in
  let carried = [ krv; krvs; k.Identity.peer_entity ] in
  row ~check "X1 authenticate carrying the key's own verified self-revocation -> 200 (nothing reads it)"
    (fst (M1_rev11.auth ~extra:carried p k)) ok200;
  let kc = establish p k in
  let kcap, kcaps = Peer.mint_token p ~grantee_hash:(h k) ~grants:wide () in
  row ~check "X1 a request K authors carrying K's self-revocation -> 200"
    (wire p kc ~by:k ~cap_h:kcap.Model.hash ([ kcap; kcaps; l.Identity.peer_entity ] @ carried)) ok200;
  (* A carried chain with a link G granted, carrying G's self-revocation. *)
  let g = Identity.of_seed (String.make 32 '\x73') and c = Identity.of_seed (String.make 32 '\x74') in
  let grv, grvs = self_revocation g in
  let root, rs = M1_rev11.tok l (h g) in
  let leaf, ls = M1_rev11.tok ~parent:root g (h c) in
  let cc = establish p c in
  row ~check "X1 a delegated chain through G, carrying G's self-revocation -> 200 (no key check on any link)"
    (wire p cc ~by:c ~cap_h:leaf.Model.hash [ root; rs; leaf; ls; l.Identity.peer_entity; g.Identity.peer_entity; grv; grvs ]) ok200;
  (* tree:put under system/peer/ is an ordinary authorized write of an entity. *)
  let o = Identity.of_seed (String.make 32 '\x75') in
  let oc = establish p o in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:wide () in
  let put ?(extra = []) target e =
    wire p oc ~by:o ~uri:"system/tree" ~op:"put" ~params:(M1_rev11.put_params e) ~target ~cap_h:ocap.Model.hash
      ([ ocap; ocaps; l.Identity.peer_entity ] @ extra)
  in
  let junk = Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "x" 1L ]) in
  row ~check "X1 tree:put of an arbitrary entity at system/peer/revocations/{hex(K)} by a covering token -> 200"
    (put ("system/peer/revocations/" ^ Model.hex (h k)) junk) ok200;
  let w = Identity.of_seed (String.make 32 '\x76') in
  let wrv, wrvs = self_revocation w in
  row ~check "X1 tree:put of W's self-revocation at its old path -> 200 (an ordinary write)"
    (put ~extra:[ wrvs; w.Identity.peer_entity ] ("system/peer/revocations/" ^ Model.hex (h w)) wrv) ok200;
  row ~check "X1 ... and W still authenticates (the bound entity has no type-specific meaning)"
    (fst (M1_rev11.auth p w)) ok200;
  let dk = Identity.of_seed (String.make 32 '\x77') in
  let dc = establish p dk in
  let dcap, dcaps = Peer.mint_token p ~grantee_hash:(h dk) ~grants:wide () in
  let deny = Model.make ~typ:"system/peer/deny" (Cbor.Map [ (Cbor.Text "peer", Cbor.Bytes (h dk)) ]) in
  row ~check "X1 tree:put of a deny-shaped entity naming DK -> 200" (put ("system/peer/deny/" ^ Model.hex (h dk)) deny) ok200;
  row ~check "X1 ... DK's next request on its live session -> 200 (the session is not ended, the key not refused)"
    (wire p dc ~by:dk ~cap_h:dcap.Model.hash [ dcap; dcaps; l.Identity.peer_entity ]) ok200;
  row ~check "X1 ... and DK authenticates" (fst (M1_rev11.auth p dk)) ok200;
  (* A multi-granter root at exactly threshold, a constituent's self-revocation carried:
     the count is the constituent signatures that verify (landed 5.5 M4), nothing else. *)
  let a = Identity.of_seed (String.make 32 '\x78') and b = Identity.of_seed (String.make 32 '\x79') in
  let gg = Identity.of_seed (String.make 32 '\x7a') in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; gg ] in
  let r, rsigs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:gg [ l; a ] in
  let arv, arvs = self_revocation a in
  row ~check "X1 a 2-of-3 root signed by exactly L and A, A's self-revocation carried -> 200"
    (wire p (establish p gg) ~by:gg ~cap_h:r.Model.hash (peers @ (r :: rsigs) @ [ arv; arvs ])) ok200

(* ── X2 -- the marker names no revoker; its expires_at stays ──────────────────── *)
let x2 ~check =
  check "X2 no src/ file mentions \"revoked_by\"" (M1_rev11.src_mentions "revoked_by" = []);
  let fields_of name =
    match List.assoc_opt name Type_defs_data.core_types with
    | Some d -> ( match Model.map_get d "fields" with Some (Cbor.Map kvs) -> List.map fst kvs | _ -> [])
    | None -> []
  in
  let rf = fields_of "system/capability/revocation" in
  check "X2 the registry's system/capability/revocation is {token, reason?, expires_at?, revoked_at} -- no revoker"
    (List.sort compare rf = List.sort compare [ Cbor.Text "token"; Cbor.Text "reason"; Cbor.Text "expires_at"; Cbor.Text "revoked_at" ]);
  check "X2 ... its expires_at is an OPTIONAL primitive/uint"
    (match List.assoc_opt "system/capability/revocation" Type_defs_data.core_types with
     | Some d -> (
         match Option.bind (Model.map_get d "fields") (fun f -> Model.map_get f "expires_at") with
         | Some e -> Model.map_get e "type_ref" = Some (Cbor.Text "primitive/uint") && Model.map_get e "optional" = Some (Cbor.Bool true)
         | None -> false)
     | None -> false);
  (* On the wire: a revoke by a covering token writes a marker with the chain's earliest
     expires_at and nothing naming the caller. *)
  let p = Peer.create ~seed:(String.make 32 '\x7b') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\x7c') and o = Identity.of_seed (String.make 32 '\x7d') in
  let e1 = Int64.add (Peer.now_ms ()) 3_600_000L in
  let t, ts = M1_rev11.tok ~extra:[ u64 "created_at" (Peer.now_ms ()); u64 "expires_at" e1 ] l (h x) in
  let cov, covs = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] () in
  row ~check "X2 ANTECEDENT: O (revoke token) revokes T"
    (send p (establish p o) ~by:o ~cap_h:cov.Model.hash ~token_h:t.Model.hash [ cov; covs; t; ts; l.Identity.peer_entity; x.Identity.peer_entity ]) ok200;
  check "X2 the marker carries T's expires_at and names no revoker"
    (match at p (marker_path p t.Model.hash) with
     | Some m -> no_revoker m && Model.uint_field m "expires_at" = Some e1
     | None -> false)

(* ── X3 -- the landed multi-granter ──────────────────────────────────────────── *)
let x3 ~check =
  check "X3 no src/ file mentions \"audience\"" (M1_rev11.src_mentions "audience" = []);
  let mf =
    match List.assoc_opt "system/capability/multi-granter" Type_defs_data.core_types with
    | Some d -> ( match Model.map_get d "fields" with Some (Cbor.Map kvs) -> List.map fst kvs | _ -> [])
    | None -> []
  in
  check "X3 the registry's system/capability/multi-granter is the landed {signers, threshold}"
    (List.sort compare mf = List.sort compare [ Cbor.Text "signers"; Cbor.Text "threshold" ]);
  let p = Peer.create ~seed:(String.make 32 '\x7e') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let a = Identity.of_seed (String.make 32 '\x80') and b = Identity.of_seed (String.make 32 '\x81') in
  let o = Identity.of_seed (String.make 32 '\x82') and g = Identity.of_seed (String.make 32 '\x83') in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; o; g ] in
  let gc = establish p g in
  let use signers signed n =
    let r, rs = group_root ~signers ~threshold:2L ~grantee:g ~extra:[ u64 "created_at" n ] signed in
    wire p gc ~by:g ~cap_h:r.Model.hash (peers @ (r :: rs))
  in
  row ~check "X3 the landed shape, the local peer a signer and signed (L, A) -> 200" (use [ l; a; b ] [ l; a ] 1L) ok200;
  row ~check "X3 the local peer listed first but NOT signed (A, B) -> 403 capability_denied" (use [ l; a; b ] [ a; b ] 2L) denied;
  row ~check "X3 the local peer NOT a signer (A, B, O), threshold met -> 403 capability_denied" (use [ a; b; o ] [ a; b ] 3L) denied;
  row ~check "X3 the local peer signed, but below threshold (L alone of 2) -> 403 capability_denied" (use [ l; a; b ] [ l ] 4L) denied;
  let r, rs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g [ l; a ] in
  check "X3 verify_capability_chain ALLOWs the landed-shape root in-process"
    (Capability.verify_capability_chain ~local_peer:lp ~store:p.Peer.store r (inc (peers @ (r :: rs))) = Capability.Allow)

(* ── X4 -- every link, no opt-out, no short-circuit ────────────────────────────── *)
let x4 ~check =
  List.iter
    (fun needle -> check (Printf.sprintf "X4 no src/ file mentions %S" needle) (M1_rev11.src_mentions needle = []))
    [ "supports_revocation"; "revocation_cache"; "short_circuit" ]

(* ── C1 -- revoke's scope refusal ────────────────────────────────────────────── *)
let c1 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x84') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\x85') and o = Identity.of_seed (String.make 32 '\x86') in
  let t, ts = M1_rev11.tok l (h x) in
  let oc = establish p o in
  let base = [ t; ts; l.Identity.peer_entity; x.Identity.peer_entity ] in
  let other_op, other_ops =
    Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ] ] ()
  in
  row ~check "C1 a capability on system/capability that does not cover `revoke` -> 403 capability_denied"
    (send p oc ~by:o ~cap_h:other_op.Model.hash ~token_h:t.Model.hash (base @ [ other_op; other_ops ])) denied;
  check "C1 ... and no marker is written" (at p (marker_path p t.Model.hash) = None);
  (* NOT asserted: a revoke capability narrowed by RESOURCES. Landed 6.2 says "covering
     system/capability:revoke on the target token", but a revoke EXECUTE carries no
     resource target (the target is params.token), so the resources dimension has no
     subject here and bounds nothing. That is an open question for the text, not a
     behaviour this file pins either way. *)
  ignore x

(* ── C2 -- unregister removes no signature, on the wire ───────────────────────── *)
let c2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x87') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  check "C2 ANTECEDENT: app/c2 registers" (register_demo p "app/c2" [] = 200);
  let sp = match at p (grant_path p "app/c2") with Some g -> sig_path p g | None -> "" in
  let before = Store.hash_at p.Peer.store ~path:sp in
  check "C2 ANTECEDENT: the grant's signature is bound" (before <> None);
  let o = Identity.of_seed (String.make 32 '\x88') in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:wide () in
  row ~check "C2 unregister app/c2 over the wire by a covering token -> 200"
    (wire p (establish p o) ~by:o ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params ~target:"system/handler/app/c2"
       ~cap_h:ocap.Model.hash [ ocap; ocaps; l.Identity.peer_entity ]) ok200;
  check "C2 the grant is unbound and its signature binding is unchanged"
    (at p (grant_path p "app/c2") = None && Store.hash_at p.Peer.store ~path:sp = before)

(* ── C3 -- a handshake mint under ttl_ms 0 is expired (S-6 + S-8) ─────────────── *)
let c3 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x89') ~open_grants:false ~conformance:true () in
  let k = Identity.of_seed (String.make 32 '\x8a') in
  Store.bind p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/default")
    (Model.make ~typ:"system/capability/policy-entry"
       (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text "default"); (Cbor.Text "grants", Cbor.Array wide); u64 "ttl_ms" 0L ]));
  (* The handshake, keeping the connection and what authenticate delivered. *)
  let conn = Peer.new_conn () in
  let exec op params =
    Model.make ~typ:"system/protocol/execute" (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
  in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (Peer.random_bytes 32));
                  u64 "timestamp" (Peer.now_ms ()); (Cbor.Text "peer_id", Cbor.Text k.Identity.peer_id) ])
  in
  ignore (Peer.connect_handler p conn (exec "hello" hello) ~included:[]);
  let a =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map [ (Cbor.Text "peer_id", Cbor.Text k.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes k.Identity.public_key);
                  (Cbor.Text "key_type", Cbor.Text "ed25519"); (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
  in
  let sg = Identity.sign_entity k a in
  let o = Peer.connect_handler p conn (exec "authenticate" a) ~included:(inc [ sg; k.Identity.peer_entity ]) in
  check "C3 ANTECEDENT: authenticate under a `default` entry with ttl_ms 0 -> 200, established" (o.Peer.status = 200 && conn.Peer.established);
  let token_h = Model.bytes_field o.Peer.result "token" in
  let token = Option.bind token_h (fun th -> List.assoc_opt th o.Peer.included) in
  check "C3 the minted token carries expires_at = created_at (the entry's ttl_ms 0, `default` included)"
    (match token with
     | Some t -> Model.uint_field t "expires_at" <> None && Model.uint_field t "expires_at" = Model.uint_field t "created_at"
     | None -> false);
  row ~check "C3 that token presented -> 403 capability_expired (S-8: start < end fails, an empty interval)"
    (match token_h with
     | Some th -> wire p conn ~by:k ~cap_h:th (List.map snd o.Peer.included)
     | None -> (-1, "")) (403, "capability_expired")

(* ── C4 -- the delegate lead: a parent that resolves nowhere ──────────────────── *)
let c4 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x8b') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let own, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:wide () in
  let ghost = String.make 1 '\x00' ^ String.make 32 '\x6d' in
  let params =
    Model.make ~typ:"system/capability/delegate-request"
      (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes ghost); (Cbor.Text "grants", Cbor.Array wide) ])
  in
  let o =
    Peer.capability_handler p ~included:[]
      (Wire.make_execute ~request_id:"c4" ~uri:"system/capability" ~operation:"delegate" ~params ~author:(h l) ())
      ~caller_cap:(Some own)
  in
  (* TRACE (not a fix): the same-peer delegate mints with no parent-expiry term when the
     parent resolves nowhere. The link it mints is unusable everywhere: the chain walk
     cannot reach a root and is_revoked reads the unresolvable link as revoked. *)
  check "C4 TRACE: delegate under a parent that resolves nowhere mints (200)" (o.Peer.status = 200);
  let child = Option.bind (Model.bytes_field o.Peer.result "token") (fun th -> List.assoc_opt th o.Peer.included) in
  check "C4 ... and every verifier refuses the minted link (chain walk DENY, is_revoked true)"
    (match child with
     | Some c ->
         Capability.verify_capability_chain ~local_peer:lp ~store:p.Peer.store c o.Peer.included = Capability.Deny
         && Capability.is_revoked ~local_peer:lp ~store:p.Peer.store c o.Peer.included
     | None -> false)

let rev12 ~check =
  List.iter (fun (n, f) -> M1_rev11.guard ~check n f)
    [ ("X1", x1); ("X2", x2); ("X3", x3); ("X4", x4); ("C1", c1); ("C2", c2); ("C3", c3); ("C4", c4) ]
