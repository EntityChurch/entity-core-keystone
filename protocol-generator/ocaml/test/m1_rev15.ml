(* M1 to the landed text 0.8.3.26 (2026-10-13): the session proposal's revision-15 rulings.

   Authority: protocol-generator/shared/spec-data/v0.8.3.26/ENTITY-CORE-PROTOCOL.md --
   section 6.2 "Mints at a caller's request" and its configure paragraph, section 6.2
   "Resolution: exact-match-or-default-fallback" with the withdrawal form, section 4.4 "A
   handshake mint's lifetime is its policy entry's", section 6.2 unregister, section 6.8
   dispatch-time grant validation, section 3.6 delegate.

   R1 an entry that is expired, or whose parent is expired or revoked, still matches and
      grants nothing: it suppresses `default` exactly as an empty entry does.
   R2 a handler grant that fails any check -- its own validity, or its parent's validity
      or revocation -- is a missing grant: 403 permission_denied.
   R3 unregister at a path holding no system/handler: 404 not_registered, nothing unbound.
   R4 a mint at a caller's request whose expires_at is not later than its created_at is
      refused 403 capability_expired, and nothing is written (register, configure).
   R5 delegate's bound is "a subset of parent's": a child equal to its parent is admitted.
   R6 a token the peer persisted (a grant's parent) is never the source of a caller's
      presented capability: presented by hash and not carried -> 403.
   R7 (confirm) parent on a handler grant or a policy entry is not a section 5.5 link.
   R9 (confirm) no RELAY or INBOX admission in src/. *)

open Entitycore_codec
open M1_rules
open M1_rev4
open M1_rev14

let pd = (403, "permission_denied")
let not_registered = (404, "not_registered")
let gx = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/r1/x/*" ]
let gy = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/r1/y/*" ]
let req_g = grant ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ]

(* A wider `default` than any per-peer entry: the peer's own act. *)
let wide_default (p : Peer.t) =
  Store.bind p.Peer.store ~path:(abs p "system/capability/policy/default") (entry_with "default" [ gx; gy ])

(* A token the local peer signed, valid at no instant now: created and expired an hour ago. *)
let stale_token (p : Peer.t) grantee =
  let n = now () in
  Peer.mint_token p ~grantee_hash:grantee ~created_at:(Int64.sub n 7_200_000L) ~expires_at:(Int64.sub n 3_600_000L)
    ~grants:cfg_grants ()

(* [who]'s cap covering gx, gy and request, and its request for [gs]. *)
let ask (p : Peer.t) (who : Identity.t) gs =
  let conn = establish p who in
  let k, ks = Peer.mint_token p ~grantee_hash:(h who) ~grants:[ gx; gy; req_g ] () in
  fst (request p conn ~by:who ~cap:(k, ks) gs)

let handshake_has (p : Peer.t) (who : Identity.t) g = has_grant (snd (M1_rev11.auth p who)) g

(* ── R1 -- a dead entry still matches and grants nothing ────────────────────────── *)
let r1 ~check =
  let p = fresh '\xf0' in
  wide_default p;
  let c = Identity.of_seed (String.make 32 '\xf1') in
  let cc = establish p c in
  let x = Identity.of_seed (String.make 32 '\xf2') in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:cfg_grants () in
  row ~check "R1 ANTECEDENT: configure X's restricting entry [gx] under T, beside a default [gx, gy] -> 200"
    (configure p cc ~by:c ~cap:(tk, tks) (Model.hex (h x)) [ gx ]) ok200;
  row ~check "R1 admit twin: X requests gx under its LIVE entry -> 200" (ask p x [ gx ]) ok200;
  row ~check "R1 ANTECEDENT: X requests gy (default has it, X's entry does not) -> 403 scope_exceeds_authority" (ask p x [ gy ]) sea;
  check "R1 admit twin: X's handshake token carries gx from its live entry" (handshake_has p x gx);
  row ~check "R1 revoke T (the entry's parent) -> 200" (revoke p tk.Model.hash) ok200;
  row ~check "R1 the revoked-parent entry grants nothing: X requests gx -> 403 scope_exceeds_authority" (ask p x [ gx ]) sea;
  row ~check "R1 ... and suppresses default: X requests gy -> 403 scope_exceeds_authority" (ask p x [ gy ]) sea;
  check "R1 ... X's handshake token carries neither gx nor gy"
    (let t = snd (M1_rev11.auth p x) in not (has_grant t gx || has_grant t gy));
  check "R1 ANTECEDENT: a peer with NO entry still falls back to default (gy in its handshake token)"
    (handshake_has p (Identity.of_seed (String.make 32 '\xf3')) gy);
  (* An entry that has itself expired: written by the peer (raw), its expires_at an hour past. *)
  let y = Identity.of_seed (String.make 32 '\xf4') in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h y)))
    (entry_with ~extra:[ u64 "expires_at" (Int64.sub (now ()) 3_600_000L) ] (Model.hex (h y)) [ gx ]);
  row ~check "R1 an EXPIRED entry grants nothing: Y requests gx -> 403 scope_exceeds_authority" (ask p y [ gx ]) sea;
  row ~check "R1 ... and suppresses default: Y requests gy -> 403 scope_exceeds_authority" (ask p y [ gy ]) sea;
  check "R1 ... Y's handshake token carries neither gx nor gy"
    (let t = snd (M1_rev11.auth p y) in not (has_grant t gx || has_grant t gy));
  (* An entry whose parent is durable and expired. *)
  let z = Identity.of_seed (String.make 32 '\xf5') in
  let te, _ = stale_token p (h c) in
  Store.put_entity p.Peer.store te;
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h z)))
    (entry_with ~extra:[ (Cbor.Text "minted_under", Cbor.Bytes te.Model.hash) ] (Model.hex (h z)) [ gx ]);
  row ~check "R1 an entry whose parent is EXPIRED grants nothing: Z requests gx -> 403 scope_exceeds_authority" (ask p z [ gx ]) sea;
  row ~check "R1 ... and suppresses default: Z requests gy -> 403 scope_exceeds_authority" (ask p z [ gy ]) sea;
  (* The Base58 form is the same matcher's second arm. *)
  let b = Identity.of_seed (String.make 32 '\xf6') in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ b.Identity.peer_id))
    (entry_with ~extra:[ u64 "expires_at" (Int64.sub (now ()) 3_600_000L) ] b.Identity.peer_id [ gx ]);
  row ~check "R1 an expired Base58-form entry suppresses default: B requests gy -> 403 scope_exceeds_authority" (ask p b [ gy ]) sea

(* ── R1L -- the floor token's lifetime under a dead entry (section 4.4, 0.8.3.26) ──
   "A handshake mint's lifetime is its policy entry's": the token takes the matched entry's
   ttl_ms; the entry's expires_at caps it only under a LIVE entry (section 6.2 configure,
   "A mint under a LIVE entry ... no later than the entry's"). A dead entry still matches,
   grants nothing, and "What the floor alone grants is minted as above": ttl_ms applies,
   the dead entry's expires_at does not. *)
let r1l ~check =
  let p = fresh '\xe6' in
  wide_default p;
  let c = Identity.of_seed (String.make 32 '\xe7') in
  let cc = establish p c in
  let x = Identity.of_seed (String.make 32 '\xe8') in
  let ttl = 600_000L in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:cfg_grants () in
  row ~check "R1L ANTECEDENT: configure X's entry [gx] with ttl_ms under T, beside a default [gx, gy] -> 200"
    (configure p cc ~by:c ~cap:(tk, tks) ~extra:[ u64 "ttl_ms" ttl ] (Model.hex (h x)) [ gx ]) ok200;
  row ~check "R1L ANTECEDENT: revoke T (the entry's parent) -> 200" (revoke p tk.Model.hash) ok200;
  let tok = snd (M1_rev11.auth p x) in
  check "R1L the dead entry's handshake token is minted, with no default grant (neither gx nor gy)"
    (tok <> None && not (has_grant tok gx || has_grant tok gy));
  check "R1L ... and its expires_at = created_at + the dead entry's ttl_ms"
    (match tok with
     | Some t -> (
         match (Model.uint_field t "created_at", Model.uint_field t "expires_at") with
         | Some ca, Some ea -> Int64.equal ea (Int64.add ca ttl)
         | _ -> false)
     | None -> false);
  (* No ttl_ms, its own expires_at an hour past: that cap is a live entry's, so none applies. *)
  let y = Identity.of_seed (String.make 32 '\xe9') in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h y)))
    (entry_with ~extra:[ u64 "expires_at" (Int64.sub (now ()) 3_600_000L) ] (Model.hex (h y)) [ gx ]);
  let tok = snd (M1_rev11.auth p y) in
  check "R1L an expired entry without ttl_ms: the floor token is minted with no default grant"
    (tok <> None && not (has_grant tok gx || has_grant tok gy));
  check "R1L ... and carries NO expires_at (the dead entry's expires_at does not cap it)"
    (match tok with Some t -> Model.field t "expires_at" = None | None -> false)

(* ── R2 -- a handler grant failing any check is 403 permission_denied ──────────── *)
let r2 ~check =
  let p = fresh '\xf7' in
  let c = Identity.of_seed (String.make 32 '\xf8') in
  let cc = establish p c in
  let reg ?expires_at pattern =
    let k, ks = Peer.mint_token p ~grantee_hash:(h c) ?expires_at ~grants:reg_grants () in
    (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
    bind_body p pattern;
    let s = register p cc ~by:c ~cap:(k, ks) ~manifest:(body pattern) pattern in
    (s, k)
  in
  let s, tk = reg "app/r2/rv" in
  row ~check "R2 ANTECEDENT: register under T -> 200" s ok200;
  row ~check "R2 ANTECEDENT: the handler runs -> 200" (call p cc ~by:c "app/r2/rv") ok200;
  row ~check "R2 ANTECEDENT: revoke T -> 200" (revoke p tk.Model.hash) ok200;
  row ~check "R2 the handler's next run, its grant's parent revoked -> 403 permission_denied" (call p cc ~by:c "app/r2/rv") pd;
  row ~check "R2 ... and its own-authority tree access -> 403 permission_denied"
    (code_of (Peer.own_tree_access p ~pattern:"app/r2/rv" ~operation:"get" (abs p "app/r2/x"))) pd;
  (* Its parent expired: the grant re-signed with a durable parent valid at no instant now. *)
  let s, _ = reg "app/r2/pe" in
  row ~check "R2 ANTECEDENT: register app/r2/pe -> 200" s ok200;
  let te, _ = stale_token p (h c) in
  Store.put_entity p.Peer.store te;
  let g, _ = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:te.Model.hash ~grants:[] () in
  rebind_grant p "app/r2/pe" g;
  row ~check "R2 a handler grant whose parent has EXPIRED -> 403 permission_denied" (call p cc ~by:c "app/r2/pe") pd;
  (* Its own expires_at past: registered under an expiring token, then that instant passed. *)
  let e = Int64.add (now ()) 3_600_000L in
  let s, tk = reg ~expires_at:e "app/r2/ge" in
  row ~check "R2 ANTECEDENT: register under an expiring token -> 200" s ok200;
  row ~check "R2 ANTECEDENT: ... its handler runs -> 200" (call p cc ~by:c "app/r2/ge") ok200;
  let n = now () in
  let g, _ =
    Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:tk.Model.hash ~created_at:(Int64.sub n 7_200_000L)
      ~expires_at:(Int64.sub n 3_600_000L) ~grants:[] ()
  in
  rebind_grant p "app/r2/ge" g;
  row ~check "R2 the handler's grant past its expires_at -> 403 permission_denied" (call p cc ~by:c "app/r2/ge") pd;
  (* Its parent unresolvable. *)
  let s, _ = reg "app/r2/un" in
  row ~check "R2 ANTECEDENT: register app/r2/un -> 200" s ok200;
  let g, _ = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~minted_under:(String.make 1 '\x00' ^ String.make 32 '\x5b') ~grants:[] () in
  rebind_grant p "app/r2/un" g;
  row ~check "R2 a handler grant whose parent does not resolve -> 403 permission_denied" (call p cc ~by:c "app/r2/un") pd;
  check "R2 no handler-grant read in src/peer.ml answers capability_revoked (own_grant_verdict)"
    (let ic = open_in_bin "src/peer.ml" in
     let s = really_input_string ic (in_channel_length ic) in
     close_in ic;
     let start = Str.search_forward (Str.regexp_string "let own_grant_verdict") s 0 in
     let stop = Str.search_forward (Str.regexp_string "let validate_own_grant") s start in
     let body = String.sub s start (stop - start) in
     not (List.exists (fun n -> match Str.search_forward (Str.regexp_string n) body 0 with exception Not_found -> false | _ -> true)
            [ "\"capability_revoked\""; "\"capability_expired\""; "\"capability_not_yet_valid\"" ]))

(* ── R3 -- unregister at a path holding no system/handler ──────────────────────── *)
let r3 ~check =
  let p = fresh '\xf9' in
  let l = p.Peer.identity in
  let o = Identity.of_seed (String.make 32 '\xfa') and x = Identity.of_seed (String.make 32 '\xfb') in
  let oc = establish p o in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:M1_rev11.wide () in
  let unreg target = wire p oc ~by:o ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params ~target ~cap_h:ocap.Model.hash [ ocap; ocaps; lpe p ] in
  let t, ts = M1_rev11.tok ~extra:[ u64 "created_at" (now ()) ] l (h x) in
  let xc = establish p x in
  let use () = wire p xc ~by:x ~cap_h:t.Model.hash [ t; ts; lpe p ] in
  row ~check "R3 ANTECEDENT: revoke T -> 200" (revoke p t.Model.hash) ok200;
  row ~check "R3 ANTECEDENT: T is revoked" (use ()) M1_rev11.revoked;
  let mrel = "system/capability/revocations/" ^ Model.hex t.Model.hash in
  let before = at p (marker_path p t.Model.hash) in
  row ~check "R3 unregister aimed at T's revocation marker -> 404 not_registered" (unreg ("system/handler/" ^ mrel)) not_registered;
  check "R3 ... the marker is still bound" (before <> None && at p (marker_path p t.Model.hash) = before);
  row ~check "R3 ... and still revokes T" (use ()) M1_rev11.revoked;
  let pp = Model.hex (h x) in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ pp)) (entry_with pp [ gx ]);
  let pbefore = at p (abs p ("system/capability/policy/" ^ pp)) in
  row ~check "R3 unregister aimed at a policy entry -> 404 not_registered" (unreg ("system/handler/system/capability/policy/" ^ pp)) not_registered;
  check "R3 ... the entry is still bound" (pbefore <> None && at p (abs p ("system/capability/policy/" ^ pp)) = pbefore);
  row ~check "R3 unregister at a path that holds nothing -> 404 not_registered" (unreg "system/handler/app/r3/none") not_registered;
  (* RE-POINTED 2026-12-07 (our drift 3): an expression_path handler, which always receives a
     grant; the peer's own compiled no-scope register writes none. *)
  check "R3 ANTECEDENT: app/r3/h registers" (register_demo p "app/r3/h" [ (Cbor.Text "expression_path", Cbor.Text "app/r3/h-expr") ] = 200);
  Store.bind p.Peer.store ~path:(abs p "app/r3/h") (Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "v" 1L ]));
  row ~check "R3 the handler's path rebound to a non-handler entity -> 404 not_registered" (unreg "system/handler/app/r3/h") not_registered;
  check "R3 ... its grant is still bound (nothing unbound)" (at p (grant_path p "app/r3/h") <> None);
  (* RE-POINTED 2026-12-07 (our drift 3): an expression_path handler, so a grant is there to unbind. *)
  check "R3 ANTECEDENT: app/r3/ok registers" (register_demo p "app/r3/ok" [ (Cbor.Text "expression_path", Cbor.Text "app/r3/ok-expr") ] = 200);
  row ~check "R3 admit twin: unregister a registered handler -> 200" (unreg "system/handler/app/r3/ok") ok200;
  check "R3 ... its manifest, interface and grant are unbound"
    (at p (abs p "app/r3/ok") = None && at p (abs p "system/handler/app/r3/ok") = None && at p (grant_path p "app/r3/ok") = None)

(* ── R4 -- never store an empty grant ─────────────────────────────────────────── *)
let r4 ~check =
  let p = fresh '\xfc' in
  let c = Identity.of_seed (String.make 32 '\xfd') in
  let cc = establish p c in
  let n = now () in
  (* expires_at inside the skew window: still valid by section 5.5, but not later than now. *)
  let in_skew = Int64.sub n (Int64.sub Capability.skew_ms 5_000L) in
  let ks, kss = Peer.mint_token p ~grantee_hash:(h c) ~created_at:(Int64.sub n 60_000L) ~expires_at:in_skew ~grants:reg_grants () in
  row ~check "R4 register under a token whose expires_at is inside the skew window -> 403 capability_expired"
    (register p cc ~by:c ~cap:(ks, kss) ~manifest:(body "app/r4/s") "app/r4/s") expired;
  check "R4 ... no grant at the path, and no handler" (grant_entity p "app/r4/s" = None && at p (abs p "app/r4/s") = None);
  let kf, kfs = Peer.mint_token p ~grantee_hash:(h c) ~expires_at:(Int64.add n 3_600_000L) ~grants:reg_grants () in
  row ~check "R4 admit twin: register under a token expiring in the future -> 200"
    (register p cc ~by:c ~cap:(kf, kfs) ~manifest:(body "app/r4/f") "app/r4/f") ok200;
  check "R4 ... its grant is bound" (grant_entity p "app/r4/f" <> None);
  let cs, css = Peer.mint_token p ~grantee_hash:(h c) ~created_at:(Int64.sub n 60_000L) ~expires_at:in_skew ~grants:cfg_grants () in
  let x = Identity.of_seed (String.make 32 '\xfe') in
  row ~check "R4 configure under a token whose expires_at is inside the skew window -> 403 capability_expired"
    (configure p cc ~by:c ~cap:(cs, css) (Model.hex (h x)) [ gx ]) expired;
  check "R4 ... no entry is written" (policy_at p (Model.hex (h x)) = None);
  let cf, cfs = Peer.mint_token p ~grantee_hash:(h c) ~expires_at:(Int64.add n 3_600_000L) ~grants:cfg_grants () in
  row ~check "R4 admit twin: configure under a token expiring in the future -> 200"
    (configure p cc ~by:c ~cap:(cf, cfs) (Model.hex (h x)) [ gx ]) ok200;
  check "R4 ... the entry is written" (policy_at p (Model.hex (h x)) <> None)

(* ── R5 -- delegate: the child's grants are a subset (not a proper one) of the parent's ── *)
let r5 ~check =
  let p = fresh '\xe0' in
  let l = p.Peer.identity in
  let ga = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/a/*" ] in
  let gb = grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b/*" ] in
  let deleg_cap = grant ~handlers:[ "system/capability" ] ~operations:[ "delegate" ] ~resources:[ "*" ] in
  let caller_cap, _ = Peer.mint_token p ~grantee_hash:(h l) ~grants:[ deleg_cap; ga; gb ] () in
  let delegate parent child =
    let params =
      Model.make ~typ:"system/capability/delegate-request"
        (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes parent.Model.hash); (Cbor.Text "grants", Cbor.Array child) ])
    in
    let exec = Wire.make_execute ~request_id:"r5" ~uri:"system/capability" ~operation:"delegate" ~params ~author:(h l) () in
    let o = Peer.capability_handler p ~included:(inc [ caller_cap; parent ]) exec ~caller_cap:(Some caller_cap) in
    (o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let pa = fst (Peer.mint_token p ~grantee_hash:(h l) ~grants:[ ga ] ()) in
  let pab = fst (Peer.mint_token p ~grantee_hash:(h l) ~grants:[ ga; gb ] ()) in
  row ~check "R5 a child whose grants EQUAL its parent's (one grant) -> 200" (delegate pa [ ga ]) ok200;
  row ~check "R5 a child whose grants EQUAL its parent's (two grants) -> 200" (delegate pab [ ga; gb ]) ok200;
  row ~check "R5 a child wider than its parent -> 403 scope_exceeds_authority" (delegate pa [ ga; gb ]) sea;
  check "R5 no src/ file still calls delegate's bound a proper subset" (M1_rev11.src_mentions "proper subset" = [])

(* ── R6 -- a persisted token is never the source of a presented capability ───── *)
let r6 ~check =
  let p = fresh '\xe1' in
  let c = Identity.of_seed (String.make 32 '\xe2') in
  let cc = establish p c in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
  row ~check "R6 ANTECEDENT: register under T -> 200" (register p cc ~by:c ~cap:(tk, tks) "app/r6/a") ok200;
  check "R6 ANTECEDENT: T is durable (persisted as the grant's minted_under)"
    (Store.get_by_hash p.Peer.store tk.Model.hash <> None
     && Option.bind (grant_entity p "app/r6/a") (fun g -> Model.bytes_field g "minted_under") = Some tk.Model.hash);
  row ~check "R6 a request presenting T by hash, T NOT carried in included -> 403 capability_denied"
    (wire p cc ~by:c ~uri:"system/handler" ~op:"register" ~params:(reg_req "app/r6/b") ~target:"system/handler/app/r6/b"
       ~cap_h:tk.Model.hash [ lpe p ]) denied;
  check "R6 ... nothing is registered" (grant_entity p "app/r6/b" = None);
  row ~check "R6 admit twin: the same request carrying T -> 200" (register p cc ~by:c ~cap:(tk, tks) "app/r6/b") ok200

(* ── R7 -- parent is not a section 5.5 link (confirm) ──────────────────────────── *)
let r7 ~check =
  let p = fresh '\xe3' in
  let c = Identity.of_seed (String.make 32 '\xe4') in
  let cc = establish p c in
  let tk, tks = Peer.mint_token p ~grantee_hash:(h c) ~grants:reg_grants () in
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §6.1 step 2, -J): the body is bound BEFORE register, which records its hash; bound after, register recorded none and dispatch is 403. *)
  bind_body p "app/r7/h";
  row ~check "R7 ANTECEDENT: register under T (T's grantee is the caller) -> 200"
    (register p cc ~by:c ~cap:(tk, tks) ~manifest:(body "app/r7/h") "app/r7/h") ok200;
  let g = grant_entity p "app/r7/h" in
  check "R7 ANTECEDENT: the grant's granter (the local peer) is not its parent's grantee (the caller)"
    (Option.bind g (fun g -> Model.bytes_field g "granter") = Some (h p.Peer.identity)
     && Model.bytes_field tk "grantee" = Some (h c) && h c <> h p.Peer.identity);
  row ~check "R7 the handler runs: no linkage is checked across a handler grant's parent -> 200" (call p cc ~by:c "app/r7/h") ok200;
  let x = Identity.of_seed (String.make 32 '\xe5') in
  let ck, cks = Peer.mint_token p ~grantee_hash:(h c) ~grants:cfg_grants () in
  row ~check "R7 ANTECEDENT: configure X's entry under a token granted to the caller -> 200"
    (configure p cc ~by:c ~cap:(ck, cks) (Model.hex (h x)) [ gx ]) ok200;
  row ~check "R7 a mint under that entry: no linkage is checked across the entry's parent -> 200" (ask p x [ gx ]) ok200

(* ── R9 -- no RELAY or INBOX admission (confirm by search) ─────────────────────── *)
let r9 ~check =
  List.iter
    (fun needle ->
      let hits = M1_rev11.src_mentions needle in
      check (Printf.sprintf "R9 no src/ file mentions %S (%s)" needle (String.concat "," hits)) (hits = []))
    [ "relay"; "Relay"; "RELAY"; "inbox"; "Inbox"; "INBOX" ]

let rev15 ~check =
  List.iter (fun (n, f) -> M1_rev11.guard ~check n f)
    [ ("R1", r1); ("R1L", r1l); ("R2", r2); ("R3", r3); ("R4", r4); ("R5", r5); ("R6", r6); ("R7", r7); ("R9", r9) ]
