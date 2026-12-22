(* K-08l-1 (2026-12-08): core 0.8.4.11's three lines (arch -08-l §3), built at this peer.
   Read as text in the vendored v0.8.4.11 ENTITY-CORE-PROTOCOL.md (§5.5 *Validity*, §5.2
   *The order*, §3.10, §9.5). Each refusal has a control that proves the input reached it.

     V1  §5.5 Validity: "every link, the root included, is decided by four tests in this order
         [MUST]: the `created_at` test (capability_not_yet_valid), an empty interval
         (capability_expired), below start - S (capability_not_yet_valid), at or past end + S
         (capability_expired)". Every future-dated fixture is created_at = now + 1 h,
         not_before = now - 1 h, expires_at = now + 2 h: its INTERVAL is valid, so only the
         created_at test can refuse it.
           V1a the request path: a single-signer ROOT presented as the leaf, a single-signer
               ROOT under a valid leaf, a multi-signer ROOT -> 403 capability_not_yet_valid.
           V1b the stored-authority walkers (§6.2 rule 3): the peer's own handler grant
               ([Peer.own_grant_verdict]: the grant itself, and the root its `minted_under`
               names), a policy entry's persisted chain ([Peer.minted_under_live] via
               [Peer.entry_usable]: the named root, and a root under a valid named link), and a
               seed-shaped token at a policy path ([Peer.entry_usable]: the entry itself) ->
               not live.
     T3  §9.5's conditional class: system/type is registered here, so §3.10's three types are
         published at system/type/<name>, byte-equal to their blocks' rendering; validate is
         still 501 unsupported_operation, after check_permission.
     O3  §5.2 The order: "every other link test, link by link from the leaf ... the first
         failing test decides". Leaf not-yet-valid + root expired -> capability_not_yet_valid
         (the leaf's), over two links and over three.
         Leaf expired + root not-yet-valid -> capability_expired (the leaf's; GREEN FROM THE
         START here: the old combination asked EXPIRED first, so it agreed on this input).

   RED FIRST (measured 2026-12-08, this file against the unchanged src/): "selftest: 24 of 3325
   FAILED" -- 23 rows here (V1a 3, V1b 9, T3 9, O3 2) + m1_c5's re-pointed count; every
   CONTROL row green before and after.
   PLANTS (measured 2026-12-08; each one src/ edit, the whole selftest run, the green file
   restored from a scratch copy; nothing outside the named rows reddened):
     P-V1r   [chain_verdict] skips the created_at test at the root        -> V1a 3 red
     P-V1s   all three stored walkers back to [temporal_now]              -> V1b 9 red
       P-V1s-chain  [Peer.minted_under_live] alone                        -> V1b 5 red
       P-V1s-entry  [Peer.entry_usable]'s entry test alone                -> V1b seed 2 red
       P-V1s-grant  [Peer.own_grant_verdict]'s grant test alone           -> V1b grant 2 red
     P-T3    the three types dropped from [Type_defs.publish]             -> T3 9 red + m1_c5's count
     P-T3b   validate-request's type_name loses `optional`                -> T3 validate-request 2 red
     P-O3    the cross-link combination back (expired anywhere first)     -> O3 2 red *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "K08L %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("K08L " ^ name) got

let ok200 = (200, "")
let nyv = (403, "capability_not_yet_valid")
let expired = (403, "capability_expired")
let pd = (403, "permission_denied")
let m = M1_k2.m
let h = M1_k2.h
let gr = M1_k2.grant
let abs = M1_roundf.abs
let id c = Identity.of_seed (String.make 32 c)
let u64 k v = (Cbor.Text k, Cbor.Uint v)
let hr = 3_600_000L

(* The future-dated window: created_at = now + 1 h, not_before = now - 1 h, expires_at =
   now + 2 h. Its interval is valid now; only the created_at test refuses it. *)
let future n = [ u64 "created_at" (Int64.add n hr); u64 "not_before" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 2L hr)) ]
(* The control window: the same with created_at = now. *)
let present n = [ u64 "created_at" n; u64 "not_before" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 2L hr)) ]

(* [e] with the members named in [kvs] replaced (absent ones added). *)
let with_fields (e : Model.entity) (kvs : (Cbor.t * Cbor.t) list) : Model.entity =
  let keep = match e.Model.data with Cbor.Map l -> List.filter (fun (k, _) -> not (List.mem_assoc k kvs)) l | _ -> [] in
  Model.make ~typ:e.Model.typ (Cbor.Map (keep @ kvs))

(* A token signed with [p]'s own key, granter [p], grantee [grantee_h], held in [p]'s content
   store (the persisted-chain readers resolve through it). *)
let own_token (p : Peer.t) ?parent ~grantee_h ~grants extra =
  let t =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes p.Peer.identity.Identity.identity_hash); (Cbor.Text "grantee", Cbor.Bytes grantee_h);
            (Cbor.Text "grants", Cbor.Array grants) ]
          @ (match parent with Some (q : Model.entity) -> [ (Cbor.Text "parent", Cbor.Bytes q.Model.hash) ] | None -> [])
          @ extra))
  in
  Store.put_entity p.Peer.store t;
  t

(* ── V1a -- the request path: the root's created_at ───────────────────────────── *)
let v1a ~check =
  let p = Peer.create ~seed:(String.make 32 '\xc1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = id '\xc2' and d = id '\xc3' in
  let cc = M1_rules.establish p c and cd = M1_rules.establish p d in
  let n = M1_rev11.now () in
  (* the root presented as the leaf *)
  let alone extra =
    let r, rs = M1_rev11.tok ~extra l (h c) in
    M1_rev11.wire p cc ~by:c ~cap_h:r.Model.hash [ r; rs; l.Identity.peer_entity ]
  in
  row ~check "V1a a single-signer ROOT presented alone, created_at now + 1 h, interval valid (not_before now - 1 h, expires_at now + 2 h)"
    (alone (future n)) nyv;
  row ~check "V1a CONTROL: the same root, created_at now" (alone (present n)) ok200;
  (* the root under a valid delegated leaf *)
  let under rextra =
    let r, rs = M1_rev11.tok ~extra:rextra l (h c) in
    let ch, cs = M1_rev11.tok ~parent:r ~extra:(present n) c (h d) in
    M1_rev11.wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  row ~check "V1a a single-signer ROOT created_at now + 1 h (interval valid) under a valid leaf" (under (future n)) nyv;
  row ~check "V1a CONTROL: the same chain, the root created_at now" (under (present n)) ok200;
  (* a multi-signer root *)
  let a, b = (id '\xc4', id '\xc5') in
  let group extra =
    let r, rsigs = M1_rev4.group_root ~extra ~signers:[ l; a; b ] ~threshold:2L ~grantee:c [ l; a ] in
    M1_rev11.wire p cc ~by:c ~cap_h:r.Model.hash
      ([ l.Identity.peer_entity; a.Identity.peer_entity; b.Identity.peer_entity; r ] @ rsigs)
  in
  row ~check "V1a a multi-signer ROOT (2 of 3, the local peer signed) created_at now + 1 h, interval valid" (group (future n)) nyv;
  row ~check "V1a CONTROL: the same multi-signer root, created_at now" (group (present n)) ok200

(* ── V1b -- the stored-authority walkers ──────────────────────────────────────── *)

(* A handler R registered at its request on a fresh peer; its stored grant [g] rewritten to
   [rewrite p g] and re-signed by the peer (the pointer holds the new signature). Answers
   (register, dispatch through the handler, validate_own_grant admits). *)
let own_grant c (rewrite : Peer.t -> Model.entity -> Model.entity) =
  let p = M1_k2.fresh c in
  let r = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let w = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 2) land 0xff))) in
  let rconn, t1 = M1_k2.handshake p r in
  let pat = "app/k08l/og" in
  let reg = M1_roundf.register p rconn ~by:r t1 pat in
  let gpath = Capability.grant_path_for ~local_peer:p.Peer.local_peer pat in
  (match Store.get_at p.Peer.store ~path:gpath with
   | Some g ->
       let g' = rewrite p g in
       Store.bind p.Peer.store ~path:gpath g';
       Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex g'.Model.hash)) (Identity.sign_entity p.Peer.identity g')
   | None -> ());
  let wconn = Sess.establish p w in
  (reg, M1_roundf.call p w wconn pat, Peer.validate_own_grant p pat <> None)

(* A policy entry for R2 at policy/{hex(R2)} carrying `minted_under` = the leaf [mk p r2]
   builds (held in the content store). Answers (entry_usable, the handshake's token carries
   the entry's grant). *)
let ga = gr ~handlers:[ "app/k08l" ] ~operations:[ "get" ] ~resources:[ "app/k08l/*" ] ()
let policy_under c (mk : Peer.t -> Identity.t -> Model.entity) =
  let p = M1_k2.fresh c in
  let r2 = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let under = mk p r2 in
  let entry =
    Model.make ~typ:"system/capability/policy-entry"
      (m [ ("peer_pattern", Cbor.Text (Model.hex (h r2))); ("grants", Cbor.Array [ ga ]); ("minted_under", Cbor.Bytes under.Model.hash) ])
  in
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h r2))) entry;
  let usable = Peer.entry_usable p entry in
  let _, (tok, _) = M1_k2.handshake p r2 in
  (usable, List.mem ga (match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> []))

(* A seed-shaped token at policy/{hex(R2)} (§6.9a.0), signed by the peer at the §3.5 pointer,
   its window [extra]. Answers (entry_usable, the handshake's token carries its grant). *)
let seed_entry c extra =
  let p = M1_k2.fresh c in
  let r2 = Identity.of_seed (String.make 32 (Char.chr ((Char.code c + 1) land 0xff))) in
  let s = own_token p ~grantee_h:(h r2) ~grants:[ ga ] extra in
  Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex s.Model.hash)) (Identity.sign_entity p.Peer.identity s);
  Store.bind p.Peer.store ~path:(abs p ("system/capability/policy/" ^ Model.hex (h r2))) s;
  let usable = Peer.entry_usable p s in
  let _, (tok, _) = M1_k2.handshake p r2 in
  (usable, List.mem ga (match Model.field tok "grants" with Some (Cbor.Array l) -> l | _ -> []))

let v1b ~check =
  let now = Peer.now_ms in
  (* the handler grant itself *)
  let window w = fun _ g -> with_fields g (w (now ())) in
  let reg, call, valid = own_grant '\xd0' (window present) in
  row ~check "V1b ANTECEDENT: R registers a handler at its request" reg ok200;
  row ~check "V1b CONTROL: its grant re-signed with created_at now (interval valid) -> the dispatch is served" call ok200;
  rowb ~check "V1b CONTROL: ... validate_own_grant admits it" valid;
  let _, call, valid = own_grant '\xd3' (window future) in
  row ~check "V1b the handler grant ITSELF created_at now + 1 h, interval valid -> the dispatch through it" call pd;
  rowb ~check "V1b ... validate_own_grant refuses it" (not valid);
  (* the root the handler grant's minted_under names *)
  let named w = fun p g ->
    let f = own_token p ~grantee_h:(h (id '\xee')) ~grants:[ ga ] (w (now ())) in
    with_fields g [ (Cbor.Text "minted_under", Cbor.Bytes f.Model.hash) ]
  in
  let _, call, valid = own_grant '\xd6' (named present) in
  row ~check "V1b CONTROL: the handler grant's minted_under names a root created_at now -> served" call ok200;
  rowb ~check "V1b CONTROL: ... validate_own_grant admits it" valid;
  let _, call, valid = own_grant '\xd9' (named future) in
  row ~check "V1b the handler grant's minted_under names a ROOT created_at now + 1 h, interval valid -> the dispatch" call pd;
  rowb ~check "V1b ... validate_own_grant refuses it" (not valid);
  (* a policy entry's persisted chain: the named root *)
  let root w = fun p r2 -> own_token p ~grantee_h:(h r2) ~grants:[ ga ] (w (now ())) in
  let usable, delivered = policy_under '\xe0' (root present) in
  rowb ~check "V1b CONTROL: a policy entry minted_under a root created_at now -> usable, its grant delivered" (usable && delivered);
  let usable, delivered = policy_under '\xe2' (root future) in
  rowb ~check "V1b a policy entry minted_under a ROOT created_at now + 1 h, interval valid -> entry_usable refuses" (not usable);
  rowb ~check "V1b ... the handshake's token carries none of its grants" (not delivered);
  (* a policy entry's persisted chain: a root under a valid named link *)
  let deep w = fun p r2 ->
    let f = own_token p ~grantee_h:(h r2) ~grants:[ ga ] (w (now ())) in
    let lk =
      Model.make ~typ:"system/capability/token"
        (m [ ("granter", Cbor.Bytes (h r2)); ("grantee", Cbor.Bytes (h (id '\xef'))); ("grants", Cbor.Array [ ga ]);
             ("parent", Cbor.Bytes f.Model.hash); ("created_at", Cbor.Uint (now ())) ])
    in
    Store.put_entity p.Peer.store lk;
    lk
  in
  let usable, _ = policy_under '\xe4' (deep present) in
  rowb ~check "V1b CONTROL: a policy entry minted_under a valid link whose root is created_at now -> usable" usable;
  let usable, _ = policy_under '\xe6' (deep future) in
  rowb ~check "V1b a policy entry minted_under a valid link whose ROOT is created_at now + 1 h (interval valid) -> entry_usable refuses" (not usable);
  (* a seed-shaped token at a policy path: the entry itself *)
  let usable, delivered = seed_entry '\xe8' (present (now ())) in
  rowb ~check "V1b CONTROL: a seed-shaped token at a policy path, created_at now -> usable, its grant delivered" (usable && delivered);
  let usable, delivered = seed_entry '\xea' (future (now ())) in
  rowb ~check "V1b a seed-shaped token at a policy path, ITSELF created_at now + 1 h, interval valid -> entry_usable refuses" (not usable);
  rowb ~check "V1b ... the handshake's token carries none of its grants" (not delivered)

(* ── T3 -- §3.10's three types, published (§9.5's conditional class) ──────────── *)

(* Each block rendered here from §3.10's text, independently of src/: {name, fields: {m: S}},
   each S the field-spec map as written. *)
let block name fields = Model.make ~typ:"system/type" (m [ ("name", Cbor.Text name); ("fields", m fields) ])
let tref ?(opt = false) t = m ([ ("type_ref", Cbor.Text t) ] @ if opt then [ ("optional", Cbor.Bool true) ] else [])
let arr_opt t = m [ ("array_of", m [ ("type_ref", Cbor.Text t) ]); ("optional", Cbor.Bool true) ]
let blocks =
  [ block "system/type/validate-request" [ ("entity", tref "core/entity"); ("type_name", tref ~opt:true "system/type/name") ];
    block "system/type/validate-result"
      [ ("valid", tref "primitive/bool"); ("violations", arr_opt "system/type/violation");
        ("unevaluated_fields", arr_opt "primitive/string") ];
    block "system/type/violation"
      [ ("field", tref "primitive/string"); ("kind", tref "primitive/string");
        ("constraint", tref ~opt:true "system/type/name"); ("reason", tref "primitive/string") ] ]

let t3 ~check =
  let p = M1_k2.fresh '\xf0' in
  let c = id '\xf1' in
  let conn, (tok, bundle) = M1_k2.handshake p c in
  List.iter
    (fun (want : Model.entity) ->
      let name = match Model.text_field want "name" with Some n -> n | None -> "?" in
      let held = Store.get_at p.Peer.store ~path:(abs p ("system/type/" ^ name)) in
      rowb ~check (Printf.sprintf "T3 %s is bound at system/type/%s, byte-equal to its §3.10 block" name name)
        (match held with Some e -> String.equal (Cbor.encode (Model.to_cbor e)) (Cbor.encode (Model.to_cbor want)) && e.Model.hash = want.Model.hash | None -> false);
      let env =
        M1_k2.send p conn ~by:c ~uri:"system/tree" ~op:"get" ~params:(M1_roundf.any []) ~target:("system/type/" ^ name) ~cap:tok bundle
      in
      row ~check (Printf.sprintf "T3 system/tree get system/type/%s" name) (status_code env) ok200;
      rowb ~check (Printf.sprintf "T3 ... the fetched entity is the block's rendering (content hash equal)" ^ " " ^ name)
        (match M1_c5.result_of_env env with Some e -> e.Model.hash = want.Model.hash | None -> false))
    blocks;
  (* validate stays 501, reached only after check_permission (§9.3 Level 2) *)
  let vparams = M1_roundf.any [ ("entity", Model.to_cbor (Model.make ~typ:"primitive/any" (m []))) ] in
  row ~check "T3 CONTROL: system/type validate under a covering capability -> 501 unsupported_operation"
    (status_code (M1_k2.send p conn ~by:c ~uri:"system/type" ~op:"validate" ~params:vparams ~cap:tok bundle))
    (501, "unsupported_operation");
  let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ gr ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] () ] () in
  row ~check "T3 CONTROL: system/type validate under a capability not naming system/type -> 403 capability_denied (scope first)"
    (status_code (M1_k2.send p conn ~by:c ~uri:"system/type" ~op:"validate" ~params:vparams ~cap:k [ ks ]))
    (403, "capability_denied")

(* ── O3 -- validity from the leaf, the first failing link decides ───────────────── *)
let o3 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xc8') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = id '\xc9' and d = id '\xca' and e = id '\xcb' in
  let cd = M1_rules.establish p d and ce = M1_rules.establish p e in
  let n = M1_rev11.now () in
  let two rextra lextra =
    let r, rs = M1_rev11.tok ~extra:rextra l (h c) in
    let ch, cs = M1_rev11.tok ~parent:r ~extra:lextra c (h d) in
    M1_rev11.wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  (* root expired (expires_at an hour ago); the leaf's expires_at equals it (no later than its
     parent, §5.6), its created_at an hour ahead: the leaf's own verdict is not-yet-valid. *)
  let r_exp = [ u64 "created_at" (Int64.sub n (Int64.mul 3L hr)); u64 "expires_at" (Int64.sub n hr) ] in
  row ~check "O3 leaf NOT YET VALID (created_at now + 1 h) + root EXPIRED -> the leaf's"
    (two r_exp [ u64 "created_at" (Int64.add n hr); u64 "not_before" (Int64.sub n (Int64.mul 3L hr)); u64 "expires_at" (Int64.sub n hr) ])
    nyv;
  row ~check "O3 CONTROL: leaf EXPIRED + root EXPIRED"
    (two r_exp [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "expires_at" (Int64.sub n hr) ])
    expired;
  (* leaf expired + root not yet valid (not_before an hour ahead, no expiry) *)
  let r_nyv = [ u64 "created_at" (Int64.sub n (Int64.mul 3L hr)); u64 "not_before" (Int64.add n hr) ] in
  row ~check "O3 leaf EXPIRED + root NOT YET VALID -> the leaf's (green from the start: expired was asked first)"
    (two r_nyv [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "expires_at" (Int64.sub n hr) ])
    expired;
  row ~check "O3 CONTROL: leaf valid + root NOT YET VALID -> the root's"
    (two r_nyv [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)) ])
    nyv;
  (* Three links. Attenuation (§5.6: no later than its parent) means a link under an expired
     one is itself expired unless its created_at is ahead, so a nearer link that is not yet
     valid over a deeper expired one is reached only through the created_at test. *)
  let r, rs = M1_rev11.tok ~extra:r_exp l (h c) in
  let fut_exp = [ u64 "created_at" (Int64.add n hr); u64 "not_before" (Int64.sub n (Int64.mul 3L hr)); u64 "expires_at" (Int64.sub n hr) ] in
  let mid, ms = M1_rev11.tok ~parent:r ~extra:fut_exp c (h d) in
  let three lextra =
    let lf, lfs = M1_rev11.tok ~parent:mid ~extra:lextra d (h e) in
    M1_rev11.wire p ce ~by:e ~cap_h:lf.Model.hash [ r; rs; mid; ms; lf; lfs; l.Identity.peer_entity; c.Identity.peer_entity; d.Identity.peer_entity ]
  in
  row ~check "O3 three links: leaf created_at now + 1 h, middle created_at now + 1 h, root EXPIRED -> the leaf's" (three fut_exp) nyv;
  row ~check "O3 CONTROL: three links: leaf EXPIRED, middle NOT YET VALID, root EXPIRED -> the leaf's"
    (three [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "expires_at" (Int64.sub n hr) ])
    expired

let guard ~check name f = try f ~check with e -> check ("K08L " ^ name ^ " raised " ^ Printexc.to_string e) false

let k08l ~check = List.iter (fun (n, f) -> guard ~check n f) [ ("V1a", v1a); ("V1b", v1b); ("T3", t3); ("O3", o3) ]
