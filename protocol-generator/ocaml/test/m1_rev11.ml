(* M1 back to landed text plus what keystone's revision-11 analysis keeps (2026-10-11).

   Authority, in order: keystone's revision-11 analysis (sections 2, 3, 5); landed core
   0.8.3.25 (section 6.2 "Authorization on revoke", "Writing policy entries", request
   subset-validation; 4.4; 3.6 policy-entry.ttl_ms; 5.5 M3-M7; 5.6 rule 2); the proposal
   at revision 11 (S-7, S-9, S-10, S-15) for what is kept.

   DELETED, and asserted gone here:
     D1 the quota and charged_to            D2 case (b) -- revoke is the ordinary check only
     D3 withdrawals                         D4 the held group
     D5 the audience switch (rev 6 only)    D6 the grow-only reservation (ordinary check)
     D7 the key-revocation cache            D8 durable ingestion of carried material
   BUILT:
     B1 S-15 at register and configure      B2 the handshake mint takes the matched ttl_ms
     B4 marker expires_at = chain's earliest
     B5 the leaf grantee matched by hash before resolution
     B6 a future-dated link is 403 capability_not_yet_valid

   Every row drives the real section 6.5 chain through [Peer.dispatch] on an ESTABLISHED
   connection unless it names a function. RED first: this file was run against the
   revision-6 tree before any source changed (see run-s2.sh's floor note).

   REVISION 12 (2026-10-11) withdrew S-9, the marker's revoker field and the
   multi-granter addressee: B3 (S-9 retention), D5 (the addressee as the only behaviour),
   D6's system/peer/revocations/ verify-before-bind rows and D7 are DELETED; B4's revoker
   rows are re-pointed to "names no revoker". test/m1_rev12.ml asserts the withdrawals. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules
open M1_rev4

let now () = Peer.now_ms ()
let u64 k v = (Cbor.Text k, Cbor.Uint v)

(* One signed EXECUTE by [by] over [conn]. *)
let wire (p : Peer.t) conn ~(by : Identity.t) ?(uri = "system/validate/echo") ?(op = "echo") ?params ?target ?cap_h
    (inc_l : Model.entity list) =
  let params = match params with Some e -> e | None -> Model.make ~typ:"primitive/any" (Cbor.Map [ u64 "v" 1L ]) in
  let resource = Option.map (fun t -> Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text t ]) ]) target in
  let exec =
    Wire.make_execute ~request_id:(Printf.sprintf "r11-%Ld" (now ())) ~uri ~operation:op ~params ?resource ~author:(h by)
      ~audience:p.Peer.local_peer ?capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let tok ?parent ?(extra = []) ?(grants = all_grants) ?grantee_raw (granter : Identity.t) (grantee_h : string) =
  let grantee = match grantee_raw with Some g -> g | None -> [ (Cbor.Text "grantee", Cbor.Bytes grantee_h) ] in
  let t =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes (h granter)) ] @ grantee @ [ (Cbor.Text "grants", Cbor.Array grants) ]
          @ (match parent with Some (p : Model.entity) -> [ (Cbor.Text "parent", Cbor.Bytes p.Model.hash) ] | None -> [])
          @ extra))
  in
  (t, Identity.sign_entity granter t)

let wide = [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ]
let pd = (403, "permission_denied")
let sea = (403, "scope_exceeds_authority")
let revoked = (403, "capability_revoked")

(* The entity a tree:put row writes, and the put itself (over the wire, as [by]). *)
let put_params (e : Model.entity) = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor e) ])
let deletion = Model.make ~typ:"system/deletion-marker" (Cbor.Map [])

(* authenticate as [who], carrying [extra] in the authenticate's `included`.
   Answers the authenticate's (status, code) and the token it minted, if any. *)
let auth ?(extra = []) (p : Peer.t) (who : Identity.t) =
  let conn = Peer.new_conn () in
  let a = Sess.auth_params who in
  let env =
    Peer.dispatch p conn
      { Model.root = Sess.connect_exec "authenticate" a;
        included = Sess.proof_inc who ~declared:a ~binding:conn.Peer.binding @ inc extra }
  in
  let token =
    match env with
    | Some env ->
        Option.bind (Model.field env.Model.root "result") (fun r ->
            Option.bind (Model.bytes_field (Model.of_cbor r) "token") (fun th -> List.assoc_opt th env.Model.included))
    | None -> None
  in
  (status_code env, token)

(* A source grep over src/: no file mentions [needle]. The enforcement point of a deletion
   (a removed mechanism that comes back by name reddens its row). *)
let src_mentions needle =
  match Sys.readdir "src" with
  | exception _ -> [ "<src/ not readable from the test cwd>" ]
  | files ->
      Array.to_list files
      |> List.filter (fun f -> Filename.check_suffix f ".ml")
      |> List.filter (fun f ->
             let ic = open_in_bin (Filename.concat "src" f) in
             let s = really_input_string ic (in_channel_length ic) in
             close_in ic;
             match Str.search_forward (Str.regexp_string needle) s 0 with exception Not_found -> false | _ -> true)

(* ── D -- the deletions ──────────────────────────────────────────────────────── *)
let d ~check =
  List.iter
    (fun (tag, needle) ->
      let hits = src_mentions needle in
      check (Printf.sprintf "%s no src/ file mentions %S (%s)" tag needle (String.concat "," hits)) (hits = []))
    [ ("D1", "charged_to"); ("D1", "quota"); ("D2", "case_b"); ("D3", "system/capability/withdrawal"); ("D3", "withdrawal_path"); ("D4", "multi-granters/");
      ("D4", "group_held"); ("D5", "audience_rev6"); ("D6", "in_revocation_subtree"); ("D7", "rev_cache");
      ("D7", "promote_cached"); ("D8", "ingest_signatures") ];
  let p = Peer.create ~seed:(String.make 32 '\x91') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let x, y, z = match ids '\x92' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let root, rs = link l x in
  let l1, s1 = link ~parent:root x y in
  let l2, s2 = link ~parent:l1 y z in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity; root; rs; l1; s1; l2; s2 ] in
  let cx = establish p x in
  (* D2: a granter above the target, carrying the target as `capability` -- not its grantee. *)
  row ~check "D2 X (a granter above l2, no revoke token) revokes l2 carrying l2 -> the ordinary check denies"
    (send p cx ~by:x ~cap_h:l2.Model.hash ~token_h:l2.Model.hash base) denied;
  check "D2 ... and no marker is written" (at p (marker_path p l2.Model.hash) = None);
  let l2b, s2b = link ~parent:l1 ~extra:[ u64 "created_at" 2L ] y z in
  row ~check "D2 ANTECEDENT: Z (l2b's grantee; l2b covers revoke on itself) revokes l2b carrying l2b -> 200"
    (send p (establish p z) ~by:z ~cap_h:l2b.Model.hash ~token_h:l2b.Model.hash (base @ [ l2b; s2b ])) ok200;
  (* D3: a constituent revoking a multi-granter root it signed, carrying it. *)
  let a, bb, g = match ids '\x93' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; bb; g ] in
  let r, rsigs = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g [ l; a ] in
  row ~check "D3 A (a constituent that signed R, not its grantee) revokes R carrying R -> 403 capability_denied"
    (send p (establish p a) ~by:a ~cap_h:r.Model.hash ~token_h:r.Model.hash (peers @ (r :: rsigs))) denied;
  check "D3 ... nothing is written under system/capability/withdrawals/"
    (Store.listing p.Peer.store ~prefix:(abs p "system/capability/withdrawals/") = []);
  row ~check "D3 ANTECEDENT: R still serves its grantee G" (wire p (establish p g) ~by:g ~cap_h:r.Model.hash (peers @ (r :: rsigs))) ok200;
  (* D6: writes under the old reserved subtrees are governed by the ordinary check. *)
  let o = Identity.of_seed (String.make 32 '\x94') in
  let oc = establish p o in
  let ocap, ocaps = Peer.mint_token p ~grantee_hash:(h o) ~grants:wide () in
  let narrow, narrows =
    Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/tree"; "system/handler" ] ~operations:[ "*" ] ~resources:[ "app/*"; "system/handler/app/*" ] ] ()
  in
  let put ?(cap = (ocap, ocaps)) ?(extra = []) target e =
    let c, cs = cap in
    wire p oc ~by:o ~uri:"system/tree" ~op:"put" ~params:(put_params e) ~target ~cap_h:c.Model.hash ([ c; cs; l.Identity.peer_entity ] @ extra)
  in
  let cov, covs = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] () in
  row ~check "D6 ANTECEDENT: O (holding a revoke token) revokes l1" (send p oc ~by:o ~cap_h:cov.Model.hash ~token_h:l1.Model.hash (base @ [ cov; covs ])) ok200;
  let mrel = "system/capability/revocations/" ^ Model.hex l1.Model.hash in
  check "D6 ANTECEDENT: l2's chain is revoked (l1's marker)" (Capability.is_revoked ~local_peer:lp ~store:p.Peer.store l2 (inc base));
  let before = Store.hash_at p.Peer.store ~path:(abs p mrel) in
  row ~check "D6 a second revoke of l1 answers 200" (send p oc ~by:o ~cap_h:cov.Model.hash ~token_h:l1.Model.hash (base @ [ cov; covs ])) ok200;
  check "D6 KEPT: revoke never overwrites an existing marker" (Store.hash_at p.Peer.store ~path:(abs p mrel) = before);
  row ~check "D6 a caller whose token does NOT cover the path puts at the marker -> 403 capability_denied"
    (put ~cap:(narrow, narrows) mrel deletion) denied;
  check "D6 ... the marker is intact" (Store.hash_at p.Peer.store ~path:(abs p mrel) = before);
  row ~check "D6 a caller whose token covers the path deletes the marker (tree:put of a deletion marker) -> 200"
    (put mrel deletion) ok200;
  check "D6 ... and l2's chain is no longer revoked (what the token grants)"
    (not (Capability.is_revoked ~local_peer:lp ~store:p.Peer.store l2 (inc base)));
  row ~check "D6 tree:put of a NEW entry under system/capability/revocations/ by a covering token -> 200"
    (put ("system/capability/revocations/" ^ Model.hex l2.Model.hash)
       (Model.make ~typ:"system/capability/revocation" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes l2.Model.hash); u64 "revoked_at" 1L ])))
    ok200;
  check "D6 ... and that marker revokes l2" (Capability.is_revoked ~local_peer:lp ~store:p.Peer.store l2 (inc base));
  row ~check "D6 tree:put under system/capability/withdrawals/ by a covering token -> 200"
    (put "system/capability/withdrawals/x" (token_of all_grants)) ok200;
  (* Landed section 6.2 (0.8.3.26): a path holding no system/handler answers 404
     not_registered and nothing is unbound -- unregister never removes a marker. *)
  row ~check "D6 unregister at a pattern under revocations/ by a covering token -> 404 not_registered"
    (wire p oc ~by:o ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params
       ~target:("system/handler/system/capability/revocations/" ^ Model.hex l2.Model.hash) ~cap_h:ocap.Model.hash
       [ ocap; ocaps; l.Identity.peer_entity ]) (404, "not_registered");
  check "D6 ... the marker is still bound" (at p (marker_path p l2.Model.hash) <> None);
  row ~check "D6 unregister by a token that does not cover that pattern -> 403 capability_denied"
    (wire p oc ~by:o ~uri:"system/handler" ~op:"unregister" ~params:Wire.empty_params
       ~target:("system/handler/system/capability/revocations/" ^ Model.hex l1.Model.hash) ~cap_h:narrow.Model.hash
       [ narrow; narrows; l.Identity.peer_entity ]) denied

(* ── D8 -- carriage persists nothing; every reader resolves through the request's view ── *)
let d8 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x9a') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let c = Identity.of_seed (String.make 32 '\x9b') and x = Identity.of_seed (String.make 32 '\x9c') in
  let cc = establish p c in
  let target = Model.make ~typ:"test/r11-target" (Cbor.Map [ u64 "n" 1L ]) in
  let tsig = Identity.sign_entity x target in
  let xslot = "/" ^ x.Identity.peer_id ^ "/system/signature/" ^ Model.hex target.Model.hash in
  let own, owns = Peer.mint_token p ~grantee_hash:(h c) ~grants:wide () in
  row ~check "D8 ANTECEDENT: C's echo carrying X's genuine signature over an unrelated entity -> 200"
    (wire p cc ~by:c ~cap_h:own.Model.hash [ own; owns; l.Identity.peer_entity; tsig; x.Identity.peer_entity; target ]) ok200;
  check "D8 the carried signature is NOT bound at X's slot" (Store.hash_at p.Peer.store ~path:xslot = None);
  check "D8 ... nor in the content store" (Store.get_by_hash p.Peer.store tsig.Model.hash = None);
  check "D8 ... and X's carried system/peer is not in the content store" (Store.get_by_hash p.Peer.store (h x) = None);
  (* Core proposal C DRAFT 2 item 3 (2026-10-25): tree:put binds NO carried signature, not
     even a verified one over its own entity -- "carrying persists nothing" holds without
     exception. Re-pointed from "the put binds the carried, verified signature over E at
     X's slot" (the removed bullet), count unchanged. *)
  let e = Model.make ~typ:"test/r11-put" (Cbor.Map [ u64 "n" 2L ]) in
  let esig_x = Identity.sign_entity x e in
  let other = Model.make ~typ:"test/r11-target" (Cbor.Map [ u64 "n" 3L ]) in
  let osig = Identity.sign_entity x other in
  row ~check "D8 ANTECEDENT: C puts E carrying X's signature over E and X's signature over ANOTHER entity -> 200"
    (wire p cc ~by:c ~uri:"system/tree" ~op:"put" ~params:(put_params e) ~target:"app/r11/e" ~cap_h:own.Model.hash
       [ own; owns; l.Identity.peer_entity; esig_x; osig; x.Identity.peer_entity ]) ok200;
  check "D8 the put binds NOT EVEN the carried, verified signature over E at X's slot (C item 3)"
    (Store.hash_at p.Peer.store ~path:("/" ^ x.Identity.peer_id ^ "/system/signature/" ^ Model.hex e.Model.hash) = None
     && Store.get_by_hash p.Peer.store esig_x.Model.hash = None);
  check "D8 ... and NOT the one over the other entity"
    (Store.hash_at p.Peer.store ~path:("/" ^ x.Identity.peer_id ^ "/system/signature/" ^ Model.hex other.Model.hash) = None);
  let junk = Model.make ~typ:"system/signature"
      (Cbor.Map [ (Cbor.Text "target", Cbor.Bytes e.Model.hash); (Cbor.Text "signer", Cbor.Bytes (h c)); (Cbor.Text "signature", Cbor.Bytes (String.make 64 '\000')) ]) in
  let e2 = Model.make ~typ:"test/r11-put" (Cbor.Map [ u64 "n" 4L ]) in
  ignore (wire p cc ~by:c ~uri:"system/tree" ~op:"put" ~params:(put_params e2) ~target:"app/r11/e2" ~cap_h:own.Model.hash
            [ own; owns; l.Identity.peer_entity; junk ]);
  check "D8 a junk signature carried by a put is not bound (carrying persists nothing)"
    (Store.hash_at p.Peer.store ~path:("/" ^ c.Identity.peer_id ^ "/system/signature/" ^ Model.hex e2.Model.hash) = None);
  (* THE FALLBACK TEST. A chain whose granter X was carried once must not verify later from
     the store: request 2 omits X's system/peer, and the granter resolves nowhere in its
     view. A reader that finds X in the store (or frames the link at the local peer) would
     serve it. *)
  (* (A granter other than X: until core proposal C the put above bound X's signature over E
     and kept X's system/peer beside it; C persists nothing, but GX keeps the row independent
     of that history.) *)
  let gx = Identity.of_seed (String.make 32 '\x9f') in
  let root, rs = tok l (h gx) in
  let leaf, ls = tok ~parent:root gx (h c) in
  let chain = [ root; rs; leaf; ls; l.Identity.peer_entity ] in
  row ~check "D8 ANTECEDENT: request 1 presents L -> GX -> C carrying GX's system/peer -> 200"
    (wire p cc ~by:c ~cap_h:leaf.Model.hash (gx.Identity.peer_entity :: chain)) ok200;
  row ~check "D8 request 2 presents the same chain WITHOUT GX's system/peer -> 403 capability_denied (no store fallback)"
    (wire p cc ~by:c ~cap_h:leaf.Model.hash chain) denied;
  check "D8 ... and GX's system/peer is still not in the content store" (Store.get_by_hash p.Peer.store (h gx) = None);
  (* M4's count: a constituent's system/peer carried once does not count later. *)
  let a, b = Identity.of_seed (String.make 32 '\x9d'), Identity.of_seed (String.make 32 '\x9e') in
  let r, rsigs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:c [ l; a ] in
  row ~check "D8 ANTECEDENT: a 2-of-3 root carrying A's system/peer -> 200"
    (wire p cc ~by:c ~cap_h:r.Model.hash ([ l.Identity.peer_entity; a.Identity.peer_entity; b.Identity.peer_entity ] @ (r :: rsigs))) ok200;
  check "D8 ... the root's signatures are not in the content store afterwards"
    (List.for_all (fun (s : Model.entity) -> Store.get_by_hash p.Peer.store s.Model.hash = None) rsigs);
  row ~check "D8 the same root WITHOUT A's system/peer -> 403 capability_denied (the count resolves through the view)"
    (wire p cc ~by:c ~cap_h:r.Model.hash ([ l.Identity.peer_entity; b.Identity.peer_entity ] @ (r :: rsigs))) denied;
  (* The dispatch frame (section 5.5a): a single-signature granter that resolves nowhere has
     no frame -- refused, never the local frame. *)
  let lone = cap_token ~granter:(h x) ~grantee:(h c) () in
  check "D8 a single-signature granter that does not resolve has no dispatch frame (refusal, never local)"
    (Capability.granter_frame ~local_peer:lp ~resolve_fn:(fun _ -> None) lone = None);
  check "D8 ANTECEDENT: a multi-signature root's frame is the local peer"
    (Capability.granter_frame ~local_peer:lp ~resolve_fn:(fun _ -> None) r = Some lp)

(* ── B1 -- S-15 at register and configure ──────────────────────────────────────── *)
let b1 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xa0') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xa1') in
  let cc = establish p c in
  let reg_cap, reg_caps =
    Peer.mint_token p ~grantee_hash:(h c)
      ~grants:[ grant ~handlers:[ "system/handler" ] ~operations:[ "register" ] ~resources:[ "*" ];
                grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ] ()
  in
  let register ?(cap = (reg_cap, reg_caps)) ?(manifest = []) pattern extra =
    let req =
      Model.make ~typ:"system/handler/register-request"
        (Cbor.Map ([ (Cbor.Text "manifest", Cbor.Map ([ (Cbor.Text "name", Cbor.Text pattern); (Cbor.Text "operations", Cbor.Map []) ] @ manifest)) ] @ extra))
    in
    let k, ks = cap in
    wire p cc ~by:c ~uri:"system/handler" ~op:"register" ~params:req ~target:("system/handler/" ^ pattern) ~cap_h:k.Model.hash
      [ k; ks; l.Identity.peer_entity ]
  in
  let rs g = [ (Cbor.Text "requested_scope", Cbor.Array g) ] in
  row ~check "B1 register: requested_scope within the caller's capability (tree get app/*) -> 200"
    (register "app/b1/in" (rs [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b1/*" ] ])) ok200;
  check "B1 ... the handler's grant is exactly what was requested"
    (grants_at p "app/b1/in" = Some [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/b1/*" ] ]);
  row ~check "B1 register: requested_scope beyond the caller's capability (tree put) -> 403 scope_exceeds_authority"
    (register "app/b1/out" (rs [ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/b1/*" ] ])) sea;
  check "B1 ... nothing is registered" (at p (abs p "app/b1/out") = None && grants_at p "app/b1/out" = None);
  row ~check "B1 register: a caller's handler with NO requested_scope -> 200" (register "app/b1/none" []) ok200;
  check "B1 ... gets an EMPTY grant, never the default self-grant" (grants_at p "app/b1/none" = Some []);
  row ~check "B1 register: internal_scope beyond the caller's capability -> 403 scope_exceeds_authority"
    (register ~manifest:[ (Cbor.Text "internal_scope", Cbor.Array wide) ] "app/b1/int" []) sea;
  let op_cap, op_caps = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*"; "/*/*" ] ] () in
  row ~check "B1 register: an operator token (`*`) covers a whole-store scope -> 200"
    (register ~cap:(op_cap, op_caps) "app/b1/op" (rs [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ])) ok200;
  (* DELETED 2026-10-12: "a handler the PEER registers itself still takes the default
     self-grant" -- revision 14 S-15 deletes the default for every handler
     (test/m1_rev14.ml X3 asserts the empty grant). *)
  (* configure *)
  let cfg_cap, cfg_caps =
    Peer.mint_token p ~grantee_hash:(h c)
      ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "configure" ] ~resources:[ "*" ];
                grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/*" ] ] ()
  in
  let configure ?(cap = (cfg_cap, cfg_caps)) pp grants =
    let k, ks = cap in
    let entry = Model.make ~typ:"system/capability/policy-entry" (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array grants) ]) in
    wire p cc ~by:c ~uri:"system/capability" ~op:"configure" ~params:entry ~cap_h:k.Model.hash [ k; ks; l.Identity.peer_entity ]
  in
  let pk = Identity.of_seed (String.make 32 '\xa2') in
  row ~check "B1 configure: grants within the caller's capability -> 200"
    (configure pk.Identity.peer_id [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "app/x/*" ] ]) ok200;
  row ~check "B1 configure: grants beyond the caller's capability (tree put) -> 403 scope_exceeds_authority"
    (configure "default" [ grant ~handlers:[ "system/tree" ] ~operations:[ "put" ] ~resources:[ "app/*" ] ]) sea;
  check "B1 ... the default entry is unchanged (still the discovery floor)"
    (match at p (abs p "system/capability/policy/default") with
     | Some e -> Model.field e "grants" = Some (Cbor.Array (Peer.discovery_floor ()))
     | None -> false);
  row ~check "B1 configure: an EMPTY grants array stays valid (CAP-2) -> 200" (configure "default" []) ok200;
  row ~check "B1 configure: an operator token (`*`) covers a wide entry -> 200"
    (configure ~cap:(op_cap, op_caps) "default" [ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ]) ok200;
  row ~check "B1 configure: an unreadable grant is still 400 before the subset bound"
    (configure "default" [ Cbor.Map [ (Cbor.Text "handlers", Cbor.Uint 7L) ] ]) (400, "invalid_request")

(* ── B2 -- the handshake mint's lifetime is the matched entry's ttl_ms ───────────── *)
let b2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xa3') ~open_grants:false ~conformance:true () in
  let base = abs p "system/capability/policy/" in
  let entry ?ttl pp grants =
    Model.make ~typ:"system/capability/policy-entry"
      (Cbor.Map ([ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array grants) ]
                 @ match ttl with Some t -> [ u64 "ttl_ms" t ] | None -> []))
  in
  let life who =
    match auth p who with
    | (200, _), Some t -> (
        match Model.uint_field t "created_at", Model.uint_field t "expires_at" with
        | Some c, Some e -> `Expires (Int64.sub e c)
        | Some _, None -> `None
        | _ -> `Bad)
    | _ -> `Bad
  in
  let k1 = Identity.of_seed (String.make 32 '\xa4') and k2 = Identity.of_seed (String.make 32 '\xa5')
  and k3 = Identity.of_seed (String.make 32 '\xa6') and k4 = Identity.of_seed (String.make 32 '\xa7') in
  check "B2 ANTECEDENT: the bootstrap default entry has no ttl_ms -> the minted token has no expires_at" (life k1 = `None);
  Store.bind p.Peer.store ~path:(base ^ "default") (entry ~ttl:60_000L "default" (Peer.discovery_floor ()));
  check "B2 default entry ttl_ms 60000 -> expires_at = created_at + 60000" (life k1 = `Expires 60_000L);
  Store.bind p.Peer.store ~path:(base ^ Model.hex (h k2)) (entry ~ttl:0L (Model.hex (h k2)) []);
  check "B2 an exact (hex) entry with ttl_ms 0 -> expires_at = created_at" (life k2 = `Expires 0L);
  Store.bind p.Peer.store ~path:(base ^ Model.hex (h k3)) (entry (Model.hex (h k3)) []);
  check "B2 an exact entry WITHOUT ttl_ms suppresses default's: no expires_at" (life k3 = `None);
  Store.bind p.Peer.store ~path:(base ^ k4.Identity.peer_id) (entry ~ttl:5_000L k4.Identity.peer_id []);
  check "B2 a Base58 entry's ttl_ms applies (exact match before default)" (life k4 = `Expires 5_000L);
  Store.unbind p.Peer.store ~path:(base ^ "default");
  check "B2 no entry matched (the floor alone) -> no expires_at (no forced floor expiry)" (life k1 = `None)

(* ── B4 -- the marker's expires_at (and, revision 12, no revoker) ─────────────────── *)
let b4 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, z = match ids '\xb2' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let n = now () in
  let e1 = Int64.add n 3_600_000L and e2 = Int64.add n 7_200_000L in
  let root, rs = tok ~extra:[ u64 "created_at" n; u64 "expires_at" e1 ] l (h x) in
  let l1, s1 = tok ~parent:root ~extra:[ u64 "created_at" n; u64 "expires_at" e2 ] x (h y) in
  let l2, s2 = tok ~parent:l1 y (h z) in
  let peers = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity ] in
  let o = Identity.of_seed (String.make 32 '\xb3') in
  let oc = establish p o in
  let cov, covs = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] () in
  let rv token_h inc_l = send p oc ~by:o ~cap_h:cov.Model.hash ~token_h (cov :: covs :: inc_l) in
  let mk th key = Option.bind (at p (marker_path p th)) (fun e -> Model.field e key) in
  row ~check "B4 ANTECEDENT: O (revoke token) revokes l2, the whole chain carried" (rv l2.Model.hash (peers @ [ root; rs; l1; s1; l2; s2 ])) ok200;
  check "B4 the marker names no revoker (rev 12 X2)" (match at p (marker_path p l2.Model.hash) with Some m -> no_revoker m | None -> false);
  (* DELETED 2026-10-12 (revision 13 section 0.4): "its expires_at is the EARLIEST on the
     chain" -- the marker carries no expires_at (test/m1_rev14.ml X1). *)
  row ~check "B4 ANTECEDENT: O revokes l1 carrying l1 but NOT its parent" (rv l1.Model.hash (peers @ [ l1; s1 ])) ok200;
  check "B4 a target whose chain does not resolve here -> no expires_at (permanent)" (mk l1.Model.hash "expires_at" = None);
  check "B4 ... and it names no revoker either" (match at p (marker_path p l1.Model.hash) with Some m -> no_revoker m | None -> false);
  (* Re-pointed 2026-12-01 (-41-B G7): the request carries its capability's granter (this
     peer's system/peer) -- a chain's identities are read from `included` only; the store's
     copy admits nothing. It was carried nowhere here, and resolved from the store. *)
  row ~check "B4 ANTECEDENT: O revokes a hash that resolves nowhere" (rv (String.make 1 '\x00' ^ String.make 32 '\x4b') [ l.Identity.peer_entity ]) ok200;
  check "B4 ... a marker with no expires_at" (match at p (marker_path p (String.make 1 '\x00' ^ String.make 32 '\x4b')) with Some m -> Model.field m "expires_at" = None | None -> false);
  check "B4 no marker carries charged_to" (mk l2.Model.hash "charged_to" = None && mk l1.Model.hash "charged_to" = None)

(* ── B5 -- the leaf grantee is matched by hash before it is resolved ──────────────── *)
let b5 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb4') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xb5') and stranger = Identity.of_seed (String.make 32 '\xb6') in
  let cc = establish p c in
  let use ?grantee_raw grantee_h =
    let t, s = tok ?grantee_raw ~extra:[ u64 "created_at" (now ()) ] l grantee_h in
    wire p cc ~by:c ~cap_h:t.Model.hash [ t; s; l.Identity.peer_entity ]
  in
  row ~check "B5 ANTECEDENT: grantee = the author -> 200" (use (h c)) ok200;
  row ~check "B5 a well-formed grantee that is NOT the author and resolves nowhere -> 403 capability_denied (no resolution)"
    (use (h stranger)) denied;
  row ~check "B5 an absent grantee -> 401 unresolvable_grantee" (use ~grantee_raw:[] "") (401, "unresolvable_grantee");
  row ~check "B5 a zero grantee -> 401 unresolvable_grantee" (use (String.make 33 '\000')) (401, "unresolvable_grantee");
  row ~check "B5 a malformed grantee (5 bytes) -> 401 unresolvable_grantee" (use "\x00abcd") (401, "unresolvable_grantee")

(* ── B6 -- a future-dated link is 403 capability_not_yet_valid ──────────────────── *)
let b6 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb7') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xb8') and d = Identity.of_seed (String.make 32 '\xb9') in
  let cd = establish p d in
  let n = now () in
  let chain ?(cgrants = all_grants) ?(rextra = []) cextra =
    let r, rs = tok ~extra:([ u64 "created_at" (Int64.sub n 3_600_000L) ] @ rextra) l (h c) in
    let ch, cs = tok ~grants:cgrants ~parent:r ~extra:cextra c (h d) in
    wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  row ~check "B6 ANTECEDENT: a link created now -> 200" (chain [ u64 "created_at" n ]) ok200;
  row ~check "B6 a delegated link created 120 s ahead (> F + S), not_before in the past -> 403 capability_not_yet_valid"
    (chain [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.sub n 60_000L) ]) (403, "capability_not_yet_valid");
  row ~check "B6 future-dated AND out of scope -> 403 capability_denied (scope before validity)"
    (chain ~cgrants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] [ u64 "created_at" (Int64.add n 120_000L) ]) denied;
  (* RE-POINTED 2026-12-09 (core 0.8.4.13 §5.7, -K K1): a link's OWN unreadable caveats no
     longer deny it -- they deny every link delegated from it -- so the structural failure
     is the ROOT's unreadable delegation_caveats, read when the future-dated leaf is
     delegated from it. (It was the leaf's own.) *)
  row ~check "B6 future-dated AND a structural failure (unreadable delegation_caveats) -> 403 capability_denied (chain before validity)"
    (chain ~rextra:[ (Cbor.Text "delegation_caveats", Cbor.Uint 7L) ] [ u64 "created_at" (Int64.add n 120_000L) ]) denied;
  (* E6 created_at first (§5.5, core 0.8.4 / 0.8.4.10 Validity: "A link whose `created_at`
     is later than `now + S` is 403 `capability_not_yet_valid`, whatever its `not_before`
     [MUST] ... and this test is decided before the interval test"). Per LINK: the future
     created_at answers before that link's own expiry and before its own empty interval.
     The controls hold the interval test where created_at is not future, so emptiness and
     expiry still answer capability_expired (the empty-interval vs start - S order is open
     upstream and is not touched here). Red first, see run-s2.sh's floor note. *)
  row ~check "E6 created_at first (§5.5): a delegated link created 120 s ahead AND expired (expires_at 120 s ago) -> 403 capability_not_yet_valid"
    (chain [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.sub n 3_600_000L); u64 "expires_at" (Int64.sub n 120_000L) ])
    (403, "capability_not_yet_valid");
  row ~check "E6 created_at first (§5.5): a delegated link created 120 s ahead AND an empty interval (not_before 600 s ahead > expires_at 300 s ahead) -> 403 capability_not_yet_valid"
    (chain [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.add n 600_000L); u64 "expires_at" (Int64.add n 300_000L) ])
    (403, "capability_not_yet_valid");
  row ~check "E6 created_at first (§5.5): a delegated link created 120 s ahead AND an empty interval (not_before = expires_at, 300 s ahead) -> 403 capability_not_yet_valid"
    (chain [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.add n 300_000L); u64 "expires_at" (Int64.add n 300_000L) ])
    (403, "capability_not_yet_valid");
  row ~check "E6 created_at first (§5.5) CONTROL: a delegated link created now AND expired (expires_at 120 s ago) -> 403 capability_expired"
    (chain [ u64 "created_at" n; u64 "not_before" (Int64.sub n 3_600_000L); u64 "expires_at" (Int64.sub n 120_000L) ])
    (403, "capability_expired");
  row ~check "E6 created_at first (§5.5) CONTROL: a delegated link created now AND an empty interval (not_before 600 s ahead > expires_at 300 s ahead) -> 403 capability_expired"
    (chain [ u64 "created_at" n; u64 "not_before" (Int64.add n 600_000L); u64 "expires_at" (Int64.add n 300_000L) ])
    (403, "capability_expired");
  row ~check "E6 created_at first (§5.5) CONTROL: a delegated link created 120 s ahead, interval valid -> 403 capability_not_yet_valid"
    (chain [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.sub n 3_600_000L); u64 "expires_at" (Int64.add n 3_600_000L) ])
    (403, "capability_not_yet_valid")

(* A section that raises (a handshake that does not establish, say) is ONE named
   failure, never a run that stops counting. *)
let guard ~check name f = try f ~check with e -> check (name ^ " raised " ^ Printexc.to_string e) false

let rev11 ~check =
  List.iter (fun (n, f) -> guard ~check n f)
    [ ("D", d); ("D8", d8); ("B1", b1); ("B2", b2); ("B4", b4); ("B5", b5); ("B6", b6) ]
