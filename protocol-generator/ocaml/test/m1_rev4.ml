(* Post-0.8.3.25 REVISION 4 -- what survives revision 11's analysis (2026-10-11).

     B   a revoke is authorized by the ORDINARY check only: the caller's presented
         capability covers system/capability:revoke on the target (landed section 6.2,
         "no carve-out, no granter-identity check"). B2 a grantee presenting its own
         token that does not cover revoke -> 403; B3 one that covers revoke on itself ->
         200 + marker; B8 a granter above the target carrying its own non-covering
         capability -> 403; B9 a covering capability -> 200 + marker.
     C   (S-13 rev 4) a grant entry with a `constraints` key the TARGET handler does not
         declare (`constraint_keys` on its stored system/handler) is skipped, not denied;
         built-in handlers declare none.
     M6  (landed section 5.5 M6) the local peer is in `signers` AND signed, on the normal
         verification path.

   DELETED 2026-10-11 with the mechanisms they asserted (test/m1_rev11.ml asserts the
   deletions): case (b) carried as the target (B1, B4-B7 and their marker rows), the
   multi-granter withdrawal and its count (W1-W6, N1-N5), the grow-only withdrawals/
   (G1-G5), the per-revoker quota (Q1-Q8), and unregister's grow-only guard (X0-X3).

   Every B row drives the real section 6.5 chain through [Peer.dispatch] on an
   ESTABLISHED connection, signed by the revoker. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let h (i : Identity.t) = i.Identity.identity_hash

let status_code (env : Model.envelope option) =
  match env with
  | Some env ->
      let status = match Model.uint_field env.Model.root "status" with Some s -> Int64.to_int s | None -> -1 in
      let code =
        match Model.field env.Model.root "result" with
        | Some r -> ( try Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code") with _ -> "")
        | None -> ""
      in
      (status, code)
  | None -> (-1, "")

let ok200 = (200, "")
let denied = (403, "capability_denied")
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "%s -> %s" name (show want)) (got = want)

(* A signed link [granter -> grantee], optionally under [parent], with extra fields. *)
let link ?parent ?(extra = []) (granter : Identity.t) (grantee : Identity.t) =
  let t =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes (h granter)); (Cbor.Text "grantee", Cbor.Bytes (h grantee));
            (Cbor.Text "grants", Cbor.Array all_grants) ]
          @ (match parent with Some (p : Model.entity) -> [ (Cbor.Text "parent", Cbor.Bytes p.Model.hash) ] | None -> [])
          @ extra))
  in
  (t, Identity.sign_entity granter t)

(* A K-of-N root (§3.6 M3) over [signers], granted to [grantee], signed by [signed_by].
   The landed 0.8.3.25 shape {signers, threshold} (re-pointed 2026-10-11: revision 12
   withdrew the addressee field revision 6 added). *)
let group_root ?(extra = []) ~(signers : Identity.t list) ~threshold ~(grantee : Identity.t) (signed_by : Identity.t list) =
  let r =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter",
             Cbor.Map
               [ (Cbor.Text "signers", Cbor.Array (List.map (fun i -> Cbor.Bytes (h i)) signers));
                 (Cbor.Text "threshold", Cbor.Uint threshold) ]);
            (Cbor.Text "grantee", Cbor.Bytes (h grantee)); (Cbor.Text "grants", Cbor.Array all_grants) ]
          @ extra))
  in
  (r, List.map (fun i -> Identity.sign_entity i r) signed_by)

let revoke_params token_h =
  Model.make ~typ:"system/capability/revoke-request" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token_h) ])

(* One signed revoke EXECUTE by [by], carrying [cap_h] as `capability`, revoking
   [token_h], over [conn] (established as [by]). [inc] is the bundle. *)
let send (p : Peer.t) conn ~(by : Identity.t) ~cap_h ~token_h (inc_l : Model.entity list) =
  let exec =
    Wire.make_execute ~request_id:"rev4" ~uri:"system/capability" ~operation:"revoke" ~params:(revoke_params token_h)
      ~author:(h by) ~audience:p.Peer.local_peer ~capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code
    (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let marker_path (p : Peer.t) th = "/" ^ p.Peer.local_peer ^ "/system/capability/revocations/" ^ Model.hex th
let at (p : Peer.t) path = Store.get_at p.Peer.store ~path

(* Revision 12 S-7 / X2: a marker's fields are token, revoked_at, reason? and
   expires_at? -- nothing names who revoked. *)
let no_revoker (m : Model.entity) =
  match m.Model.data with
  | Cbor.Map kvs ->
      List.for_all (fun (k, _) -> List.mem k [ Cbor.Text "token"; Cbor.Text "revoked_at"; Cbor.Text "expires_at"; Cbor.Text "reason" ]) kvs
  | _ -> false

let ids seed n = List.init n (fun i -> Identity.of_seed (String.make 31 seed ^ String.make 1 (Char.chr i)))

(* ── B -- case (b) is carried as the target ─────────────────────────────────── *)
let b ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, z, _w =
    match ids '\xe2' 4 with [ a; b; c; d ] -> (a, b, c, d) | _ -> assert false
  in
  let root, rs = link l x in
  let l1, s1 = link ~parent:root x y in
  let l2, s2 = link ~parent:l1 y z in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity; root; rs; l1; s1; l2; s2 ] in
  let cy = establish p y in
  (* B2/B3: a grantee presenting its OWN token as the target -- ordinary verification
     + check_permission on that token. B2: it does NOT cover system/capability:revoke
     -> 403, no marker. *)
  let l1n, s1n =
    let t =
      Model.make ~typ:"system/capability/token"
        (Cbor.Map
           [ (Cbor.Text "granter", Cbor.Bytes (h x)); (Cbor.Text "grantee", Cbor.Bytes (h y));
             (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "/*/*" ] ]);
             (Cbor.Text "parent", Cbor.Bytes root.Model.hash) ])
    in
    (t, Identity.sign_entity x t)
  in
  row ~check "B2 Y (l1n's GRANTEE, l1n does not cover revoke) revokes l1n carrying l1n -- the ordinary check denies"
    (send p cy ~by:y ~cap_h:l1n.Model.hash ~token_h:l1n.Model.hash (base @ [ l1n; s1n ])) denied;
  check "B2 no marker for l1n after the refused revoke" (at p (marker_path p l1n.Model.hash) = None);
  (* B3: the grantee presenting its own token that DOES cover revoke on itself (all
     grants) -> the ordinary check authorizes it: 200 and a marker. On a
     fresh peer (same identity), so l2 carries no marker beforehand. *)
  let p3 = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let cz3 = establish p3 z in
  row ~check "B3 Z (l2's grantee, l2 covers revoke) revokes l2 carrying l2 -- the ordinary check authorizes"
    (send p3 cz3 ~by:z ~cap_h:l2.Model.hash ~token_h:l2.Model.hash base) ok200;
  (* Re-pointed 2026-10-11 (revision 12 X2): the marker names no revoker. *)
  check "B3 the marker for l2 is bound and names no revoker"
    (match at p3 (marker_path p3 l2.Model.hash) with Some m -> no_revoker m | None -> false);
  let cx = establish p x in
  (* B8: X carries its OWN capability (not the target), which does not cover revoke; that
     X is a granter above the target rescues nothing. *)
  let own, owns =
    Peer.mint_token p ~grantee_hash:(h x) ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] ()
  in
  let l2c, s2c = link ~parent:l1 ~extra:[ (Cbor.Text "created_at", Cbor.Uint 8L) ] y z in
  row ~check "B8 X carries its own non-covering capability to revoke l2c it is a granter above"
    (send p cx ~by:x ~cap_h:own.Model.hash ~token_h:l2c.Model.hash (base @ [ own; owns; l2c; s2c ])) denied;
  check "B8 no marker after the refused revoke" (at p (marker_path p l2c.Model.hash) = None);
  (* B9 ANTECEDENT: a capability that covers system/capability:revoke. *)
  let cov, covs =
    Peer.mint_token p ~grantee_hash:(h z) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] ()
  in
  row ~check "B9 ANTECEDENT: Z with a covering capability revokes l2c"
    (send p (establish p z) ~by:z ~cap_h:cov.Model.hash ~token_h:l2c.Model.hash (base @ [ cov; covs; l2c; s2c ])) ok200;
  check "B9 the marker for l2c is bound and names no revoker"
    (match at p (marker_path p l2c.Model.hash) with Some m -> no_revoker m | None -> false)

(* ── C -- S-13 rev 4: an undeclared constraint key makes the ENTRY unreadable ───── *)
let c ~check =
  let p = Peer.create ~seed:(String.make 32 '\xec') ~open_grants:false ~conformance:true () in
  let caller_i = Identity.of_seed (String.make 32 '\xed') in
  let conn = establish p caller_i in
  let kv k = Cbor.Map [ (Cbor.Text k, Cbor.Uint 1L) ] in
  let with_c k = match grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] with
    | Cbor.Map kvs -> Cbor.Map (kvs @ [ (Cbor.Text "constraints", kv k) ]) | g -> g in
  let with_cmap m = match grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] with
    | Cbor.Map kvs -> Cbor.Map (kvs @ [ (Cbor.Text "constraints", m) ]) | g -> g in
  let plain = grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] in
  let go grants uri op =
    let cap, capsig = Peer.mint_token p ~grantee_hash:(h caller_i) ~grants () in
    let exec =
      Wire.make_execute ~request_id:"c" ~uri ~operation:op ~params:Wire.empty_params ~author:(h caller_i) ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
    in
    let esig = Identity.sign_entity caller_i exec in
    status_code
      (Peer.dispatch p conn
         { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; caller_i.Identity.peer_entity; esig ] })
  in
  (* A registered handler declaring "region". *)
  check "C0 ANTECEDENT: app/c registers with constraint_keys [region]"
    (register_demo p "app/c" [ (Cbor.Text "constraint_keys", text_arr [ "region" ]) ] = 200);
  check "C0 the stored system/handler carries constraint_keys"
    (match at p (abs p "app/c") with
     | Some e -> Model.field e "constraint_keys" = Some (text_arr [ "region" ])
     | None -> false);
  let past (s, code) = not (s = 403 && code = "capability_denied") in
  check "C1 ANTECEDENT: a plain entry passes check_permission at app/c" (past (go [ plain ] "app/c" "x"));
  check "C2 an entry whose constraint key app/c declares passes check_permission" (past (go [ with_c "region" ] "app/c" "x"));
  row ~check "C3 an entry with a key app/c does not declare is skipped -> no entry authorizes" (go [ with_c "colour" ] "app/c" "x") denied;
  check "C4 the undeclared entry is SKIPPED, not denying: a plain sibling still authorizes"
    (past (go [ with_c "colour"; plain ] "app/c" "x"));
  check "C5 an empty constraints map declares nothing to understand" (past (go [ with_cmap (Cbor.Map []) ] "app/c" "x"));
  (* A built-in handler declares none. *)
  row ~check "C6 ANTECEDENT: a plain entry at the built-in echo" (go [ plain ] "system/validate/echo" "echo") ok200;
  row ~check "C7 any constraint key at the built-in echo is undeclared -> skipped -> 403" (go [ with_c "region" ] "system/validate/echo" "echo") denied;
  row ~check "C8 ... and a plain sibling still authorizes at echo" (go [ with_c "region"; plain ] "system/validate/echo" "echo") ok200;
  (* L2: the tree handler declares none, at check_path_permission. *)
  let lp = p.Peer.local_peer in
  let cpp grants =
    Capability.check_path_permission ~local_peer:lp ~operation:"get" ~path:("/" ^ lp ^ "/app/x")
      ~token:(token_of grants) ~handler_pattern:("/" ^ lp ^ "/system/tree")
  in
  check "C9 ANTECEDENT: check_path_permission, plain entry -> true" (cpp [ plain ]);
  check "C10 check_path_permission, an entry with any constraint key (tree declares none) -> false" (not (cpp [ with_c "region" ]));
  check "C11 check_path_permission, the same entry beside a plain one -> true" (cpp [ with_c "region"; plain ])

(* ── M6 (section 5.5 M6, landed "Root trust"): the local peer MUST be in `signers` AND
     MUST have signed, on the NORMAL verification path. A 2-of-3 root the local peer is
     in, carrying only the other two constituents' signatures, is denied. (X1-X3,
     unregister's grow-only guard, were deleted with it on 2026-10-11 -- D6.) *)
let exec_as (p : Peer.t) conn ~(by : Identity.t) ~uri ~op ~cap_h ~target (inc_l : Model.entity list) =
  let exec =
    Wire.make_execute ~request_id:"rev4x" ~uri ~operation:op ~params:Wire.empty_params
      ~resource:(Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text target ]) ])
      ~author:(h by) ~audience:p.Peer.local_peer ~capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let x ~check =
  let p = Peer.create ~seed:(String.make 32 '\xeb') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let a, bb, g = match ids '\xec' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; bb; g ] in
  let cg = establish p g in
  (* M6 on the normal path, through dispatch: G reads with the group root. *)
  let read cap_h inc_l = exec_as p cg ~by:g ~uri:"system/tree" ~op:"get" ~cap_h ~target:("/" ^ lp ^ "/public/x") inc_l in
  let ok_r, ok_s = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ (Cbor.Text "created_at", Cbor.Uint 6L) ] [ l; bb ] in
  check "M6a ANTECEDENT: a 2-of-3 root the local peer signed authorizes a read (not 403)"
    (fst (read ok_r.Model.hash (peers @ (ok_r :: ok_s))) <> 403);
  let un, uns = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ (Cbor.Text "created_at", Cbor.Uint 7L) ] [ a; bb ] in
  row ~check "M6b a 2-of-3 root the local peer is in but did NOT sign (A, B signed)"
    (read un.Model.hash (peers @ (un :: uns))) denied;
  check "M6c verify_capability_chain denies the same root"
    (try Capability.verify_capability_chain ~local_peer:lp ~store:p.Peer.store un (inc (peers @ (un :: uns))) <> Capability.Allow
     with Capability.Unresolvable_grantee -> true)

let rev4 ~check =
  b ~check;
  c ~check;
  x ~check
