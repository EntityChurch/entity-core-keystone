(* Post-0.8.3.25 REVISION 4 -- the moves under S-7 and S-13 that land on work rev 3 built.

     B   (S-7 "How case (b) is carried")  a revoke whose `capability` IS the target is
         decided by the case-(b) predicate: the target's chain verifies to this peer by
         SIGNATURE AND ROOT only (no expiry, no revocation), and the author is the
         granter of a link at or above the target. When that predicate
         fails, the request is case (a) on that same capability (go-the-reference
         alignment, Q-31, 2026-10-07): B2 a self-held token without revoke scope -> 403,
         B3 one covering revoke -> 200 + marker (RED against the shape-only routing:
         "2 of 1157 FAILED"; GREEN after). A revoke whose `capability` is not the target is case (a),
         decided as before -- the rev 3 "fall back to (b) after check_permission
         denied" path is gone.
     W   (S-7 "A multi-granter root")     a constituent that signed a multi-granter
         root withdraws its OWN signature: system/capability/withdrawals/{root}/{signer},
         bind-if-absent; no marker. READING (reported upstream): a constituent is a
         granter only for that withdrawal -- not "a granter of a link above" anything
         below the group root.
     N   (S-7 count)                      a multi-granter root is valid while at least
         `threshold` of its signatures verify AND are unwithdrawn.
     Q   (S-7 quota)                      case-(b) markers and withdrawals count against
         CASE_B_QUOTA_PER_REVOKER per author; past it 429 rate_limited, nothing written.
     G   (S-7 grow-only)                  tree put under withdrawals/ -> 403
         permission_denied for every caller, exactly as revocations/.
     C   (S-13 rev 4)                     a grant entry with a `constraints` key the
         TARGET handler does not declare (`constraint_keys` on its stored system/handler)
         is skipped, not denied; built-in handlers declare none.

   BEFORE (this file against the rev 3 tree, 2026-10-07, selftest only): 34 of the 61
   rows then present FAILED -- B1-B5, B8, B9's marker (the rev 3 fallback had already
   written it, by X), W4-W6, G2-G5, N1/N3/N4, Q1-Q6, C0's stored field, C3, C7, C10.
   "selftest: 34 of 1087 FAILED". The rows that passed are antecedents or refusals the
   old code also made (B6, B7, W1-W3, Q7, ...). Q8 (3 rows) was added after, against
   the new Store primitive. AFTER: "selftest: all 1090 uncovered-range checks PASS".

   Every B/W/Q row drives the real section 6.5 chain through [Peer.dispatch] on an
   ESTABLISHED connection, signed by the revoker, so verify_request, check_permission
   and the handler are all in the path. *)

open Entitycore_codec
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
   Rev 6 (S-7 "A multi-granter root", M6): the root carries `audience`, a system/hash --
   the system/peer of the one peer at which it is valid. [?audience] defaults to the
   FIRST signer, and every fixture in this file lists the local peer first, so each root
   here is addressed to the peer under test. (Re-pointed 2026-10-08: these fixtures
   carried no audience, which rev 6 refuses.) *)
let group_root ?audience ?(extra = []) ~(signers : Identity.t list) ~threshold ~(grantee : Identity.t) (signed_by : Identity.t list) =
  let audience = match audience, signers with Some a, _ -> Some a | None, s :: _ -> Some s | None, [] -> None in
  let r =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter",
             Cbor.Map
               ([ (Cbor.Text "signers", Cbor.Array (List.map (fun i -> Cbor.Bytes (h i)) signers));
                  (Cbor.Text "threshold", Cbor.Uint threshold) ]
                @ match audience with Some a -> [ (Cbor.Text "audience", Cbor.Bytes (h a)) ] | None -> []));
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
      ~author:(h by) ~capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code
    (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let marker_path (p : Peer.t) th = "/" ^ p.Peer.local_peer ^ "/system/capability/revocations/" ^ Model.hex th
let withdrawal_path (p : Peer.t) rh sh =
  "/" ^ p.Peer.local_peer ^ "/system/capability/withdrawals/" ^ Model.hex rh ^ "/" ^ Model.hex sh
let at (p : Peer.t) path = Store.get_at p.Peer.store ~path

let ids seed n = List.init n (fun i -> Identity.of_seed (String.make 31 seed ^ String.make 1 (Char.chr i)))

(* ── B -- case (b) is carried as the target ─────────────────────────────────── *)
let b ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, z, w =
    match ids '\xe2' 4 with [ a; b; c; d ] -> (a, b, c, d) | _ -> assert false
  in
  let root, rs = link l x in
  let l1, s1 = link ~parent:root x y in
  let l2, s2 = link ~parent:l1 y z in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity; root; rs; l1; s1; l2; s2 ] in
  let cx = establish p x and cy = establish p y in
  (* B1/B2: a granter at or above the target revokes it, carrying the TARGET. *)
  row ~check "B1 X (granter above l2) revokes l2 carrying capability = l2" (send p cx ~by:x ~cap_h:l2.Model.hash ~token_h:l2.Model.hash base) ok200;
  check "B1 the marker records revoked_by = X"
    (Option.bind (at p (marker_path p l2.Model.hash)) (fun m -> Model.bytes_field m "revoked_by") = Some (h x));
  (* B2/B3 (go-the-reference alignment, Q-31): a grantee presenting its OWN token as
     the target fails the case-(b) predicate (it is not a granter at or above it), so
     the request is case (a) -- ordinary verification + check_permission on that same
     token. B2: the token does NOT cover system/capability:revoke -> 403, no marker. *)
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
  row ~check "B2 Y (l1n's GRANTEE, l1n does not cover revoke) revokes l1n carrying l1n -- case (a) denies"
    (send p cy ~by:y ~cap_h:l1n.Model.hash ~token_h:l1n.Model.hash (base @ [ l1n; s1n ])) denied;
  check "B2 no marker for l1n after the refused revoke" (at p (marker_path p l1n.Model.hash) = None);
  (* B3: the grantee presenting its own token that DOES cover revoke on itself (all
     grants) -> case (a) authorizes it: 200 and a marker, revoked_by = Z. On a fresh peer
     (same identity), so l2 carries no marker beforehand. *)
  let p3 = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let cz3 = establish p3 z in
  row ~check "B3 Z (l2's grantee, l2 covers revoke) revokes l2 carrying l2 -- case (a) authorizes"
    (send p3 cz3 ~by:z ~cap_h:l2.Model.hash ~token_h:l2.Model.hash base) ok200;
  check "B3 the case-(a) marker for l2 records revoked_by = Z"
    (Option.bind (at p3 (marker_path p3 l2.Model.hash)) (fun m -> Model.bytes_field m "revoked_by") = Some (h z));
  (* B4: an EXPIRED target is still revocable by its granter (expiry not checked). *)
  let l2e, s2e = link ~parent:l1 ~extra:[ (Cbor.Text "expires_at", Cbor.Uint 1000L) ] y z in
  row ~check "B4 Y revokes its EXPIRED link carrying it -- expiry is not checked"
    (send p cy ~by:y ~cap_h:l2e.Model.hash ~token_h:l2e.Model.hash (base @ [ l2e; s2e ])) ok200;
  check "B4 the marker copies the target's expires_at"
    (Option.bind (at p (marker_path p l2e.Model.hash)) (fun m -> Model.uint_field m "expires_at") = Some 1000L);
  (* B5: a link under an ALREADY-REVOKED link is revocable (revocation not checked). *)
  let l2b, s2b = link ~parent:l1 ~extra:[ (Cbor.Text "created_at", Cbor.Uint 5L) ] y z in
  ignore (Peer.capability_handler p ~included:(inc base) (Wire.make_execute ~request_id:"r" ~uri:"system/capability"
     ~operation:"revoke" ~params:(revoke_params l1.Model.hash) ~author:(h l) ()) ~caller_cap:None);
  check "B5 ANTECEDENT: l1 is now revoked" (at p (marker_path p l1.Model.hash) <> None);
  row ~check "B5 X revokes l2b under the revoked l1 -- revocation is not checked"
    (send p cx ~by:x ~cap_h:l2b.Model.hash ~token_h:l2b.Model.hash (base @ [ l2b; s2b ])) ok200;
  (* B6: a chain that does not root at this peer. *)
  let froot, frs = link w x in
  let fl, fls = link ~parent:froot x y in
  row ~check "B6 X revokes a link of a chain rooted at a FOREIGN granter"
    (send p cx ~by:x ~cap_h:fl.Model.hash ~token_h:fl.Model.hash [ w.Identity.peer_entity; froot; frs; fl; fls ]) denied;
  (* B7: a link whose signature does not verify (signed by the wrong key). *)
  let bl, _ = link ~parent:l1 ~extra:[ (Cbor.Text "created_at", Cbor.Uint 7L) ] y z in
  let bad = sign_as z y.Identity.peer_entity bl in
  row ~check "B7 X revokes a link whose signature does not verify"
    (send p cx ~by:x ~cap_h:bl.Model.hash ~token_h:bl.Model.hash (base @ [ bl; bad ])) denied;
  check "B7 no marker for the badly signed link" (at p (marker_path p bl.Model.hash) = None);
  (* B8: the rev 3 fallback is gone -- X carries its OWN capability (not the target),
     which does not cover revoke; X is a granter above the target, and that no longer
     rescues a case-(a) request. *)
  let own, owns =
    Peer.mint_token p ~grantee_hash:(h x) ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] ()
  in
  let l2c, s2c = link ~parent:l1 ~extra:[ (Cbor.Text "created_at", Cbor.Uint 8L) ] y z in
  row ~check "B8 X carries its own non-covering capability (case a) to revoke l2c it is a granter above"
    (send p cx ~by:x ~cap_h:own.Model.hash ~token_h:l2c.Model.hash (base @ [ own; owns; l2c; s2c ])) denied;
  check "B8 no marker after the refused case-(a) revoke" (at p (marker_path p l2c.Model.hash) = None);
  (* B9 ANTECEDENT for case (a): a capability that covers system/capability:revoke. *)
  let cov, covs =
    Peer.mint_token p ~grantee_hash:(h z) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] ()
  in
  row ~check "B9 ANTECEDENT: Z with a covering capability (case a) revokes l2c"
    (send p (establish p z) ~by:z ~cap_h:cov.Model.hash ~token_h:l2c.Model.hash (base @ [ cov; covs; l2c; s2c ])) ok200;
  check "B9 the case-(a) marker records revoked_by = Z"
    (Option.bind (at p (marker_path p l2c.Model.hash)) (fun m -> Model.bytes_field m "revoked_by") = Some (h z))

(* ── W / N -- a multi-granter root ───────────────────────────────────────────── *)
let w ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe5') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, bb, cc, g, k =
    match ids '\xe6' 5 with [ a; b; c; d; e ] -> (a, b, c, d, e) | _ -> assert false
  in
  let lp = p.Peer.local_peer in
  let peers = [ l.Identity.peer_entity; a.Identity.peer_entity; bb.Identity.peer_entity; cc.Identity.peer_entity; g.Identity.peer_entity; k.Identity.peer_entity ] in
  (* R: 2-of-3 over {L, A, B}, signed by L and A only. *)
  let r, rsigs = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g [ l; a ] in
  let below, belows = link ~parent:r g k in
  let bundle = peers @ (r :: rsigs) @ [ below; belows ] in
  let ca = establish p a and cb = establish p bb and cc_ = establish p cc and cg = establish p g in
  row ~check "W1 B (a signer that did NOT sign) withdraws from R" (send p cb ~by:bb ~cap_h:r.Model.hash ~token_h:r.Model.hash bundle) denied;
  row ~check "W2 C (not a signer) revokes R carrying R" (send p cc_ ~by:cc ~cap_h:r.Model.hash ~token_h:r.Model.hash bundle) denied;
  row ~check "W3 A (constituent) revokes the link BELOW R carrying it -- not a granter above it (our reading)"
    (send p ca ~by:a ~cap_h:below.Model.hash ~token_h:below.Model.hash bundle) denied;
  check "W3 no marker for the link below R" (at p (marker_path p below.Model.hash) = None);
  row ~check "W4 G (the link's own granter, R's grantee) revokes the link below R" (send p cg ~by:g ~cap_h:below.Model.hash ~token_h:below.Model.hash bundle) ok200;
  row ~check "W5 A (a signer that signed) withdraws from R" (send p ca ~by:a ~cap_h:r.Model.hash ~token_h:r.Model.hash bundle) ok200;
  let wd = at p (withdrawal_path p r.Model.hash (h a)) in
  check "W5 the withdrawal is bound at withdrawals/{hex R}/{hex A}" (wd <> None);
  check "W5 the withdrawal records token = R and signer = A"
    (match wd with
     | Some e -> Model.bytes_field e "token" = Some r.Model.hash && Model.bytes_field e "signer" = Some (h a)
                 && Model.uint_field e "revoked_at" <> None
     | None -> false);
  check "W5 a withdrawal writes NO revocation marker" (at p (marker_path p r.Model.hash) = None);
  let before = Store.hash_at p.Peer.store ~path:(withdrawal_path p r.Model.hash (h a)) in
  row ~check "W6 A withdraws again" (send p ca ~by:a ~cap_h:r.Model.hash ~token_h:r.Model.hash bundle) ok200;
  check "W6 the withdrawal is never overwritten" (Store.hash_at p.Peer.store ~path:(withdrawal_path p r.Model.hash (h a)) = before);
  (* G: grow-only covers withdrawals/ -- the S7c tree-put shape. *)
  let put target =
    let params = Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor (token_of all_grants)) ]) in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "put");
             (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ target ]) ]);
             (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.tree_handler p ~caller_cap:None ~pattern:(abs p "system/tree") exec in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let pd = (403, "permission_denied") in
  row ~check "G1 ANTECEDENT: tree put at the sibling withdrawalsX" (put ("/" ^ lp ^ "/system/capability/withdrawalsX")) ok200;
  row ~check "G2 tree put over an existing withdrawal" (put (withdrawal_path p r.Model.hash (h a))) pd;
  row ~check "G3 tree put of a NEW entry under withdrawals/" (put (withdrawal_path p r.Model.hash (h bb))) pd;
  row ~check "G4 tree put at the withdrawals subtree itself" (put ("/" ^ lp ^ "/system/capability/withdrawals")) pd;
  check "G5 the withdrawal is unchanged after the refused puts"
    (Store.hash_at p.Peer.store ~path:(withdrawal_path p r.Model.hash (h a)) = before);
  (* N: the count. *)
  (* Full verification is the chain AND not revoked (§5.1). Re-pointed 2026-10-08 (rev 5/6):
     a withdrawal is now read by is_revoked's count -- a withdrawal-killed root answers
     capability_revoked, not capability_denied -- so the chain walk alone no longer sees it. *)
  let verify cap inc_l =
    try
      Capability.verify_capability_chain ~local_peer:lp ~store:p.Peer.store cap (inc inc_l) = Capability.Allow
      && not (Capability.is_revoked ~local_peer:lp ~store:p.Peer.store cap (inc inc_l))
    with Capability.Unresolvable_grantee -> false
  in
  (* R was signed by exactly threshold (L, A); A has withdrawn -> dead. *)
  check "N1 R signed by exactly threshold (L, A), A withdrawn -> Deny" (not (verify r bundle));
  (* R3: 2-of-3 signed by all of L, A, B. *)
  let r3, r3s = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ (Cbor.Text "created_at", Cbor.Uint 3L) ] [ l; a; bb ] in
  let b3 = peers @ (r3 :: r3s) in
  check "N2 ANTECEDENT: R3 signed by L, A, B verifies" (verify r3 b3);
  row ~check "N3 A withdraws from R3" (send p ca ~by:a ~cap_h:r3.Model.hash ~token_h:r3.Model.hash b3) ok200;
  check "N3 R3 survives one withdrawal (2 of 3 left, threshold 2)" (verify r3 b3);
  row ~check "N4 B withdraws from R3" (send p cb ~by:bb ~cap_h:r3.Model.hash ~token_h:r3.Model.hash b3) ok200;
  check "N4 R3 is dead once the count falls below threshold" (not (verify r3 b3));
  (* A withdrawal under a DIFFERENT root does not count against R4. *)
  let r4, r4s = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g ~extra:[ (Cbor.Text "created_at", Cbor.Uint 4L) ] [ l; a ] in
  check "N5 a withdrawal is per root: R4 (L, A) unaffected by A's withdrawal from R3" (verify r4 (peers @ (r4 :: r4s)))

(* ── Q -- the per-revoker quota ───────────────────────────────────────────────── *)
let quota = 1024

let q ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe9') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, y, a2, g =
    match ids '\xea' 4 with [ a; b; c; d ] -> (a, b, c, d) | _ -> assert false
  in
  let root, rs = link l a in
  let peers = [ l.Identity.peer_entity; a.Identity.peer_entity; y.Identity.peer_entity; a2.Identity.peer_entity; g.Identity.peer_entity ] in
  let ca = establish p a in
  let nth i = link ~parent:root ~extra:[ (Cbor.Text "created_at", Cbor.Uint (Int64.of_int (1000 + i))) ] a y in
  let revoke_link i =
    let li, si = nth i in
    (li, send p ca ~by:a ~cap_h:li.Model.hash ~token_h:li.Model.hash (peers @ [ root; rs; li; si ]))
  in
  (* quota - 1 markers *)
  let all_ok = ref true in
  for i = 1 to quota - 1 do
    if snd (revoke_link i) <> ok200 then all_ok := false
  done;
  check (Printf.sprintf "Q1 A writes %d case-(b) markers -> all 200" (quota - 1)) !all_ok;
  let group n = group_root ~signers:[ l; a ] ~threshold:2L ~grantee:g ~extra:[ (Cbor.Text "created_at", Cbor.Uint n) ] [ l; a ] in
  let r1, r1s = group 1L in
  row ~check "Q2 A's withdrawal is the quota-th case-(b) write" (send p ca ~by:a ~cap_h:r1.Model.hash ~token_h:r1.Model.hash (peers @ (r1 :: r1s))) ok200;
  let lx, res = revoke_link (quota + 1) in
  row ~check "Q3 one marker past the quota" res (429, "rate_limited");
  check "Q3 nothing written past the quota" (at p (marker_path p lx.Model.hash) = None);
  let r2, r2s = group 2L in
  row ~check "Q4 one withdrawal past the quota (both kinds share one count)"
    (send p ca ~by:a ~cap_h:r2.Model.hash ~token_h:r2.Model.hash (peers @ (r2 :: r2s))) (429, "rate_limited");
  check "Q4 no withdrawal written past the quota" (at p (withdrawal_path p r2.Model.hash (h a)) = None);
  row ~check "Q5 re-revoking a target A already marked answers 200 (grow-only, no new write)" (snd (revoke_link 1)) ok200;
  (* The quota is PER AUTHOR. *)
  let root2, rs2 = link l a2 in
  let m, ms = link ~parent:root2 a2 y in
  row ~check "Q6 another revoker is unaffected by A's quota"
    (send p (establish p a2) ~by:a2 ~cap_h:m.Model.hash ~token_h:m.Model.hash (peers @ [ root2; rs2; m; ms ])) ok200;
  (* Case (a) markers do not count: the local peer's covering capability. *)
  let cov, covs =
    Peer.mint_token p ~grantee_hash:(h a) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] ()
  in
  let lz, _ = nth (quota + 2) in
  row ~check "Q7 A past its case-(b) quota still revokes by case (a)"
    (send p ca ~by:a ~cap_h:cov.Model.hash ~token_h:lz.Model.hash (peers @ [ cov; covs; root; rs; lz ])) ok200

(* Q8 -- the quota primitive under concurrency: 16 threads race distinct paths on ONE
   counter with limit 3; the check-and-bind is one critical section, so exactly 3 bind. *)
let q_race ~check =
  check "Q8 the named constant is 1024 (S-7 rev 4)" (Peer.case_b_quota_per_revoker = 1024);
  let st = Store.create () in
  let e i = Model.make ~typ:"system/capability/revocation" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes (string_of_int i)) ]) in
  let results = Array.make 16 `Present in
  let ths =
    List.init 16 (fun i ->
        Thread.create
          (fun () ->
            results.(i) <- Store.bind_if_absent_counted st ~counter:"r" ~limit:3 ~path:(Printf.sprintf "/p/x/%d" i) (e i))
          ())
  in
  List.iter Thread.join ths;
  let bound = Array.fold_left (fun n r -> if r = `Bound then n + 1 else n) 0 results in
  let over = Array.fold_left (fun n r -> if r = `Over_limit then n + 1 else n) 0 results in
  check "Q8 16 racing writers on one counter (limit 3): exactly 3 bind, 13 over the limit" (bound = 3 && over = 13);
  let first_bound = let rec f i = if i >= 16 || results.(i) = `Bound then i else f (i + 1) in f 0 in
  check "Q8 a bound path answers Present even at limit 0 (presence before quota)"
    (first_bound < 16
     && Store.bind_if_absent_counted st ~counter:"r2" ~limit:0 ~path:(Printf.sprintf "/p/x/%d" first_bound) (e first_bound)
        = `Present)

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
      Wire.make_execute ~request_id:"c" ~uri ~operation:op ~params:Wire.empty_params ~author:(h caller_i) ~capability:cap.Model.hash ()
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

(* ── X -- two defects found in the go sibling (2026-10-07) ─────────────────────
     X1-X3 (S-7 rev 4 "the reservation binds every write path"): system/handler
         unregister unbinds paths derived from the request's pattern. A pattern naming
         a revocation marker or a withdrawal must be refused 403 permission_denied with
         the entry intact -- a deleted marker revives a revoked chain.
     M6a-M6c (§5.5 M6, landed "Root trust"): the local peer MUST be in `signers` AND
         MUST have signed, on the NORMAL verification path. A 2-of-3 root the local peer
         is in, carrying only the other two constituents' signatures, is denied.
   BEFORE (2026-10-07, selftest): X1 X2 X3 (both paths: 200 and the entry unbound) and
   M6b M6c FAILED -- "selftest: 7 of 1100 FAILED". *)
let exec_as (p : Peer.t) conn ~(by : Identity.t) ~uri ~op ~cap_h ~target (inc_l : Model.entity list) =
  let exec =
    Wire.make_execute ~request_id:"rev4x" ~uri ~operation:op ~params:Wire.empty_params
      ~resource:(Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text target ]) ])
      ~author:(h by) ~capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let x ~check =
  let p = Peer.create ~seed:(String.make 32 '\xeb') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let lp = p.Peer.local_peer in
  let xx, y, z, a, bb, g =
    match ids '\xec' 6 with [ a; b; c; d; e; f ] -> (a, b, c, d, e, f) | _ -> assert false
  in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; xx; y; z; a; bb; g ] in
  let root, rs = link l xx in
  let l1, s1 = link ~parent:root xx y in
  let l2, s2 = link ~parent:l1 y z in
  let chain = [ root; rs; l1; s1; l2; s2 ] in
  let r, rsigs = group_root ~signers:[ l; a; bb ] ~threshold:2L ~grantee:g [ l; a; bb ] in
  let wide, wides = link l y in
  let bundle = peers @ chain @ (r :: rsigs) @ [ wide; wides ] in
  let cx = establish p xx and ca = establish p a and cy = establish p y and cg = establish p g in
  row ~check "X0 ANTECEDENT: X revokes l1 carrying l1" (send p cx ~by:xx ~cap_h:l1.Model.hash ~token_h:l1.Model.hash bundle) ok200;
  row ~check "X0 ANTECEDENT: A withdraws from R" (send p ca ~by:a ~cap_h:r.Model.hash ~token_h:r.Model.hash bundle) ok200;
  let marker = marker_path p l1.Model.hash and wd = withdrawal_path p r.Model.hash (h a) in
  let pfx = "/" ^ lp ^ "/" in
  let rel path = String.sub path (String.length pfx) (String.length path - String.length pfx) in
  let pd = (403, "permission_denied") in
  List.iteri
    (fun i path ->
      let tag = Printf.sprintf "X%d" (i + 1) in
      row ~check (tag ^ " unregister at system/handler/" ^ rel path)
        (exec_as p cy ~by:y ~uri:"system/handler" ~op:"unregister" ~cap_h:wide.Model.hash
           ~target:("system/handler/" ^ rel path) bundle)
        pd;
      check (tag ^ " the grow-only entry is still bound after unregister") (at p path <> None))
    [ marker; wd ];
  check "X3 l2 stays revoked (its chain carries l1's marker)"
    (Capability.is_revoked ~local_peer:lp ~store:p.Peer.store l2 (inc bundle));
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
  w ~check;
  q ~check;
  q_race ~check;
  c ~check;
  x ~check
