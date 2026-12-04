(* Post-0.8.3.25 rev 3 S-7 -- revocation at every link, markers grow-only, and a granter
   may revoke what it granted (K-23). The wire arms (intermediate, leaf, marker delete)
   are driven by the oracle's K-23 checks; this file holds the arm the oracle does not
   drive -- (b), a granter revoking its own link with no revoke capability -- plus the
   in-process statement of the other three. Mirrors go's revocation_every_link_test.go
   (keystone 31484352); two additions over it are named below (S7a's marker fields, S7c's
   tree put rows).

   BEFORE (measured 2026-10-06 on all five M1 peers, this one included, as recorded in
   go's commit; oracle go@20c1751 -category security; NOT re-measured by this port): revocation_intermediate_link_denied FAIL, revocation_leaf_link_denied PASS,
   revocation_marker_delete_refused FAIL. is_revoked read only the presented token and
   the root; tree put bound anything under revocations/.

   PLANTS (run 2026-10-06, each in its own scratch copy under output/scratch/plant-s7-ocaml/,
   after an unplanted copy ran 1013 PASS). All four redden this file:
     R1 is_revoked checks only the presented token and the root -> 2 FAIL: S7a "a marker on
        the intermediate link l1 revokes the chain presented at l2", S7b
     R2 drop the in_revocation_subtree guard in tree put         -> 3 FAIL: S7c's two tree
        put 403 rows and "the marker is unchanged after the refused put". An addition over
        go, whose test never drives tree put (there the oracle's
        revocation_marker_delete_refused is the guard's only test)
     R3 granter_may_revoke returns false                         -> 3 FAIL: S7d's X/l1, X/l2,
        Y/l2 rows
     R4 granter_may_revoke matches the grantee as well           -> 2 FAIL: S7d's Y/l1, Z/l2
        rows *)

open Entitycore_codec
open M1_rules

let rowb ~check name got want = check (Printf.sprintf "%s -> %b" name want) (got = want)

(* local -> X (root) -> Y (l1) -> Z (l2), every link signed by its granter. *)
type chain = {
  p : Peer.t;
  x : Identity.t;
  y : Identity.t;
  z : Identity.t;
  root : Model.entity;
  l1 : Model.entity;
  l2 : Model.entity;
  inc : (string * Model.entity) list;
}

let new_chain () =
  let p = Peer.create ~seed:(String.make 32 '\xc7') ~open_grants:false () in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\x81')
  and y = Identity.of_seed (String.make 32 '\x82')
  and z = Identity.of_seed (String.make 32 '\x83') in
  let h (i : Identity.t) = i.Identity.identity_hash in
  let root = cap_token ~granter:(h l) ~grantee:(h x) () in
  let l1 = cap_token ~granter:(h x) ~grantee:(h y) ~parent:root.Model.hash () in
  let l2 = cap_token ~granter:(h y) ~grantee:(h z) ~parent:l1.Model.hash () in
  let inc =
    inc
      [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity;
        root; l1; l2; Identity.sign_entity l root; Identity.sign_entity x l1; Identity.sign_entity y l2 ]
  in
  { p; x; y; z; root; l1; l2; inc }

let revoke_exec (by : Identity.t) (token_h : string) =
  let params = Model.make ~typ:"system/capability/revoke" (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes token_h) ]) in
  Wire.make_execute ~request_id:"s7" ~uri:"system/capability" ~operation:"revoke" ~params
    ~author:by.Identity.identity_hash ()

let revoke ?included c by token_h =
  let included = Option.value ~default:c.inc included in
  (Peer.capability_handler c.p ~included (revoke_exec by token_h) ~caller_cap:None).Peer.status

let revoked c ?included cap =
  Capability.is_revoked ~local_peer:c.p.Peer.local_peer ~store:c.p.Peer.store cap
    (Option.value ~default:c.inc included)

let marker c h = Store.get_at c.p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:c.p.Peer.local_peer h)

(* ── S7a -- a marker on ANY link revokes the chain ─────────────────────────── *)
let s7a ~check =
  let c = new_chain () in
  let lp = c.p.Peer.local_peer in
  check "S7a ANTECEDENT: the three-link chain verifies"
    (Capability.verify_capability_chain ~local_peer:lp ~store:c.p.Peer.store c.l2 c.inc = Capability.Allow);
  rowb ~check "S7a ANTECEDENT: nothing revoked yet, l2" (revoked c c.l2) false;
  ignore (revoke c c.p.Peer.identity c.l1.Model.hash);
  rowb ~check "S7a a marker on the intermediate link l1 revokes the chain presented at l2" (revoked c c.l2) true;
  rowb ~check "S7a revoking l1 does not revoke its parent (root)" (revoked c c.root) false;
  (* Additions over go's test: the marker's two new fields. *)
  check "S7a the marker records revoked_by = the EXECUTE's author"
    (Option.bind (marker c c.l1.Model.hash) (fun m -> Model.bytes_field m "revoked_by")
     = Some c.p.Peer.identity.Identity.identity_hash);
  let exp_tok =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes c.p.Peer.identity.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes c.x.Identity.identity_hash);
           (Cbor.Text "grants", Cbor.Array all_grants); (Cbor.Text "expires_at", Cbor.Uint 4102444800000L) ])
  in
  ignore (revoke ~included:(inc [ exp_tok ]) c c.p.Peer.identity exp_tok.Model.hash);
  check "S7a the marker copies the revoked token's expires_at when it resolves"
    (Option.bind (marker c exp_tok.Model.hash) (fun m -> Model.uint_field m "expires_at") = Some 4102444800000L);
  let ghost = String.make 1 '\x00' ^ String.make 32 '\x5e' in
  ignore (revoke ~included:[] c c.p.Peer.identity ghost);
  check "S7a a token that resolves nowhere: marker bound, no expires_at"
    (match marker c ghost with Some m -> Model.uint_field m "expires_at" = None | None -> false)

(* ── S7b -- a link that does not resolve is revoked (fail closed) ──────────── *)
let s7b ~check =
  let c = new_chain () in
  rowb ~check "S7b l2 presented with l1 resolvable nowhere reads as revoked" (revoked c ~included:(inc [ c.l2 ]) c.l2) true

(* ── S7c -- the revocation set is grow-only ────────────────────────────────── *)
let s7c ~check =
  let c = new_chain () in
  let lp = c.p.Peer.local_peer in
  ignore (revoke c c.p.Peer.identity c.l1.Model.hash);
  let path = Capability.revocation_marker_path ~local_peer:lp c.l1.Model.hash in
  let before = Store.hash_at c.p.Peer.store ~path in
  check "S7c ANTECEDENT: revoke binds a marker" (before <> None);
  check "S7c a second revoke (by X) answers 200" (revoke c c.x c.l1.Model.hash = 200);
  check "S7c a second revoke never overwrites the marker" (Store.hash_at c.p.Peer.store ~path = before);
  rowb ~check "S7c the marker path is inside the grow-only subtree" (Capability.in_revocation_subtree ~local_peer:lp path) true;
  rowb ~check "S7c the subtree itself is inside it"
    (Capability.in_revocation_subtree ~local_peer:lp ("/" ^ lp ^ "/system/capability/revocations")) true;
  rowb ~check "S7c a sibling that merely shares the prefix (revocationsX) is not"
    (Capability.in_revocation_subtree ~local_peer:lp ("/" ^ lp ^ "/system/capability/revocationsX")) false;
  (* Addition over go's test: the tree put guard, driven in-process at the peer-root row
     (caller_cap None), so a caller-path refusal cannot be what answers. *)
  let put target =
    let params =
      Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "entity", Model.to_cbor (token_of all_grants)) ])
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "operation", Cbor.Text "put");
             (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ target ]) ]);
             (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.tree_handler c.p ~caller_cap:None ~pattern:(abs c.p "system/tree") exec in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  check "S7c ANTECEDENT: tree put at the sibling revocationsX -> 200"
    (put ("/" ^ lp ^ "/system/capability/revocationsX") = (200, ""));
  check "S7c tree put over an existing marker -> 403 permission_denied" (put path = (403, "permission_denied"));
  check "S7c tree put of a NEW entry under revocations/ -> 403 permission_denied"
    (put (Capability.revocation_marker_path ~local_peer:lp c.l2.Model.hash) = (403, "permission_denied"));
  check "S7c the marker is unchanged after the refused put" (Store.hash_at c.p.Peer.store ~path = before)

(* ── S7d -- S-7 (b): a granter at or above the target may revoke it ───────────
   Re-pointed 2026-10-07 (rev 4, count unchanged): rev 3's [granter_may_revoke] is
   replaced by [case_b_decide], the predicate verify_request runs when the revoke's
   `capability` IS the target; the six rows keep their verdicts (marker or deny). *)
let s7d ~check =
  let c = new_chain () in
  let lp = c.p.Peer.local_peer in
  List.iter
    (fun (by, by_n, (token : Model.entity), tok_n, want, why) ->
      rowb ~check
        (Printf.sprintf "S7d case_b_decide(%s, %s): %s" by_n tok_n why)
        (Capability.case_b_decide ~local_peer:lp ~store:c.p.Peer.store (revoke_exec by token.Model.hash) c.inc
         = Capability.Case_b_marker)
        want)
    [ (c.x, "X", c.l1, "l1", true, "X granted l1");
      (c.x, "X", c.l2, "l2", true, "X granted a link above l2");
      (c.y, "Y", c.l2, "l2", true, "Y granted l2");
      (c.y, "Y", c.l1, "l1", false, "Y is l1's grantee, not a granter at or above it");
      (c.z, "Z", c.l2, "l2", false, "Z is l2's grantee and granted nothing");
      (c.z, "Z", c.root, "root", false, "Z granted nothing on root's chain") ]

(* ── S7e -- Store.bind_if_absent: check and write in one critical section ───────
   (2026-10-06, ported from go b0554cae). revoke writes its marker through it, so two
   racing revokes cannot both pass an exists-check and overwrite each other. PLANT (run
   2026-10-06): bind_if_absent as [bind] + [true] -> 4 of 1026 FAILED (S7e's second and
   third rows, plus S7c's two no-overwrite rows). *)
let s7e ~check =
  let st = Store.create () in
  let path = "/p/system/capability/revocations/aa" in
  let mk n = Model.make ~typ:"system/capability/revocation"
      (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes "\x01"); (Cbor.Text "revoked_at", Cbor.Uint n) ]) in
  let first = mk 1L and second = mk 2L in
  rowb ~check "S7e bind_if_absent on an empty path binds" (Store.bind_if_absent st ~path first) true;
  rowb ~check "S7e bind_if_absent on a bound path reports false" (Store.bind_if_absent st ~path second) false;
  check "S7e the first binding survives the second call" (Store.hash_at st ~path = Some first.Model.hash)

let s7 ~check =
  s7a ~check;
  s7b ~check;
  s7c ~check;
  s7d ~check;
  s7e ~check
