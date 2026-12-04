(* Post-0.8.3.25 rev 3 S-7 -- revocation at every link (K-23), and what revision 11's
   analysis keeps of it. The wire arms (intermediate, leaf) are driven by the oracle's
   K-23 checks; this file holds the in-process statement. Mirrors go's
   revocation_every_link_test.go (keystone 31484352) plus S7a's marker fields.

   REVISED 2026-10-11 (M1 to revision 11): the grow-only reservation is DELETED (D6) --
   a tree put under system/capability/revocations/ is governed by the ordinary
   capability check, so S7c's subtree-predicate rows and its two 403 put rows are gone
   (the puts now answer 200, and a non-marker bound at a marker path is not a marker);
   case (b) is DELETED (D2), so S7d's six [case_b_decide] rows are gone. KEPT: a repeat
   revoke never overwrites an existing marker (S7c, S7e).

   PLANTS (2026-10-06): R1 is_revoked checks only the presented token and the root ->
   S7a "a marker on the intermediate link l1 revokes the chain presented at l2", S7b. *)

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
  (* Additions over go's test: the marker's fields. Re-pointed 2026-10-11 (revision 12
     X2): the marker names no revoker -- the field is withdrawn; only expires_at stays. *)
  check "S7a the marker carries no revoker field (rev 12 X2: token, revoked_at, expires_at? only)"
    (match marker c c.l1.Model.hash with
     | Some m -> (match m.Model.data with
                  | Cbor.Map kvs -> List.for_all (fun (k, _) -> List.mem k [ Cbor.Text "token"; Cbor.Text "revoked_at"; Cbor.Text "expires_at"; Cbor.Text "reason" ]) kvs
                  | _ -> false)
     | None -> false);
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
  (* D6 (2026-10-11): no guard -- a tree put at the peer-root row (caller_cap None, the
     peer's own act) under revocations/ is an ordinary write. *)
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
  check "S7c tree put over an existing marker -> 200 (ordinary write, D6)" (put path = (200, ""));
  check "S7c a non-marker bound at l1's marker path is not a marker: l2's chain is no longer revoked"
    (not (revoked c c.l2));
  check "S7c tree put of a NEW entry under revocations/ -> 200 (ordinary write, D6)"
    (put (Capability.revocation_marker_path ~local_peer:lp c.l2.Model.hash) = (200, ""))

(* ── S7e -- Store.bind_unless: check and write in one critical section ───────────
   (2026-10-06, ported from go b0554cae, as Store.bind_if_absent; re-pointed 2026-10-11
   to [bind_unless ~keep], which `revoke` now writes through: an existing MARKER is kept,
   anything else at the path -- a deletion marker a covering token wrote -- takes a new
   one). Two racing revokes cannot both pass an exists-check and overwrite each other.
   PLANT (2026-10-06): the bind as [bind] + [true] -> S7e's second and third rows, plus
   S7c's no-overwrite row. *)
let s7e ~check =
  let st = Store.create () in
  let path = "/p/system/capability/revocations/aa" in
  let mk n = Model.make ~typ:"system/capability/revocation"
      (Cbor.Map [ (Cbor.Text "token", Cbor.Bytes "\x01"); (Cbor.Text "revoked_at", Cbor.Uint n) ]) in
  let is_marker (e : Model.entity) = String.equal e.Model.typ "system/capability/revocation" in
  let first = mk 1L and second = mk 2L in
  rowb ~check "S7e bind_unless on an empty path binds" (Store.bind_unless st ~keep:is_marker ~path first) true;
  rowb ~check "S7e bind_unless on a path holding a marker reports false" (Store.bind_unless st ~keep:is_marker ~path second) false;
  check "S7e the first marker survives the second call" (Store.hash_at st ~path = Some first.Model.hash);
  Store.bind st ~path (Model.make ~typ:"system/deletion-marker" (Cbor.Map []));
  rowb ~check "S7e a path holding a deletion marker (not a marker) takes a new one" (Store.bind_unless st ~keep:is_marker ~path second) true

let s7 ~check =
  s7a ~check;
  s7b ~check;
  s7c ~check;
  s7e ~check
