(* Post-0.8.3.25 rev 3 S-13 -- a restriction a verifier does not understand denies
   (K-29), the delegation_caveats half. Mirrors go's restriction_fail_closed_test.go,
   same ten rows (5 antecedents Allow, 5 Deny). Landed §5.7 said unknown caveat fields
   are "not enforced by peers that do not understand them"; S-13 replaces that: a link
   carrying a delegation_caveats field this peer does not implement is denied. The
   constraints half (a constraint key the handler does not declare) landed with rev 4
   as SKIP-the-entry, not deny: test/m1_rev4.ml section C.

   The rule is read per LINK, not per parent->child step: the landed walk consults a
   parent's caveats only when it has a child, so an unknown caveat on the presented
   token itself was never looked at. Malformed is unreadable too: a delegation_caveats
   that is not a map, or a known caveat of the wrong type, used to read as "no caveat"
   (fail open).

   BEFORE (this file against the pre-fix tree, 2026-10-06, ./run-s2.sh): the five antecedents passed
   and all five deny rows verified Allow --
     FAIL S13 an unknown caveat on a parent -> Deny
     FAIL S13 an unknown caveat on the presented token (no child to check it against) -> Deny
     FAIL S13 a known caveat of the wrong type -> Deny
     FAIL S13 no_delegation that is not a bool -> Deny
     FAIL S13 delegation_caveats that is not a map -> Deny
     selftest: 5 of 1023 FAILED
   AFTER: "selftest: all 1023 uncovered-range checks PASS". *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let s13 ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd3') ~open_grants:false () in
  let l = p.Peer.identity in
  let x = Identity.of_seed (String.make 32 '\xd1') and y = Identity.of_seed (String.make 32 '\xd2') in
  let h (i : Identity.t) = i.Identity.identity_hash in
  let mk ~granter ~grantee ?parent cav =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes granter); (Cbor.Text "grantee", Cbor.Bytes grantee);
            (Cbor.Text "grants", Cbor.Array all_grants) ]
          @ (match parent with Some ph -> [ (Cbor.Text "parent", Cbor.Bytes ph) ] | None -> [])
          @ match cav with Some c -> [ (Cbor.Text "delegation_caveats", c) ] | None -> []))
  in
  let verify root_cav leaf_cav =
    let root = mk ~granter:(h l) ~grantee:(h x) root_cav in
    let leaf = mk ~granter:(h x) ~grantee:(h y) ~parent:root.Model.hash leaf_cav in
    let included =
      inc
        [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; root; leaf;
          Identity.sign_entity l root; Identity.sign_entity x leaf ]
    in
    Capability.verify_capability_chain ~local_peer:p.Peer.local_peer ~store:p.Peer.store leaf included
  in
  let m k v = Some (Cbor.Map [ (Cbor.Text k, v) ]) in
  let unknown = m "max_hops_by_region" (Cbor.Uint 1L)
  and known = m "max_delegation_depth" (Cbor.Uint 5L)
  and ill_typed = m "max_delegation_depth" (Cbor.Text "5")
  and not_map = Some (Cbor.Text "no_delegation")
  and nd_false = m "no_delegation" (Cbor.Bool false)
  and nd_ill_typed = m "no_delegation" (Cbor.Uint 0L)
  and null_known = m "max_delegation_depth" Cbor.Null in
  List.iter
    (fun (r, lf, want, why) ->
      check
        (Printf.sprintf "S13 %s -> %s" why (if want = Capability.Allow then "Allow" else "Deny"))
        (verify r lf = want))
    [ (None, None, Capability.Allow, "antecedent: no caveats anywhere");
      (known, None, Capability.Allow, "antecedent: a known, well-typed caveat the child satisfies");
      (nd_false, None, Capability.Allow, "antecedent: no_delegation false");
      (None, known, Capability.Allow, "antecedent: a known caveat on the presented token");
      (null_known, None, Capability.Allow, "antecedent: a known caveat that is null reads as absent (§5.7)");
      (unknown, None, Capability.Deny, "an unknown caveat on a parent");
      (* INVERTED 2026-12-09 (core 0.8.4.13 §5.7, -K K1): "The carrier itself is not denied
         for its own caveats. They are read when a link is delegated from it" -- the
         presented token has no link delegated from it, so its unknown caveat denies
         nothing. (It was Deny, S-13 rev 3's per-LINK reading; the parent row above and
         test/m1_r13.ml's K1 rows keep the delegation half.) *)
      (None, unknown, Capability.Allow, "an unknown caveat on the presented token (no child to check it against)");
      (ill_typed, None, Capability.Deny, "a known caveat of the wrong type");
      (nd_ill_typed, None, Capability.Deny, "no_delegation that is not a bool");
      (not_map, None, Capability.Deny, "delegation_caveats that is not a map") ]
