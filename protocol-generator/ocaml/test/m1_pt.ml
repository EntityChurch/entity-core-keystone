(* PT (2026-10-24): PSEUDOCODE TRANSCRIPTION of three §5.2 functions, pinned
   v0.8.3.29 ENTITY-CORE-PROTOCOL.md -- signature_verifies, effective_targets,
   check_resource_scope -- one row per arm of the keystone's arm list that no earlier
   row covers exactly. Every row is read off the pseudocode, never off the oracle.
   Every refusal row carries its admitted control IN THE SAME ROW, differing only in
   the input the arm is about, so a broken fixture cannot pass a refusal for free.

   ALREADY COVERED (not repeated here):
     SV5  m1_post29 "F159 signature_verifies: forged only -> false"
     SV6  m1_post29 "F159 signature_verifies: forged first, real second -> true" /
          "... real first, forged second -> true"
     SV7  (alone half) m1_post29 "F159 signature_verifies: another signer's VALID
          signature over the target only -> false"
     ET1  selftest "eff: absent resource is ([], false)"
     ET2  (absent half) selftest "eff: a resource with no targets key is absent"
     ET3  m1_post29 "F156 an unmatchable caller exclude (../x) covers every target" and
          "F156 ... evaluated before any target: the unmatchable entry LAST ..."
     ET4  selftest "eff: caller exclude removes its own target"
     ET5  selftest "eff: survivors are raw, not canonicalized"
     CRS1 m1_post29 "CRS concrete target the grant covers -> true (antecedent)"
     CRS4 m1_post29 "CRS pattern target overlapping a grant exclude, no caller exclude
          -> false" / "CRS ... the caller excludes it -> true"
     CRS8 m1_amend3 "D14 the in-predicate layer stays: check_resource_scope reads an
          unmatchable GRANT exclude as covering everything"
     CRS11 (unmatchable half) m1_post29 "CRS subject is effective_targets: an unmatchable
          caller exclude empties it, nothing is judged -> true"

   PLANTS (each executed against the worktree and reverted):
     P-PT-SV   signature_verifies drops the signer test     -> PT SV4
     P-PT-ET   effective_targets reverses its survivors     -> PT ET7
     P-PT-CRS  check_resource_scope drops the concrete grant-exclude test -> PT CRS7
     P-PT-CRS12 (2026-10-24) re-hoist the unmatchable-grant-exclude test before the loop -> PT CRS12
     P-PT-CRS13 (2026-10-24) re-add the leading `targets <> [] &&` guard               -> PT CRS13 *)

open Entitycore_codec
open M1_rules

let other = M1_draft7.other

let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)
let texts l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)

(* ── signature_verifies(target_hash, signer_id, signer, included) ─────────── *)

let sv_rows ~check =
  let who = Identity.of_seed (String.make 32 '\x70') in
  let h = Model.make ~typ:"test/pt-target" (m [ ("n", Cbor.Text "H") ]) in
  let x = Model.make ~typ:"test/pt-target" (m [ ("n", Cbor.Text "X") ]) in
  let sv l =
    Capability.signature_verifies ~target:h.Model.hash ~signer_id:who.Identity.identity_hash
      ~signer:who.Identity.peer_entity (inc l)
  in
  let real = Identity.sign_entity who h in
  check "PT SV1 one system/signature, target H, signer, verifies -> true" (sv [ real ]);
  check "PT SV2 included holds no system/signature (empty; only other types) -> false (control SV1)"
    (sv [ real ] && (not (sv [])) && not (sv [ who.Identity.peer_entity; h ]));
  check "PT SV3 the signer's GENUINE signature over a different hash X -> false (control SV1)"
    (sv [ real ] && not (sv [ Identity.sign_entity who x ]));
  check "PT SV4 signer field names another identity, bytes by the signer's key over H -> false (control SV1)"
    (sv [ real ] && not (sv [ sign_as who other.Identity.peer_entity h ]));
  let others = Identity.sign_entity other h in
  check "PT SV7 another signer's valid signature over H listed FIRST, genuine present -> true; alone -> false"
    (sv [ others; real ] && not (sv [ others ]));
  let mimic = Model.make ~typ:"test/not-a-signature" real.Model.data in
  check "PT SV8 another type carrying matching target/signer/signature is ignored -> false (control SV1)"
    (sv [ real ] && not (sv [ mimic ]))

(* ── effective_targets(resource_target, local_peer_id) ─────────────────────── *)

let et_rows ~check =
  let p = rd_peer () in
  let lp = p.Peer.local_peer in
  let exec ?exclude targets =
    Model.make ~typ:"system/protocol/execute"
      (m [ ("resource",
            m (("targets", texts targets) :: (match exclude with Some x -> [ ("exclude", texts x) ] | None -> []))) ])
  in
  let eff e = fst (Capability.effective_targets ~local_peer:lp e) in
  check "PT ET2 targets empty -> [] (control: one target -> [it])"
    (eff (exec [ "app/x" ]) = [ "app/x" ] && eff (exec []) = []);
  (* "/*" covers every canonical path under a naive matcher, "/never-match" included;
     the control target differs only in being matchable. *)
  check "PT ET6 a NEVER_MATCH target is not removed by a caller exclude -> stays (control: a matchable target is removed)"
    (eff (exec ~exclude:[ "/*" ] [ "app/z" ]) = [] && eff (exec ~exclude:[ "/*" ] [ "../x" ]) = [ "../x" ]);
  check "PT ET7 several survivors keep the caller's order"
    (eff (exec ~exclude:[ "app/c" ] [ "app/b"; "app/a"; "app/c"; "app/d" ]) = [ "app/b"; "app/a"; "app/d" ])

(* ── check_resource_scope(resource_target, grant_resources_scope, local_peer_id) ── *)

let crs_rows ~check =
  let p = rd_peer () in
  let lp = p.Peer.local_peer in
  let rt ?(exclude = []) targets = m [ ("targets", texts targets); ("exclude", texts exclude) ] in
  let crs ?(excl = []) incl r =
    Capability.check_resource_scope ~local_peer:lp ~granter_peer:lp r { Capability.incl; excl }
  in
  check "PT CRS2 concrete target failing validate_absolute_path (a DEL byte; a C0 byte) -> false (control app/ab)"
    (crs [ "app/*" ] (rt [ "app/ab" ])
     && (not (crs [ "app/*" ] (rt [ "app/a\x7fb" ])))
     && not (crs [ "app/*" ] (rt [ "app/a\x01b" ])));
  check "PT CRS3 target not covered by the grant include -> false (control app/x)"
    (crs [ "app/*" ] (rt [ "app/x" ]) && not (crs [ "app/*" ] (rt [ "other/x" ])));
  check "PT CRS5 pattern target, a NON-overlapping grant exclude -> true (beside: an overlapping one -> false)"
    (crs ~excl:[ "other/secret" ] [ "app/*" ] (rt [ "app/*" ])
     && not (crs ~excl:[ "app/secret" ] [ "app/*" ] (rt [ "app/*" ])));
  check "PT CRS6 pattern target, a NEVER_MATCH grant exclude -> false before the overlap test (control: non-overlapping other/x)"
    (crs ~excl:[ "other/x" ] [ "app/*" ] (rt [ "app/*" ]) && not (crs ~excl:[ "*/x" ] [ "app/*" ] (rt [ "app/*" ])));
  check "PT CRS7 concrete target matching a grant exclude -> false (control app/x under the same grant)"
    (crs ~excl:[ "app/secret" ] [ "app/*" ] (rt [ "app/x" ])
     && not (crs ~excl:[ "app/secret" ] [ "app/*" ] (rt [ "app/secret" ])));
  check "PT CRS9 a target outside the grant but caller-excluded is not checked -> true (control: not excluded -> false)"
    (crs [ "app/*" ] (rt ~exclude:[ "outside/y" ] [ "app/x"; "outside/y" ])
     && not (crs [ "app/*" ] (rt [ "app/x"; "outside/y" ])));
  check "PT CRS10 one bad effective target among good -> false (control: the good ones alone -> true)"
    (crs [ "app/*" ] (rt [ "app/x"; "app/z" ]) && not (crs [ "app/*" ] (rt [ "app/x"; "outside/y"; "app/z" ])));
  check "PT CRS11 every target caller-excluded -> true, vacuous (control: not excluded -> false)"
    (crs [ "app/*" ] (rt ~exclude:[ "outside/y" ] [ "outside/y" ]) && not (crs [ "app/*" ] (rt [ "outside/y" ])));
  (* 2026-10-24 follow-up: the NEVER_MATCH grant-exclude refusal lives only INSIDE the
     per-target loop (both arms), and nothing precedes the loop -- §5.2 and the
     reference CheckResourceScope. Was hoisted before any target, and an empty targets
     list returned false, at all five M1 peers. *)
  check "PT CRS12 empty effective set (every target caller-excluded) under a grant with a NEVER_MATCH exclude -> true (control: one target NOT caller-excluded -> false)"
    (crs ~excl:[ "*/x" ] [ "app/*" ] (rt ~exclude:[ "app/x" ] [ "app/x" ])
     && not (crs ~excl:[ "*/x" ] [ "app/*" ] (rt ~exclude:[ "app/x" ] [ "app/x"; "app/y" ])));
  check "PT CRS13 empty targets list -> true (control: CRS1's covered target -> true; an uncovered one -> false)"
    (crs [ "app/*" ] (rt [])
     && crs [ "app/*" ] (rt [ "app/x" ])
     && not (crs [ "app/*" ] (rt [ "other/x" ])))

let pt ~check =
  sv_rows ~check;
  et_rows ~check;
  crs_rows ~check
