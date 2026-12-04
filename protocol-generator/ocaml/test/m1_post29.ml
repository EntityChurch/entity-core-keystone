(* K-33-1 / K-34 / K-35-1 (2026-10-20): M1 to 0.8.3.29 (vendored, ENTITY-CORE-PROTOCOL sha256
   1804033a...) -- F156, F157, F159 -- and built ahead to post-0.8.3.29 DRAFT 2,
   PROPOSAL-POST-0.8.3.29-A-SIGNATURE-CHECK-ACCEPTS-ANY-CANDIDATE-THAT-VERIFIES-AND-A-SCHEME-IS-NOT-A-SEGMENT
   (entity-core-protocol dev @ d21c900). One group per ruling; every row derived from the
   text, never from the oracle. Every refused input is paired with an admitted one
   (GUIDE-CONFORMANCE §2.4a, F165). Every signature row plants its decoy BOTH first and last
   in `included` (in-process the list order is the iteration order, so a first-match reading
   is caught whichever way it walks).

     F156    effective_targets: an unmatchable caller exclude covers every target (in-process)
     F157    admission: targets AND exclude, as written, breaking §1.4's rules -> 400 invalid_path
     F159    signature_verifies at the request, a single-sig chain link and each multi-sig
             constituent (and the count of them)
     F160-1  the class: the session proof (§4.6 step 2), the persisted signature (item 6)
     F160-3  §4.7: identity and signature hold of ONE system/peer candidate; a decoy placed
             first does not end the handshake; two system/peer entities are not refused
     F160-4  the response arm: any verifying signature by the peer asked
     F160-6  readers downstream take the candidate that satisfied the check
     F170    (DRAFT 3) §4.7's candidate is the identity entity: a decoy with its OWN verifying
             signature, planted first and last (list and wire order), is never kept
     D15     canonicalize normalizes first: entity://{p}/x answers as /{p}/x
     D16     path_rules_hold: U+0000-U+001F and U+007F refused, at admission (before scope)
             and at a tree write; U+0085 and SPACE admitted and round-trip
     F164    admission does not test the first segment
     D17     a put at a signature slot that cannot bind there -> 400 signature_path_conflict,
             binding nothing; the same signature again is not a conflict; ingestion unchanged
     C5      a frame spanning DATA bodies reassembles (§4.0 C-5; already held, proved)

   PLANTS (each executed against the worktree and reverted; see the K-33 report):
     P-F156   drop effective_targets' unmatchable-exclude arm       -> F156 rows (+ selftest eff row)
     P-F157   admission without path_rules_hold                     -> F157, F164, D15 //, D16 rows
     P-D16    path_rules_hold refuses NUL only                      -> D16 rows
     P-D16S   path_flex_ok refuses NUL only                         -> D16 path_flex_ok row
     P-D15    canonicalize without normalize                        -> D15 rows
     P-D15A   admission tests the entry before normalize            -> D15 rows
     P-F159R  the request's own signature first-match by signer     -> m1_amend2 D5 rows
     P-F159L  the chain link first-match by signer                  -> F159 link row
     P-F159M  each multi-sig constituent first-match by signer      -> F159 multi-sig rows
     P-F160-1 the session proof first-match by signer               -> F160-1 rows
     P-F160-3 verify_first_frame: exactly one system/peer, judged   -> F160-3 rows
     P-F160-4 the response arm first-match by signer                -> F160-4 row
     P-F160-6 persist the first signature by the signer             -> F160-6 rows
     P-F170   drop verify_first_frame's is_identity_entity guard    -> F170 rows
     P-F164G  the tree get tests the first segment again            -> F164 get row
     P-D17    403 permission_denied back                            -> D17 rows (+ S10w/S10x) *)

open Entitycore_codec
open M1_rules

let row = M1_draft7.row
let sc = M1_draft7.sc
let with_fields = M1_draft7.with_fields
let echo = M1_draft7.echo
let other = M1_draft7.other
let third = M1_draft7.third

let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l)
let texts l = Cbor.Array (List.map (fun s -> Cbor.Text s) l)
let resource ?exclude targets =
  [ (Cbor.Text "resource",
     m (("targets", texts targets) :: (match exclude with Some x -> [ ("exclude", texts x) ] | None -> []))) ]

let fixture () =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x5a') in
  let conn = Sess.establish p who in
  let raw env = match Peer.dispatch p conn env with Some r -> r | None -> failwith "no answer" in
  let d env = Sess.answer_of (raw env) in
  (p, who, conn, raw, d)

(* A tree request by [who] under a token minted for it. *)
let tree (p : Peer.t) ?(rid = "t29") ?(op = "get") ?(ops = [ "*" ]) ?(resources = [ "*" ]) ?(extra = [])
    (who : Identity.t) =
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:who.Identity.identity_hash
      ~grants:[ Peer.grant ~handlers:[ "*" ] ~operations:ops ~resources () ] ()
  in
  let exec =
    Wire.make_execute ~request_id:rid ~uri:"system/tree" ~operation:op ~params:Wire.empty_params
      ~author:who.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
  in
  let exec = with_fields exec extra in
  { Model.root = exec;
    included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ] }

(* A signature whose `signer` names [claims] and whose bytes are [by]'s: it does not verify
   under [claims]'s key. The decoy every F159 / F160 row plants. *)
let forged ~(by : Identity.t) ~(claims : Model.entity) (target : Model.entity) = sign_as by claims target

let both_orders f = (f `First, f `Last)

(* ── F156 ────────────────────────────────────────────────────────────────── *)

let f156 ~check =
  let p = rd_peer () in
  let lp = p.Peer.local_peer in
  let exec ?exclude targets = Model.make ~typ:"system/protocol/execute" (Cbor.Map (resource ?exclude targets)) in
  let eff e = Capability.effective_targets ~local_peer:lp e in
  check "F156 ANTECEDENT: a well-formed caller exclude narrows nothing it does not cover"
    (eff (exec ~exclude:[ "app/y" ] [ "app/x" ]) = ([ "app/x" ], true));
  check "F156 an unmatchable caller exclude (../x) covers every target -> ([], present)"
    (eff (exec ~exclude:[ "../x" ] [ "app/x"; "app/z" ]) = ([], true));
  check "F156 an unmatchable caller exclude (*/x) beside a well-formed one -> ([], present)"
    (eff (exec ~exclude:[ "app/y"; "*/x" ] [ "app/x" ]) = ([], true));
  check "F156 ... evaluated before any target: the unmatchable entry LAST still empties the set"
    (eff (exec ~exclude:[ "app/zz"; "./q" ] [ "app/x" ]) = ([], true));
  (* in-process sub-dispatch to the tree handler (admission is not on this path) *)
  let th e = Sess.code_of (Peer.tree_handler p ~caller_cap:None ~pattern:"system/tree" e) in
  let te ?exclude targets =
    with_fields
      (Wire.make_execute ~request_id:"f156" ~uri:"system/tree" ~operation:"get" ~params:Wire.empty_params
         ~author:other.Identity.identity_hash ())
      (resource ?exclude targets)
  in
  row ~check "F156 ANTECEDENT: tree get app/ with exclude app/zz, in-process -> 200" (sc (th (te ~exclude:[ "app/zz" ] [ "app/" ]))) "200";
  row ~check "F156 tree get app/ with exclude ../x, in-process -> 400 path_required (narrowed to empty)"
    (sc (th (te ~exclude:[ "../x" ] [ "app/" ]))) "400 path_required"

(* ── F157 / F164 ─────────────────────────────────────────────────────────── *)

let f157 ~check =
  let p, who, _, _, d = fixture () in
  let ex x = sc (d (echo p ~extra:(resource ~exclude:x [ "app/x" ]) who)) in
  let tg t = sc (d (echo p ~extra:(resource t) who)) in
  row ~check "F157 ANTECEDENT: exclude [\"app/y\"] -> 200" (ex [ "app/y" ]) "200";
  row ~check "F157 exclude [\"/a//secret\"] (an empty segment) -> 400 invalid_path" (ex [ "/a//secret" ]) "400 invalid_path";
  row ~check "F157 exclude [\"app//y\"] (peer-relative, an empty segment) -> 400 invalid_path" (ex [ "app//y" ]) "400 invalid_path";
  row ~check "F157 targets [\"app//x\"] -> 400 invalid_path" (tg [ "app//x" ]) "400 invalid_path";
  row ~check "F157 targets [\"//x\"] -> 400 invalid_path" (tg [ "//x" ]) "400 invalid_path";
  row ~check "F157 a well-formed first entry, an empty-segment SECOND exclude -> 400 invalid_path"
    (ex [ "app/y"; "/a//b" ]) "400 invalid_path";
  row ~check "F157 exclude with a NUL -> 400 invalid_path" (ex [ "app/a\000b" ]) "400 invalid_path";
  row ~check "F157 order: a capability for nothing, exclude [\"/a//secret\"] -> 400 (admission before scope)"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(resource ~exclude:[ "/a//secret" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "F157 ANTECEDENT: a capability for nothing, a well-formed exclude -> 403"
    (sc (d (echo p ~ops:[ "nothing" ] ~extra:(resource ~exclude:[ "app/y" ] [ "app/x" ]) who))) "403 capability_denied"

(* ── check_resource_scope, §5.2's pseudocode whole (K-33 follow-up) ─────────── *)

let crs ~check =
  let p = rd_peer () in
  let lp = p.Peer.local_peer in
  let rt ?(exclude = []) targets = m [ ("targets", texts targets); ("exclude", texts exclude) ] in
  let crs ?(excl = []) incl r = Capability.check_resource_scope ~local_peer:lp ~granter_peer:lp r { Capability.incl; excl } in
  check "CRS concrete target the grant covers -> true (antecedent)" (crs [ "app/*" ] (rt [ "app/x" ]));
  check "CRS concrete target that fails validate_absolute_path -> false, though /*/* covers it"
    (not (crs [ "/*/*" ] (rt [ "/not-a-peer-id/x" ])));
  check "CRS pattern target overlapping a grant exclude, no caller exclude -> false"
    (not (crs ~excl:[ "app/secret" ] [ "app/*" ] (rt [ "app/*" ])));
  check "CRS ... the caller excludes it -> true" (crs ~excl:[ "app/secret" ] [ "app/*" ] (rt ~exclude:[ "app/secret" ] [ "app/*" ]));
  check "CRS subject is effective_targets: an unmatchable caller exclude empties it, nothing is judged -> true"
    (crs [ "app/*" ] (rt ~exclude:[ "../x" ] [ "outside" ]));
  check "CRS ... beside a well-formed exclude: the uncovered target is judged -> false"
    (not (crs [ "app/*" ] (rt ~exclude:[ "app/y" ] [ "outside" ])))

let f164 ~check =
  let p, who, _, _, d = fixture () in
  let lp = p.Peer.local_peer in
  row ~check "F164 exclude [\"/*/secret\"] -> admitted, 200 (a pattern; the first segment is not tested)"
    (sc (d (echo p ~extra:(resource ~exclude:[ "/*/secret" ] [ "app/x" ]) who))) "200";
  row ~check "F164 ... beside exclude [\"/a//secret\"] -> 400 invalid_path"
    (sc (d (echo p ~extra:(resource ~exclude:[ "/a//secret" ] [ "app/x" ]) who))) "400 invalid_path";
  row ~check "F164 targets [\"/not-a-peer-id/x\"] -> answered by scope (403 under a local grant), never 400"
    (sc (d (echo p ~extra:(resource [ "/not-a-peer-id/x" ]) who))) "403 capability_denied";
  row ~check "F164 ... beside targets [\"//x\"] -> 400 invalid_path" (sc (d (echo p ~extra:(resource [ "//x" ]) who)))
    "400 invalid_path";
  (* the tree handler: a GET of such a path is answered by scope and the store; a PUT keeps
     storage's validate_absolute_path *)
  let tg ?(op = "get") ?(extra = []) resources t = sc (d (tree p ~op ~resources ~extra:(resource t @ extra) who)) in
  row ~check "F164 get tree targets [\"/not-a-peer-id/x\"] under /*/* -> 403 capability_denied (check_resource_scope validates a concrete target, §5.2; K-33 follow-up, was 404)"
    (tg [ "/*/*" ] [ "/not-a-peer-id/x" ]) "403 capability_denied";
  row ~check "F164 get tree targets [\"/not-a-peer-id/x\"] under a local grant -> 403 capability_denied"
    (tg [ "*" ] [ "/not-a-peer-id/x" ]) "403 capability_denied";
  row ~check "F164 ... beside get tree targets [\"/a//x\"] under /*/* -> 400 invalid_path" (tg [ "/*/*" ] [ "/a//x" ]) "400 invalid_path";
  let ent = Model.make ~typ:"test/f164" (Cbor.Map []) in
  let params = [ (Cbor.Text "params", Model.to_cbor (Model.make ~typ:"primitive/any" (m [ ("entity", Model.to_cbor ent) ]))) ] in
  row ~check "F164 put tree targets [\"/not-a-peer-id/x\"] under /*/* -> 403 capability_denied (check_permission's scope check validates the concrete target before the handler, §5.2/§6.5 order; K-33 follow-up, was 400 from storage)"
    (tg ~op:"put" ~extra:params [ "/*/*" ] [ "/not-a-peer-id/x" ]) "403 capability_denied";
  check "F164 admission's predicate admits /*/secret and /not-a-peer-id/x, refuses /a//secret and //x"
    ((not (Peer.entry_inadmissible ~local_peer:lp "/*/secret"))
     && (not (Peer.entry_inadmissible ~local_peer:lp "/not-a-peer-id/x"))
     && Peer.entry_inadmissible ~local_peer:lp "/a//secret"
     && Peer.entry_inadmissible ~local_peer:lp "//x");
  check "F164 ... and validate_absolute_path still refuses /not-a-peer-id/x (dispatch's own, unchanged)"
    (not (Capability.validate_absolute_path "/not-a-peer-id/x"))

(* ── F159: the request, a chain link, multi-sig constituents ────────────── *)

let f159 ~check =
  let p, who, _, _, d = fixture () in
  (* the single-sig chain link: the token's signature by its granter (the local peer) *)
  let honest = echo p ~rid:"f159" who in
  let cap_h = Option.get (Model.bytes_field honest.Model.root "capability") in
  let cap = Option.get (Model.included_get honest cap_h) in
  let lpe = p.Peer.identity.Identity.peer_entity in
  let decoy = forged ~by:third ~claims:lpe cap in
  let put_decoy o =
    match o with
    | `First -> { honest with Model.included = inc [ decoy ] @ honest.Model.included }
    | `Last -> { honest with Model.included = honest.Model.included @ inc [ decoy ] }
  in
  row ~check "F159 ANTECEDENT: the honest request under a single-link capability" (sc (d honest)) "200";
  let a, b = both_orders (fun o -> sc (d (put_decoy o))) in
  row ~check "F159 link: a forged signature claiming the granter listed FIRST beside the valid one -> 200" a "200";
  row ~check "F159 link: ... listed LAST -> 200" b "200";
  let is_capsig (e : Model.entity) =
    String.equal e.Model.typ "system/signature" && Model.bytes_field e "target" = Some cap.Model.hash
  in
  let no_valid = { honest with Model.included = List.filter (fun (_, e) -> not (is_capsig e)) honest.Model.included @ inc [ decoy ] } in
  row ~check "F159 link: only the forged one -> 403 capability_denied (fail-closed)" (sc (d no_valid)) "403 capability_denied";
  (* the multi-sig root: each constituent, and the count *)
  let lp = p.Peer.local_peer in
  let l = p.Peer.identity in
  let sa = Identity.of_seed (String.make 32 '\x61') and sb = Identity.of_seed (String.make 32 '\x62') in
  let g = Identity.of_seed (String.make 32 '\x63') in
  let root, sigs = M1_rev4.group_root ~signers:[ l; sa; sb ] ~threshold:2L ~grantee:g [ l; sb ] in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; sa; sb; g ] in
  let dl = forged ~by:third ~claims:l.Identity.peer_entity root
  and db = forged ~by:third ~claims:sb.Identity.peer_entity root in
  let chain inc_l =
    match Capability.verify_capability_chain ~local_peer:lp ~store:p.Peer.store root (inc inc_l) with
    | Capability.Allow -> "allow"
    | _ -> "deny"
    | exception Capability.Unresolvable_grantee -> "401"
  in
  let counted inc_l =
    Capability.verifying_signers ~resolve_fn:(Capability.resolve (inc inc_l) p.Peer.store) root
      (Option.get (Capability.multi_granter_of_entity root)) (inc inc_l)
  in
  row ~check "F159 multi-sig ANTECEDENT: a 2-of-3 root signed by the local peer and B" (chain (peers @ sigs)) "allow";
  row ~check "F159 multi-sig: forged constituents (local, B) listed FIRST -> allow" (chain ([ dl; db ] @ peers @ sigs)) "allow";
  row ~check "F159 multi-sig: forged constituents listed LAST -> allow" (chain (peers @ sigs @ [ dl; db ])) "allow";
  row ~check "F159 multi-sig: only forged constituents -> deny" (chain (peers @ [ dl; db ])) "deny";
  row ~check "F159 multi-sig: the local peer's real one + B's forged only (count 1 < 2) -> deny"
    (chain (peers @ [ db; List.hd sigs ])) "deny";
  check "F159 the count: verifying_signers = [local; B] with decoys first"
    (counted ([ dl; db ] @ peers @ sigs) = [ l.Identity.identity_hash; sb.Identity.identity_hash ]);
  check "F159 the count: verifying_signers = [local; B] with decoys last"
    (counted (peers @ sigs @ [ dl; db ]) = [ l.Identity.identity_hash; sb.Identity.identity_hash ]);
  (* the request's own signature, at the predicate *)
  let root_e = honest.Model.root in
  let fa = forged ~by:third ~claims:who.Identity.peer_entity root_e in
  let real = Identity.sign_entity who root_e in
  let sv l =
    Capability.signature_verifies ~target:root_e.Model.hash ~signer_id:who.Identity.identity_hash ~signer:who.Identity.peer_entity
      (inc l)
  in
  check "F159 signature_verifies: forged first, real second -> true" (sv [ fa; real ]);
  check "F159 signature_verifies: real first, forged second -> true" (sv [ real; fa ]);
  check "F159 signature_verifies: forged only -> false" (not (sv [ fa ]));
  check "F159 signature_verifies: another signer's VALID signature over the target only -> false"
    (not (sv [ Identity.sign_entity other root_e ]))

(* ── F160 item 1 at the session proof (§4.6 step 2) ──────────────────────── *)

let f160_1 ~check =
  let p = rd_peer () in
  let who = Identity.of_seed (String.make 32 '\x64') in
  let auth order =
    let conn = Peer.new_conn () in
    let params = Sess.auth_params who in
    let pr =
      Peer.session_proof ~channel:conn.Peer.channel ~declarations:params.Model.hash ~role:"initiator"
        ~peer_id:who.Identity.peer_id ~binding:conn.Peer.binding ()
    in
    let good = Identity.sign_entity who pr and bad = forged ~by:third ~claims:who.Identity.peer_entity pr in
    let sigs = match order with `First -> [ bad; good ] | `Last -> [ good; bad ] | `Only -> [ bad ] | `None -> [ good ] in
    let o = Peer.connect_handler p conn (Sess.connect_exec "authenticate" params) ~included:(inc ([ who.Identity.peer_entity; pr ] @ sigs)) in
    (sc (Sess.code_of o), conn)
  in
  let r0, _ = auth `None in
  row ~check "F160-1 §4.6 ANTECEDENT: authenticate with the initiator's one signature" r0 "200";
  let r1, c1 = auth `First in
  row ~check "F160-1 §4.6 step 2: a forged proof signature by the initiator listed FIRST -> 200" r1 "200";
  check "F160-1 ... and the session records the identity built from authenticate (item 6)"
    (c1.Peer.established && (match c1.Peer.remote_peer with Some e -> e.Model.hash = who.Identity.identity_hash | None -> false));
  let r2, _ = auth `Last in
  row ~check "F160-1 §4.6 step 2: ... listed LAST -> 200" r2 "200";
  let r3, c3 = auth `Only in
  row ~check "F160-1 §4.6 step 2: only the forged one -> 401 authentication_failed" r3 "401 authentication_failed";
  check "F160-1 ... and it did not establish" (not c3.Peer.established);
  (* item 6 at the persisted signature: authority_to_persist takes the one that verifies *)
  let a = Identity.of_seed (String.make 32 '\x65') and g = Identity.of_seed (String.make 32 '\x66') in
  let tok =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes a.Identity.identity_hash); ("grantee", Cbor.Bytes g.Identity.identity_hash);
           ("grants", Cbor.Array []) ])
  in
  let real = Identity.sign_entity a tok and fake = forged ~by:third ~claims:a.Identity.peer_entity tok in
  let slots l = snd (Peer.authority_to_persist p ~included:(inc l) tok) in
  let persisted l = List.map (fun (_, (e : Model.entity)) -> e.Model.hash) (slots l) in
  let base = [ a.Identity.peer_entity; g.Identity.peer_entity; tok ] in
  check "F160-6 persisted: the forged signature FIRST -> the verifying one is persisted, only it"
    (persisted ([ fake; real ] @ base) = [ real.Model.hash ]);
  check "F160-6 persisted: the forged signature LAST -> the verifying one is persisted, only it"
    (persisted (base @ [ real; fake ]) = [ real.Model.hash ]);
  check "F160-6 persisted: only the forged one -> nothing persisted" (persisted (base @ [ fake ]) = [])

(* ── F160 item 3: §4.7, one candidate ────────────────────────────────────── *)

let f160_3 ~check =
  let id = Identity.of_seed (String.make 32 '\x67') in
  let b = String.make 32 'q' in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (m [ ("peer_id", Cbor.Text id.Identity.peer_id); ("protocols", texts [ "entity-core/1.0" ]); ("timestamp", Cbor.Uint (Peer.now_ms ())) ])
  in
  let pr = Peer.session_proof ~channel:"ecs" ~declarations:hello.Model.hash ~role:"responder" ~peer_id:id.Identity.peer_id ~binding:b () in
  let honest = id.Identity.peer_entity in
  (* the decoy: same public_key and key_type, one extra data member -> the same peer_id
     under a different content hash *)
  let decoy =
    match honest.Model.data with
    | Cbor.Map kvs -> Model.make ~typ:"system/peer" (Cbor.Map (kvs @ [ (Cbor.Text "zz-decoy", Cbor.Uint 1L) ]))
    | _ -> assert false
  in
  let sg = Identity.sign_entity id pr in
  let frame l = { Model.root = hello; included = inc l } in
  let v l =
    match Peer.verify_first_frame ~expect:id.Identity.peer_id ~binding:b (frame l) with
    | Ok e -> if e.Model.hash = honest.Model.hash then "honest" else if e.Model.hash = decoy.Model.hash then "decoy" else "other"
    | Error _ -> "end"
  in
  check "F160-3 the decoy derives the same peer_id under another content hash (the fixture bites)"
    (Identity.peer_id_of decoy = Some id.Identity.peer_id && decoy.Model.hash <> honest.Model.hash);
  row ~check "F160-3 ANTECEDENT: one system/peer, its signature -> the honest identity" (v [ honest; pr; sg ]) "honest";
  row ~check "F160-3 a decoy system/peer listed FIRST, the signature by the honest entity -> the honest identity"
    (v [ decoy; honest; pr; sg ]) "honest";
  row ~check "F160-3 ... the decoy listed LAST -> the honest identity" (v [ honest; pr; sg; decoy ]) "honest";
  row ~check "F160-3 a foreign system/peer listed first (another peer_id) -> the honest identity"
    (v [ other.Identity.peer_entity; honest; pr; sg ]) "honest";
  (* the three hold of ONE candidate: an identity that derives (honest) and a signature that
     verifies by a DIFFERENT entity (other) satisfy both clauses separately and must end *)
  let by_other = Identity.sign_entity other pr in
  row ~check "F160-3 identity by one entity, a verifying signature by another -> the session ends"
    (v [ honest; other.Identity.peer_entity; pr; by_other ]) "end";
  row ~check "F160-3 ... in the other order -> the session ends" (v [ other.Identity.peer_entity; honest; pr; by_other ]) "end";
  row ~check "F160-3 a forged signature naming the honest entity, only -> the session ends"
    (v [ honest; pr; forged ~by:third ~claims:honest pr ]) "end";
  row ~check "F160-3 a forged signature naming the honest entity listed FIRST beside the real one -> honest"
    (v [ honest; pr; forged ~by:third ~claims:honest pr; sg ]) "honest";
  (* a decoy that names a key_type this peer cannot verify does not satisfy *)
  let unverifiable =
    match honest.Model.data with
    | Cbor.Map kvs ->
        Model.make ~typ:"system/peer"
          (Cbor.Map (List.map (function (Cbor.Text "key_type", _) -> (Cbor.Text "key_type", Cbor.Text "ed448") | kv -> kv) kvs))
    | _ -> assert false
  in
  row ~check "F160-3 a system/peer with an unverifiable key_type alone, the signature naming it -> ends"
    (v [ unverifiable; pr; sign_as id unverifiable pr ]) "end"

(* ── F170 (DRAFT 3): §4.7's candidate is the identity entity ───────────────

   The F160-3 decoy above signs NOTHING, so it cannot see F170: a reader that keeps "the
   first satisfying system/peer" passes it, because the decoy never satisfies. This decoy
   carries every property but the one under test -- the same public_key and key_type (so
   the same peer_id_of), one extra data member (so another content hash, NOT the floor hash
   of its own {public_key, key_type}), and its OWN verifying signature over the proof,
   `signer` = the decoy's hash. It is planted before AND after the honest entity, in-process
   (list order) and over the wire (ECF map order, the decoy's extra member ground so its
   hash sorts first, then last); each order is asserted observed, and the entity kept is
   asserted to be the honest, derived one. *)

let f170 ~check =
  let id = Identity.of_seed (String.make 32 '\x71') in
  let b = String.make 32 'r' in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (m [ ("peer_id", Cbor.Text id.Identity.peer_id); ("protocols", texts [ "entity-core/1.0" ]); ("timestamp", Cbor.Uint (Peer.now_ms ())) ])
  in
  let pr = Peer.session_proof ~channel:"ecs" ~declarations:hello.Model.hash ~role:"responder" ~peer_id:id.Identity.peer_id ~binding:b () in
  let honest = id.Identity.peer_entity in
  let sg = Identity.sign_entity id pr in
  let decoy_n n =
    match honest.Model.data with
    | Cbor.Map kvs -> Model.make ~typ:"system/peer" (Cbor.Map (kvs @ [ (Cbor.Text "zz-decoy", Cbor.Uint (Int64.of_int n)) ]))
    | _ -> assert false
  in
  (* grind the extra member until the decoy's hash sorts [before] / after the honest one *)
  let rec grind ~before n =
    let d = decoy_n n in
    if (String.compare d.Model.hash honest.Model.hash < 0) = before then d else grind ~before (n + 1)
  in
  let d_lo = grind ~before:true 0 and d_hi = grind ~before:false 0 in
  let dsig d = sign_as id d pr in
  let kept (env : Model.envelope) =
    match Peer.verify_first_frame ~expect:id.Identity.peer_id ~binding:b env with
    | Ok e ->
        if e.Model.hash = honest.Model.hash then "honest"
        else if e.Model.typ = "system/peer" && e.Model.hash <> honest.Model.hash then "decoy" else "other"
    | Error _ -> "end"
  in
  let frame l = { Model.root = hello; included = inc l } in
  let wire l = Wire.envelope_of_frame (Wire.frame_of_envelope (frame l)) in
  let pos (env : Model.envelope) h =
    let rec go i = function [] -> -1 | (k, _) :: t -> if String.equal k h then i else go (i + 1) t in
    go 0 env.Model.included
  in
  (* the fixture bites: every property but the one under test *)
  List.iter
    (fun (nm, d) ->
      check ("F170 fixture (" ^ nm ^ "): the decoy derives the dialed peer_id under another hash")
        (Identity.peer_id_of d = Some id.Identity.peer_id && d.Model.hash <> honest.Model.hash);
      check ("F170 fixture (" ^ nm ^ "): the decoy's OWN signature over the proof verifies, signer = its hash")
        (Capability.signature_verifies ~target:pr.Model.hash ~signer_id:d.Model.hash ~signer:d (inc [ dsig d ]));
      check ("F170 fixture (" ^ nm ^ "): the decoy is NOT the identity entity; the honest one is")
        ((not (Identity.is_identity_entity d)) && Identity.is_identity_entity honest))
    [ ("lo", d_lo); ("hi", d_hi) ];
  (* admitted control: no decoy -> completes, the honest identity *)
  row ~check "F170 ANTECEDENT: honest entity + its signature, no decoy -> honest" (kept (frame [ honest; pr; sg ])) "honest";
  row ~check "F170 ANTECEDENT over the wire -> honest" (kept (wire [ honest; pr; sg ])) "honest";
  (* in-process: list order is the iteration order *)
  let first = frame [ d_lo; dsig d_lo; honest; pr; sg ] and last = frame [ honest; pr; sg; d_lo; dsig d_lo ] in
  check "F170 in-process order observed: decoy BEFORE honest" (pos first d_lo.Model.hash < pos first honest.Model.hash);
  row ~check "F170 in-process, signing decoy FIRST -> the honest identity is kept" (kept first) "honest";
  check "F170 in-process order observed: decoy AFTER honest" (pos last d_lo.Model.hash > pos last honest.Model.hash);
  row ~check "F170 in-process, signing decoy LAST -> the honest identity is kept" (kept last) "honest";
  (* over the wire: ECF map order is by key; the ground hashes put the decoy first, then last *)
  let w_lo = wire [ honest; pr; sg; d_lo; dsig d_lo ] and w_hi = wire [ d_hi; dsig d_hi; honest; pr; sg ] in
  check "F170 wire order observed: decoy (ground low) decoded BEFORE honest"
    (pos w_lo d_lo.Model.hash >= 0 && pos w_lo d_lo.Model.hash < pos w_lo honest.Model.hash);
  row ~check "F170 wire, signing decoy sorted FIRST -> the honest identity is kept" (kept w_lo) "honest";
  check "F170 wire order observed: decoy (ground high) decoded AFTER honest"
    (pos w_hi d_hi.Model.hash > pos w_hi honest.Model.hash);
  row ~check "F170 wire, signing decoy sorted LAST -> the honest identity is kept" (kept w_hi) "honest";
  (* the decoy alone, with its own verifying signature: not the identity entity -> ends *)
  row ~check "F170 the signing decoy ALONE (no honest entity) -> the session ends" (kept (frame [ d_lo; pr; dsig d_lo ])) "end";
  row ~check "F170 ... over the wire -> the session ends" (kept (wire [ d_hi; pr; dsig d_hi ])) "end";
  (* item 6: the honest entity present but only the decoy signed -> ends (no fallback) *)
  row ~check "F170 honest entity unsigned beside a signing decoy -> the session ends (no fallback)"
    (kept (frame [ d_lo; dsig d_lo; honest; pr ])) "end"

(* ── F160 item 4: the response arm ──────────────────────────────────────── *)

let f160_4 ~check =
  let p = rd_peer () in
  let resp = Wire.make_response ~request_id:"r29" ~status:400 ~result:(Wire.error_result "invalid_request") in
  let responder = p.Peer.identity.Identity.peer_entity in
  let real = Identity.sign_entity p.Peer.identity resp and fake = forged ~by:third ~claims:responder resp in
  let ok l = Peer.response_signed_by ~responder { Model.root = resp; included = inc l } in
  check "F160-4 ANTECEDENT: the responder's signature over the root -> accepted" (ok [ real ]);
  check "F160-4 a forged signature naming the responder FIRST beside the real one -> accepted" (ok [ fake; real ]);
  check "F160-4 ... LAST -> accepted" (ok [ real; fake ]);
  check "F160-4 only the forged one -> discarded" (not (ok [ fake ]));
  check "F160-4 a VALID signature by another peer only -> discarded" (not (ok [ Identity.sign_entity other resp ]))

(* ── D15 ─────────────────────────────────────────────────────────────────── *)

let d15 ~check =
  let p, who, _, _, d = fixture () in
  let lp = p.Peer.local_peer and op = other.Identity.peer_id in
  check "D15 canonicalize normalizes first: entity://{p}/x -> /{p}/x"
    (Capability.canonicalize ~local_peer:lp ("entity://" ^ op ^ "/x") = "/" ^ op ^ "/x");
  check "D15 ... and is the identity on a path without the scheme"
    (Capability.canonicalize ~local_peer:lp "app/x" = "/" ^ lp ^ "/app/x");
  Store.bind p.Peer.store ~path:("/" ^ lp ^ "/app/d15") (Model.make ~typ:"test/d15" (Cbor.Map []));
  let g t = sc (d (tree p ~extra:(resource [ t ]) who)) in
  row ~check "D15 ANTECEDENT: tree get /{local}/app/d15 -> 200" (g ("/" ^ lp ^ "/app/d15")) "200";
  row ~check "D15 tree get entity://{local}/app/d15 -> 200 (as /{local}/app/d15)" (g ("entity://" ^ lp ^ "/app/d15")) "200";
  let e t = sc (d (echo p ~extra:(resource [ t ]) who)) in
  row ~check "D15 ANTECEDENT: echo, targets /{other}/x -> 403 (a local grant)" (e ("/" ^ op ^ "/x")) "403 capability_denied";
  row ~check "D15 echo, targets entity://{other}/x -> 403, as /{other}/x" (e ("entity://" ^ op ^ "/x")) "403 capability_denied";
  row ~check "D15 echo, targets entity://{local}/app/x -> 200, as /{local}/app/x" (e ("entity://" ^ lp ^ "/app/x")) "200";
  row ~check "D15 echo, exclude entity://{local}/app/y -> 200 (admitted)"
    (sc (d (echo p ~extra:(resource ~exclude:[ "entity://" ^ lp ^ "/app/y" ] [ "app/x" ]) who))) "200";
  row ~check "D15 targets entity://{local}//x -> 400 invalid_path" (e ("entity://" ^ lp ^ "//x")) "400 invalid_path";
  row ~check "D15 targets entity://{other}//x -> 400 invalid_path" (e ("entity://" ^ op ^ "//x")) "400 invalid_path";
  row ~check "D15 targets entity:///x -> 400 invalid_path" (e "entity:///x") "400 invalid_path";
  row ~check "D15 targets entity:// alone normalizes to / and is admitted (answered by scope: 403)" (e "entity://")
    "403 capability_denied"

(* ── D16 ─────────────────────────────────────────────────────────────────── *)

let d16 ~check =
  let p, who, _, _, d = fixture () in
  let lp = p.Peer.local_peer in
  let e t = sc (d (echo p ~extra:(resource [ t ]) who)) in
  row ~check "D16 ANTECEDENT: targets app/ab -> 200" (e "app/ab") "200";
  row ~check "D16 targets app/a\\x01b -> 400 invalid_path" (e "app/a\001b") "400 invalid_path";
  row ~check "D16 targets app/a\\x1fb -> 400 invalid_path" (e "app/a\031b") "400 invalid_path";
  row ~check "D16 targets app/a\\x7fb (DEL) -> 400 invalid_path" (e "app/a\127b") "400 invalid_path";
  row ~check "D16 targets app/a\\n -> 400 invalid_path" (e "app/a\n") "400 invalid_path";
  row ~check "D16 targets app/a\\u0085b (C1, two bytes) -> admitted, 200" (e "app/a\xc2\x85b") "200";
  row ~check "D16 targets app/a b (SPACE) -> admitted, 200" (e "app/a b") "200";
  row ~check "D16 exclude [app/a\\x01b] -> 400 invalid_path"
    (sc (d (echo p ~extra:(resource ~exclude:[ "app/a\001b" ] [ "app/x" ]) who))) "400 invalid_path";
  (* where scope would deny: a child grant whose operations exclude get *)
  let narrow t = sc (d (tree p ~ops:[ "put" ] ~extra:(resource [ t ]) who)) in
  row ~check "D16 ANTECEDENT: get under a put-only grant, app/x -> 403" (narrow "app/x") "403 capability_denied";
  row ~check "D16 get under a put-only grant, app/a\\x01b -> 400 invalid_path (admission before scope)"
    (narrow "app/a\001b") "400 invalid_path";
  row ~check "D16 get under a put-only grant, app/a\\x7fb -> 400 invalid_path" (narrow "app/a\127b") "400 invalid_path";
  (* at a tree write, and the round trip of the admitted characters *)
  let ent = Model.make ~typ:"test/d16" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 16L) ]) in
  let put t =
    sc (d (tree p ~op:"put" ~extra:(resource [ t ] @ [ (Cbor.Text "params", Model.to_cbor (Model.make ~typ:"primitive/any" (m [ ("entity", Model.to_cbor ent) ]))) ]) who))
  in
  row ~check "D16 put app/a\\x01b -> 400 invalid_path" (put "app/a\001b") "400 invalid_path";
  row ~check "D16 put app/a\\x7fb -> 400 invalid_path" (put "app/a\127b") "400 invalid_path";
  row ~check "D16 put app/a\\u0085b -> 200" (put "app/a\xc2\x85b") "200";
  row ~check "D16 put app/a b -> 200" (put "app/a b") "200";
  check "D16 ... and both round-trip: bound at their canonical paths"
    (Store.hash_at p.Peer.store ~path:("/" ^ lp ^ "/app/a\xc2\x85b") = Some ent.Model.hash
     && Store.hash_at p.Peer.store ~path:("/" ^ lp ^ "/app/a b") = Some ent.Model.hash);
  row ~check "D16 get app/a b -> 200" (sc (d (tree p ~extra:(resource [ "app/a b" ]) who))) "200";
  (* the handler's own guard and dispatch's validator, the one predicate *)
  check "D16 path_flex_ok (the tree target's guard): \\x01 and \\x7f refused, \\u0085 and SPACE admitted"
    ((not (Peer.path_flex_ok "app/a\001b")) && (not (Peer.path_flex_ok "app/a\127b"))
     && Peer.path_flex_ok "app/a\xc2\x85b" && Peer.path_flex_ok "app/a b");
  check "D16 validate_absolute_path: path rules first (\\x01, //) refused, \\u0085 admitted"
    ((not (Capability.validate_absolute_path ("/" ^ lp ^ "/a\001b")))
     && (not (Capability.validate_absolute_path ("/" ^ lp ^ "/a//b")))
     && Capability.validate_absolute_path ("/" ^ lp ^ "/a\xc2\x85b"));
  check "D16 path_rules_hold: the C0 boundary (\\x1f refused, \\x20 admitted), DEL refused, \\x80 admitted"
    ((not (Capability.path_rules_hold "a\031")) && Capability.path_rules_hold "a "
     && (not (Capability.path_rules_hold "a\127")) && Capability.path_rules_hold "a\xc2\x80")

(* ── D17 ─────────────────────────────────────────────────────────────────── *)

let d17 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x71') ~open_grants:false ~conformance:true () in
  let c = Identity.of_seed (String.make 32 '\x72') in
  let conn = establish p c in
  let cap, capsig =
    Peer.mint_token p ~grantee_hash:c.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "/*/*" ] ] ()
  in
  let put ?(extra = []) path e =
    let exec = M1_s10.tree_put_exec ~audience:p.Peer.local_peer ~by:c ~cap_h:cap.Model.hash path e in
    let esig = Identity.sign_entity c exec in
    sc
      (M1_rev4.status_code
         (Peer.dispatch p conn
            { Model.root = exec; included = inc ([ cap; capsig; p.Peer.identity.Identity.peer_entity; c.Identity.peer_entity; esig ] @ extra) }))
  in
  let at path = Store.hash_at p.Peer.store ~path in
  let t = Model.make ~typ:"test/d17" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 1L) ]) in
  let t' = Model.make ~typ:"test/d17" (Cbor.Map [ (Cbor.Text "n", Cbor.Uint 2L) ]) in
  let mine = M1_s10.slot c t and theirs = M1_s10.slot p.Peer.identity t in
  let g = M1_s10.genuine c t in
  row ~check "D17 a stranger's verifying signature over t at the LOCAL peer's slot -> 400 signature_path_conflict"
    (put theirs g) "400 signature_path_conflict";
  check "D17 ... binds nothing at that path, and nothing at the signer's own slot (never relocated)"
    (at theirs = None && at mine = None);
  row ~check "D17 ANTECEDENT: the same signature at the stranger's own slot -> 200" (put mine g) "200";
  check "D17 ... bound there" (at mine = Some g.Model.hash);
  row ~check "D17 the same signature put again at its own slot -> 200 (a re-bind, not a conflict)" (put mine g) "200";
  let mine' = M1_s10.slot c t' in
  row ~check "D17 a signature over t put at the slot for t' -> 400 signature_path_conflict" (put mine' g) "400 signature_path_conflict";
  check "D17 ... nothing bound at the slot for t'" (at mine' = None);
  row ~check "D17 a non-signature entity at a signature slot -> 400 signature_path_conflict" (put mine' t) "400 signature_path_conflict";
  row ~check "D17 a signature that does not verify at its own slot -> 400 signature_path_conflict"
    (put mine' (M1_s10.junk c t')) "400 signature_path_conflict";
  let g2 = M1_s10.genuine ~algorithm:None c t in
  check "D17 the fixture: a second VERIFYING signature over t by c, another content hash" (g2.Model.hash <> g.Model.hash);
  row ~check "D17 a DIFFERENT verifying signature at a slot already bound -> 400 signature_path_conflict" (put mine g2)
    "400 signature_path_conflict";
  check "D17 ... the first binding stands" (at mine = Some g.Model.hash);
  (* ingestion is NOT changed: a carried signature whose slot holds a different verifying
     one is simply not bound, and the operation succeeds *)
  let tp = "/" ^ p.Peer.local_peer ^ "/app/d17" in
  row ~check "D17 ingestion: a put at app/d17 carrying g2 over t (slot holds g) -> 200, not refused"
    (put ~extra:[ g2 ] tp t) "200";
  check "D17 ingestion: ... the slot still holds g" (at mine = Some g.Model.hash)

(* ── C5: a frame spanning DATA bodies ───────────────────────────────────── *)

let c5 ~check =
  let i, r = Sess.pair () in
  let payload = String.init 300 (fun k -> Char.chr (k land 0xff)) in
  let n = String.length payload in
  let frame =
    String.init 4 (fun k -> Char.chr ((n lsr (8 * (3 - k))) land 0xff)) ^ payload
  in
  Mutex.lock i.Session.write_lock;
  Fun.protect ~finally:(fun () -> Mutex.unlock i.Session.write_lock) (fun () ->
      (* split INSIDE the length prefix and twice inside the body *)
      Session.send_message_locked i Session.type_data (String.sub frame 0 2);
      Session.send_message_locked i Session.type_data (String.sub frame 2 9);
      Session.send_message_locked i Session.type_data (String.sub frame 11 (String.length frame - 11)));
  check "C5 a frame written as three DATA bodies (the prefix split) reads back whole"
    (match Session.read_frame r with `Frame b -> String.equal b payload | _ -> false);
  let big = String.make (i.Session.max_body * 2 + 17) 'z' in
  Session.write_frame i big;
  check "C5 a frame larger than the largest DATA body spans messages and reads back whole"
    (match Session.read_frame r with `Frame b -> String.equal b big | _ -> false)

let post29 ~check =
  f156 ~check;
  f157 ~check;
  crs ~check;
  f164 ~check;
  f159 ~check;
  f160_1 ~check;
  f160_3 ~check;
  f170 ~check;
  f160_4 ~check;
  d15 ~check;
  d16 ~check;
  d17 ~check;
  c5 ~check
