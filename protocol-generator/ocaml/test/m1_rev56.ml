(* Post-0.8.3.25 core proposal REVISIONS 5 + 6 -- what survives revision 11's analysis
   (re-pointed 2026-10-11, M1 back to landed text plus what the analysis keeps):

     V  (S-6 / L-18 / S-8)  validity codes: 403 capability_expired / capability_not_yet_valid
                            / capability_revoked; S-8's one predicate with the declared skew
                            S = 30 s (S <= S_MAX = 300 s) on max(F, R), R a build-time constant;
                            order: chain, scope, expiry BEFORE revocation.
     U  (rev 5 §6.2/§6.13)  unregister removes no signature.
     M  (S-7, B4)           a marker's expires_at is the EARLIEST on the target's chain; it
                            never carries charged_to (nor, revision 12, a revoker).
     G  (landed 5.5 M6)     a multi-granter root {signers, threshold} is valid where the
                            local peer is a signer and has signed (re-pointed 2026-10-11,
                            revision 12 X3: the addressee field revision 6 added is gone).
     N  (S-7 rev 6)         the K-of-N count is over the signatures in `included`.
     L  (S-8, section 5.7)  delegation edits; a future-dated link is 403
                            capability_not_yet_valid (B6).
     E                      go's authz_expired_1, reproduced.

   DELETED with their mechanisms (2026-10-11): W (the withdrawal record), Q (the
   root-grantee quota, the held group, the pre-threshold withdrawal, the restart
   rebuild), V13 (a withdrawal killing a root), M3 (charged_to), K11 (the quota
   charge), K15 (unregister's grow-only guard), K19 (the bounded cache), K20 (cache
   promotion), G7-G9 (the switch held off). DELETED 2026-10-11 by revision 12: all of K
   (S-9 peer-key revocation is withdrawn -- 36 rows) and G2-G5 (the addressee field's
   presence, membership and form).

   Every row drives the real section 6.5 chain through [Peer.dispatch] on an ESTABLISHED
   connection unless it names a function. *)

open Entitycore_codec
open M1_rules
open M1_rev4

let now () = Peer.now_ms ()

(* One signed EXECUTE by [by] over [conn]. *)
let wire (p : Peer.t) conn ~(by : Identity.t) ?(uri = "system/validate/echo") ?(op = "echo") ?params ?target ?cap_h
    (inc_l : Model.entity list) =
  let params = match params with Some e -> e | None -> Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]) in
  let resource = Option.map (fun t -> Cbor.Map [ (Cbor.Text "targets", Cbor.Array [ Cbor.Text t ]) ]) target in
  let exec =
    Wire.make_execute ~request_id:(Printf.sprintf "r56-%Ld" (now ())) ~uri ~operation:op ~params ?resource ~author:(h by)
      ?capability:cap_h ()
  in
  let esig = Identity.sign_entity by exec in
  status_code (Peer.dispatch p conn { Model.root = exec; included = inc (by.Identity.peer_entity :: esig :: inc_l) })

let tok ?parent ?(extra = []) ?(grants = all_grants) (granter : Identity.t) (grantee_h : string) =
  let t =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes (h granter)); (Cbor.Text "grantee", Cbor.Bytes grantee_h);
            (Cbor.Text "grants", Cbor.Array grants) ]
          @ (match parent with Some (p : Model.entity) -> [ (Cbor.Text "parent", Cbor.Bytes p.Model.hash) ] | None -> [])
          @ extra))
  in
  (t, Identity.sign_entity granter t)

let u64 k v = (Cbor.Text k, Cbor.Uint v)

let case_a_revoke (p : Peer.t) ?(included = []) (token : Model.entity) =
  ignore
    (Peer.capability_handler p ~included:(inc included)
       (Wire.make_execute ~request_id:"r56a" ~uri:"system/capability" ~operation:"revoke"
          ~params:(revoke_params token.Model.hash) ~author:(h p.Peer.identity) ())
       ~caller_cap:None)

(* ── V -- validity codes (S-6, L-18, S-8) ─────────────────────────────────────── *)
let v ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xb2') in
  let cc = establish p c in
  let use ?(g = all_grants) extra = let t, s = tok ~grants:g ~extra l (h c) in wire p cc ~by:c ~cap_h:t.Model.hash [ t; s; l.Identity.peer_entity ] in
  let n = now () in
  let expired = (403, "capability_expired") and nyv = (403, "capability_not_yet_valid") and revoked = (403, "capability_revoked") in
  row ~check "V1 ANTECEDENT: a valid capability (created now, expires +1h) -> echo 200" (use [ u64 "created_at" n; u64 "expires_at" (Int64.add n 3_600_000L) ]) ok200;
  row ~check "V2 expires_at 60 s ago (past end + S) -> 403 capability_expired" (use [ u64 "created_at" (Int64.sub n 120_000L); u64 "expires_at" (Int64.sub n 60_000L) ]) expired;
  row ~check "V3 expires_at 10 s ago (within S = 30 s) -> 200" (use [ u64 "created_at" (Int64.sub n 120_000L); u64 "expires_at" (Int64.sub n 10_000L) ]) ok200;
  row ~check "V4 created_at 120 s ahead (below start - S) -> 403 capability_not_yet_valid" (use [ u64 "created_at" (Int64.add n 120_000L) ]) nyv;
  row ~check "V5 not_before 120 s ahead -> 403 capability_not_yet_valid" (use [ u64 "created_at" n; u64 "not_before" (Int64.add n 120_000L) ]) nyv;
  row ~check "V6 created_at 10 s ahead (within S) -> 200" (use [ u64 "created_at" (Int64.add n 10_000L) ]) ok200;
  row ~check "V7 an empty interval (created_at = expires_at = now, ttl_ms 0) -> 403 capability_expired" (use [ u64 "created_at" n; u64 "expires_at" n ]) expired;
  let x = Identity.of_seed (String.make 32 '\xb3') in
  let root, rs = tok ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] l (h x) in
  let leaf, ls = tok ~parent:root ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] x (h c) in
  row ~check "V8 a delegated chain whose links expired -> 403 capability_expired"
    (wire p cc ~by:c ~cap_h:leaf.Model.hash [ root; rs; leaf; ls; l.Identity.peer_entity; x.Identity.peer_entity ]) expired;
  let rv, rvs = tok ~extra:[ u64 "created_at" (Int64.add n 1L) ] l (h c) in
  let use_rv () = wire p cc ~by:c ~cap_h:rv.Model.hash [ rv; rvs; l.Identity.peer_entity ] in
  row ~check "V9 ANTECEDENT: the capability serves before it is revoked" (use_rv ()) ok200;
  case_a_revoke p rv;
  row ~check "V9 the same capability after revoke -> 403 capability_revoked (L-18)" (use_rv ()) revoked;
  let narrow = [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] in
  let os, oss = tok ~grants:narrow ~extra:[ u64 "created_at" (Int64.add n 2L) ] l (h c) in
  case_a_revoke p os;
  row ~check "V10 out of scope AND revoked -> 403 capability_denied (scope before revocation)"
    (wire p cc ~by:c ~cap_h:os.Model.hash [ os; oss; l.Identity.peer_entity ]) denied;
  let ex, exs = tok ~extra:[ u64 "created_at" (Int64.sub n 200_000L); u64 "expires_at" (Int64.sub n 100_000L) ] l (h c) in
  case_a_revoke p ex;
  row ~check "V11 expired AND revoked -> 403 capability_expired (expiry before revocation)"
    (wire p cc ~by:c ~cap_h:ex.Model.hash [ ex; exs; l.Identity.peer_entity ]) expired;
  let r2, r2s = tok ~extra:[ u64 "created_at" (Int64.add n 3L) ] l (h x) in
  let lf, lfs = tok ~parent:r2 x (h c) in
  let use_lf () = wire p cc ~by:c ~cap_h:lf.Model.hash [ r2; r2s; lf; lfs; l.Identity.peer_entity; x.Identity.peer_entity ] in
  row ~check "V12 ANTECEDENT: the delegated leaf serves" (use_lf ()) ok200;
  case_a_revoke p r2;
  row ~check "V12 a marker on the ROOT link revokes the leaf -> 403 capability_revoked" (use_lf ()) revoked;
  (* S-8's predicate as a function, on explicit clocks (K-24). *)
  let s = Capability.skew_ms in
  check "V14 S = 30 s, S <= S_MAX = 300 s" (s = 30_000L && Capability.s_max_ms = 300_000L && Int64.compare s Capability.s_max_ms <= 0);
  check "V14 R's initial value is a build time, never 0" (Int64.compare Capability.r_initial_ms 1_700_000_000_000L > 0);
  let link_iv st en = Model.make ~typ:"system/capability/token" (Cbor.Map ([ u64 "created_at" st ] @ match en with Some e -> [ u64 "expires_at" e ] | None -> [])) in
  let at f r li = Capability.temporal_at ~f ~r li in
  let st = 2_000_000_000_000L and en = 2_000_000_600_000L in
  let li = link_iv st (Some en) in
  check "V15 F = end + S - 1 -> valid" (at (Int64.sub (Int64.add en s) 1L) 0L li = `Valid);
  check "V15 F = end + S -> expired" (at (Int64.add en s) 0L li = `Expired);
  check "V15 F = start - S - 1 -> not yet valid" (at (Int64.sub (Int64.sub st s) 1L) 0L li = `Not_yet_valid);
  check "V15 F = start - S -> valid" (at (Int64.sub st s) 0L li = `Valid);
  check "V15 R >= end + S expires a link whatever F says (max(F, R))" (at st (Int64.add en s) li = `Expired);
  check "V15 start = end (ttl_ms 0) -> expired at every F" (at st 0L (link_iv st (Some st)) = `Expired);
  check "V15 no expires_at -> never expired" (at Int64.max_int 0L (link_iv st None) = `Valid)

(* ── U -- unregister removes no signature (rev 5) ─────────────────────────────── *)
let u ~check =
  let p = Peer.create ~seed:(String.make 32 '\xb6') ~open_grants:false ~conformance:true () in
  check "U0 ANTECEDENT: app/u registers" (register_demo p "app/u" [] = 200);
  let g = at p (grant_path p "app/u") in
  let sp = match g with Some g -> sig_path p g | None -> "" in
  check "U0 the grant and its signature are bound" (g <> None && at p sp <> None);
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "unregister");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "system/handler/app/u" ]) ]) ])
  in
  check "U1 unregister app/u -> 200" ((Peer.handlers_handler p exec).Peer.status = 200);
  check "U1 the manifest, the interface and the grant are unbound"
    (at p (abs p "app/u") = None && at p (abs p "system/handler/app/u") = None && at p (grant_path p "app/u") = None);
  check "U2 the grant's signature is STILL bound (unregister removes no signature)" (at p sp <> None)

(* ── M -- the marker's expires_at (B4) ─────────────────────────────────────────── *)
let m ~check =
  let p = Peer.create ~seed:(String.make 32 '\xba') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let x, y, z = match ids '\xbb' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let n = now () in
  let e1 = Int64.add n 3_600_000L and e2 = Int64.add n 7_200_000L in
  let root, rs = tok ~extra:[ u64 "created_at" n; u64 "expires_at" e1 ] l (h x) in
  (* l1 expires LATER than its parent: not attenuated -- the marker reads expiry only. *)
  let l1, s1 = tok ~parent:root ~extra:[ u64 "created_at" n; u64 "expires_at" e2 ] x (h y) in
  let l2, s2 = tok ~parent:l1 y (h z) in
  let base = [ l.Identity.peer_entity; x.Identity.peer_entity; y.Identity.peer_entity; z.Identity.peer_entity; root; rs; l1; s1; l2; s2 ] in
  (* Re-pointed 2026-10-11: X revoked by case (b); now a revoke token, the ordinary check. *)
  let cov, covs = Peer.mint_token p ~grantee_hash:(h x) ~grants:[ grant ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] ] () in
  let cx = establish p x in
  row ~check "M1 X (revoke token) revokes l1 (expires e2) under the root (expires e1 < e2)"
    (send p cx ~by:x ~cap_h:cov.Model.hash ~token_h:l1.Model.hash (cov :: covs :: base)) ok200;
  let mk th k = Option.bind (at p (marker_path p th)) (fun e -> Model.field e k) in
  (* DELETED 2026-10-12 (revision 13 section 0.4 withdrew the marker's expires_at): "M1 the
     marker's expires_at is the EARLIEST on the chain" and "M2 a target with no expires_at
     ... takes the chain's earliest". test/m1_rev14.ml X1 asserts the marker carries none. *)
  row ~check "M2 X revokes l2 (no expires_at) under l1 and the root" (send p cx ~by:x ~cap_h:cov.Model.hash ~token_h:l2.Model.hash (cov :: covs :: base)) ok200;
  let free, frees = tok ~extra:[ u64 "created_at" (Int64.add n 5L) ] l (h z) in
  case_a_revoke p ~included:[ free; frees ] free;
  check "M4 a marker carries no charged_to" (at p (marker_path p free.Model.hash) <> None && mk free.Model.hash "charged_to" = None);
  check "M4 ... and no expires_at when no link has one" (mk free.Model.hash "expires_at" = None)

(* ── G -- landed section 5.5 M6 on a multi-granter root ────────────────────────── *)
let gg ~check =
  let p = Peer.create ~seed:(String.make 32 '\xcb') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, b, g = match ids '\xcc' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let gc = establish p g in
  let root n signed =
    let r =
      Model.make ~typ:"system/capability/token"
        (Cbor.Map
           [ (Cbor.Text "granter",
              Cbor.Map
                [ (Cbor.Text "signers", Cbor.Array (List.map (fun i -> Cbor.Bytes (h i)) [ l; a; b ]));
                  (Cbor.Text "threshold", Cbor.Uint 2L) ]);
             (Cbor.Text "grantee", Cbor.Bytes (h g)); (Cbor.Text "grants", Cbor.Array all_grants); u64 "created_at" n ])
    in
    (r, List.map (fun i -> Identity.sign_entity i r) signed)
  in
  let use ((r : Model.entity), s) = wire p gc ~by:g ~cap_h:r.Model.hash (peers @ (r :: s)) in
  (* Re-pointed 2026-10-11 (revision 12 X3): the landed shape carries no addressee; the
     root is valid here because the local peer is in `signers` and its signature verifies. *)
  row ~check "G1 ANTECEDENT: the landed shape {signers, threshold}, L and A signed -> 200" (use (root 1L [ l; a ])) ok200;
  row ~check "G6 the local peer is a signer but did not sign (A, B) -> 403 capability_denied"
    (use (root 6L [ a; b ])) denied

(* ── N -- the K-of-N count is over `included` (rev 6) ─────────────────────────── *)
let nn ~check =
  let p = Peer.create ~seed:(String.make 32 '\xd4') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a, b, g = match ids '\xd5' 3 with [ a; b; c ] -> (a, b, c) | _ -> assert false in
  let peers = List.map (fun (i : Identity.t) -> i.Identity.peer_entity) [ l; a; b; g ] in
  let r, rsigs = group_root ~signers:[ l; a; b ] ~threshold:2L ~grantee:g [ l; a ] in
  check "N1 ANTECEDENT: no signature over the root is in the store before its first use"
    (List.for_all (fun (s : Model.entity) -> Store.get_by_hash p.Peer.store s.Model.hash = None) rsigs);
  row ~check "N1 a valid 2-of-3 root on its FIRST use, its signatures only in `included` -> 200"
    (wire p (establish p g) ~by:g ~cap_h:r.Model.hash (peers @ (r :: rsigs))) ok200

(* ── L -- S-8's delegation edits (revision 5, section 5.7) ──────────────────────
   "a link is refused when its created_at is later than F + S, or its expires_at later
   than its parent's (compared exactly -- two fields, no clock); under a
   max_delegation_ttl caveat a link with no expires_at is refused, and child_ttl is
   measured from min(created_at, F + S). Outside that caveat, a link with no expires_at
   under a parent that has one is accepted ... The comparison with the parent's
   created_at is not made." *)
let ll ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe1') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = Identity.of_seed (String.make 32 '\xe2') and d = Identity.of_seed (String.make 32 '\xe3') in
  let cd = establish p d in
  let n = now () in
  let hr = 3_600_000L and mn = 60_000L in
  let chain ?(rx = []) rextra cextra =
    let r, rs = tok ~extra:(rextra @ rx) l (h c) in
    let ch, cs = tok ~parent:r ~extra:cextra c (h d) in
    wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  let pr = [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n hr) ] in
  row ~check "L1 ANTECEDENT: parent [-1h, +1h), child created now expiring +30m -> 200"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L2 child created_at 1 h BEFORE its parent's (no created_at comparison) -> 200"
    (chain [ u64 "created_at" n; u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L3 child not_before earlier than its parent's not_before (no window comparison) -> 200"
    (chain [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n hr); u64 "not_before" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  (* L4 DELETED 2026-10-12: "child with NO expires_at under a parent that has one -> 200"
     was revision 12's S-8 acceptance arm; revision 14 restores landed section 5.6's
     nil-vs-finite refusal (test/m1_rev14.ml X2). *)
  row ~check "L5 child expires_at 1 ms later than its parent's -> 403 capability_denied"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add (Int64.add n hr) 1L) ]) denied;
  row ~check "L5b child expires_at EQUAL to its parent's -> 200"
    (chain pr [ u64 "created_at" n; u64 "expires_at" (Int64.add n hr) ]) ok200;
  (* Re-pointed 2026-10-11 (B6, rev 7 G-2): a future-dated link is the predicate's
     not-yet-valid arm, 403 capability_not_yet_valid (it was capability_denied). *)
  row ~check "L6 child created_at 120 s ahead (> F + S), not_before in the past -> 403 capability_not_yet_valid (future-dated)"
    (chain pr [ u64 "created_at" (Int64.add n 120_000L); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) (403, "capability_not_yet_valid");
  row ~check "L6b child created_at 10 s ahead (within S = 30 s) -> 200"
    (chain pr [ u64 "created_at" (Int64.add n 10_000L); u64 "not_before" (Int64.sub n mn); u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  let cav = [ (Cbor.Text "delegation_caveats", Cbor.Map [ (Cbor.Text "max_delegation_ttl", Cbor.Uint hr) ]) ] in
  row ~check "L7 under max_delegation_ttl 1h: child with no expires_at -> 403 capability_denied"
    (chain ~rx:cav pr [ u64 "created_at" n ]) denied;
  row ~check "L8 under max_delegation_ttl 1h: child with NO created_at, expiring +2h (ttl from F + S) -> 403 capability_denied"
    (chain ~rx:cav [ u64 "created_at" (Int64.sub n hr); u64 "expires_at" (Int64.add n (Int64.mul 3L hr)) ]
       [ u64 "expires_at" (Int64.add n (Int64.mul 2L hr)) ]) denied;
  row ~check "L9 under max_delegation_ttl 1h: child with NO created_at, expiring +30m -> 200"
    (chain ~rx:cav pr [ u64 "expires_at" (Int64.add n (Int64.mul 30L mn)) ]) ok200;
  row ~check "L10 under max_delegation_ttl 1h: child [-90m, +10m) (100 min) -> 403 capability_denied"
    (chain ~rx:cav [ u64 "created_at" (Int64.sub n (Int64.mul 2L hr)); u64 "expires_at" (Int64.add n hr) ]
       [ u64 "created_at" (Int64.sub n (Int64.mul 90L mn)); u64 "expires_at" (Int64.add n (Int64.mul 10L mn)) ]) denied

(* ── E -- go's authz.authz_expired_1, reproduced (fix-up D) ────────────────────
   The parent is the capability a FRESH connection receives (the census runs this peer
   with --debug-open-grants, so open_grants:true here); the child, signed by the
   connection's own identity, grants system/tree get on `*`, created 1 h 2 min ago
   (BEFORE its parent), not_before 1 h 1 min ago, expired 1 h ago; used against
   system/type/system/peer. *)
let ee ~check =
  let p = Peer.create ~seed:(String.make 32 '\xe4') ~open_grants:true ~conformance:true () in
  let c = Identity.of_seed (String.make 32 '\xe5') in
  let conn = Peer.new_conn () in
  let exec op params =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
  in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (Peer.random_bytes 32));
           (Cbor.Text "timestamp", Cbor.Uint (now ())); (Cbor.Text "peer_id", Cbor.Text c.Identity.peer_id) ])
  in
  ignore (Peer.connect_handler p conn (exec "hello" hello) ~included:[]);
  let auth =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map
         [ (Cbor.Text "peer_id", Cbor.Text c.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes c.Identity.public_key);
           (Cbor.Text "key_type", Cbor.Text "ed25519");
           (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
  in
  let sg = Identity.sign_entity c auth in
  let o =
    Peer.connect_handler p conn (exec "authenticate" auth)
      ~included:[ (sg.Model.hash, sg); (c.Identity.peer_entity.Model.hash, c.Identity.peer_entity) ]
  in
  let parent = Option.bind (Model.bytes_field o.Peer.result "token") (fun t -> List.assoc_opt t o.Peer.included) in
  check "E1 ANTECEDENT: authenticate established the connection and returned its capability" (conn.Peer.established && parent <> None);
  match parent with
  | None -> ()
  | Some parent ->
      let psig = List.find (fun (_, (e : Model.entity)) -> String.equal e.Model.typ "system/signature") o.Peer.included |> snd in
      let n = now () in
      let hr = 3_600_000L and mn = 60_000L in
      let child ?(res = "*") ex =
        tok ~parent ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ res ] ]
          ~extra:([ u64 "created_at" (Int64.sub n (Int64.add hr (Int64.mul 2L mn))); u64 "not_before" (Int64.sub n (Int64.add hr mn)) ] @ ex)
          c (h c)
      in
      let use (ch, cs) =
        wire p conn ~by:c ~uri:"system/tree" ~op:"get" ~target:"system/type/system/peer" ~cap_h:ch.Model.hash
          [ parent; psig; ch; cs; p.Peer.identity.Identity.peer_entity ]
      in
      (* THE A1 TRACE (fix-up D). The chain walk ADMITS this child -- a child created
         before its parent is no attenuation failure here (L2) and a nil-expiry parent
         bounds nothing. What refuses it is check_permission: section 5.5a reads a
         link's resource patterns in its GRANTER's frame, and this child's granter is
         the connection's identity, so its `*` is /{connection peer}/* -- it does not
         cover /{local}/system/type/system/peer. The dispatcher answers expiry only
         after check_permission, so the scope refusal wins. The same child spelled
         `/*/*` (the local tree in any frame) is answered capability_expired. *)
      row ~check "E1 authz_expired_1 as go builds it (`*` in the connection identity's frame): scope fails first -> 403 capability_denied"
        (use (child [ u64 "expires_at" (Int64.sub n hr) ])) denied;
      row ~check "E1 the same child, unexpired: still out of scope (section 5.5a frame) -> 403 capability_denied"
        (use (child [ u64 "expires_at" (Int64.add n hr) ])) denied;
      row ~check "E2 ANTECEDENT: the child spelled `/*/*`, unexpired -> 200"
        (use (child ~res:"/*/*" [ u64 "expires_at" (Int64.add n hr) ])) ok200;
      row ~check "E2 the child spelled `/*/*`, expired 1 h ago (created before its parent) -> 403 capability_expired"
        (use (child ~res:"/*/*" [ u64 "expires_at" (Int64.sub n hr) ])) (403, "capability_expired")

let rev56 ~check =
  v ~check;
  u ~check;
  m ~check;
  gg ~check;
  nn ~check;
  ll ~check;
  ee ~check
