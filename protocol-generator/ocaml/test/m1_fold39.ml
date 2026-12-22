(* Core 0.8.3.34-.39 (spec-data v0.8.3.38 and v0.8.3.39), ported 2026-11-27 from the go
   peer's fold_0838_test.go and fold_0839_test.go. Written from the two MANIFESTs'
   "What ... obliges" tables and the spec text, through the REAL Peer.dispatch and the
   real Capability (no test/keyholder.ml shadows: every off-protocol root here is built
   UNRECORDED on purpose, and recorded only where a row says so).

     K4b    .34 -K §5.2 step 4b: the issuance record is its own step, AFTER scope,
            validity and revocation. An unrecorded root that is also expired answers
            capability_expired; out of scope (revoked or not, recorded or not) answers
            capability_denied by scope; revoked and in scope answers capability_revoked;
            in scope, valid, unrevoked and unrecorded answers capability_denied last.
            (The oracle's authz_expired_chain_root_record_dropped and
            authz_out_of_scope_revoked_root_record_held_and_dropped.)
     NONCE  .34 §3.6 / §5.1: 16 CSPRNG bytes on every runtime-minted token.
     MARK   .34 §5.1: a revocation marker that does not land is 500 storage_error (507
            storage_full), and the token it named is not revoked.
     M      .36 -M: patterns_overlap with after_peer (go's eleven-row table).
     P      .38 -P §4.2: a fresh authenticate / renew / dialer mint revokes, by marker, the
            handshake token it replaces -- WITHDRAWN by core -F F1 (2026-12-07); its rows are
            inverted in place ("F1": a mint revokes nothing).
     37A    .39 -37-A §1.4 + §5.7: at the SENDER of a target-minted credential the bytes'
            checks are kept and the clock's dropped -- max_delegation_ttl is the link's own
            expires_at - created_at. The TARGET still measures from min(C, now + S).
     RA     GUIDE-CONFORMANCE §7a.1 reentry_ancestors on dispatch-outbound: without the
            triple, or not an array of entities, 400 invalid_params and nothing is sent;
            with it the links complete the chain at the sender and travel in the outbound
            envelope's `included`.

   -L (.35) and -I (.37) changed no code here: tree:put binds only the entity its params
   carry, and the -I sender rows were built at -I DRAFT 1 (test/m1_k2.ml "I").

   THE -37-A FIXTURE uses an ABSOLUTE resource pattern `/{target}/*`: §5.5a canonicalizes
   each link in its granter's frame, so a bare `*` at the delegate is not within the
   target's `*`, and the control would fail closed (go hit this first).

   PLANTS (2026-11-27, each applied in this tree, run, and restored; the unplanted suite
   ran 2728 green before and after): named beside the rows they turned red. *)

open Entitycore_codec

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "F39 %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("F39 " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let revoked = (403, "capability_revoked")
let expired = (403, "capability_expired")
let storage_error = (500, "storage_error")

let m = M1_k2.m
let grant = M1_k2.grant
let inc = M1_k2.inc
let h = M1_k2.h
let fresh = M1_k2.fresh
let handshake = M1_k2.handshake
let echo = M1_k2.echo
let revoke = M1_k2.revoke
let fail_at = M1_k2.fail_at
let heal = M1_k2.heal
let recorded = M1_k2.recorded
let rebind_record = M1_k2.rebind_record

let mk_marker (tok : Model.entity) =
  Model.make ~typ:"system/capability/revocation"
    (m [ ("token", Cbor.Bytes tok.Model.hash); ("revoked_at", Cbor.Uint (Peer.now_ms ())) ])

let bind_marker (p : Peer.t) (tok : Model.entity) =
  Store.bind p.Peer.store ~path:(Capability.revocation_marker_path ~local_peer:p.Peer.local_peer tok.Model.hash) (mk_marker tok)

let marked (p : Peer.t) (tok : Model.entity) =
  Capability.revocation_marker_exists ~local_peer:p.Peer.local_peer ~store:p.Peer.store tok.Model.hash

(* A root signed with [p]'s own key outside any operation of [p], granter p, grantee [c],
   with the given grants and extra fields. Unrecorded. It carries a fresh nonce, as a
   runtime mint does (.34): without one, two roots of equal grants built in one
   millisecond are ONE token, and a marker bound for the first revokes the second --
   measured here first, as two red K4b rows. *)
let own_root (p : Peer.t) (c : Identity.t) ?(created = Peer.now_ms ()) ?(extra = []) grants =
  let t =
    Model.make ~typ:"system/capability/token"
      (m ([ ("granter", Cbor.Bytes (h p.Peer.identity)); ("grantee", Cbor.Bytes (h c)); ("grants", Cbor.Array grants);
            ("created_at", Cbor.Uint created); ("nonce", Cbor.Bytes (Peer.random_bytes 16)) ] @ extra))
  in
  (t, [ Identity.sign_entity p.Peer.identity t ])

let echo_grants = [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ]

(* ── K4b: .34 §5.2 step 4b, the record after scope, validity and revocation ──── *)
(* PLANT (measured 2026-11-27): ask the record ahead of the validity and revocation arms
   -> "K4b ... EXPIRED root, unrecorded" and "K4b revoked, in scope, unrecorded" red, and
   five m1_k2 K-REV-DROP / K-READ marker rows. *)
let k4b ~check =
  let p = fresh '\xa1' in
  let x = Identity.of_seed (String.make 32 '\xa2') in
  let conn, _ = handshake p x in
  let s = Capability.skew_ms in
  let past = Int64.sub (Peer.now_ms ()) (Int64.mul 10L s) in
  let ex = own_root p x ~created:(Int64.sub past 1000L) ~extra:[ ("expires_at", Cbor.Uint past) ] echo_grants in
  row ~check "K4b authz_expired_chain_root_record_dropped: an EXPIRED root, unrecorded (validity first)"
    (echo p conn ~by:x ex) expired;
  rebind_record p (fst ex);
  row ~check "K4b control: the same expired root, recorded" (echo p conn ~by:x ex) expired;
  (* out of scope (the grant names another handler) AND revoked: scope answers first,
     whether or not the record is held *)
  let oos = own_root p x [ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "other/*" ] () ] in
  bind_marker p (fst oos);
  row ~check "K4b authz_out_of_scope_revoked_root_record_dropped: out of scope, revoked, unrecorded (scope first)"
    (echo p conn ~by:x oos) denied;
  rebind_record p (fst oos);
  row ~check "K4b authz_out_of_scope_revoked_root_record_held: out of scope, revoked, recorded (scope first)"
    (echo p conn ~by:x oos) denied;
  (* in scope and revoked: revocation answers before the record step *)
  let rv = own_root p x echo_grants in
  bind_marker p (fst rv);
  row ~check "K4b revoked, in scope, unrecorded (revocation before step 4b)" (echo p conn ~by:x rv) revoked;
  (* in scope, valid, unrevoked, unrecorded: the record step, last *)
  let un = own_root p x echo_grants in
  row ~check "K4b in scope, valid, unrevoked, unrecorded (step 4b: denied last)" (echo p conn ~by:x un) denied;
  rebind_record p (fst un);
  row ~check "K4b control: the same root, recorded, serves" (echo p conn ~by:x un) ok200;
  rowb ~check "K4b the chain verdict no longer reads the record (an unrecorded own root is Chain_ok)"
    (let r = own_root p x echo_grants in
     Capability.chain_verdict ~local_peer:p.Peer.local_peer ~store:p.Peer.store (fst r)
       (inc (fst r :: snd r @ [ p.Peer.identity.Identity.peer_entity; x.Identity.peer_entity ]))
     = Capability.Chain_ok)

(* ── NONCE: .34 §3.6 / §5.1 ─────────────────────────────────────────────────── *)
(* PLANT (measured 2026-11-27): drop the nonce from mint_token -> the four NONCE rows red,
   and three P rows (renew and the dialer's second mint, in the same millisecond, re-mint
   THE SAME BYTES, so there is no "other" token to revoke). The type pin is the
   descriptor's, not this. *)
let nonce ~check =
  let p = fresh '\xa3' in
  let g = echo_grants in
  let a, _ = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~created_at:1000L ~grants:g () in
  let b, _ = Peer.mint_token p ~grantee_hash:(h p.Peer.identity) ~created_at:1000L ~grants:g () in
  let n16 (e : Model.entity) = match Model.bytes_field e "nonce" with Some n -> String.length n = 16 | None -> false in
  rowb ~check "NONCE a runtime mint carries a 16-byte nonce" (n16 a && n16 b);
  rowb ~check "NONCE two mints of the same grant in the same millisecond are two roots"
    (Model.bytes_field a "nonce" <> Model.bytes_field b "nonce" && not (String.equal a.Model.hash b.Model.hash));
  let x = Identity.of_seed (String.make 32 '\xa4') in
  let _, (t, _) = handshake p x in
  rowb ~check "NONCE the handshake token carries one" (n16 t);
  (match Store.get_at p.Peer.store ~path:(Capability.grant_path_for ~local_peer:p.Peer.local_peer "system/capability") with
   | Some bg -> rowb ~check "NONCE a bootstrap handler grant carries one (configured authority MAY omit; this peer does not)" (n16 bg)
   | None -> rowb ~check "NONCE a bootstrap handler grant is bound" false)

(* ── MARK: .34 §5.1, a marker that does not land ────────────────────────────── *)
let mark ~check =
  let p = fresh '\xa5' in
  let x = Identity.of_seed (String.make 32 '\xa6') in
  let conn, tb = handshake p x in
  List.iter
    (fun (e, want, what) ->
      fail_at p [ `Bind ] "/system/capability/revocations/" e;
      let r = revoke p conn ~by:x tb (fst tb) in
      heal p;
      row ~check ("MARK revoke whose marker write fails (" ^ what ^ ")") r want;
      rowb ~check ("MARK ... and no marker is bound (" ^ what ^ ")") (not (marked p (fst tb))))
    [ (Store.Storage_error "injected", storage_error, "storage_error"); (Store.Storage_full "injected", (507, "storage_full"), "storage_full") ];
  row ~check "MARK the token a failed revoke named is not revoked" (echo p conn ~by:x tb) ok200

(* ── M: .36 -M patterns_overlap ─────────────────────────────────────────────── *)
let m_overlap ~check =
  let pp = "/" ^ (Identity.of_seed (String.make 32 '\xa7')).Identity.peer_id in
  List.iter
    (fun (a, b, want) ->
      rowb ~check (Printf.sprintf "M overlap %s %s = %b" a b want) (Capability.patterns_overlap a b = want))
    [ ("/*/secret", pp ^ "/secret", true);        (* the -M hole: a peer wildcard against its peer *)
      ("/*/secret/*", pp ^ "/secret/*", true);
      (pp ^ "/secret", "/*/secret", true);        (* either side *)
      (pp ^ "/secret/*", "/*/secret", false);     (* no path is both the leaf and under it *)
      ("/*/a/*", pp ^ "/b/*", false);             (* after the peer, disjoint *)
      (pp ^ "/a", pp ^ "/a/*", false);            (* concrete: `/*` gives no bare-prefix self-match *)
      (pp ^ "/a/x", pp ^ "/a/*", true);           (* concrete, matched *)
      ("/*", pp ^ "/x", true);                    (* every path of every peer *)
      ("/*", "/*/x/*", true);                     (* after_peer("/*") is "*" *)
      (pp ^ "/sec/*", pp ^ "/secret/*", true);    (* character-prefix siblings: the permitted direction *)
      ("*", pp ^ "/anything/*", true) ];          (* bare `*` *)
  (* the hole, at check_resource_scope: a pattern target under a grant exclude `/*/secret/*`
     that the caller does not exclude is refused *)
  let lp = String.sub pp 1 (String.length pp - 1) in
  let sc = { Capability.incl = [ "/*/*" ]; excl = [ "/*/secret/*" ] } in
  rowb ~check "M check_resource_scope: a target pattern under a /*/ grant exclude the caller does not exclude is refused"
    (not (Capability.check_resource_scope ~local_peer:lp ~granter_peer:lp (m [ ("targets", Cbor.Array [ Cbor.Text "secret/*" ]) ]) sc));
  rowb ~check "M check_resource_scope control: the caller excludes it -> admitted"
    (Capability.check_resource_scope ~local_peer:lp ~granter_peer:lp
       (m [ ("targets", Cbor.Array [ Cbor.Text "secret/*" ]); ("exclude", Cbor.Array [ Cbor.Text "secret/*" ]) ]) sc)

(* ── P: .38 -P §4.2, revoke-on-replace -- WITHDRAWN by core -F F1 (2026-12-07) ──────
   "A mint revokes nothing [MUST]. A token minted for an identity, at authenticate or renew,
   leaves every earlier token of that identity as it was: the granter neither revokes one
   nor drops its record because it minted another. This holds at both ends of a handshake."
   Every row below is the INVERSION of the -P / B1 row it replaces, in place (as the go
   pilot's fold_f_test.go inverts fold .38's and .41's): the earlier token keeps no marker,
   keeps its record and still serves; with every marker write faulted, the mint still lands.
   BEFORE (2026-11-27 to 2026-12-07): "P replaced: ... carries a marker" / "-> 403
   capability_revoked", "P failed marker: -> 500 storage_error / 507 storage_full", and
   "P B1 failed marker: the fresh token's issuance record is unbound".
   PLANT (2026-12-07): put the marker back in mint_session_grant -> the "F1" rows below red. *)
let p_replace ~check =
  let p = fresh '\xa8' in
  let x = Identity.of_seed (String.make 32 '\xa9') in
  let conn1, t1 = handshake p x in
  row ~check "F1 ANTECEDENT: the first handshake token serves" (echo p conn1 ~by:x t1) ok200;
  let conn2, t2 = handshake p x in
  rowb ~check "F1 precondition: the second handshake minted a different token (a fresh mint)"
    (not (String.equal (fst t1).Model.hash (fst t2).Model.hash));
  rowb ~check "F1 a fresh authenticate wrote no marker on the first token" (not (marked p (fst t1)));
  rowb ~check "F1 ... and kept the first token's issuance record" (recorded p (fst t1));
  row ~check "F1 the first token, after a fresh authenticate, still serves" (echo p conn2 ~by:x t1) ok200;
  row ~check "F1 the fresh token serves" (echo p conn2 ~by:x t2) ok200;
  (* another remote's mint touches nothing of X's either *)
  let y = Identity.of_seed (String.make 32 '\xaa') in
  let _, ty = handshake p y in
  rowb ~check "F1 a handshake by a different remote revoked nothing of X's" (not (marked p (fst t2)));
  (* renew mints fresh and revokes nothing *)
  let r =
    Peer.connect_handler p conn2 (Sess.connect_exec ~rid:"rn" "renew" Wire.empty_params) ~included:[]
  in
  (match M1_k2.delivered r.Peer.result r.Peer.included with
   | Some (t3, b3) ->
       rowb ~check "F1 renew minted a different token" (not (String.equal t3.Model.hash (fst t2).Model.hash));
       row ~check "F1 the token renew superseded still serves" (echo p conn2 ~by:x t2) ok200;
       row ~check "F1 the renewed token serves" (echo p conn2 ~by:x (t3, b3)) ok200
   | None -> rowb ~check "F1 renew delivered a token" false);
  (* the dialer's reciprocal grant is the same function: two mints for one remote *)
  let z = Identity.of_seed (String.make 32 '\xab') in
  let tok_of (res, carried) =
    match M1_k2.delivered res carried with Some (t, _) -> t | None -> failwith "no token"
  in
  let d1 = tok_of (Peer.mint_session_grant p ~remote_peer:z.Identity.peer_entity ~remote_peer_id:z.Identity.peer_id) in
  let d2 = tok_of (Peer.mint_session_grant p ~remote_peer:z.Identity.peer_entity ~remote_peer_id:z.Identity.peer_id) in
  rowb ~check "F1 the dialer's mint (mint_session_grant) revokes nothing: both grants unmarked and recorded"
    ((not (marked p d1)) && (not (marked p d2)) && recorded p d1 && recorded p d2
     && not (String.equal d1.Model.hash d2.Model.hash));
  rowb ~check "F1 ... and Y's token is still unrevoked" (not (marked p (fst ty)));
  (* the mint writes nothing under revocations/: with every marker write faulted, it lands *)
  List.iter
    (fun (e, what) ->
      let issued_before = M1_k2.issued_count p in
      fail_at p [ `Bind ] "/system/capability/revocations/" e;
      let conn3 = Peer.new_conn () in
      let params = Sess.auth_params y in
      let r =
        Peer.dispatch p conn3
          { Model.root = Sess.connect_exec "authenticate" params;
            included = Sess.proof_inc ~channel:conn3.Peer.channel y ~declared:params ~binding:conn3.Peer.binding }
      in
      heal p;
      row ~check ("F1 authenticate with every marker write faulted (" ^ what ^ ")") (status_code r) ok200;
      rowb ~check ("F1 ... a token is delivered and the session established (" ^ what ^ ")")
        ((match r with
          | Some env -> List.exists (fun (_, (e : Model.entity)) -> e.Model.typ = "system/capability/token") env.Model.included
          | None -> false)
         && conn3.Peer.established);
      rowb ~check ("F1 ... the fresh token is recorded and no earlier record dropped (" ^ what ^ ")")
        (M1_k2.issued_count p = issued_before + 1))
    [ (Store.Storage_error "injected", "storage_error"); (Store.Storage_full "injected", "storage_full") ];
  rowb ~check "F1 every earlier token of Y is still unrevoked and recorded" (not (marked p (fst ty)) && recorded p (fst ty))

(* ── 37A: .39 -37-A at the sender ───────────────────────────────────────────── *)
let f39_cap = 600_000L   (* the root's max_delegation_ttl, 10 min *)
let minute = 60_000L
let hour = 3_600_000L

type chain = {
  local : Peer.t;
  remote : Peer.t;
  x : Identity.t;
  root : Model.entity;
  leaf : Model.entity;
  root_sig : Model.entity;
  leaf_sig : Model.entity;
  bundle : (string * Model.entity) list;
}

(* At [remote], a root to [x] with max_delegation_ttl = f39_cap expiring at [root_exp], and
   x's delegation of it to [local] dated (c, e). *)
let build ~root_exp ~c ~e =
  let local = fresh '\xb1' and remote = fresh '\xb2' in
  let x = Identity.of_seed (String.make 32 '\xb3') in
  let grants =
    [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "/" ^ remote.Peer.local_peer ^ "/*" ] () ]
  in
  let now = Peer.now_ms () in
  let root =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h remote.Peer.identity)); ("grantee", Cbor.Bytes (h x)); ("grants", Cbor.Array grants);
           ("created_at", Cbor.Uint now); ("expires_at", Cbor.Uint root_exp);
           ("delegation_caveats", m [ ("max_delegation_ttl", Cbor.Uint f39_cap) ]);
           ("nonce", Cbor.Bytes (Peer.random_bytes 16)) ])
  in
  let leaf =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes (h x)); ("grantee", Cbor.Bytes (h local.Peer.identity)); ("grants", Cbor.Array grants);
           ("created_at", Cbor.Uint c); ("expires_at", Cbor.Uint e); ("parent", Cbor.Bytes root.Model.hash);
           ("nonce", Cbor.Bytes (Peer.random_bytes 16)) ])
  in
  let root_sig = Identity.sign_entity remote.Peer.identity root and leaf_sig = Identity.sign_entity x leaf in
  let bundle =
    inc [ leaf; root; remote.Peer.identity.Identity.peer_entity; x.Identity.peer_entity;
          local.Peer.identity.Identity.peer_entity; root_sig; leaf_sig ]
  in
  { local; remote; x; root; leaf; root_sig; leaf_sig; bundle }

(* PLANTS (measured 2026-11-27): ignore [as_sender] -> "37A A-b" red (and the RA A-b rows);
   skip the parent-expiry comparison in is_attenuated -> "37A A-c" red; skip
   max_delegation_ttl at the sender -> "37A A-d" red. *)
let sender ~check =
  let now = Peer.now_ms () in
  let root_exp = Int64.add now (Int64.mul 3L hour) in
  List.iter
    (fun (name, root_exp, c, e, want) ->
      let ch = build ~root_exp ~c ~e in
      rowb ~check (Printf.sprintf "37A %s: relaxed at the sender = %b" name want)
        (Capability.target_minted_presented ~local_peer:ch.local.Peer.local_peer ~target_peer:ch.remote.Peer.local_peer
           ~store:ch.local.Peer.store ch.leaf ch.bundle
         = want))
    [ ("control: an ordinary link", root_exp, now, Int64.add now (Int64.mul 5L minute), true);
      ("A-b: forward-dated an hour, E - C 5 min under a 10 min cap", root_exp, Int64.add now hour,
       Int64.add now (Int64.add hour (Int64.mul 5L minute)), true);
      (* A-c under its OWN root, expiring in 3 min: the link's E - C (5 min) is within the
         cap, so only the parent-expiry comparison refuses it. With the shared 3 h root the
         link (E - C = 4 h) was ALSO over max_delegation_ttl, and a plant skipping the
         parent-expiry comparison left the row green -- measured 2026-11-27. *)
      ("A-c: the link expires 2 min after its parent, within the cap", Int64.add now (Int64.mul 3L minute), now,
       Int64.add now (Int64.mul 5L minute), false);
      ("A-c control: the same link under a parent expiring after it", Int64.add now (Int64.mul 6L minute), now,
       Int64.add now (Int64.mul 5L minute), true);
      ("A-d: E - C is 60 min over a 10 min cap", root_exp, now, Int64.add now (Int64.mul 70L minute), false) ]

(* The target keeps every clock check: the same forward-dated link, verified where its root
   was minted, is not allowed.
   PLANT: key as_sender to anything but a foreign root -> the target admits A-b's link. *)
let target ~check =
  let now = Peer.now_ms () in
  let ch = build ~root_exp:(Int64.add now (Int64.mul 3L hour)) ~c:(Int64.add now hour)
      ~e:(Int64.add now (Int64.add hour (Int64.mul 5L minute))) in
  rowb ~check "37A the target does not allow a link dated an hour ahead"
    (Capability.chain_verdict ~local_peer:ch.remote.Peer.local_peer ~store:ch.remote.Peer.store ch.leaf ch.bundle
     <> Capability.Chain_ok);
  rowb ~check "37A at the target, E - (now + S) is over the cap: the caveat refuses"
    (not (Capability.check_delegation_caveats ~f:now ~parent:ch.root ~child:ch.leaf ~depth:0 ()));
  rowb ~check "37A at the sender, E - C is under the cap: the caveat passes"
    (Capability.check_delegation_caveats ~as_sender:true ~f:now ~parent:ch.root ~child:ch.leaf ~depth:0 ());
  let no_created =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map (List.filter (fun (k, _) -> k <> Cbor.Text "created_at")
                   (match ch.leaf.Model.data with Cbor.Map kvs -> kvs | _ -> [])))
  in
  rowb ~check "37A at the sender, a link with no created_at fixes no child_ttl: refused"
    (not (Capability.check_delegation_caveats ~as_sender:true ~f:now ~parent:ch.root ~child:no_created ~depth:0 ()))

(* ── RA: GUIDE-CONFORMANCE §7a.1 reentry_ancestors ──────────────────────────── *)
let arr l = Cbor.Array l

let triple ch =
  [ ("reentry_capability", Model.to_cbor ch.leaf);
    ("reentry_granters", arr [ Model.to_cbor ch.remote.Peer.identity.Identity.peer_entity; Model.to_cbor ch.x.Identity.peer_entity ]);
    ("reentry_cap_signatures", arr [ Model.to_cbor ch.root_sig; Model.to_cbor ch.leaf_sig ]) ]

(* Drive dispatch-outbound at [ch.local] on a conn whose remote is [ch.remote], with the
   given extra params: the outcome and the envelope that left, if any. *)
let call ch extra =
  let p = ch.local in
  let sent = ref None in
  let conn = Peer.new_conn () in
  conn.Peer.remote_peer_id <- Some ch.remote.Peer.local_peer;
  conn.Peer.outbound <-
    Some
      (fun (env : Model.envelope) ->
        sent := Some env;
        let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
        Some { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params; included = [] });
  let params =
    Model.make ~typ:"primitive/any"
      (m ([ ("target", Cbor.Text "system/validate/echo"); ("operation", Cbor.Text "echo");
            ("value", m [ ("x", Cbor.Uint 1L) ]) ] @ extra))
  in
  let exec =
    Model.make ~typ:"system/protocol/execute"
      (m [ ("operation", Cbor.Text "dispatch"); ("params", Model.to_cbor params) ])
  in
  let out =
    match Peer.validate_own_grant p "system/validate/dispatch-outbound" with
    | None -> Peer.err 0 "no own grant"
    | Some own_grant -> Peer.dispatch_outbound_handler p conn exec ~own_grant ~included:[]
  in
  (Sess.code_of out, !sent)

(* PLANT (measured 2026-11-27): ignore reentry_ancestors when the triple is absent -> "RA
   no triple" red. *)
let ancestors_arm ~check =
  let now = Peer.now_ms () in
  let ch = build ~root_exp:(Int64.add now (Int64.mul 3L hour)) ~c:now ~e:(Int64.add now (Int64.mul 5L minute)) in
  let bad = (400, "invalid_params") in
  let st, sent = call ch [ ("reentry_ancestors", arr [ Model.to_cbor ch.root ]) ] in
  row ~check "RA no triple: reentry_ancestors without the presented arm" st bad;
  rowb ~check "RA no triple: ... and nothing is sent" (sent = None);
  let st, sent = call ch (triple ch @ [ ("reentry_ancestors", Model.to_cbor ch.root) ]) in
  row ~check "RA not an array: reentry_ancestors is a bare entity" st bad;
  rowb ~check "RA not an array: ... and nothing is sent" (sent = None);
  let st, sent = call ch (triple ch @ [ ("reentry_ancestors", arr [ Cbor.Uint 7L ]) ]) in
  row ~check "RA not entities: an array whose member is not an entity" st bad;
  rowb ~check "RA not entities: ... and nothing is sent" (sent = None)

(* With the triple, the ancestors complete the chain at the sender (A-b's link is sent) and
   ride to the target in `included`.
   PLANTS (measured 2026-11-27): leave the ancestors out of the bundle -> "RA A-b sent"
   and both "RA ... travels/so does the leaf" rows red (nothing is sent); leave them out
   of the outbound `included` -> "RA ... the parent link travels" red. *)
let ancestors_travel ~check =
  let now = Peer.now_ms () in
  let ch = build ~root_exp:(Int64.add now (Int64.mul 3L hour)) ~c:(Int64.add now hour)
      ~e:(Int64.add now (Int64.add hour (Int64.mul 5L minute))) in
  let st, sent = call ch (triple ch @ [ ("reentry_ancestors", arr [ Model.to_cbor ch.root ]) ]) in
  row ~check "RA A-b sent: a forward-dated two-link credential over dispatch-outbound" st ok200;
  rowb ~check "RA ... the parent link travels in the outbound envelope's included"
    (match sent with Some env -> List.mem_assoc ch.root.Model.hash env.Model.included | None -> false);
  rowb ~check "RA ... and so does the leaf"
    (match sent with Some env -> List.mem_assoc ch.leaf.Model.hash env.Model.included | None -> false);
  let st, sent = call ch (triple ch) in
  row ~check "RA without reentry_ancestors the leaf's parent resolves nowhere" st denied;
  rowb ~check "RA ... and nothing is sent" (sent = None)

let fold39 ~check =
  k4b ~check;
  nonce ~check;
  mark ~check;
  m_overlap ~check;
  p_replace ~check;
  sender ~check;
  target ~check;
  ancestors_arm ~check;
  ancestors_travel ~check
