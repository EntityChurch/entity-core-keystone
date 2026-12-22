(* M1 re-pin 0.8.4.11 -> 0.8.4.13 (2026-12-09), at this peer. Read as text in
   ENTITY-CORE-PROTOCOL.md 0.8.4.13 (edb318f8...) and ENTITY-CORE-CONFORMANCE-SUITE.md 1.4
   (002d6fe1...), not yet vendored. Every row drives the real §6.5 chain through
   [Peer.dispatch] on an ESTABLISHED connection unless it names a function.

     K1  §5.7 delegation_caveats (-K K1): an unknown key, a non-map block or an ill-typed
         defined caveat denies every link delegated from its carrier, 403 capability_denied;
         the carrier itself is not denied for its own caveats.
     K2  §5.2 *The order*, the chain step (-K K2): minted_under, then pass 1 (type, M3,
         NEVER_MATCH; 403) over every link, then pass 2 (the format of every address; 400
         unsupported_content_hash_format), then root trust, then link by link.
     J   §3.7 / §6.1 step 2 / §6.2 process_registration / §6.8 item 1 (-J): register records
         `expression`, the hash bound at expression_path when it ran; dispatch runs only
         that expression, else 403 permission_denied without the evaluator; unbound stays
         501. (The published system/handler block is test/type_registry.ml's 580b25a3... pin.)
     I   §6.8 open_connection_only / §6.12 no_open_connection (-I, 0.8.4.12), driven through
         system/validate/dispatch-outbound's `open_connection_only: true` scaffold.
     S5  §6.9a item 4: the detached-signature seed entry has its issuance record; the
         tree-as-trust-root entry has none; a token minted from it is recorded at its mint.
     MT  §5.2 member types judges presence: request_id, uri, operation, params absent ->
         400 invalid_request.
     RZ  revoke.token's other zero spellings -> 400 invalid_params (ZERO_HASH itself kept).
     NM  §5.4 at request: a handlers / resources pattern canonicalizing to NEVER_MATCH ->
         400 invalid_path.
     V9  §7.3 *One encoding*: a nine-byte minimal varint format code decodes (unrun, 400
         unsupported_content_hash_format); ten bytes or 80 00 is malformed -- at an included
         key, the EXECUTE's capability, and a carried parent (403 there).
   Item 11 (§4.11 oversize, the session continues) is test/m1_rules.ml R-j's rewritten rows.

   RED FIRST (measured 2026-12-09, this file against the 0.8.4.11 src/ -- the copy saved
   before any src/ edit): "selftest: 39 of 3416 FAILED" (36 rows here, m1_rules R-j's 2
   rewritten rows, m1_s13's inverted carrier row) and type-registry 53/54 (system/handler).
   PLANTS (measured 2026-12-09; each one src/ edit, the whole selftest run, the green file
   restored from a scratch copy; the named rows reddened):
     P-K1   [chain_verdict] asks [delegation_caveats_readable] of every link again   -> K1 carrier rows
     P-K2   verify_request's M3 arm dropped                                          -> K2 threshold-1 row
     P-K2m  verify_request's minted_under arm dropped                               -> K2 minted_under row
     P-J    entity_native_dispatch's recorded-hash arm dropped                       -> J 403 rows
     P-Jr   register records no `expression`                                         -> J recorded rows
     P-I    outbound_dispatch ignores the mark                                       -> I marked rows
     P-S5   create unbinds the self-owner's issuance record                          -> S5 owner row
     P-MT   member types' presence test dropped                                      -> MT rows
     P-RZ   revoke reads every all-zero string as ZERO_HASH again                    -> RZ rows
     P-NM   mint_bounded's NEVER_MATCH arm dropped                                   -> NM rows
     P-V9   Varint.decode refuses an eighth continuation byte again                  -> V9 nine-byte rows
     P-T    the published system/handler block loses `expression`                   -> J published row + type-registry 53/54
     P-OV   transport closes an idle session after the 413 again                    -> m1_rules R-j (2), (3)
   Measured: P-K1 6 red (5 K1 + m1_s13's carrier row), P-K2 2, P-K2m 1, P-J 3, P-Jr 29 (3 J +
   26 rows whose dispatch needs the recorded body), P-I 5, P-S5 3 (1 + m1_k2's two L0 rows),
   P-MT 4, P-RZ 4, P-NM 4, P-V9 5, P-T 1 (+ type-registry), P-OV 2. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign. *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k

let status_code = M1_rev4.status_code
let show (s, c) = Printf.sprintf "%d %s" s c
let row ~check name got want = check (Printf.sprintf "R13 %s -> %s" name (show want)) (got = want)
let rowb ~check name got = check ("R13 " ^ name) got

let ok200 = (200, "")
let denied = (403, "capability_denied")
let pd = (403, "permission_denied")
let m = M1_k2.m
let h = M1_k2.h
let gr = M1_k2.grant
let id c = Identity.of_seed (String.make 32 c)
let u64 k v = (Cbor.Text k, Cbor.Uint v)
let present n = M1_k08l.present n
let inc = M1_k2.inc
let establish = M1_rules.establish

(* ── K1 -- §5.7: the carrier is not denied for its own caveats ────────────────────── *)
let k1 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x31') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let c = id '\x32' and d = id '\x33' in
  let cc = establish p c and cd = establish p d in
  let n = M1_rev11.now () in
  let carrier cav = M1_rev11.tok ~extra:(present n @ [ (Cbor.Text "delegation_caveats", cav) ]) l (h c) in
  (* the carrier presented alone, by its grantee, with grants covering the request *)
  let alone cav =
    let r, rs = carrier cav in
    M1_rev11.wire p cc ~by:c ~cap_h:r.Model.hash [ r; rs; l.Identity.peer_entity ]
  in
  (* the same carrier with a child delegated beneath it, the child presented *)
  let under cav =
    let r, rs = carrier cav in
    let ch, cs = M1_rev11.tok ~parent:r ~extra:(present n) c (h d) in
    M1_rev11.wire p cd ~by:d ~cap_h:ch.Model.hash [ r; rs; ch; cs; l.Identity.peer_entity; c.Identity.peer_entity ]
  in
  List.iter
    (fun (name, cav) ->
      row ~check (Printf.sprintf "K1 the carrier of %s, presented alone with grants covering the request" name) (alone cav) ok200;
      row ~check (Printf.sprintf "K1 CONTROL: the same carrier with a child delegated beneath it (%s)" name) (under cav) denied)
    [ ("an unknown key (CAV-CARRIER-1)", m [ ("max_hops_by_region", Cbor.Uint 1L) ]);
      ("a delegation_caveats that is not a map", Cbor.Text "no_delegation");
      ("no_delegation: 1 (not a boolean)", m [ ("no_delegation", Cbor.Uint 1L) ]);
      ("a max_delegation_depth that is text", m [ ("max_delegation_depth", Cbor.Text "5") ]) ];
  (* antecedents: a known, well-typed caveat the child satisfies -- alone and delegated *)
  let known = m [ ("max_delegation_depth", Cbor.Uint 5L) ] in
  row ~check "K1 ANTECEDENT: a well-typed known caveat, carrier alone" (alone known) ok200;
  row ~check "K1 ANTECEDENT: a well-typed known caveat the child satisfies, delegated" (under known) ok200;
  (* no_delegation: true still denies the child and not the carrier *)
  let nd = m [ ("no_delegation", Cbor.Bool true) ] in
  row ~check "K1 no_delegation: true, carrier alone" (alone nd) ok200;
  row ~check "K1 no_delegation: true, a child delegated beneath it" (under nd) denied;
  (* every caller of the walk: verify_capability_chain on the carrier alone *)
  let r, rs = carrier (m [ ("max_hops_by_region", Cbor.Uint 1L) ]) in
  rowb ~check "K1 verify_capability_chain: the carrier of an unknown key alone -> Allow"
    (Capability.verify_capability_chain ~local_peer:p.Peer.local_peer ~store:p.Peer.store r
       (inc [ r; rs; l.Identity.peer_entity; c.Identity.peer_entity ])
     = Capability.Allow)

(* ── K2 -- §5.2 / §5.5's passes: the structural pass precedes the format pass ──────── *)
let k2 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x34') ~open_grants:false ~conformance:true () in
  let l = p.Peer.identity in
  let a = id '\x35' and c = id '\x36' and d = id '\x37' in
  let cd = establish p d in
  let n = M1_rev11.now () in
  let unrun_granter = "\x02" ^ String.make 32 '\x44' in
  (* a leaf whose single-sig granter is under 0x02, beneath a multi-granter root (l, a) *)
  let chain ?(leaf_extra = []) threshold =
    let r, rsigs = M1_rev4.group_root ~extra:(present n) ~signers:[ l; a ] ~threshold ~grantee:c [ l; a ] in
    let leaf =
      Model.make ~typ:"system/capability/token"
        (m ([ ("granter", Cbor.Bytes unrun_granter); ("grantee", Cbor.Bytes (h d)); ("grants", Cbor.Array M1_rules.all_grants);
              ("parent", Cbor.Bytes r.Model.hash) ]
            @ List.map (fun (k, v) -> (match k with Cbor.Text s -> s | _ -> ""), v) (present n) @ leaf_extra))
    in
    M1_rev11.wire p cd ~by:d ~cap_h:leaf.Model.hash
      ([ r; leaf; l.Identity.peer_entity; a.Identity.peer_entity; c.Identity.peer_entity ] @ rsigs)
  in
  row ~check "K2 CHAIN-PASS-1: the root's threshold 1 (M3), the leaf's granter under 0x02" (chain 1L) denied;
  row ~check "K2 CHAIN-PASS-1 CONTROL: the root made valid (threshold 2)" (chain 2L)
    (400, "unsupported_content_hash_format");
  row ~check "K2 the root's threshold 3 of 2 signers (M3), the leaf's granter under 0x02" (chain 3L) denied;
  (* the minted_under test precedes every pass *)
  row ~check "K2 the leaf carries minted_under, its granter under 0x02, the root valid"
    (chain ~leaf_extra:[ ("minted_under", Cbor.Bytes (String.make 1 '\x00' ^ String.make 32 '\x55')) ] 2L) denied

(* ── J -- register records `expression`; dispatch runs only it ────────────────────── *)
let j ~check =
  let p = M1_rules.rd_peer () in
  let abs = M1_rules.abs p in
  let lit v = Model.make ~typ:"compute/literal" (Cbor.Map [ (Cbor.Text "value", Cbor.Uint v) ]) in
  let reg pattern = M1_rules.register_demo p pattern [ (Cbor.Text "expression_path", Cbor.Text (pattern ^ "-expr")) ] in
  let call pattern = M1_rules.drive p ~handlers:[ "app/r13/*" ] ~ops:[ "compute" ] pattern "compute" in
  let recorded pattern = Option.bind (Store.get_at p.Peer.store ~path:(abs pattern)) (fun he -> Model.bytes_field he "expression") in
  (* bound before register: recorded, and it runs *)
  let e1 = lit 7L and e2 = lit 8L in
  Store.bind p.Peer.store ~path:(abs "app/r13/ja-expr") e1;
  rowb ~check "J ANTECEDENT: register with the expression bound -> 200" (reg "app/r13/ja" = 200);
  rowb ~check "J register records `expression` = the hash bound at expression_path" (recorded "app/r13/ja" = Some e1.Model.hash);
  row ~check "J the recorded expression runs" (call "app/r13/ja") ok200;
  (* rebound after register: another hash -> 403, the evaluator not invoked *)
  Store.bind p.Peer.store ~path:(abs "app/r13/ja-expr") e2;
  row ~check "J the binding rebound to another expression after register" (call "app/r13/ja") pd;
  rowb ~check "J CONTROL: register again (a handler's body is changed by register) -> 200" (reg "app/r13/ja" = 200);
  row ~check "J CONTROL: ... and the new expression runs" (call "app/r13/ja") ok200;
  (* an expression kind this peer cannot evaluate under a mismatched hash: the 403, not the 501 *)
  Store.bind p.Peer.store ~path:(abs "app/r13/ja-expr") (Model.make ~typ:"compute/lambda" (Cbor.Map []));
  row ~check "J rebound to an expression kind this peer cannot evaluate (hash differs)" (call "app/r13/ja") pd;
  (* unbound at register: none recorded; bound later -> 403 *)
  rowb ~check "J ANTECEDENT: register with expression_path unbound -> 200" (reg "app/r13/jc" = 200);
  rowb ~check "J register with expression_path unbound records no `expression`" (recorded "app/r13/jc" = None);
  row ~check "J still unbound: no runnable body" (call "app/r13/jc") (501, "unsupported_operation");
  Store.bind p.Peer.store ~path:(abs "app/r13/jc-expr") e1;
  row ~check "J bound after a register that recorded none" (call "app/r13/jc") pd;
  (* registered bound, then unbound: §6.1's no runnable body, unchanged *)
  Store.bind p.Peer.store ~path:(abs "app/r13/jd-expr") e1;
  ignore (reg "app/r13/jd");
  Store.unbind p.Peer.store ~path:(abs "app/r13/jd-expr");
  row ~check "J the recorded expression unbound after register" (call "app/r13/jd") (501, "unsupported_operation");
  (* the step order: the grant (step 1) before the expression (step 2) *)
  Store.bind p.Peer.store ~path:(abs "app/r13/je-expr") e1;
  ignore (reg "app/r13/je");
  Store.bind p.Peer.store ~path:(abs "app/r13/je-expr") e2;
  M1_rules.unbind_grant p "app/r13/je";
  row ~check "J grant absent AND the expression rebound -> the grant's 403 (step 1 first)" (call "app/r13/je") pd;
  (* the published system/handler block carries `expression` *)
  rowb ~check "J the published system/handler type declares `expression` (system/hash, optional)"
    (match List.assoc_opt "system/handler" Type_defs_data.core_types with
     | Some t -> (
         match Model.map_get t "fields" with
         | Some f -> Model.map_get f "expression" = Some (m [ ("type_ref", Cbor.Text "system/hash"); ("optional", Cbor.Bool true) ])
         | None -> false)
     | None -> false)

(* ── I -- open_connection_only through dispatch-outbound ──────────────────────────── *)
let i ~check =
  let cp = M1_k2.fresh '\x38' in
  let r = id '\x39' and q = id '\x3a' in
  let now = Peer.now_ms () in
  (* a root the target [t] minted for this peer: presented authority (§1.4), relaxing
     Dimension 4 to [t] *)
  let cred (t : Identity.t) =
    let root =
      Model.make ~typ:"system/capability/token"
        (m [ ("granter", Cbor.Bytes (h t)); ("grantee", Cbor.Bytes (h cp.Peer.identity));
             ("grants", Cbor.Array [ gr ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ]);
             ("created_at", Cbor.Uint now); ("expires_at", Cbor.Uint (Int64.add now 3_600_000L)) ])
    in
    [ ("reentry_capability", Model.to_cbor root);
      ("reentry_granters", Cbor.Array [ Model.to_cbor t.Identity.peer_entity ]);
      ("reentry_cap_signatures", Cbor.Array [ Model.to_cbor (Identity.sign_entity t root) ]) ]
  in
  let sent = ref [] in
  (* a session established with [r] (or not), its seam answering 200, failing, or timing out *)
  let conn ?(established = true) ?(seam = `Ok) () =
    let c = Peer.new_conn () in
    c.Peer.established <- established;
    c.Peer.remote_peer_id <- Some r.Identity.peer_id;
    let reply (env : Model.envelope) =
      sent := env :: !sent;
      let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
      { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params; included = [] }
    in
    (match seam with
     | `Ok ->
         c.Peer.outbound <- Some (fun env -> Some (reply env));
         c.Peer.outbound_within <- Some (fun env _ -> `Reply (reply env))
     | `Closed ->
         c.Peer.outbound <- Some (fun env -> sent := env :: !sent; None);
         c.Peer.outbound_within <- Some (fun env _ -> sent := env :: !sent; `Closed)
     | `Timeout -> c.Peer.outbound_within <- Some (fun env _ -> sent := env :: !sent; `Timeout)
     | `None -> ());
    c
  in
  let call ?(root_extra = []) c ~target extra =
    sent := [];
    let params =
      Model.make ~typ:"primitive/any"
        (m ([ ("target", Cbor.Text target); ("operation", Cbor.Text "echo"); ("value", m [ ("x", Cbor.Uint 1L) ]) ] @ extra))
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (m ([ ("operation", Cbor.Text "dispatch"); ("params", Model.to_cbor params) ] @ root_extra))
    in
    match Peer.validate_own_grant cp "system/validate/dispatch-outbound" with
    | None -> ((-1, "own grant did not validate"), 0)
    | Some own_grant ->
        let o = Peer.dispatch_outbound_handler cp c exec ~own_grant ~included:[] in
        ((o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code")), List.length !sent)
  in
  let mark = [ ("open_connection_only", Cbor.Bool true) ] in
  let third = "entity://" ^ q.Identity.peer_id ^ "/system/validate/echo" in
  let noc = (503, "no_open_connection") in
  (* rides a session established with the target *)
  row ~check "I marked, the target is the session's peer: rides the session" (fst (call (conn ()) ~target:"system/validate/echo" (cred r @ mark))) ok200;
  rowb ~check "I ... one frame sent" (snd (call (conn ()) ~target:"system/validate/echo" (cred r @ mark)) = 1);
  (* no session with the target: 503 no_open_connection, nothing sent *)
  let st, n = call (conn ()) ~target:third (cred q @ mark) in
  row ~check "I marked, no session established with the target (a third peer)" st noc;
  rowb ~check "I ... no frame sent, nothing dialed" (n = 0);
  let st, n = call (conn ()) ~target:third (cred q) in
  row ~check "I CONTROL: unmarked, the same third-peer target is sent on the session" st ok200;
  rowb ~check "I CONTROL: ... one frame sent" (n = 1);
  let st, n = call (conn ~established:false ()) ~target:"system/validate/echo" (cred r @ mark) in
  row ~check "I marked, the session with the target is not established" st noc;
  rowb ~check "I ... no frame sent" (n = 0);
  let st, n = call (conn ~seam:`None ()) ~target:"system/validate/echo" (cred r @ mark) in
  row ~check "I marked, no session at all (no seam)" st noc;
  rowb ~check "I ... no frame sent" (n = 0);
  row ~check "I CONTROL: unmarked, no seam" (fst (call (conn ~seam:`None ()) ~target:"system/validate/echo" (cred r)))
    (503, "service_unavailable");
  (* a send over the open session that fails answers as any send does *)
  let st, n = call (conn ~seam:`Closed ()) ~target:"system/validate/echo" (cred r @ mark) in
  row ~check "I marked, the send over the open session fails (closed)" st (503, "connection_broken");
  rowb ~check "I ... one frame sent, no resend" (n = 1);
  let st, n = call (conn ~seam:`Timeout ()) ~target:"system/validate/echo" (cred r @ mark @ [ ("deadline_ms", Cbor.Uint 50L) ]) in
  row ~check "I marked, the send over the open session times out" st (503, "recv_timeout");
  rowb ~check "I ... one frame sent, no resend" (n = 1);
  (* never on the wire *)
  let _ = call (conn ()) ~target:"system/validate/echo" (cred r @ mark) in
  rowb ~check "I the mark is never placed on the wire (not in the EXECUTE, not in its params)"
    (match !sent with
     | [ env ] ->
         Model.field env.Model.root "open_connection_only" = None
         && (match Option.map Model.of_cbor (Model.field env.Model.root "params") with
             | Some pe -> Model.field pe "open_connection_only" = None
             | None -> true)
     | _ -> false);
  (* an inbound EXECUTE starts a context without it, whatever it carries *)
  let st, n = call (conn ()) ~target:third ~root_extra:mark (cred q) in
  row ~check "I an inbound EXECUTE carrying open_connection_only (outside params) starts no marked context" st ok200;
  rowb ~check "I ... the third-peer send goes out" (n = 1);
  row ~check "I open_connection_only that is not a boolean"
    (fst (call (conn ()) ~target:"system/validate/echo" (cred r @ [ ("open_connection_only", Cbor.Text "yes") ])))
    (400, "invalid_params")

(* ── S5 -- §6.9a item 4: what the seed writes ────────────────────────────────────── *)
let s5 ~check =
  let p = Peer.create ~seed:(String.make 32 '\x3b') ~open_grants:false () in
  let pol k = Store.get_at p.Peer.store ~path:(M1_rules.abs p ("system/capability/policy/" ^ k)) in
  (match pol (Model.hex p.Peer.identity.Identity.identity_hash) with
   | Some owner ->
       rowb ~check "S5 the self-owner entry is the detached-signature shape (a token)"
         (String.equal owner.Model.typ "system/capability/token");
       rowb ~check "S5 the self-owner entry is written with its issuance record" (M1_k2.recorded p owner)
   | None -> (rowb ~check "S5 the self-owner entry is written" false; rowb ~check "S5 (no owner)" false));
  (match pol "default" with
   | Some d ->
       rowb ~check "S5 the default entry is the tree-as-trust-root shape (a policy-entry)"
         (String.equal d.Model.typ "system/capability/policy-entry");
       rowb ~check "S5 ... and has no issuance record (it is not a root that is presented)" (not (M1_k2.recorded p d))
   | None -> (rowb ~check "S5 the default entry is written" false; rowb ~check "S5 (no default)" false));
  let _, (tok, _) = M1_k2.handshake p (id '\x3c') in
  rowb ~check "S5 a token minted from the default entry at authenticate is recorded at its mint" (M1_k2.recorded p tok)

(* ── MT -- member types judges presence ──────────────────────────────────────────── *)
let mt ~check =
  let p = Peer.create ~seed:(String.make 32 '\x3d') ~open_grants:false ~conformance:true () in
  let c = id '\x3e' in
  let cc = establish p c in
  let k, ks = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ gr ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ "*" ] () ] () in
  let send without =
    let full =
      [ ("request_id", Cbor.Text "r13-mt"); ("uri", Cbor.Text "system/validate/echo"); ("operation", Cbor.Text "echo");
        ("params", Model.to_cbor (Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 1L) ])));
        ("author", Cbor.Bytes (h c)); ("audience", Cbor.Text p.Peer.local_peer); ("capability", Cbor.Bytes k.Model.hash) ]
    in
    let exec = Model.make ~typ:"system/protocol/execute" (m (List.filter (fun (key, _) -> not (List.mem key without)) full)) in
    let esig = Identity.sign_entity c exec in
    status_code (Peer.dispatch p cc { Model.root = exec; included = inc [ c.Identity.peer_entity; esig; k; ks; p.Peer.identity.Identity.peer_entity ] })
  in
  row ~check "MT CONTROL: the request with every member" (send []) ok200;
  List.iter
    (fun key -> row ~check (Printf.sprintf "MT an own request with no %s, re-signed" key) (send [ key ]) (400, "invalid_request"))
    [ "request_id"; "uri"; "operation"; "params" ]

(* ── RZ -- revoke.token's other zero spellings ───────────────────────────────────── *)
let rz ~check =
  let p = Peer.create ~seed:(String.make 32 '\x3f') ~open_grants:false () in
  let o = id '\x40' in
  let co = establish p o in
  let cov, covs = Peer.mint_token p ~grantee_hash:(h o) ~grants:[ gr ~handlers:[ "system/capability" ] ~operations:[ "revoke" ] ~resources:[ "*" ] () ] () in
  let revoke token_h = M1_rev4.send p co ~by:o ~cap_h:cov.Model.hash ~token_h [ cov; covs; p.Peer.identity.Identity.peer_entity ] in
  let ip = (400, "invalid_params") in
  row ~check "RZ revoke-request.token h''" (revoke "") ip;
  row ~check "RZ revoke-request.token h'00'" (revoke "\x00") ip;
  row ~check "RZ revoke-request.token 0x00 followed by 31 zero bytes (32 bytes)" (revoke (String.make 32 '\x00')) ip;
  row ~check "RZ revoke-request.token 0x00 followed by 33 zero bytes (34 bytes)" (revoke (String.make 34 '\x00')) ip;
  row ~check "RZ: the 33-byte ZERO_HASH itself (-C Am. 5 row 59)" (revoke (String.make 33 '\x00')) ip;
  row ~check "RZ CONTROL: a well-formed token naming no capability" (revoke ("\x00" ^ String.make 32 '\x61')) ok200

(* ── NM -- §5.4 at request: NEVER_MATCH is 400 invalid_path ──────────────────────── *)
let nm ~check =
  let p = M1_k2.fresh '\x41' in
  let c = id '\x42' in
  let cc = establish p c in
  let sc ?(excl = []) incl = m ([ ("include", M1_k2.text_arr incl) ] @ if excl = [] then [] else [ ("exclude", M1_k2.text_arr excl) ]) in
  let g ?(h_ex = []) ?(r_ex = []) ?(o_ex = []) ?(hs = [ "system/tree" ]) ?(rs = [ "app/*" ]) () =
    m [ ("handlers", sc ~excl:h_ex hs); ("operations", sc ~excl:o_ex [ "get" ]); ("resources", sc ~excl:r_ex rs) ]
  in
  let own = g () in
  let cap = Peer.mint_token p ~grantee_hash:(h c) ~grants:[ gr ~handlers:[ "system/capability" ] ~operations:[ "request" ] ~resources:[ "*" ] (); own ] () in
  let req grant = fst (M1_rev14.request p cc ~by:c ~cap [ grant ]) in
  let ivp = (400, "invalid_path") in
  row ~check "NM CONTROL: the caller's own grant" (req own) ok200;
  row ~check "NM */x as the resources include" (req (g ~rs:[ "*/x" ] ())) ivp;
  row ~check "NM */x appended to the resources exclude" (req (g ~r_ex:[ "*/x" ] ())) ivp;
  row ~check "NM */x as the handlers include" (req (g ~hs:[ "*/x" ] ())) ivp;
  row ~check "NM */x as a handlers exclude" (req (g ~h_ex:[ "*/x" ] ())) ivp;
  row ~check "NM CONTROL: /*/x appended to the exclude" (req (g ~r_ex:[ "/*/x" ] ())) ok200;
  row ~check "NM CONTROL: */x as an operations exclude (id-scope, not reached)" (req (g ~o_ex:[ "*/x" ] ())) ok200

(* ── V9 -- §7.3 One encoding at three sites ──────────────────────────────────────── *)
let v9 ~check =
  let digest = String.make 32 '\x66' in
  let nine = String.make 8 '\x80' ^ "\x01" in
  let ten1 = String.make 9 '\x80' ^ "\x01" and ten2 = String.make 9 '\x80' ^ "\x02" in
  let vectors =
    [ ("80x8 01 (nine bytes, minimal) || 32", nine ^ digest, `Unrun);
      ("80x9 01 (ten bytes) || 32", ten1 ^ digest, `Malformed);
      ("80x9 02 (ten bytes) || 32", ten2 ^ digest, `Malformed);
      ("80x9 02 (ten bytes) at a 33-byte total", ten2 ^ String.make 23 '\x66', `Malformed);
      ("80 00 (not minimal) || 32", "\x80\x00" ^ digest, `Malformed) ]
  in
  rowb ~check "V9 Varint.decode 80x8 01 is 2^56 in nine bytes"
    (match Varint.decode nine 0 with r -> r = (1 lsl 56, 9) | exception _ -> false);
  rowb ~check "V9 Varint.decode refuses ten bytes"
    (match Varint.decode ten1 0 with exception _ -> true | _ -> false);
  rowb ~check "V9 Varint.decode: a nine-byte value at or above 2^62 is read, not refused"
    (match Varint.decode (String.make 8 '\xff' ^ "\x7f") 0 with (v, 9) -> v > 0 | _ -> false | exception _ -> false);
  (* site 1: an included key, at the receive boundary *)
  let p = Peer.create ~seed:(String.make 32 '\x43') ~open_grants:false ~conformance:true () in
  let c = id '\x44' in
  let cc = establish p c in
  let e = Model.make ~typ:"primitive/any" (m [ ("v", Cbor.Uint 1L) ]) in
  let exec0 =
    Wire.make_execute ~request_id:"r13-v9" ~uri:"system/validate/echo" ~operation:"echo" ~params:Wire.empty_params ~author:(h c)
      ~audience:p.Peer.local_peer ()
  in
  let boundary key =
    let env = Cbor.Map [ (Cbor.Text "root", Model.to_cbor exec0); (Cbor.Text "included", Cbor.Map [ (Cbor.Bytes key, Model.to_cbor e) ]) ] in
    match Wire.envelope_of_frame (Cbor.encode env) with
    | _ -> (0, "admitted")
    | exception ex -> Wire.pre_admission_refusal ex
  in
  (* site 2: the EXECUTE's capability *)
  let as_capability cap_h = M1_rev11.wire p cc ~by:c ~cap_h [ p.Peer.identity.Identity.peer_entity ] in
  (* site 3: a carried link's parent *)
  let l = p.Peer.identity in
  let n = M1_rev11.now () in
  let as_parent ph =
    let leaf, ls =
      M1_rev11.tok ~extra:(present n @ [ (Cbor.Text "parent", Cbor.Bytes ph) ]) l (h c)
    in
    M1_rev11.wire p cc ~by:c ~cap_h:leaf.Model.hash [ leaf; ls; l.Identity.peer_entity ]
  in
  List.iter
    (fun (name, key, kind) ->
      let unrun = (400, "unsupported_content_hash_format") in
      row ~check ("V9 an included key " ^ name) (boundary key) (if kind = `Unrun then unrun else (400, "invalid_request"));
      row ~check ("V9 the EXECUTE's capability " ^ name) (as_capability key) (if kind = `Unrun then unrun else (400, "invalid_request"));
      row ~check ("V9 a carried link's parent " ^ name) (as_parent key) (if kind = `Unrun then unrun else denied))
    vectors

let r13 ~check =
  k1 ~check;
  k2 ~check;
  j ~check;
  i ~check;
  s5 ~check;
  mt ~check;
  rz ~check;
  nm ~check;
  v9 ~check
