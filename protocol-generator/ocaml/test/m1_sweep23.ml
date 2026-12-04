(* SWEEP-RECIPE-0.8.3.20-to-0.8.3.23 (tier M1) -- the local gate for R-u, R-v, R-x's
   codec partition, and Tranche A on this peer. R-x's wire table is test/m1_rx.ml.

   NO ORACLE CHECK SEES ANY OF THIS: no go oracle has 0.8.3.21-.23, and no oracle
   vector reaches an L2 cell. These checks are the gate. Every refusal row has a
   positive antecedent through the same call, and every check names the PLANT that
   must turn it red (each was planted in a scratch copy and seen to redden; see the
   recipe's SITES -- ocaml paragraphs). Called from selftest.ml, which counts every
   check against its floor. *)

open Entitycore_codec
open M1_rules

(* ── R-u — one peer-id per identity (0.8.3.21; §1.5, §3.6, §4.6 step 3, §4.7 step 7,
      §5.2, §5.4, §7.4) ──────────────────────────────────────────────────────────
   Arch's proposal-§4 cases (1)-(7) plus (8), each dispatch case at check_permission
   AND the §1.4 PD-2 gate. Replaces R-g and R-T (test/m1_rules.ml says which rows).
   PLANTS:
     U1 accept the SHA-256 form at hello (step 7 back to allocated_hash_type)
                                                    -> "(1) hello"
     U2 skip peers_scope_readable on exclude only   -> "(3) ... exclude Y SHA-256"
     U3 skip the target predicate                   -> "(2) ... target Y SHA-256"
     U4 keep a canonicalizing arm (include matched by key) -> "(4) include X SHA-256"
     U5 skip the form test in validate_absolute_path -> "(7)" rows (+ the wire row)
     U6 deny everything in peers_match              -> "(5)" and every ALLOW row *)

let ed448_sha = Peer_id.format { Peer_id.key_type = 0x02; hash_type = 0x01; digest = String.make 32 '\x01' }

let r_u ~check =
  let x = Identity.of_seed (String.make 32 '\x81') and y = Identity.of_seed (String.make 32 '\x82') in
  let fresh () = Peer.create ~seed ~open_grants:false () in
  let stored (p : Peer.t) (id : Identity.t) = Store.put_entity p.Peer.store id.Identity.peer_entity; p in
  (* ── the predicate, and derive_peer_id ── *)
  List.iter
    (fun (what, p, want) ->
      check ("R-u is_canonical_peer_id: " ^ what) (Capability.is_canonical_peer_id p = want))
    [ ("Ed25519 identity form", x.Identity.peer_id, true);
      ("Ed25519 SHA-256 form", sha256_form x, false);
      ("Ed448 SHA-256 form (its canonical)", ed448_sha, true);
      ("Ed448 identity form", Peer_id.format { Peer_id.key_type = 0x02; hash_type = 0x00; digest = String.make 57 '\x01' }, false);
      ("reserved key_type 0x04", Peer_id.format { Peer_id.key_type = 0x04; hash_type = 0x00; digest = String.make 32 '\x01' }, false);
      ("empty digest (does not decode, §7.4)", Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x00; digest = "" }, false);
      (* RE-POINTED 2026-10-05 (post-0.8.3.24 rev 1, X-5): 0xFE is allocated by §1.5's
         table, whatever this peer implements; in its declared form it is a peer-id. *)
      ("experimental 0xFE SHA-256 form (allocated by the table; X-5)",
       Peer_id.format { Peer_id.key_type = 0xfe; hash_type = 0x01; digest = String.make 32 '\x01' }, true);
      ("not Base58", "0OIl", false);
      ("*", "*", false) ];
  (* RE-POINTED 2026-10-05 (spec 0.8.3.24, SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24
     V-1): this row asserted the 40-byte derivation IS canonical. 0.8.3.24's
     in_declared_form also fixes the digest LENGTH (Ed25519: 32 B), so a 40-byte
     identity digest names no key. What the row was for -- the hash_type comes from the
     table, not the key size -- is still asserted; the canonicity half is inverted. *)
  check "R-u derive_peer_id(Ed25519, a 40-byte key): the form comes from the table (identity, 0x00), and the 40-byte digest is NOT a peer-id (0.8.3.24)"
    (match Peer_id.derive ~key_type:0x01 (String.make 40 '\x03') with
     | Some p -> (Peer_id.parse p).Peer_id.hash_type = 0x00 && not (Capability.is_canonical_peer_id p)
     | None -> false);
  (* ── (1) / (1b) the handshake, in-process through the connect handler ── *)
  let me = Identity.of_seed (String.make 32 '\x83') in
  let fresh_c () = (Peer.create ~seed:(String.make 32 '\x84') ~open_grants:false (), Peer.new_conn ()) in
  let run ?(included = fun _ -> []) (p, conn) op fields =
    let params =
      Model.make
        ~typ:(if op = "hello" then "system/protocol/connect/hello" else "system/protocol/connect/authenticate")
        (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) fields))
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.connect_handler p conn exec ~included:(included params) in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  let hello ?(pid = me.Identity.peer_id) ?(hfs = [ "ecfv1-sha256" ]) f =
    run f "hello"
      [ ("peer_id", Cbor.Text pid); ("nonce", Cbor.Bytes (String.make 32 '\x07'));
        ("protocols", text_arr [ "entity-core/1.0" ]); ("timestamp", Cbor.Uint 1_700_000_000_000L);
        ("hash_formats", text_arr hfs) ]
  in
  let auth ~sign ~pid ((_, conn) as f) =
    run f "authenticate"
      [ ("peer_id", Cbor.Text pid); ("public_key", Cbor.Bytes me.Identity.public_key); ("key_type", Cbor.Text "ed25519");
        ("nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ]
      ~included:(fun a -> inc ((if sign then [ Identity.sign_entity me a ] else []) @ [ me.Identity.peer_entity ]))
  in
  (* (1) PLANT U1. *)
  check "R-u (1) hello with an Ed25519 SHA-256-form peer_id -> 400 unsupported_key_type, not recorded as answered"
    (let ((_, conn) as f) = fresh_c () in
     hello ~pid:(sha256_form me) f = (400, "unsupported_key_type") && not conn.Peer.hello_done);
  (* (1) ordered at step 7: a hello that ALSO fails step 6 answers step 6. *)
  check "R-u (1) SHA-256-form peer_id AND no common hash format -> 400 incompatible_hash_format (step 6 first)"
    (hello ~pid:(sha256_form me) ~hfs:[ "ecfv1-sha384" ] (fresh_c ()) = (400, "incompatible_hash_format"));
  (* (1b) PLANT U1b: at §4.6 step 3's place, after the signature. *)
  check "R-u (1b) SIGNED authenticate, SHA-256-form peer_id for the signing key -> 400 unsupported_key_type, not established"
    (let ((_, conn) as f) = fresh_c () in
     hello f = (200, "") && auth ~sign:true ~pid:(sha256_form me) f = (400, "unsupported_key_type") && not conn.Peer.established);
  check "R-u (1b) UNSIGNED authenticate, SHA-256-form peer_id -> 401 authentication_failed (the signature step first)"
    (let f = fresh_c () in
     hello f = (200, "") && auth ~sign:false ~pid:(sha256_form me) f = (401, "authentication_failed"));
  check "R-u (1b) ANTECEDENT: signed authenticate, canonical peer_id -> 200"
    (let f = fresh_c () in
     hello f = (200, "") && auth ~sign:true ~pid:me.Identity.peer_id f = (200, ""));
  (* ── (2)-(5), (8): the `peers` match, at check_permission AND the PD-2 gate ── *)
  let permits (p : Peer.t) target ?excl incl =
    let exec =
      Wire.make_execute ~request_id:"ru" ~uri:("/" ^ target ^ "/app/x") ~operation:"get"
        ~params:Wire.empty_params ~author:caller.Identity.identity_hash ()
    in
    Capability.check_permission ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer exec
      (token_of [ peers_grant ?excl incl ]) ~handler_pattern:(abs p "system/tree")
    = Capability.Allow
  in
  let echo = "system/handler/system/validate/echo" in
  let echo_res = Cbor.Map [ (Cbor.Text "targets", text_arr [ echo ]) ] in
  let gate_admits (p : Peer.t) target ?excl incl =
    Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:target
      ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store
      ~handler_grant:
        (token_of [ peers_grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ echo ] ?excl incl ])
      ~resource:echo_res ~cred:None []
  in
  let both what p target ?excl incl ~want =
    check ("R-u " ^ what ^ " [check_permission]") (permits p target ?excl incl = want);
    check ("R-u " ^ what ^ " [PD-2 gate]") (gate_admits p target ?excl incl = want)
  in
  let xi = x.Identity.peer_id and yi = y.Identity.peer_id in
  (* (2) PLANT U3. Y's key recorded changes nothing. *)
  both "(2) include *, exclude Y; target Y SHA-256 (Y recorded) -> DENY"
    (stored (fresh ()) y) (sha256_form y) ~excl:[ yi ] [ "*" ] ~want:false;
  both "(2') include *; target X SHA-256 -> DENY" (stored (fresh ()) x) (sha256_form x) [ "*" ] ~want:false;
  (* (3) PLANT U2: an unreadable exclude must not carve out nobody. *)
  both "(3) received include *, exclude Y SHA-256; target Z canonical -> DENY"
    (stored (fresh ()) y) xi ~excl:[ sha256_form y ] [ "*" ] ~want:false;
  (* (3') its antecedent: the same grant with Y canonical admits Z. *)
  both "(3') include *, exclude Y canonical; target Z canonical -> ALLOW" (fresh ()) xi ~excl:[ yi ] [ "*" ] ~want:true;
  both "(3'') include *, exclude Y canonical; target Y -> DENY" (fresh ()) yi ~excl:[ yi ] [ "*" ] ~want:false;
  (* (4) PLANT U4: R-T's case 6, reversed. *)
  both "(4) include X SHA-256; target X canonical (X not recorded) -> DENY" (fresh ()) xi [ sha256_form x ] ~want:false;
  both "(4) include X SHA-256; target X canonical (X recorded) -> DENY" (stored (fresh ()) x) xi [ sha256_form x ] ~want:false;
  both "(4) include [X, X SHA-256]; target X -> DENY (the scope is unreadable)" (fresh ()) xi [ xi; sha256_form x ] ~want:false;
  (* (5) positive control, PLANT U6. *)
  both "(5) include X; target X, both canonical -> ALLOW" (fresh ()) xi [ xi ] ~want:true;
  (* (8) a path- or prefix-shaped value is not a peer-id: DENY for every target. *)
  let p8 = fresh () in
  List.iter
    (fun (tn, target) ->
      both ("(8) include abc/*; target " ^ tn ^ " -> DENY") p8 target [ "abc/*" ] ~want:false;
      both ("(8) include *, exclude /x/y; target " ^ tn ^ " -> DENY") p8 target ~excl:[ "/x/y" ] [ "*" ] ~want:false)
    [ ("X", xi); ("Y", yi); ("local", p8.Peer.local_peer) ];
  (* A non-text exclude member is not "*" or a peer-id either -- it used to be DROPPED by
     the scope parser, which made the exclude carve out nothing. Antecedent: (3'). *)
  let nontext_excl =
    Cbor.Map
      [ (Cbor.Text "handlers", scope [ "*" ]); (Cbor.Text "operations", scope [ "*" ]);
        (Cbor.Text "resources", scope [ "*"; "/*/*" ]);
        (Cbor.Text "peers", Cbor.Map [ (Cbor.Text "include", text_arr [ "*" ]); (Cbor.Text "exclude", Cbor.Array [ Cbor.Uint 42L ]) ]) ]
  in
  check "R-u include *, exclude [42] (not a text value); target X -> DENY [check_permission]"
    (let p = fresh () in
     Capability.check_permission ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer
       (Wire.make_execute ~request_id:"ru" ~uri:("/" ^ xi ^ "/app/x") ~operation:"get" ~params:Wire.empty_params
          ~author:caller.Identity.identity_hash ())
       (token_of [ nontext_excl ]) ~handler_pattern:(abs p "system/tree")
     = Capability.Deny);
  (* The PD-2 relaxation is a `peers` matcher too: a target-minted credential whose
     peers scope is spelled SHA-256 relaxes nothing; spelled canonically it relaxes. *)
  let p = fresh () in
  let me = p.Peer.identity in
  let cred_with peers_field =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         [ (Cbor.Text "granter", Cbor.Bytes x.Identity.identity_hash);
           (Cbor.Text "grantee", Cbor.Bytes me.Identity.identity_hash);
           (* Q-R R2 (2026-10-03): the grant carried ONLY `peers`; handlers / operations /
              resources are REQUIRED (.23 §3.6), so it was unreadable and relaxed nothing
              for that reason. Now well-typed; the rows still vary only `peers`. *)
           (Cbor.Text "grants",
            Cbor.Array
              [ Cbor.Map
                  ([ (Cbor.Text "handlers", scope [ "*" ]); (Cbor.Text "operations", scope [ "*" ]);
                     (Cbor.Text "resources", scope [ "*" ]) ]
                   @ peers_field) ]) ])
  in
  let carried c = inc [ me.Identity.peer_entity; x.Identity.peer_entity; Identity.sign_entity x c ] in
  let relax c =
    Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
      ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store
      ~handler_grant:(token_of [ grant ~handlers:[ "system/validate/echo" ] ~operations:[ "echo" ] ~resources:[ echo ] ])
      ~resource:echo_res ~cred:(Some c) (carried c)
  in
  let canon = cred_with [ (Cbor.Text "peers", scope [ xi ]) ] in
  let shaped = cred_with [ (Cbor.Text "peers", scope [ sha256_form x ]) ] in
  check "R-u PD-2 relaxation: a target-minted credential, peers [X] -> relaxes to X (antecedent)" (relax canon);
  ignore (stored p x);
  check "R-u PD-2 relaxation: the same credential, peers [X SHA-256] (X recorded) -> relaxes nothing" (not (relax shaped));
  (* ── (6) mint ── *)
  let caller_cap = token_of [ peers_grant [ "*" ] ] in
  let mint_grants peers =
    Cbor.Array
      [ Cbor.Map
          [ (Cbor.Text "handlers", scope [ "system/tree" ]); (Cbor.Text "operations", scope [ "get" ]);
            (Cbor.Text "resources", scope [ "app/*" ]); (Cbor.Text "peers", scope peers) ] ]
  in
  let mint op peers =
    let p = fresh () in
    no_policy p;
    let params =
      match op with
      | "configure" ->
          Model.make ~typ:"system/capability/policy-entry"
            (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text "default"); (Cbor.Text "grants", mint_grants peers) ])
      | "request" -> Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", mint_grants peers) ])
      | _ ->
          Model.make ~typ:"system/capability/delegate-request"
            (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes (held_parent p caller_cap).Model.hash); (Cbor.Text "grants", mint_grants peers) ])
    in
    let exec =
      Wire.make_execute ~request_id:"ru" ~uri:"system/capability" ~operation:op ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    let o = Peer.capability_handler p ~included:(inc [ held_parent p caller_cap ]) exec ~caller_cap:(Some caller_cap) in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  List.iter
    (fun op ->
      check ("R-u (6) " ^ op ^ " with a SHA-256-form peers value -> 400 unsupported_key_type")
        (mint op [ sha256_form x ] = (400, "unsupported_key_type"));
      check ("R-u (6) " ^ op ^ " with peers \"foo/*\" -> 400 invalid_request") (mint op [ "foo/*" ] = (400, "invalid_request"));
      check ("R-u (6) " ^ op ^ " with peers [X, \"/x/y\"] -> 400 invalid_request") (mint op [ xi; "/x/y" ] = (400, "invalid_request"));
      check ("R-u (6) " ^ op ^ " with peers [X, *] -> 200 (positive control)") (fst (mint op [ xi; "*" ]) = 200))
    [ "configure"; "request"; "delegate" ];
  (* ── (7) validate_absolute_path, PLANT U5 ── *)
  let lp = (fresh ()).Peer.local_peer and local_sha = sha256_form (fresh ()).Peer.identity in
  check "R-u (7) a resource target under a SHA-256-form first segment fails path_flex_ok"
    (not (Peer.path_flex_ok ("/" ^ sha256_form x ^ "/app/x")));
  check "R-u (7) ANTECEDENT: the same target under the canonical segment passes" (Peer.path_flex_ok ("/" ^ xi ^ "/app/x"));
  check "R-u (7) validate_absolute_path: the local peer's SHA-256 spelling fails, its canonical one passes"
    (not (Capability.validate_absolute_path ("/" ^ local_sha ^ "/system/tree"))
     && Capability.validate_absolute_path ("/" ^ lp ^ "/system/tree"));
  (* An Ed448 SHA-256-form segment is CANONICAL for its key type: not refused by form. *)
  check "R-u (7) an Ed448 SHA-256-form first segment is canonical -- not refused by the form arm"
    (not (Capability.non_canonical_peer_segment ("/" ^ ed448_sha ^ "/x")))

(* R-u (7) and gap (a) on the wire, UNAUTHENTICATED (cohort reconciliation R1,
   2026-10-02): §6.5 runs verify_request BEFORE dispatch_path, so an unsigned EXECUTE
   whose uri fails validate_absolute_path keeps its 401 -- as at HEAD -- and is not
   re-coded 400 invalid_path; nor is a SHA-256-form local segment the foreign-namespace
   invalid_request (it is not a valid path, so not a namespace). The 400 invalid_path
   answers for an AUTHENTICATED request are [r_recon]'s R1 rows. Over the R-x listener.
   PLANT R1 (the refusal moved back above verify_request) -> the three non-antecedent rows. *)
let r_u_wire ~check =
  let p, port = M1_rx.serve () in
  let exec_to uri rid =
    Wire.frame_of_envelope
      { Model.root =
          Model.make ~typ:"system/protocol/execute"
            (Cbor.Map
               [ (Cbor.Text "request_id", Cbor.Text rid); (Cbor.Text "uri", Cbor.Text uri);
                 (Cbor.Text "operation", Cbor.Text "get"); (Cbor.Text "params", Model.to_cbor Wire.empty_params) ]);
        included = [] }
  in
  let ask uri =
    let fd = M1_rx.dial port in
    let a = M1_rx.send fd (exec_to uri "ru-w") in
    (try Unix.close fd with _ -> ());
    (a.M1_rx.status, a.M1_rx.acode)
  in
  (* AMENDED by P-5 (post-0.8.3.23 proposal rev 1, operator-accepted 2026-10-03): the
     three invalid-path rows below asserted 401 (R1's order); PRE-ESTABLISHMENT they are
     now 400 invalid_path, evaluated before authentication. PLANT P5a -> these three. *)
  check "Q-5 pre-establishment wire: uri under the responder's SHA-256 form -> 400 invalid_path"
    (ask ("/" ^ sha256_form p.Peer.identity ^ "/system/tree") = (400, "invalid_path"));
  check "R-u (7) wire ANTECEDENT: the canonical uri reaches authentication -> 401 authentication_failed"
    (ask ("/" ^ p.Peer.local_peer ^ "/system/tree") = (401, "authentication_failed"));
  check "Q-5 pre-establishment wire: uri /foo/system/tree -> 400 invalid_path"
    (ask "/foo/system/tree" = (400, "invalid_path"));
  check "Q-5 pre-establishment wire: uri ./x -> 400 invalid_path"
    (ask "./x" = (400, "invalid_path"));
  (* The foreign-namespace gate still precedes authentication (§4.7) on a VALID path. *)
  check "R1 unauthenticated wire: uri under a FOREIGN canonical peer -> 400 invalid_request (§4.7, before auth)"
    (ask ("/" ^ (Identity.of_seed (String.make 32 '\x86')).Identity.peer_id ^ "/system/tree") = (400, "invalid_request"))

(* ── Cohort reconciliation (2026-10-02) ─────────────────────────────────────────
   R1 -- dispatch_path's invalid_path is taken AFTER verify_request; an AUTHENTICATED
   request with an invalid path is 400 invalid_path, never reaching resolution. Driven
   through [Peer.dispatch] with a signed EXECUTE and a verified capability (M1_rules.drive).
     PLANT R1' (drop the post-verdict refusal) -> the three "R1 authenticated" rows.
   R2 -- an ill-typed scope fails CLOSED in EVERY dimension. A received grant any of
   whose dimensions has a non-text include/exclude member, a non-array include/exclude
   or a non-map scope satisfies NO dispatch: at check_permission, the PD-2 gate and
   check_path_permission. (The text states it only for `peers` -- §5.2
   peers_scope_readable; the other three dimensions are the cohort's fail-closed
   extension, reported as a spec gap.) Each dimension x shape x site, plus the
   well-formed antecedent at each site.
     PLANT WF (Capability.grants_of_token stops filtering ill-formed grants) -> every
     handlers/operations/resources row whose shape used to be dropped. *)
let r_recon ~check =
  (* ── R1 ── *)
  let p = rd_peer () in
  (* RE-POINTED by Q-R R8 (2026-10-03): [drive] dispatched these on a FRESH, never-
     handshaken connection, so the ANTECEDENT's 404 was a signed pre-handshake request
     reaching handler resolution -- the defect R8 removes (it is now 401; m1_qr.ml's
     "R8 in-process: FRESH connection ..." row). [drive] now establishes the connection
     first, which is what "authenticated" always meant here; the answers are unchanged. *)
  let ask uri = drive p ~handlers:[ "*" ] ~ops:[ "get" ] uri "get" in
  check "R1 authenticated ANTECEDENT: canonical local uri, no handler -> 404 handler_not_found"
    (ask ("/" ^ p.Peer.local_peer ^ "/app/r1-none") = (404, "handler_not_found"));
  check "R1 authenticated: uri /foo/app/x -> 400 invalid_path" (ask "/foo/app/x" = (400, "invalid_path"));
  check "R1 authenticated: uri ./x -> 400 invalid_path" (ask "./x" = (400, "invalid_path"));
  check "R1 authenticated: uri under the local peer's SHA-256 form -> 400 invalid_path"
    (ask ("/" ^ sha256_form p.Peer.identity ^ "/app/x") = (400, "invalid_path"));
  (* ── R2 ── *)
  let x = Identity.of_seed (String.make 32 '\x87') in
  let xi = x.Identity.peer_id in
  let base = [ ("handlers", [ "*" ]); ("operations", [ "*" ]); ("resources", [ "*"; "/*/*" ]); ("peers", [ "*" ]) ] in
  let raw_grant ?bad () =
    Cbor.Map
      (List.map
         (fun (d, incl) ->
           ( Cbor.Text d,
             match bad with Some (bd, shape) when bd = d -> shape incl | _ -> scope incl ))
         base)
  in
  let echo = "system/handler/system/validate/echo" in
  let echo_res = Cbor.Map [ (Cbor.Text "targets", text_arr [ echo ]) ] in
  let fresh () = Peer.create ~seed ~open_grants:false () in
  let at_check_permission g =
    let p = fresh () in
    Capability.check_permission ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer
      (Wire.make_execute ~request_id:"r2" ~uri:("/" ^ xi ^ "/app/x") ~operation:"get" ~params:Wire.empty_params
         ~resource:(Cbor.Map [ (Cbor.Text "targets", text_arr [ "/" ^ xi ^ "/app/x" ]) ])
         ~author:caller.Identity.identity_hash ())
      (token_of [ g ]) ~handler_pattern:(abs p "system/tree")
    = Capability.Allow
  in
  let at_pd2 g =
    let p = fresh () in
    Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
      ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store ~handler_grant:(token_of [ g ])
      ~resource:echo_res ~cred:None []
  in
  let at_path_permission g =
    let p = fresh () in
    Capability.check_path_permission ~local_peer:p.Peer.local_peer ~operation:"get" ~path:(abs p "app/x")
      ~token:(token_of [ g ]) ~handler_pattern:(abs p "system/tree")
  in
  let sites = [ ("check_permission", at_check_permission); ("PD-2 gate", at_pd2); ("check_path_permission", at_path_permission) ] in
  List.iter
    (fun (sn, f) -> check ("R2 ANTECEDENT: a well-formed grant -> ALLOW [" ^ sn ^ "]") (f (raw_grant ())))
    sites;
  let shapes =
    [ ("exclude [7]", fun incl -> Cbor.Map [ (Cbor.Text "include", text_arr incl); (Cbor.Text "exclude", Cbor.Array [ Cbor.Uint 7L ]) ]);
      ("include + [7]", fun incl -> Cbor.Map [ (Cbor.Text "include", Cbor.Array (List.map (fun s -> Cbor.Text s) incl @ [ Cbor.Uint 7L ])) ]);
      ("exclude \"x\" (not an array)", fun incl -> Cbor.Map [ (Cbor.Text "include", text_arr incl); (Cbor.Text "exclude", Cbor.Text "x") ]);
      ("include \"*\" (not an array)", fun _ -> Cbor.Map [ (Cbor.Text "include", Cbor.Text "*") ]);
      ("scope 7 (not a map)", fun _ -> Cbor.Uint 7L) ]
  in
  List.iter
    (fun (d, _) ->
      List.iter
        (fun (shn, shape) ->
          List.iter
            (fun (sn, f) ->
              check (Printf.sprintf "R2 %s %s -> DENY [%s]" d shn sn) (not (f (raw_grant ~bad:(d, shape) ()))))
            sites)
        shapes)
    base;
  (* ── R3 (verify): mint refuses a `peers` side that is not an array, or a member that is
     not text, 400 invalid_request -- at configure, request and delegate. The text-valued
     rows are r_u's (6). PLANT M3 (mint_peers_refusal's two non-text arms -> None) ->
     these six rows. ── *)
  let caller_cap = token_of [ peers_grant [ "*" ] ] in
  let mint op peers_scope =
    let p = fresh () in
    let grants =
      Cbor.Array
        [ Cbor.Map
            [ (Cbor.Text "handlers", scope [ "system/tree" ]); (Cbor.Text "operations", scope [ "get" ]);
              (Cbor.Text "resources", scope [ "app/*" ]); (Cbor.Text "peers", peers_scope) ] ]
    in
    let params =
      match op with
      | "configure" ->
          Model.make ~typ:"system/capability/policy-entry"
            (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text "default"); (Cbor.Text "grants", grants) ])
      | "request" -> Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", grants) ])
      | _ ->
          Model.make ~typ:"system/capability/delegate-request"
            (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes (held_parent p caller_cap).Model.hash); (Cbor.Text "grants", grants) ])
    in
    let exec =
      Wire.make_execute ~request_id:"r3" ~uri:"system/capability" ~operation:op ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    let o = Peer.capability_handler p ~included:(inc [ held_parent p caller_cap ]) exec ~caller_cap:(Some caller_cap) in
    (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))
  in
  List.iter
    (fun op ->
      check ("R3 " ^ op ^ " with peers {include:[\"*\", 7]} -> 400 invalid_request")
        (mint op (Cbor.Map [ (Cbor.Text "include", Cbor.Array [ Cbor.Text "*"; Cbor.Uint 7L ]) ]) = (400, "invalid_request"));
      check ("R3 " ^ op ^ " with peers {include:[\"*\"], exclude:\"x\"} -> 400 invalid_request")
        (mint op (Cbor.Map [ (Cbor.Text "include", text_arr [ "*" ]); (Cbor.Text "exclude", Cbor.Text "x") ]) = (400, "invalid_request")))
    [ "configure"; "request"; "delegate" ]

(* ── R-v — hello.timestamp is REQUIRED; its value is never refused (0.8.3.22; §4.6,
      §4.7 step 4) ────────────────────────────────────────────────────────────────
   PLANTS:
     V1 make timestamp optional (absent -> 200)       -> "R-v absent"
     V2 refuse a timestamp of 0 or skewed              -> "R-v value ... admitted"
     V3 check it after protocols (step 5)              -> "R-v step 4 ... non-intersecting" *)

let r_v ~check =
  let me = Identity.of_seed (String.make 32 '\xb1') in
  let fresh () = (Peer.create ~seed:(String.make 32 '\xb0') ~open_grants:false (), Peer.new_conn ()) in
  let hello_with ?(set = []) ?(drop = []) () =
    let base =
      [ ("peer_id", Cbor.Text me.Identity.peer_id); ("nonce", Cbor.Bytes (Peer.random_bytes 32));
        ("protocols", text_arr [ "entity-core/1.0" ]); ("timestamp", Cbor.Uint (Peer.now_ms ())) ]
    in
    let kept = List.filter (fun (k, _) -> not (List.mem k drop) && not (List.mem_assoc k set)) base in
    Model.make ~typ:"system/protocol/connect/hello" (Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) (kept @ set)))
  in
  let run ?(included = []) (p, conn) op (params : Model.entity) =
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
    in
    let o = Peer.connect_handler p conn exec ~included in
    (o, (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code")))
  in
  let hello ?set ?drop f = snd (run f "hello" (hello_with ?set ?drop ())) in
  check "R-v absent -> 400 invalid_request" (hello ~drop:[ "timestamp" ] (fresh ()) = (400, "invalid_request"));
  List.iter
    (fun (what, v) ->
      check ("R-v " ^ what ^ " -> 400 invalid_request") (hello ~set:[ ("timestamp", v) ] (fresh ()) = (400, "invalid_request")))
    [ ("text \"1\"", Cbor.Text "1"); ("negative int -1", Cbor.Nint 0L); ("float 1.5", Cbor.Float 1.5);
      ("null", Cbor.Null); ("bytes", Cbor.Bytes "\x01") ];
  let year = Int64.mul 31_536_000L 1000L in
  List.iter
    (fun (what, v) ->
      check ("R-v value " ^ what ^ " -> admitted 200") (hello ~set:[ ("timestamp", Cbor.Uint v) ] (fresh ()) = (200, "")))
    [ ("0", 0L); ("2^63", Int64.min_int); ("2^64-1", -1L);
      ("a year ago", Int64.sub (Peer.now_ms ()) year); ("a year ahead", Int64.add (Peer.now_ms ()) year) ];
  check "R-v step 4 is both: no timestamp AND empty protocols -> 400 invalid_request"
    (hello ~set:[ ("protocols", text_arr []) ] ~drop:[ "timestamp" ] (fresh ()) = (400, "invalid_request"));
  check "R-v step 4 before step 5: no timestamp AND non-intersecting protocols -> 400 invalid_request"
    (hello ~set:[ ("protocols", text_arr [ "entity-core/9.9" ]) ] ~drop:[ "timestamp" ] (fresh ()) = (400, "invalid_request"));
  (* State before structure: established, then a hello with no timestamp -> 409. *)
  check "R-v state first: a second hello with no timestamp on an ESTABLISHED connection -> 409 connection_already_established"
    (let ((_, conn) as f) = fresh () in
     hello f = (200, "")
     && (let a =
           Model.make ~typ:"system/protocol/connect/authenticate"
             (Cbor.Map
                [ (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes me.Identity.public_key);
                  (Cbor.Text "key_type", Cbor.Text "ed25519");
                  (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
         in
         snd (run ~included:(inc [ Identity.sign_entity me a; me.Identity.peer_entity ]) f "authenticate" a) = (200, ""))
     && hello ~drop:[ "timestamp" ] f = (409, "connection_already_established"));
  List.iter
    (fun k ->
      check ("R-v the optional list " ^ k ^ " present and not a text array -> 400 invalid_request")
        (hello ~set:[ (k, Cbor.Text "x") ] (fresh ()) = (400, "invalid_request")))
    [ "compression"; "encryption"; "hash_formats"; "key_types" ];
  check "R-v our hello response carries an unsigned timestamp"
    (let o, _ = run (fresh ()) "hello" (hello_with ()) in
     Model.uint_field o.Peer.result "timestamp" <> None);
  (* Half-open ping (0.8.3.22): 501 from a responder that does not implement ping. Verified, not changed. *)
  check "R-v half-open ping -> 501 unsupported_operation"
    (let f = fresh () in
     hello f = (200, "") && snd (run f "ping" (hello_with ())) = (501, "unsupported_operation"))

(* ── R-x — the codec partition: does-not-decode is NOT the non-canonical class;
      every member IS. PLANT X2 (let a non-minimal head decode) is caught HERE, by the
      member-name pin, with the re-encode compare intact (the compare alone also
      refuses it with the right code, so the class rows and the wire table see X2 only
      with the compare ALSO removed, X2a -- go's finding, reproduced). PLANT X3 (the
      walk does not note a tag wrapping the whole frame) is likewise caught by
      selftest's "tag-reject bare" (the exception's identity), and on the wire only as
      X3a. PLANT X4 (drop the compare) SURVIVES here, and that is the design rather
      than a missing row: this walk names every member the compare could catch, so the
      compare is a backstop no input reaches. X2a/X3a show it is live. *)

let r_x_codec ~check =
  let cls s =
    match Cbor.decode s with
    | _ -> `Ok
    | exception (Cbor.Tag_rejected | Cbor.Non_canonical _) -> `Nc
    | exception Cbor.Decode_error _ -> `Bad
    | exception _ -> `Other
  in
  List.iter
    (fun (what, b, want) ->
      check
        ("R-x codec: " ^ what ^ " -> " ^ (match want with `Nc -> "non-canonical" | `Bad -> "does not decode" | _ -> "?"))
        (cls b = want))
    [ ("non-minimal uint 18 05", "\x18\x05", `Nc);
      ("non-minimal nint 38 05", "\x38\x05", `Nc);
      ("non-minimal length 78 01 61", "\x78\x01a", `Nc);
      ("indefinite array 9f 01 ff", "\x9f\x01\xff", `Nc);
      ("indefinite text 7f 61 61 ff", "\x7f\x61a\xff", `Nc);
      ("keys out of order {bb, a}", "\xa2\x62bb\x01\x61a\x02", `Nc);
      ("duplicate key", "\xa2\x61a\x01\x61a\x02", `Nc);
      ("tag 0", "\xc0\x60", `Nc);
      ("tag with a non-minimal argument d8 01", "\xd8\x01\x60", `Nc);
      ("float 1.0 as fa", "\xfa\x3f\x80\x00\x00", `Nc);
      ("NaN payload f9 7e01", "\xf9\x7e\x01", `Nc);
      ("negative NaN f9 fe00", "\xf9\xfe\x00", `Nc);
      ("unassigned simple value f0", "\xf0", `Nc);
      ("undefined f7", "\xf7", `Nc);
      ("two-byte simple 32 f8 20", "\xf8\x20", `Nc);
      (* AMENDED by P-6 (post-0.8.3.23 proposal rev 1, 2026-10-03): was `Bad ("unsure, as
         go"); RFC 8949 well-formedness puts invalid UTF-8 on the non-canonical side. *)
      ("invalid UTF-8 (P-6: well-formed, not ECF)", "\x61\xff", `Nc);
      ("truncated text", "\x62a", `Bad);
      ("reserved additional info 0x1c", "\x1c", `Bad);
      ("lone break ff", "\xff", `Bad);
      ("simple value < 32 in f8", "\xf8\x10", `Bad);

      ("trailing bytes", "\x01\x01", `Bad);
      ("indefinite text with a byte-string chunk", "\x7f\x41a\xff", `Bad);
      ("tag then truncation", "\xc0\x62a", `Bad);
      ("non-minimal head then truncation", "\x82\x18\x05\x62a", `Bad);
      ("array count beyond the input", "\x9b\x00\x00\x00\x01\x00\x00\x00\x00", `Bad);
      ("indefinite array never closed", "\x9f\x01", `Bad) ];
  List.iter
    (fun (what, b) -> check ("R-x codec ANTECEDENT: canonical " ^ what ^ " decodes") (cls b = `Ok))
    [ ("1.0 as f9 3c00", "\xf9\x3c\x00"); ("sorted map {a, bb}", "\xa2\x61a\x02\x62bb\x01"); ("null", "\xf6");
      ("NaN f9 7e00", "\xf9\x7e\x00"); ("2^64-1", "\x1b\xff\xff\xff\xff\xff\xff\xff\xff") ];
  (* The walk NAMES each member (go's cbor_test pins, ported). With the re-encode
     compare intact, a plant that stops the walk seeing a member (X2) still answers
     the class through the compare -- only a pin on the NAME sees it. *)
  List.iter
    (fun (what, b, member) ->
      check ("R-x codec member named: " ^ what)
        (match Cbor.decode b with _ -> false | exception Cbor.Non_canonical m -> m = member | exception _ -> false))
    [ ("18 05 -> non-minimal", "\x18\x05", "non-minimal integer or length argument");
      ("9f 01 ff -> indefinite", "\x9f\x01\xff", "indefinite length");
      ("{bb, a} -> out of order", "\xa2\x62bb\x01\x61a\x02", "map keys out of order");
      ("{a, a} -> duplicate", "\xa2\x61a\x01\x61a\x02", "duplicate map key");
      ("fa 3f800000 -> non-shortest float", "\xfa\x3f\x80\x00\x00", "non-shortest or non-canonical float");
      ("f7 -> undefined", "\xf7", "undefined (simple 23)");
      ("f0 -> unassigned simple", "\xf0", "unassigned simple value") ];
  check "R-x salvage: a request_id under a tag wrapping the WHOLE frame is recovered"
    (Wire.salvage_request_id
       ("\xd9\xd9\xf7"
       ^ Cbor.encode (Cbor.Map [ (Cbor.Text "root", Cbor.Map [ (Cbor.Text "data", Cbor.Map [ (Cbor.Text "request_id", Cbor.Text "q") ]) ]) ]))
     = Some "q");
  check "R-x pre-admission: a Non_canonical member maps to 400 non_canonical_ecf"
    (Wire.pre_admission_refusal (Cbor.Non_canonical "x") = (400, "non_canonical_ecf"))

(* ── Tranche A — the 28 L2 check_path_permission cells, driven IN-PROCESS ─────────
   At this peer's check_path_permission (Capability.check_path_permission). Not a spec
   rule and not a wire run: no oracle vector reaches an L2 cell at the pinned set.

   SHAPE (recipe). One grant; the two dimensions not under test carry ["*"] and admit
   the probe; the dimension under test carries the operand as its include (IN), or
   include ["*"] plus the operand as its exclude (GX). A DENY arm and a POSITIVE arm.

   EVERY EXPECTED ANSWER WAS DERIVED FROM THE TEXT BEFORE THE TABLE RAN: §6.3
   check_path_permission -> §5.2 matches_scope / scope_value_matches -> §5.4
   canonicalize + matches_pattern (handlers, resources: path-scope) or the §5.2
   id-scope grammar (operations: literal, bare *, trailing /* literal segment-prefix,
   NO §5.4 transforms). Frame L = local peer; F = a second canonical peer-id.
   Default probe: handler system/tree, operation get, path /L/app/notes/a.

   ONE-ARM CELLS -- an arm that cannot exist is not invented; the cell counts as one:
     *-IN-NEVER_MATCH  the include canonicalizes to NEVER_MATCH; matches_pattern is
                       false on either operand: admits nothing, no positive arm.
     *-GX-NEVER_MATCH  an unmatchable PATH-scope exclude excludes everything (§5.2
                       matches_scope, 0.8.2.21): no positive arm.
     OPE-IN-bareS      id-scope bare * matches every value: no deny arm.
     OPE-GX-bareS      include * minus exclude * is empty, and id-scope has nothing
                       wider than *: no positive arm.
   HAN-GX-bareS / RES-GX-bareS keep TWO arms, but the positive arm WIDENS the include
   to /*/*: under include ["*"] both sides canonicalize to /L/* and no positive arm
   exists. Bare * is /L/* (§5.4), so a FOREIGN subject is admitted by /*/* and not
   carved out by the * exclude -- the discriminating fact of the cell.
   28 cells, 50 arms (22 two-arm + 6 one-arm). Same table as the go vanguard; each row
   was re-derived here before it was compared.
   PLANTS:
     A1 drop the exclude test on one dimension (A1h handlers, A1o operations, A1r
        resources)                                -> every GX deny on that dimension
     A2 canonicalize `operations` as a path       -> OPE-IN-path-formstring (deny),
                                                      OPE-GX-path-formstring (positive)
     A3 matches_pattern treats NEVER_MATCH as *   -> HAN-IN-NEVER_MATCH, RES-IN-NEVER_MATCH *)

type ta_arm = { want : bool; value : string; widen : string list option; why : string }
type ta_cell = { id : string; dim : string; gx : bool; operand : string; one_arm : string; arms : ta_arm list }

let ta_cells l f =
  let abs p = "/" ^ l ^ "/" ^ p and foreign p = "/" ^ f ^ "/" ^ p in
  let a ?widen want value why = { want; value; widen; why } in
  let cell ?(gx = false) ?(one_arm = "") id dim operand arms = { id; dim; gx; operand; one_arm; arms } in
  let d = false and y = true in
  [ (* handlers (path-scope; the value is handler_pattern, canonicalized to /L/...) *)
    cell "L2-HAN-IN-concrete" "handlers" "system/tree"
      [ a d "system/capability" "/L/system/capability != /L/system/tree"; a y "system/tree" "exact after canonicalization" ];
    cell "L2-HAN-IN-trailingS" "handlers" "system/*"
      [ a d "app/notes" "/L/app/notes lacks prefix /L/system/"; a y "system/tree" "has prefix /L/system/" ];
    cell "L2-HAN-IN-Sinterior" "handlers" "/*/system/tree"
      [ a d "system/capability" "rest system/capability != system/tree"; a y "system/tree" "peer stripped; rest matches" ];
    cell "L2-HAN-IN-bareS" "handlers" "*"
      [ a d (foreign "system/tree") "bare * is /L/*, not universal"; a y "system/tree" "/L/system/tree under /L/*" ];
    cell "L2-HAN-IN-NEVER_MATCH" "handlers" "*/system/tree" ~one_arm:"include is NEVER_MATCH: admits nothing"
      [ a d "system/tree" "matches_pattern false on NEVER_MATCH" ];
    cell "L2-HAN-GX-concrete" "handlers" "system/tree" ~gx:true
      [ a d "system/tree" "excluded exactly"; a y "system/capability" "not the excluded handler" ];
    cell "L2-HAN-GX-trailingS" "handlers" "system/*" ~gx:true
      [ a d "system/tree" "under the excluded subtree"; a y "app/notes" "outside /L/system/" ];
    cell "L2-HAN-GX-Sinterior" "handlers" "/*/system/tree" ~gx:true
      [ a d "system/tree" "any peer's system/tree excluded"; a y "system/capability" "rest != system/tree" ];
    cell "L2-HAN-GX-bareS" "handlers" "*" ~gx:true
      [ a d "system/tree" "exclude /L/* covers every local handler";
        a ~widen:[ "/*/*" ] y (foreign "system/tree") "include WIDENED to /*/*; /L/* does not exclude /F/..." ];
    cell "L2-HAN-GX-NEVER_MATCH" "handlers" "*/system/tree" ~gx:true ~one_arm:"an unmatchable exclude excludes everything"
      [ a d "system/capability" "even a handler the spelling does not name" ];
    (* operations (id-scope) *)
    cell "L2-OPE-IN-literal" "operations" "get" [ a d "put" "put != get"; a y "get" "get == get" ];
    cell "L2-OPE-IN-trailingS" "operations" "compute/*"
      [ a d "compute" "lacks the literal prefix compute/"; a y "compute/apply" "literal segment-prefix" ];
    cell "L2-OPE-IN-bareS" "operations" "*" ~one_arm:"bare * matches every value: no deny arm" [ a y "get" "bare *" ];
    cell "L2-OPE-IN-path-formstring" "operations" "/*/get"
      [ a d "get" "F40: /*/get is a literal, not get"; a y "/*/get" "the literal equals itself" ];
    cell "L2-OPE-GX-literal" "operations" "put" ~gx:true [ a d "put" "excluded literally"; a y "get" "get != put" ];
    cell "L2-OPE-GX-trailingS" "operations" "compute/*" ~gx:true
      [ a d "compute/apply" "under the excluded prefix"; a y "compute" "lacks compute/, not excluded" ];
    cell "L2-OPE-GX-bareS" "operations" "*" ~gx:true ~one_arm:"* minus * is empty; nothing wider than *"
      [ a d "get" "bare * excludes every value" ];
    cell "L2-OPE-GX-path-formstring" "operations" "/*/get" ~gx:true
      [ a d "/*/get" "the literal excludes only itself"; a y "get" "F40: /*/get does NOT exclude get" ];
    (* resources (path-scope; the subject path is canonicalized) *)
    cell "L2-RES-IN-concrete" "resources" "app/notes/a"
      [ a d (abs "app/notes/b") "!= /L/app/notes/a"; a y (abs "app/notes/a") "exact" ];
    cell "L2-RES-IN-trailingS" "resources" "app/notes/*"
      [ a d (abs "app/other/a") "lacks /L/app/notes/"; a y (abs "app/notes/a") "has /L/app/notes/" ];
    cell "L2-RES-IN-Sinterior" "resources" "/*/app/notes/a"
      [ a d (abs "app/notes/b") "rest != app/notes/a"; a y (foreign "app/notes/a") "any peer: rest matches" ];
    cell "L2-RES-IN-bareS" "resources" "*"
      [ a d (foreign "app/notes/a") "bare * is /L/*"; a y (abs "app/notes/a") "under /L/*" ];
    cell "L2-RES-IN-NEVER_MATCH" "resources" "*/app/notes/a" ~one_arm:"include is NEVER_MATCH: admits nothing"
      [ a d (abs "app/notes/a") "matches_pattern false on NEVER_MATCH" ];
    cell "L2-RES-GX-concrete" "resources" "app/notes/a" ~gx:true
      [ a d (abs "app/notes/a") "excluded exactly"; a y (abs "app/notes/b") "sibling not excluded" ];
    cell "L2-RES-GX-trailingS" "resources" "app/notes/*" ~gx:true
      [ a d (abs "app/notes/a") "under the excluded subtree"; a y (abs "app/other/a") "outside /L/app/notes/" ];
    cell "L2-RES-GX-Sinterior" "resources" "/*/app/notes/a" ~gx:true
      [ a d (abs "app/notes/a") "any peer's app/notes/a excluded"; a y (abs "app/notes/b") "rest != app/notes/a" ];
    cell "L2-RES-GX-bareS" "resources" "*" ~gx:true
      [ a d (abs "app/notes/a") "exclude /L/* covers every local path";
        a ~widen:[ "/*/*" ] y (foreign "app/notes/a") "include WIDENED to /*/*; /L/* does not exclude /F/..." ];
    cell "L2-RES-GX-NEVER_MATCH" "resources" "*/app/notes/a" ~gx:true ~one_arm:"an unmatchable exclude excludes everything"
      [ a d (abs "app/other/a") "even a path the spelling does not name" ] ]

let tranche_a ~check =
  let l = (Identity.of_seed (String.make 32 '\xa0')).Identity.peer_id in
  let f = (Identity.of_seed (String.make 32 '\xa1')).Identity.peer_id in
  let cells = ta_cells l f in
  let ids = List.map (fun c -> c.id) cells in
  let arms = List.fold_left (fun n c -> n + List.length c.arms) 0 cells in
  check "Tranche A: the table IS the 28 L2 cells, 50 arms, one-arm reasons match"
    (List.length cells = 28 && List.length (List.sort_uniq compare ids) = 28 && arms = 50
     && List.for_all (fun c -> (c.one_arm <> "") = (List.length c.arms = 1)) cells);
  (* /L/... and /F/... in a check's name, not 46-character peer-ids. *)
  let pretty v =
    let swap id tag v =
      let pre = "/" ^ id ^ "/" in
      if Capability.starts_with ~prefix:pre v then "/" ^ tag ^ "/" ^ String.sub v (String.length pre) (String.length v - String.length pre)
      else v
    in
    swap f "F" (swap l "L" v)
  in
  let sc incl excl =
    Cbor.Map ((Cbor.Text "include", text_arr incl) :: (if excl = [] then [] else [ (Cbor.Text "exclude", text_arr excl) ]))
  in
  List.iter
    (fun c ->
      List.iter
        (fun a ->
          let incl, excl = if c.gx then ([ "*" ], [ c.operand ]) else ([ c.operand ], []) in
          let incl = Option.value ~default:incl a.widen in
          let dim d = if d = c.dim then sc incl excl else sc [ "*" ] [] in
          let token =
            token_of
              [ Cbor.Map
                  [ (Cbor.Text "handlers", dim "handlers"); (Cbor.Text "resources", dim "resources");
                    (Cbor.Text "operations", dim "operations") ] ]
          in
          let handler = if c.dim = "handlers" then a.value else "system/tree" in
          let operation = if c.dim = "operations" then a.value else "get" in
          let path = if c.dim = "resources" then a.value else "/" ^ l ^ "/app/notes/a" in
          let got = Capability.check_path_permission ~local_peer:l ~operation ~path ~token ~handler_pattern:handler in
          check
            (Printf.sprintf "Tranche A %s [%s] operand %S value %S -> %s (%s)" c.id
               (if a.want then "positive" else "deny") c.operand
               (pretty a.value)
               (if a.want then "ALLOW" else "DENY") a.why)
            (got = a.want))
        c.arms)
    cells

(* ── R-CA — §5.5a grant_subset constraint/allowance attenuation (spec 0.8.3.23,
      `grant_subset(child_grant, parent_grant, local_peer_id)`, after the four scope
      dimensions) ──────────────────────────────────────────────────────────────────
   constraints: parent/child default {} and MUST be maps (non-map -> false); every
   PARENT key present in the child, byte-equal. allowances: default {} and MUST be maps;
   every CHILD key present in the parent, byte-equal. Before this row the peer carried
   neither field into its grant record, so every refusal row below was ACCEPTED.
   Driven through BOTH callers of the one [Capability.grant_subset]: the chain walk
   (verify_capability_chain -> is_attenuated, a real signed 2-link chain) and the mint
   subset check (capability_handler `request` and `delegate` -> mint_bounded).
   A present NULL reads as absent (§1 "SHOULD treat as equivalent to absent for
   application logic"; §5.2 "checks are skipped when the field is null").
   PLANTS:
     CA1 drop the constraint loop            -> "dropped" and "changed" constraint rows
     CA2 drop the allowance loop             -> "added" and "changed" allowance rows
     CA3 read a non-map as {} (not false)    -> the four "non-map" rows *)
let r_ca ~check =
  let unexpected = ref false in
  let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l) in
  let grant_with ?c ?a () =
    Cbor.Map
      ([ (Cbor.Text "handlers", scope [ "*" ]); (Cbor.Text "operations", scope [ "*" ]);
         (Cbor.Text "resources", scope [ "/*/*" ]) ]
       @ (match c with Some v -> [ (Cbor.Text "constraints", v) ] | None -> [])
       @ (match a with Some v -> [ (Cbor.Text "allowances", v) ] | None -> []))
  in
  (* chain path: root(local -> X, [parent]) <- child(X -> local, [child]) *)
  let local = Identity.of_seed (String.make 32 '\x91') in
  let other = Identity.of_seed (String.make 32 '\x92') in
  let x_e = peer_entity_as ~key_type:"ed25519" other in
  let tok ~granter ~grantee ?parent g =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes granter); (Cbor.Text "grantee", Cbor.Bytes grantee);
            (Cbor.Text "grants", Cbor.Array [ g ]) ]
          @ match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> []))
  in
  let at_chain child_g parent_g =
    let root = tok ~granter:local.Identity.identity_hash ~grantee:x_e.Model.hash parent_g in
    let child = tok ~granter:x_e.Model.hash ~grantee:local.Identity.identity_hash ~parent:root.Model.hash child_g in
    let i = inc [ root; x_e; local.Identity.peer_entity; Identity.sign_entity local root; sign_as other x_e child ] in
    Capability.verify_capability_chain ~local_peer:local.Identity.peer_id ~store:(Store.create ()) child i
    = Capability.Allow
  in
  let at_mint op child_g parent_g =
    let p = Peer.create ~seed ~open_grants:false () in
    no_policy p;
    let caller_cap = token_of [ parent_g ] in
    let grants = Cbor.Array [ child_g ] in
    let params =
      if op = "request" then Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", grants) ])
      else
        Model.make ~typ:"system/capability/delegate-request"
          (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes (held_parent p caller_cap).Model.hash); (Cbor.Text "grants", grants) ])
    in
    let exec =
      Wire.make_execute ~request_id:"ca" ~uri:"system/capability" ~operation:op ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    let o = Peer.capability_handler p ~included:(inc [ held_parent p caller_cap ]) exec ~caller_cap:(Some caller_cap) in
    if o.Peer.status = 200 then true
    else (
      (* a refusal must be THIS refusal, not some other one. AMENDED by P-2
         (post-0.8.3.23 proposal rev 1, 2026-10-03): a REQUESTED grant whose
         constraints / allowances is present, not null and not a map is 400
         invalid_request before the subset bound; only real excess is 403. *)
      let child_ill_typed =
        List.exists
          (fun k -> match Model.map_get child_g k with None | Some Cbor.Null | Some (Cbor.Map _) -> false | Some _ -> true)
          [ "constraints"; "allowances" ]
      in
      let want = if child_ill_typed then (400, "invalid_request") else (403, "scope_exceeds_authority") in
      if not ((o.Peer.status, Option.value ~default:"" (Model.text_field o.Peer.result "code")) = want) then (
        Printf.printf "R-CA %s: unexpected refusal %d\n" op o.Peer.status;
        unexpected := true);
      false)
  in
  let sites = [ ("chain", at_chain); ("request", at_mint "request"); ("delegate", at_mint "delegate") ] in
  let one = Cbor.Uint 1L and two = Cbor.Uint 2L in
  let rows =
    (* name, child grant, parent grant, expected-accept *)
    [ ("ANTECEDENT: none on either side -> accept", grant_with (), grant_with (), true);
      ("ANTECEDENT: child carries parent's constraints byte-equal -> accept",
       grant_with ~c:(m [ ("a", one) ]) (), grant_with ~c:(m [ ("a", one) ]) (), true);
      ("ANTECEDENT: child ADDS a constraint key (narrows) -> accept",
       grant_with ~c:(m [ ("a", one); ("b", two) ]) (), grant_with ~c:(m [ ("a", one) ]) (), true);
      ("ANTECEDENT: child allowances a subset of parent's -> accept",
       grant_with ~a:(m [ ("x", one) ]) (), grant_with ~a:(m [ ("x", one); ("y", two) ]) (), true);
      ("ANTECEDENT: child drops ALL parent allowances -> accept",
       grant_with (), grant_with ~a:(m [ ("x", one) ]) (), true);
      ("NULL constraints/allowances on the child read as absent -> accept",
       grant_with ~c:Cbor.Null ~a:Cbor.Null (), grant_with (), true);
      ("NULL constraints/allowances on the parent read as absent -> accept",
       grant_with (), grant_with ~c:Cbor.Null ~a:Cbor.Null (), true);
      ("child DROPS a parent constraint -> refuse", grant_with (), grant_with ~c:(m [ ("a", one) ]) (), false);
      ("child drops a parent constraint, keeps another -> refuse",
       grant_with ~c:(m [ ("b", one) ]) (), grant_with ~c:(m [ ("a", one); ("b", one) ]) (), false);
      ("child CHANGES a constraint value -> refuse",
       grant_with ~c:(m [ ("a", two) ]) (), grant_with ~c:(m [ ("a", one) ]) (), false);
      ("child changes a constraint value 1 -> 1.0 (not byte-equal) -> refuse",
       grant_with ~c:(m [ ("a", Cbor.Float 1.0) ]) (), grant_with ~c:(m [ ("a", one) ]) (), false);
      ("child ADDS an allowance -> refuse", grant_with ~a:(m [ ("x", one) ]) (), grant_with (), false);
      ("child adds an allowance key the parent lacks -> refuse",
       grant_with ~a:(m [ ("x", one); ("z", one) ]) (), grant_with ~a:(m [ ("x", one) ]) (), false);
      ("child CHANGES an allowance value -> refuse",
       grant_with ~a:(m [ ("x", two) ]) (), grant_with ~a:(m [ ("x", one) ]) (), false);
      ("non-map constraints on the CHILD -> refuse", grant_with ~c:(Cbor.Uint 7L) (), grant_with (), false);
      ("non-map constraints on the PARENT -> refuse", grant_with (), grant_with ~c:(Cbor.Text "x") (), false);
      ("non-map allowances on the CHILD -> refuse", grant_with ~a:(Cbor.Array []) (), grant_with (), false);
      ("non-map allowances on the PARENT -> refuse", grant_with (), grant_with ~a:(Cbor.Uint 7L) (), false) ]
  in
  List.iter
    (fun (name, cg, pg, want) ->
      List.iter
        (fun (sn, f) ->
          unexpected := false;
          let got = f cg pg in
          (* a refusal with the wrong code is a red row, not a printed line *)
          check (Printf.sprintf "R-CA %s [%s]" name sn) (got = want && not !unexpected))
        sites)
    rows
