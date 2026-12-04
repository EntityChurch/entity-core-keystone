(* SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 (tier M1) -- the local gate for the
   post-0.8.3.23 proposal, DRAFT revision 1 (2026-10-03): Q-7 (P-7), Q-3 (P-3), Q-1/Q-2
   (P-1 re-confirmed, P-2), Q-5 (P-5), Q-6 (P-6), Q-8 (P-8). Q-4 (P-4) is NOT BUILT on
   this peer: it has no initiator (no outbound dial anywhere; see the recipe's ocaml
   SITES for the grep).

   NO ORACLE CHECK SEES ANY OF THIS: the pinned 797-check set predates the proposal.
   These rows are the evidence. Wire answers are driven over a real socket (the
   [M1_rx.serve] listener, the same one bin/host.ml runs); rows that need an ESTABLISHED
   connection drive [Peer.dispatch] on a connection that went through a real hello +
   authenticate, which is the call the transport makes. Every row names the PLANT that
   must turn it red; each plant was run in a per-run scratch copy (recipe SITES). Called
   from selftest.ml, which counts every check against its floor. *)

open Entitycore_codec
open M1_rules

let code_of (o : Peer.outcome) =
  (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))

(* Nesting depth of a VALUE, counted as P-7 counts it: each array and map one level, a
   scalar none, the outermost item depth 1. (A decoded value carries no tags.) *)
let rec depth = function
  | Cbor.Array l -> 1 + List.fold_left (fun a v -> max a (depth v)) 0 l
  | Cbor.Map kvs -> 1 + List.fold_left (fun a (k, v) -> max a (max (depth k) (depth v))) 0 kvs
  | _ -> 0

let rec nest k leaf = if k = 0 then leaf else Cbor.Array [ nest (k - 1) leaf ]

(* A hello EXECUTE with [rid], carrying extra (MUST-ignore) params fields. Returns the
   envelope's CBOR value (for its depth) and its canonical bytes. *)
let hello_env ?(extra = []) rid =
  let params =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         ([ (Cbor.Text "peer_id", Cbor.Text M1_rx.me.Identity.peer_id);
            (Cbor.Text "nonce", Cbor.Bytes (String.make 32 '\x5a'));
            (Cbor.Text "protocols", Cbor.Array [ Cbor.Text "entity-core/1.0" ]);
            (Cbor.Text "timestamp", Cbor.Uint 1_700_000_000_000L) ]
         @ List.map (fun (k, v) -> (Cbor.Text k, v)) extra))
  in
  let root =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "request_id", Cbor.Text rid);
           (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
           (Cbor.Text "operation", Cbor.Text "hello");
           (Cbor.Text "params", Model.to_cbor params) ])
  in
  let env = { Model.root; included = [] } in
  (Model.envelope_to_cbor env, Wire.frame_of_envelope env)

let served a = a.M1_rx.got && a.M1_rx.status = 200
let refused_as code a = a.M1_rx.got && a.M1_rx.status = 400 && a.M1_rx.acode = code

(* ── Q-7 — a received-nesting-depth bound (P-7) ────────────────────────────────
   Bound = Cbor.max_nesting_depth (64). PROBE on the unchanged peer is in the recipe
   SITES (20 000-deep: 400 invalid_request, survived; 16 MiB: 400 invalid_request after
   a Stack_overflow per walk, ~33 s CPU each, survived).
   PLANTS:
     N1  no bound                          -> the "embedded" 65 / 20 000 rows go 200, the
                                              16 MiB rows go slow/Stack_overflow, codec rows
     N2' bound on the admission decode only, the salvage walk unbounded (this peer's
         decoder IS its canonical-form walk, so go's N2 shape has no separate walk to
         omit; the only other walk of received bytes is the salvage)
                                           -> "depth 65 ... uncorrelated", decode_liberal row
     N3  bound 4                           -> every positive control *)
let q7 ~check =
  let b = Cbor.max_nesting_depth in
  let raise_class f = match f () with _ -> `Ok | exception Cbor.Too_deep -> `Deep | exception Cbor.Tag_rejected -> `Tag
                                             | exception Cbor.Non_canonical _ -> `Nc | exception Stack_overflow -> `Overflow
                                             | exception _ -> `Other in
  check "Q-7 the bound is declared once, as 64 (Cbor.max_nesting_depth)" (b = 64);
  let arrays k = String.make k '\x81' ^ "\x00" in
  check "Q-7 codec: [81]x64 00 (depth = the bound) decodes" (raise_class (fun () -> Cbor.decode (arrays 64)) = `Ok);
  check "Q-7 codec: [81]x65 00 (bound + 1) -> Too_deep [Cbor.decode]" (raise_class (fun () -> Cbor.decode (arrays 65)) = `Deep);
  check "Q-7 codec: [81]x65 00 -> Too_deep [Cbor.decode_liberal, the salvage walk]"
    (raise_class (fun () -> Cbor.decode_liberal (arrays 65)) = `Deep);
  let maps k = String.concat "" (List.init k (fun _ -> "\xa1\x61a")) ^ "\x00" in
  check "Q-7 codec: 64 nested maps decode" (raise_class (fun () -> Cbor.decode (maps 64)) = `Ok);
  check "Q-7 codec: 65 nested maps -> Too_deep" (raise_class (fun () -> Cbor.decode (maps 65)) = `Deep);
  let tags k = String.make k '\xc0' ^ "\x00" in
  check "Q-7 codec: 64 nested tags -> the tag member (non_canonical_ecf), not the bound"
    (raise_class (fun () -> Cbor.decode (tags 64)) = `Tag);
  check "Q-7 codec: 65 nested tags -> Too_deep (a tag head is a level; invalid_request, not non_canonical_ecf)"
    (raise_class (fun () -> Cbor.decode (tags 65)) = `Deep);
  check "Q-7 codec: the 16 MiB nest ([81]x16777215 00) -> Too_deep, not a Stack_overflow"
    (raise_class (fun () -> Cbor.decode (arrays 16_777_215)) = `Deep);
  check "Q-7 pre-admission: Too_deep maps to 400 invalid_request"
    (Wire.pre_admission_refusal Cbor.Too_deep = (400, "invalid_request"));
  (* The deepest frame this peer itself produces: the authenticate response, which
     bundles a minted capability (envelope > included > token > grants > grant > scope >
     include). Positive control for N3. *)
  (let p = Peer.create ~seed:(String.make 32 '\xd0') ~open_grants:false () in
   let conn = Peer.new_conn () in
   let me = Identity.of_seed (String.make 32 '\xd1') in
   let exec op params =
     Model.make ~typ:"system/protocol/execute"
       (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
   in
   let hello =
     Model.make ~typ:"system/protocol/connect/hello"
       (Cbor.Map
          [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (String.make 32 '\x07'));
            (Cbor.Text "timestamp", Cbor.Uint 1_700_000_000_000L); (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id) ])
   in
   ignore (Peer.connect_handler p conn (exec "hello" hello) ~included:[]);
   let auth =
     Model.make ~typ:"system/protocol/connect/authenticate"
       (Cbor.Map
          [ (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes me.Identity.public_key);
            (Cbor.Text "key_type", Cbor.Text "ed25519");
            (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
   in
   let o = Peer.connect_handler p conn (exec "authenticate" auth) ~included:(inc [ Identity.sign_entity me auth; me.Identity.peer_entity ]) in
   let env = { Model.root = Wire.make_response ~request_id:"q7-own" ~status:o.Peer.status ~result:o.Peer.result; included = o.Peer.included } in
   let frame = Wire.frame_of_envelope env in
   check "Q-7 positive control: the deepest frame this peer produces (authenticate response + minted token) decodes"
     (o.Peer.status = 200 && depth (Model.envelope_to_cbor env) >= 7 && raise_class (fun () -> Cbor.decode frame) = `Ok));
  (* ── over the wire ── *)
  let _, port = M1_rx.serve () in
  (* envelope(1) > root(2) > data(3) > params(4) > data(5) > xdeep: k arrays -> 5 + k *)
  let at_depth d rid = hello_env ~extra:[ ("xdeep", nest (d - 5) (Cbor.Uint 0L)) ] rid in
  let v64, f64 = at_depth 64 "q7-64" and v65, f65 = at_depth 65 "q7-65" in
  check "Q-7 wire: a hello nested to EXACTLY the bound (64) -> 200 (positive control)"
    (depth v64 = 64
     &&
     let fd = M1_rx.dial port in
     let a = M1_rx.send fd f64 in
     (try Unix.close fd with _ -> ());
     served a && a.M1_rx.arid = "q7-64");
  check "Q-7 wire: the same hello nested to bound + 1 (65) -> 400 invalid_request, uncorrelated; the connection then serves"
    (depth v65 = 65
     &&
     let fd = M1_rx.dial port in
     let a = M1_rx.send fd f65 in
     let after = M1_rx.send fd (M1_rx.hello_payload "q7-65-after") in
     (try Unix.close fd with _ -> ());
     refused_as "invalid_request" a && a.M1_rx.arid = "" && served after && after.M1_rx.arid = "q7-65-after");
  let deep_then_serves what payload =
    let fd = M1_rx.dial port in
    let a = M1_rx.send fd payload in
    let same = M1_rx.send fd (M1_rx.hello_payload "q7-same") in
    (try Unix.close fd with _ -> ());
    let fd2 = M1_rx.dial port in
    let fresh = M1_rx.send fd2 (M1_rx.hello_payload "q7-new") in
    (try Unix.close fd2 with _ -> ());
    check (Printf.sprintf "Q-7 wire: %s -> 400 invalid_request" what) (refused_as "invalid_request" a);
    check (Printf.sprintf "Q-7 wire: after %s, a request on the SAME connection succeeds (C-1)" what)
      (served same && same.M1_rx.arid = "q7-same");
    check (Printf.sprintf "Q-7 wire: after %s, a request on a NEW connection succeeds (C-1)" what)
      (served fresh && fresh.M1_rx.arid = "q7-new")
  in
  deep_then_serves "the recipe's bare 20 000-deep frame ([81]x20000 00)" (arrays 20_000);
  deep_then_serves "a hello carrying a 20 000-deep nest" (snd (at_depth 20_000 "q7-20k"));
  deep_then_serves "a 16 MiB nest ([81]x16777215 00, the frame-size limit)" (arrays 16_777_215)

(* ── Q-3 — §5.4's guard reads the DECLARED form (P-3) ──────────────────────────
   PLANTS: Q3a the literal guard (not is_canonical_peer_id) -> (a), (d), (e-pass);
           Q3b no guard -> (b), (c), (e-refuse); Q3c declared = allocated only
           (0x01-0x03) -> (c), (e-refuse). *)
let go_fixture = "1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z"

let q3 ~check =
  let x = Identity.of_seed (String.make 32 '\xe1') in
  let pid kt ht = Peer_id.format { Peer_id.key_type = kt; hash_type = ht; digest = String.make 32 '\x42' } in
  let path seg = "/" ^ seg ^ "/system/tree" in
  check "Q-3 the fixture decodes as key_type 0x00, hash_type 0x38, and is >= 46 Base58 chars"
    (match Peer_id.parse go_fixture with
     | { Peer_id.key_type = 0x00; hash_type = 0x38; _ } -> String.length go_fixture >= 46
     | _ -> false
     | exception _ -> false);
  let rows =
    [ ("(a) go's fixture (0x00/0x38, no declared form) passes", go_fixture, true);
      ("(b) Ed25519 SHA-256 form fails", sha256_form x, false);
      ("(c) 0x04 (Reserved, declared identity form) with hash_type 0x01 fails", pid 0x04 0x01, false);
      ("(c') 0x04 in its declared form (0x00) passes", pid 0x04 0x00, true);
      ("(d) 0x0B (no declared form) with hash_type 0x00 passes", pid 0x0B 0x00, true);
      ("(d) 0x0B (no declared form) with hash_type 0x05 passes", pid 0x0B 0x05, true);
      ("(e) 0xFE with hash_type 0x00 fails (declared SHA-256 form)", pid 0xFE 0x00, false);
      ("(e) 0xFE with hash_type 0x01 passes", pid 0xFE 0x01, true);
      ("(f) canonical Ed25519 passes (control)", x.Identity.peer_id, true) ]
  in
  List.iter
    (fun (what, seg, want) ->
      check ("Q-3 validate_absolute_path: " ^ what)
        (String.length seg >= 46 && Capability.validate_absolute_path (path seg) = want))
    rows;
  check "Q-3 path_flex_ok (the tree target's guard) reads the same: (a) passes, (e) 0xFE/0x00 fails"
    (Peer.path_flex_ok (path go_fixture) && not (Peer.path_flex_ok (path (pid 0xFE 0x00))));
  (* RE-POINTED 2026-10-05 (post-0.8.3.24 rev 1, X-5): 0xFE/0x01 IS a peer-id now
     (allocated by the table); the fixture and Reserved 0x04 still are not. *)
  check "Q-3 is_canonical_peer_id: the fixture and 0x04/0x00 are not peer-ids; 0xFE/0x01 is (X-5)"
    (not (Capability.is_canonical_peer_id go_fixture)
     && Capability.is_canonical_peer_id (pid 0xFE 0x01)
     && not (Capability.is_canonical_peer_id (pid 0x04 0x00)));
  (* over the wire, pre-establishment: the fixture is a foreign namespace, not an
     invalid path; a declared-form mismatch is an invalid path (Q-5's arm). *)
  let _, port = M1_rx.serve () in
  let ask uri =
    let fd = M1_rx.dial port in
    let a = M1_rx.send fd (Wire.frame_of_envelope
                             { Model.root =
                                 Model.make ~typ:"system/protocol/execute"
                                   (Cbor.Map
                                      [ (Cbor.Text "request_id", Cbor.Text "q3"); (Cbor.Text "uri", Cbor.Text uri);
                                        (Cbor.Text "operation", Cbor.Text "get");
                                        (Cbor.Text "params", Model.to_cbor Wire.empty_params) ]);
                               included = [] }) in
    (try Unix.close fd with _ -> ());
    (a.M1_rx.status, a.M1_rx.acode)
  in
  check "Q-3 wire: a dispatch to /{go fixture}/system/tree -> 400 invalid_request (the foreign-namespace answer)"
    (ask (path go_fixture) = (400, "invalid_request"));
  check "Q-3 wire: a dispatch to /{0xFE with hash_type 0x00}/system/tree -> 400 invalid_path"
    (ask (path (pid 0xFE 0x00)) = (400, "invalid_path"));
  check "Q-3 wire: a dispatch to /{0x0B}/system/tree -> 400 invalid_request (addressable, foreign)"
    (ask (path (pid 0x0B 0x00)) = (400, "invalid_request"))

(* ── Q-1 — P-1 re-confirmed (built in the 0.8.3.23 sweep; rows for what had none) ──
   PLANTS: WF (grants_of_token unfiltered) -> the chain-parent rows; the two P-1
   alignment rows (null exclude, absent include) go red on the HEAD reading. *)
let q1 ~check =
  let x = Identity.of_seed (String.make 32 '\xe2') in
  let xi = x.Identity.peer_id in
  let fresh () = Peer.create ~seed ~open_grants:false () in
  let exec_at target =
    Wire.make_execute ~request_id:"q1" ~uri:("/" ^ target ^ "/app/x") ~operation:"get" ~params:Wire.empty_params
      ~resource:(Cbor.Map [ (Cbor.Text "targets", text_arr [ "/" ^ target ^ "/app/x" ]) ])
      ~author:caller.Identity.identity_hash ()
  in
  let permits (p : Peer.t) target g =
    Capability.check_permission ~local_peer:p.Peer.local_peer ~granter_peer:p.Peer.local_peer (exec_at target)
      (token_of [ g ]) ~handler_pattern:(abs p "system/tree")
    = Capability.Allow
  in
  let g ?peers ?ops () =
    Cbor.Map
      ([ (Cbor.Text "handlers", scope [ "*" ]);
         (Cbor.Text "operations", (match ops with Some o -> o | None -> scope [ "*" ]));
         (Cbor.Text "resources", scope [ "*"; "/*/*" ]) ]
       @ match peers with Some v -> [ (Cbor.Text "peers", v) ] | None -> [])
  in
  let p = fresh () in
  check "Q-1 an ABSENT peers takes its default {include:[local]}: target local -> ALLOW" (permits p p.Peer.local_peer (g ()));
  check "Q-1 an ABSENT peers takes its default: target a foreign canonical peer -> DENY" (not (permits p xi (g ())));
  check "Q-1 a PRESENT non-map peers (7) does NOT take the default: target local -> DENY"
    (not (permits p p.Peer.local_peer (g ~peers:(Cbor.Uint 7L) ())));
  check "Q-1 (P-1 alignment) operations {include:[*], exclude: null}: null exclude is absent -> ALLOW"
    (permits p p.Peer.local_peer (g ~ops:(Cbor.Map [ (Cbor.Text "include", text_arr [ "*" ]); (Cbor.Text "exclude", Cbor.Null) ]) ()));
  check "Q-1 (P-1 alignment) peers {include:[*], exclude: null}: null exclude is absent -> ALLOW"
    (permits p xi (g ~peers:(Cbor.Map [ (Cbor.Text "include", text_arr [ "*" ]); (Cbor.Text "exclude", Cbor.Null) ]) ()));
  (* the delegation chain, ill-typed scope on the PARENT link (P-1's third input) *)
  let local = Identity.of_seed (String.make 32 '\x93') and other = Identity.of_seed (String.make 32 '\x94') in
  let x_e = peer_entity_as ~key_type:"ed25519" other in
  let tok ~granter ~grantee ?parent gr =
    Model.make ~typ:"system/capability/token"
      (Cbor.Map
         ([ (Cbor.Text "granter", Cbor.Bytes granter); (Cbor.Text "grantee", Cbor.Bytes grantee);
            (Cbor.Text "grants", Cbor.Array [ gr ]) ]
          @ match parent with Some p -> [ (Cbor.Text "parent", Cbor.Bytes p) ] | None -> []))
  in
  let chain child_g parent_g =
    let root = tok ~granter:local.Identity.identity_hash ~grantee:x_e.Model.hash parent_g in
    let child = tok ~granter:x_e.Model.hash ~grantee:local.Identity.identity_hash ~parent:root.Model.hash child_g in
    let i = inc [ root; x_e; local.Identity.peer_entity; Identity.sign_entity local root; sign_as other x_e child ] in
    Capability.verify_capability_chain ~local_peer:local.Identity.peer_id ~store:(Store.create ()) child i = Capability.Allow
  in
  let dims = [ "handlers"; "operations"; "resources" ] in
  let base_with d v =
    Cbor.Map
      (List.map
         (fun (k, incl) -> (Cbor.Text k, if k = d then v else scope incl))
         [ ("handlers", [ "*" ]); ("operations", [ "*" ]); ("resources", [ "/*/*" ]) ])
  in
  let wide = base_with "" Cbor.Null in
  check "Q-1 chain ANTECEDENT: a well-formed parent, child {include:[*]} everywhere -> accepted" (chain wide wide);
  List.iter
    (fun d ->
      let incl = if d = "resources" then [ "/*/*" ] else [ "*" ] in
      List.iter
        (fun (shn, ex) ->
          check (Printf.sprintf "Q-1 chain: parent %s {include:[*], exclude:%s}; child include-only -> refused" d shn)
            (not (chain wide (base_with d (Cbor.Map [ (Cbor.Text "include", text_arr incl); (Cbor.Text "exclude", ex) ])))))
        [ ("[7]", Cbor.Array [ Cbor.Uint 7L ]); ("\"delete\"", Cbor.Text "delete") ])
    dims

(* ── Q-2 — at mint, an ill-typed requested grant is 400 invalid_request (P-2) ───
   At configure, request and delegate (capability_handler, the handler the dispatch
   chain reaches). configure has NO subset bound in this peer (its authority is the
   cap covering system/capability:configure, §6.2), so the 403 control is request and
   delegate only.
   PLANTS: M1 readability after the subset bound (request/delegate ill-typed rows go
   403); M2 operations skipped (its three rows go 403 / 200); M3 null constraints read
   as ill-typed (the null row goes 400). *)
let q2 ~check =
  let x = Identity.of_seed (String.make 32 '\xe3') in
  let caller_cap = token_of [ peers_grant ~operations:[ "get"; "put" ] [ "*" ] ] in
  let base =
    [ ("handlers", scope [ "system/tree" ]); ("operations", scope [ "get" ]); ("resources", scope [ "app/*" ]);
      ("peers", scope [ "*" ]) ]
  in
  let grant_with set = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) (List.filter (fun (k, _) -> not (List.mem_assoc k set)) base @ set)) in
  let mint op grants =
    let p = Peer.create ~seed ~open_grants:false () in
    no_policy p;
    let params =
      match op with
      | "configure" ->
          Model.make ~typ:"system/capability/policy-entry"
            (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text "default"); (Cbor.Text "grants", Cbor.Array grants) ])
      | "request" -> Model.make ~typ:"system/capability/request" (Cbor.Map [ (Cbor.Text "grants", Cbor.Array grants) ])
      | _ ->
          Model.make ~typ:"system/capability/delegate-request"
            (Cbor.Map [ (Cbor.Text "parent", Cbor.Bytes (held_parent p caller_cap).Model.hash); (Cbor.Text "grants", Cbor.Array grants) ])
    in
    let exec =
      Wire.make_execute ~request_id:"q2" ~uri:"system/capability" ~operation:op ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    code_of (Peer.capability_handler p ~included:(inc [ held_parent p caller_cap ]) exec ~caller_cap:(Some caller_cap))
  in
  let m l = Cbor.Map (List.map (fun (k, v) -> (Cbor.Text k, v)) l) in
  let ill =
    [ ("non-map operations", [ ("operations", Cbor.Uint 7L) ]);
      ("operations.exclude \"delete\"", [ ("operations", m [ ("include", text_arr [ "get" ]); ("exclude", Cbor.Text "delete") ]) ]);
      ("operations.include [7]", [ ("operations", m [ ("include", Cbor.Array [ Cbor.Uint 7L ]) ]) ]);
      ("non-map handlers", [ ("handlers", Cbor.Text "system/tree") ]);
      ("non-map resources", [ ("resources", Cbor.Array [ Cbor.Text "app/*" ]) ]);
      ("non-map peers", [ ("peers", Cbor.Uint 7L) ]);
      ("peers.include [\"foo/*\"]", [ ("peers", scope [ "foo/*" ]) ]);
      ("non-map constraints", [ ("constraints", Cbor.Uint 7L) ]);
      ("non-map allowances", [ ("allowances", Cbor.Text "x") ]);
      (* beyond the recipe's list, the same predicate (P-1 scope_readable, recipe SITES) *)
      ("operations with no include", [ ("operations", m [ ("exclude", text_arr [ "put" ]) ]) ]) ]
  in
  List.iter
    (fun op ->
      List.iter
        (fun (what, set) ->
          check (Printf.sprintf "Q-2 %s: %s -> 400 invalid_request" op what) (mint op [ grant_with set ] = (400, "invalid_request")))
        ill;
      check (Printf.sprintf "Q-2 %s: a grant entry that is not a map -> 400 invalid_request" op)
        (mint op [ Cbor.Uint 7L ] = (400, "invalid_request"));
      check (Printf.sprintf "Q-2 %s: constraints: null -> admitted (null is absent)" op)
        (mint op [ grant_with [ ("constraints", Cbor.Null) ] ] = (200, ""));
      check (Printf.sprintf "Q-2 %s: operations.exclude: null -> admitted (null is absent)" op)
        (mint op [ grant_with [ ("operations", m [ ("include", text_arr [ "get" ]); ("exclude", Cbor.Null) ]) ] ] = (200, ""));
      check (Printf.sprintf "Q-2 %s: SHA-256-form peers -> 400 unsupported_key_type" op)
        (mint op [ grant_with [ ("peers", scope [ sha256_form x ]) ] ] = (400, "unsupported_key_type"));
      check (Printf.sprintf "Q-2 %s: the well-typed grant (antecedent) -> 200" op) (mint op [ grant_with [] ] = (200, "")))
    [ "configure"; "request"; "delegate" ];
  List.iter
    (fun op ->
      check (Printf.sprintf "Q-2 %s: a well-typed grant exceeding the caller (operations [delete]) -> 403 scope_exceeds_authority" op)
        (mint op [ grant_with [ ("operations", scope [ "delete" ]) ] ] = (403, "scope_exceeds_authority")))
    [ "request"; "delegate" ]

(* ── Q-5 — an invalid path before establishment is 400 invalid_path (P-5) ───────
   The pre-establishment wire rows are r_u_wire's (amended, test/m1_sweep23.ml) plus
   the two below; the ESTABLISHED rows drive Peer.dispatch on a connection that went
   through a real hello + authenticate.
   PLANTS: P5a the pre-establishment arm below the verdict (r_u_wire's three invalid-path
   rows and "Q-5 pre-establishment, unsigned" go 401). P5b (the arm applied
   established too) IS the built behaviour since X-2 (post-0.8.3.24 rev 1, 2026-10-05);
   its inverse is test/m1_post24.ml's X2p. *)
let q5 ~check =
  let p = rd_peer () in
  let conn = Peer.new_conn () in
  let me = Identity.of_seed (String.make 32 '\xe5') in
  let exec op params =
    Model.make ~typ:"system/protocol/execute"
      (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])
  in
  let hello =
    Model.make ~typ:"system/protocol/connect/hello"
      (Cbor.Map
         [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (String.make 32 '\x07'));
           (Cbor.Text "timestamp", Cbor.Uint 1_700_000_000_000L); (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id) ])
  in
  let h = Peer.connect_handler p conn (exec "hello" hello) ~included:[] in
  let auth =
    Model.make ~typ:"system/protocol/connect/authenticate"
      (Cbor.Map
         [ (Cbor.Text "peer_id", Cbor.Text me.Identity.peer_id); (Cbor.Text "public_key", Cbor.Bytes me.Identity.public_key);
           (Cbor.Text "key_type", Cbor.Text "ed25519");
           (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
  in
  let a = Peer.connect_handler p conn (exec "authenticate" auth) ~included:(inc [ Identity.sign_entity me auth; me.Identity.peer_entity ]) in
  check "Q-5 the connection is ESTABLISHED by a real hello + authenticate (antecedent)"
    (h.Peer.status = 200 && a.Peer.status = 200 && conn.Peer.established);
  let on ~(conn : Peer.conn) ~good uri =
    let cap, capsig =
      Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash
        ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "get" ] ~resources:[ "*" ] ] ()
    in
    let ex =
      Wire.make_execute ~request_id:"q5" ~uri ~operation:"get" ~params:Wire.empty_params ~author:caller.Identity.identity_hash
        ~capability:cap.Model.hash ()
    in
    (* a BAD signature: made with another key, naming the caller as signer *)
    let esig = if good then Identity.sign_entity caller ex else sign_as me caller.Identity.peer_entity ex in
    let i = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity; esig ] in
    match Peer.dispatch p conn { Model.root = ex; included = i } with
    | Some env ->
        ( (match Model.uint_field env.Model.root "status" with Some s -> Int64.to_int s | None -> -1),
          match Model.field env.Model.root "result" with
          | Some r -> Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code")
          | None -> "" )
    | None -> (-1, "")
  in
  let sha = "/" ^ sha256_form p.Peer.identity ^ "/app/x" in
  (* RE-POINTED 2026-10-05 (post-0.8.3.24 proposal rev 1, X-2 = X2c): the address is
     read before verify_request in EVERY state, so these are 400 invalid_path. They
     asserted 401 (P5b's rows); X2p / P5b now redden them the other way. *)
  check "Q-5 established, BAD signature, uri /foo/app/x -> 400 invalid_path (X-2)" (on ~conn ~good:false "/foo/app/x" = (400, "invalid_path"));
  check "Q-5 established, BAD signature, uri under the local SHA-256 form -> 400 invalid_path (X-2)"
    (on ~conn ~good:false sha = (400, "invalid_path"));
  check "Q-5 established, valid signature, uri /foo/app/x -> 400 invalid_path" (on ~conn ~good:true "/foo/app/x" = (400, "invalid_path"));
  check "Q-5 established, valid signature, uri under the local SHA-256 form -> 400 invalid_path" (on ~conn ~good:true sha = (400, "invalid_path"));
  check "Q-5 established ANTECEDENT: valid signature, canonical local uri, no handler -> 404"
    (on ~conn ~good:true ("/" ^ p.Peer.local_peer ^ "/app/q5-none") = (404, "handler_not_found"));
  let pre = Peer.new_conn () in
  check "Q-5 pre-establishment, BAD signature, uri /foo/app/x -> 400 invalid_path (address before authentication)"
    (on ~conn:pre ~good:false "/foo/app/x" = (400, "invalid_path"));
  check "Q-5 pre-establishment, BAD signature, canonical local uri -> 401 authentication_failed (control)"
    (on ~conn:pre ~good:false ("/" ^ p.Peer.local_peer ^ "/app/x") = (401, "authentication_failed"))

(* ── Q-6 — the invalid_request / non_canonical_ecf line is RFC 8949 well-formedness ──
   One frame per member, over the wire, each followed by a canonical hello on the same
   connection. Non-canonical rows assert the frame's request_id comes back.
   PLANTS: E1 invalid UTF-8 -> Decode_error (its rows go invalid_request); E2 undefined
   admitted (its row goes 200); E3 f8 < 32 -> non_canonical_ecf (its rows go red). *)
let q6 ~check =
  let _, port = M1_rx.serve () in
  let b = M1_rx.hello_payload in
  let enc = Cbor.encode in
  let xint = enc (Cbor.Text "xint") ^ "\x05" in
  let at_xint rid repl = M1_rx.splice (b rid) xint (enc (Cbor.Text "xint") ^ repl) in
  let proto = enc (Cbor.Text "entity-core/1.0") in
  let ridt r = enc (Cbor.Text r) in
  (* [M1_rx.raw_enc] writes map pairs in the given order and keeps duplicates *)
  let mutate rid f = M1_rx.raw_enc (f (Cbor.decode (b rid))) in
  let truncated_after_tag =
    let p = b "q6-trtag" in
    let key = enc (Cbor.Text "xint") in
    let n = String.length key in
    let rec find i = if String.sub p i n = key then i else find (i + 1) in
    String.sub p 0 (find 0 + n) ^ "\xc1"
  in
  let wf =
    [ ("truncated (whole frame minus 3 bytes)", (let p = b "q6-tr" in String.sub p 0 (String.length p - 3)));
      ("truncated right after a tag head", truncated_after_tag);
      ("additional information 28 (1c)", at_xint "q6-ai28" "\x1c");
      ("additional information 29 (1d)", at_xint "q6-ai29" "\x1d");
      ("additional information 30 (1e)", at_xint "q6-ai30" "\x1e");
      ("two-byte simple value below 32 (f8 00)", at_xint "q6-f800" "\xf8\x00");
      ("two-byte simple value below 32 (f8 1f)", at_xint "q6-f81f" "\xf8\x1f");
      ("a stray break (ff)", at_xint "q6-brk" "\xff") ]
  in
  let nc =
    [ ("a tag (c0 on protocols[0])", "q6-tag", fun r -> M1_rx.splice (b r) proto ("\xc0" ^ proto));
      ("an indefinite length (protocols 9f..ff)", "q6-ind", fun r -> M1_rx.splice (b r) ("\x81" ^ proto) ("\x9f" ^ proto ^ "\xff"));
      ("a non-minimal head (xint 18 05)", "q6-nmh", fun r -> at_xint r "\x18\x05");
      ("a non-shortest float (1.5 as fb)", "q6-flt", fun r -> M1_rx.splice (b r) "\xf9\x3e\x00" "\xfb\x3f\xf8\x00\x00\x00\x00\x00\x00");
      ("a non-canonical NaN (f9 7e01)", "q6-nan", fun r -> M1_rx.splice (b r) "\xf9\x7e\x00" "\xf9\x7e\x01");
      ( "keys out of order (the execute data reversed)", "q6-ord",
        fun r -> mutate r (fun env -> M1_rx.map_set env "root" (fun rt -> M1_rx.map_set rt "data" (fun d -> M1_rx.map_update d List.rev))) );
      ( "a duplicate key (request_id twice in the execute data)", "q6-dup",
        fun r ->
          mutate r (fun env ->
              M1_rx.map_set env "root" (fun rt ->
                  M1_rx.map_set rt "data" (fun d -> M1_rx.map_update d (fun kvs -> kvs @ [ (Cbor.Text "request_id", Cbor.Text r) ])))) );
      ("invalid UTF-8 in a text string (protocols[0])", "q6-utf",
       fun r -> M1_rx.splice (b r) proto (String.sub proto 0 (String.length proto - 1) ^ "\xff"));
      ("undefined (f7)", "q6-und", fun r -> at_xint r "\xf7");
      ("an unassigned simple value (e0)", "q6-e0", fun r -> at_xint r "\xe0");
      ("an unassigned simple value (f3)", "q6-f3", fun r -> at_xint r "\xf3");
      ("an unassigned simple value (f8 20)", "q6-f820", fun r -> at_xint r "\xf8\x20");
      ("an unassigned simple value (f8 ff)", "q6-f8ff", fun r -> at_xint r "\xf8\xff") ]
  in
  let drive payload =
    let fd = M1_rx.dial port in
    let a = M1_rx.send fd payload in
    let after = M1_rx.send fd (M1_rx.hello_payload "q6-after") in
    (try Unix.close fd with _ -> ());
    (a, served after && after.M1_rx.arid = "q6-after")
  in
  (let a, _ = drive (b "q6-ok") in
   check "Q-6 wire: the canonical frame -> 200 (control)" (served a && a.M1_rx.arid = "q6-ok"));
  List.iter
    (fun (what, payload) ->
      let a, ok_after = drive payload in
      check (Printf.sprintf "Q-6 wire: NOT well-formed -- %s -> 400 invalid_request, then the stream serves" what)
        (refused_as "invalid_request" a && ok_after))
    wf;
  List.iter
    (fun (what, rid, mk) ->
      let a, ok_after = drive (mk rid) in
      check (Printf.sprintf "Q-6 wire: well-formed, not ECF -- %s -> 400 non_canonical_ecf correlated, then the stream serves" what)
        (refused_as "non_canonical_ecf" a && a.M1_rx.arid = rid && ok_after))
    nc;
  (* the id itself is not valid UTF-8: the class still answers, but the id is not
     echoed (it would make our own response non-ECF) *)
  (let payload = M1_rx.splice (b "q6-ridX") (ridt "q6-ridX") ("\x67q6-rid\xff") in
   let a, ok_after = drive payload in
   check "Q-6 wire: a request_id that is itself invalid UTF-8 -> 400 non_canonical_ecf, uncorrelated (not echoed), then the stream serves"
     (refused_as "non_canonical_ecf" a && a.M1_rx.arid = "" && ok_after));
  (* the decoder tells invalid UTF-8 from a malformed frame in ONE pass: the codec
     answers by class directly *)
  check "Q-6 codec: \"\\x61\\xff\" -> Non_canonical \"invalid UTF-8 in a text string\" (one pass, named)"
    (match Cbor.decode "\x61\xff" with _ -> false | exception Cbor.Non_canonical m -> m = "invalid UTF-8 in a text string" | exception _ -> false);
  check "Q-6 codec: f8 10 -> Decode_error (not well-formed)"
    (match Cbor.decode "\xf8\x10" with _ -> false | exception Cbor.Decode_error _ -> true | exception _ -> false)

(* ── Q-8 — the policy path's Base58 form is a peer-id (P-8) ─────────────────────
   PLANTS: P8a accept a decoding non-canonical form (the SHA-256 and fixture rows go
   200); P8b the old code (the three invalid_request rows go invalid_peer_pattern). *)
let q8 ~check =
  let x = Identity.of_seed (String.make 32 '\xe8') in
  let configure pp =
    let p = Peer.create ~seed ~open_grants:false () in
    let params =
      Model.make ~typ:"system/capability/policy-entry"
        (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array []) ])
    in
    let exec =
      Wire.make_execute ~request_id:"q8" ~uri:"system/capability" ~operation:"configure" ~params
        ~author:p.Peer.identity.Identity.identity_hash ()
    in
    let o = Peer.capability_handler p exec ~caller_cap:None in
    let stored = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
    (code_of o, stored)
  in
  let hex = "00" ^ String.concat "" (List.init 32 (fun i -> Printf.sprintf "%02x" i)) in
  List.iter
    (fun (what, pp, want, st) ->
      check ("Q-8 configure peer_pattern " ^ what) (configure pp = (want, st)))
    [ ("canonical Ed25519 -> admitted and stored", x.Identity.peer_id, (200, ""), true);
      ("Ed25519 SHA-256 form -> 400 unsupported_key_type, nothing stored", sha256_form x, (400, "unsupported_key_type"), false);
      ("go's 0x00-keyed fixture (decodes) -> 400 unsupported_key_type", go_fixture, (400, "unsupported_key_type"), false);
      (* RE-POINTED 2026-10-05 (post-0.8.3.24 rev 1): X-5 -- a declared-form 0xFE id is
         a peer-id; X-7 -- "1"x46 is all lowercase hex (step 3), the short value decodes
         (step 4, no is_peer_id floor). Count unchanged. *)
      ("0xFE SHA-256 form (allocated by the table; X-5) -> admitted and stored",
       Peer_id.format { Peer_id.key_type = 0xFE; hash_type = 0x01; digest = String.make 32 '\x42' }, (200, ""), true);
      ("\"00abc*\" (a partial prefix) -> 400 invalid_request", "00abc*", (400, "invalid_request"), false);
      ("\"a/b\" -> 400 invalid_request", "a/b", (400, "invalid_request"), false);
      ("\"\" (empty) -> 400 invalid_request", "", (400, "invalid_request"), false);
      ("Base58, >= 46 chars, that does not decode (34 x 0xFF: an unterminated varint) -> 400 invalid_request",
       Base58.encode (String.make 34 '\xff'), (400, "invalid_request"), false);
      ("\"1\" x 46 (all lowercase hex digits; X-7 step 3) -> 400 invalid_request", String.make 46 '1',
       (400, "invalid_request"), false);
      ("a short Base58 value that decodes (X-7 step 4: no 46-char floor) -> 400 unsupported_key_type",
       Peer_id.format { Peer_id.key_type = 0x01; hash_type = 0x00; digest = "ab" }, (400, "unsupported_key_type"), false);
      ("\"default\" -> admitted", "default", (200, ""), true);
      ("a valid hex form -> admitted", hex, (200, ""), true) ]
