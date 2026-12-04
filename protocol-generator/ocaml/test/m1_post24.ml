(* SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1 (2026-10-05) -- the post-0.8.3.24
   core proposal, DRAFT revision 1 (PROPOSAL-POST-0.8.3.24-THE-ADDRESS-IS-READ-BEFORE-
   THE-SIGNATURE-IN-EVERY-STATE-AND-AN-IDENTITY-KEY-IS-ALWAYS-THE-FLOOR), built on top
   of the vendored 0.8.3.24 text.

     X-1 a hex peer_pattern is `00` + 64 lowercase hex on every home (§6.2)
     X-5 is_canonical_peer_id reads §1.5's tables, never local support; 0xFE in its
         declared form is a peer-id everywhere, and the unsupported_key_type refusal
         binds ONLY at a peer_id field (hello / authenticate)
     X-6 a wrong-length peer_id DECODES; at hello it is step 7, 400 unsupported_key_type
     X-7 configure classifies a peer_pattern in one stated order
     X-10 the generic code at 401 / 409 / 429 / 503 (503: service_unavailable)
     X-2 the address is read before verify_request in EVERY connection state (verify)
     X-3 the pre-establishment gate canonicalizes first (verify)
     X-9 ECF well-formedness: stray ff, ai 31 on majors 0/1/6, f8 00 vs f8 20 (verify)
     X-4 NOT BUILT: this peer has no initiator (recipe SITES).

   NO ORACLE CHECK SEES ANY OF THIS (go ab75f1a, 798 checks; C-13..C-18 are asks).
   Wire rows go over a REAL SOCKET (M1_qr's client / M1_rx's raw sender); in-process
   rows call the function the dispatcher calls. Every refusal row has its ANTECEDENT.
   X25_TABLE=1 prints what each row observed (the BEFORE column in the recipe SITES).

   PLANTS (each run in a per-run scratch copy, recipe SITES):
     X1p  accept any 66-char lowercase hex                      -> X1b
     X5p1 drop 0xFE from the allocated set                      -> X5a, X5c, X5d, X5f
     X5p2 hello step 7 consults is_canonical_peer_id only       -> X5e
     X6p  restore the length test inside decode_peer_id         -> X6a, X6b (X6c green)
     X7p1 the decode test before the hex test                   -> X7a
     X7p2 reinstate the is_peer_id floor ahead of step 4        -> X7b
     X2p  the foreign-namespace gate after verification         -> X2a, X2b
     X10p the no-seam arm back to `no_outbound_seam`            -> X10a *)

open Entitycore_codec
open M1_rules
open M1_qr

let tbl = Sys.getenv_opt "X25_TABLE" = Some "1"

let rowv ~check name got want =
  if tbl then Printf.printf "X25 | %-112s | got %s\n%!" name got;
  check (Printf.sprintf "%s -> %s" name want) (String.equal got want)

let row ~check name got want =
  if tbl then Printf.printf "X25 | %-112s | got %s\n%!" name (show got);
  check (Printf.sprintf "%s -> %s" name (show want)) (got = want)

let b = function true -> "true" | false -> "false"
let code_of (o : Peer.outcome) =
  (o.Peer.status, if o.Peer.status = 200 then "" else Option.value ~default:"" (Model.text_field o.Peer.result "code"))

(* ── the values ─────────────────────────────────────────────────────────── *)
let x = Identity.of_seed (String.make 32 '\xb1')
let xi = x.Identity.peer_id
let pidf kt ht digest = Peer_id.format { Peer_id.key_type = kt; hash_type = ht; digest }
(* 0xFE in its declared form: varint(0xFE) = fe 01, hash_type 0x01, 32-byte digest *)
let fe = pidf 0xFE 0x01 (String.make 32 '\x3c')
let fe_31 = pidf 0xFE 0x01 (String.make 31 '\x3c')
let fe_33 = pidf 0xFE 0x01 (String.make 33 '\x3c')
let fe_identity = pidf 0xFE 0x00 (String.make 32 '\x3c')
(* 0xF0: allocated (experimental range), NO declared form *)
let f0 = pidf 0xF0 0x01 (String.make 32 '\x3c')
(* Ed25519 identity form with the wrong digest length; and its SHA-256 form *)
let ed_33 = pidf 0x01 0x00 (x.Identity.public_key ^ "\x07")
let ed_31 = pidf 0x01 0x00 (String.sub x.Identity.public_key 0 31)
let ed_sha = pidf 0x01 0x01 (Hash.sha256 x.Identity.public_key)
let hex_of_bytes n f = String.concat "" (List.init n (fun i -> Printf.sprintf "%02x" (f i)))
let hex66 = "00" ^ hex_of_bytes 32 (fun i -> (i * 29 + 3) land 0xff)
let hex66_01 = "01" ^ hex_of_bytes 32 (fun i -> (i * 29 + 3) land 0xff)
let hex98_00 = "00" ^ hex_of_bytes 48 (fun i -> (i * 29 + 3) land 0xff)

let decodes v = match Peer_id.parse v with exception _ -> false | _ -> true
let lower_hex v = v <> "" && String.for_all (fun c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) v

(* ── in-process connect handler: hello / authenticate ────────────────────── *)
let connect_exec op params =
  Model.make ~typ:"system/protocol/execute"
    (Cbor.Map [ (Cbor.Text "operation", Cbor.Text op); (Cbor.Text "params", Model.to_cbor params) ])

let hello_params pid =
  Model.make ~typ:"system/protocol/connect/hello"
    (Cbor.Map
       [ (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]); (Cbor.Text "nonce", Cbor.Bytes (Peer.random_bytes 32));
         (Cbor.Text "timestamp", Cbor.Uint (Peer.now_ms ())); (Cbor.Text "peer_id", Cbor.Text pid) ])

let fresh_c () = (Peer.create ~seed:(String.make 32 '\xb2') ~open_grants:false (), Peer.new_conn ())

let hello_answer pid =
  let p, conn = fresh_c () in
  code_of (Peer.connect_handler p conn (connect_exec "hello" (hello_params pid)) ~included:[])

(* hello as [me] (canonical), then authenticate claiming [claimed], signed or not *)
let auth_answer ~sign claimed =
  let me = Identity.of_seed (String.make 32 '\xb3') in
  let p, conn = fresh_c () in
  let h = Peer.connect_handler p conn (connect_exec "hello" (hello_params me.Identity.peer_id)) ~included:[] in
  if h.Peer.status <> 200 then (-2, "HELLO REFUSED")
  else
    let auth =
      Model.make ~typ:"system/protocol/connect/authenticate"
        (Cbor.Map
           [ (Cbor.Text "peer_id", Cbor.Text claimed); (Cbor.Text "public_key", Cbor.Bytes me.Identity.public_key);
             (Cbor.Text "key_type", Cbor.Text "ed25519");
             (Cbor.Text "nonce", Cbor.Bytes (Option.value ~default:"" conn.Peer.issued_nonce)) ])
    in
    let included = if sign then inc [ Identity.sign_entity me auth; me.Identity.peer_entity ] else [] in
    code_of (Peer.connect_handler p conn (connect_exec "authenticate" auth) ~included)

(* in-process configure, as Q-8 *)
let configure_inproc pp =
  let p = Peer.create ~seed ~open_grants:false () in
  let params =
    Model.make ~typ:"system/capability/policy-entry"
      (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text pp); (Cbor.Text "grants", Cbor.Array []) ])
  in
  let exec =
    Wire.make_execute ~request_id:"x7" ~uri:"system/capability" ~operation:"configure" ~params
      ~author:p.Peer.identity.Identity.identity_hash ()
  in
  let o = Peer.capability_handler p exec ~caller_cap:None in
  let stored = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  (code_of o, stored)

(* ── X-1 ───────────────────────────────────────────────────────────────── *)
let x1 ~check (p : Peer.t) port =
  let stored pp = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  let conf pp = mint_wire p port "configure" ~pp (Some (Cbor.Array [])) in
  rowv ~check "X1 the three values are lowercase hex of 66 / 66 / 98 chars"
    (Printf.sprintf "%b %d %d %d" (lower_hex hex66 && lower_hex hex66_01 && lower_hex hex98_00)
       (String.length hex66) (String.length hex66_01) (String.length hex98_00)) "true 66 66 98";
  row ~check "X1a configure wire: peer_pattern \"00\"+64 hex (control)" (conf hex66) (200, "");
  rowv ~check "X1a ... and it is stored" (b (stored hex66)) "true";
  row ~check "X1b configure wire: peer_pattern \"01\"+64 hex (66 chars, not the 00 floor prefix)" (conf hex66_01) (400, "invalid_request");
  rowv ~check "X1b ... and nothing is stored" (b (stored hex66_01)) "false";
  row ~check "X1c configure wire: peer_pattern \"00\"+96 hex (98 chars)" (conf hex98_00) (400, "invalid_request");
  rowv ~check "X1c ... and nothing is stored" (b (stored hex98_00)) "false";
  row ~check "X1b configure in-process: \"01\"+64 hex" (fst (configure_inproc hex66_01)) (400, "invalid_request")

(* ── X-5 ───────────────────────────────────────────────────────────────── *)
let x5 ~check (p : Peer.t) port =
  rowv ~check "X5 FE's raw bytes open fe 01 01 and carry a 32-byte digest"
    (b (let r = Base58.decode fe in String.length r = 35 && String.sub r 0 3 = "\xfe\x01\x01")) "true";
  rowv ~check "X5a is_canonical_peer_id(FE in its declared form)" (b (Capability.is_canonical_peer_id fe)) "true";
  rowv ~check "X5b is_canonical_peer_id(FE, 31-byte digest)" (b (Capability.is_canonical_peer_id fe_31)) "false";
  rowv ~check "X5b is_canonical_peer_id(FE, 33-byte digest)" (b (Capability.is_canonical_peer_id fe_33)) "false";
  rowv ~check "X5b is_canonical_peer_id(FE, hash_type 0x00)" (b (Capability.is_canonical_peer_id fe_identity)) "false";
  rowv ~check "X5h is_canonical_peer_id(0xF0, allocated, no declared form)" (b (Capability.is_canonical_peer_id f0)) "false";
  rowv ~check "X5 ANTECEDENT: is_canonical_peer_id(canonical Ed25519)" (b (Capability.is_canonical_peer_id xi)) "true";
  (* X5c / X5h -- a `peers` value at mint *)
  List.iter
    (fun (op, f) ->
      row ~check (Printf.sprintf "X5c %s: peers [FE]" op) (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ fe ]) ] () ]))) (200, "");
      row ~check (Printf.sprintf "X5h %s: peers [0xF0, 32-byte SHA-256-shaped]" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ f0 ]) ] () ]))) (400, "unsupported_key_type");
      row ~check (Printf.sprintf "X5b %s: peers [FE, 33-byte digest]" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ fe_33 ]) ] () ]))) (400, "unsupported_key_type"))
    (ops_at p port);
  (* X5d -- a RECEIVED signed grant whose exclude names FE; `peers` binds the TARGET peer *)
  let excl v = gr ~set:[ ("peers", m [ ("include", text_arr [ "*" ]); ("exclude", text_arr [ v ]) ]) ] () in
  rowv ~check "X5d check_permission: peers {include:[*], exclude:[FE]}, target foreign X" (M1_qr.permits ~target:`Foreign (excl fe)) "ALLOW";
  rowv ~check "X5d grant_readable: peers {include:[*], exclude:[FE]}" (b (Capability.grant_readable (excl fe))) "true";
  row ~check "X5d wire: echo with a cap whose peers are {include:[*], exclude:[FE]}" (wire port (echo_env p [ excl fe ])) (200, "");
  row ~check "X5d wire control: the same grant with exclude:[the target, this peer] -> refused"
    (wire port (echo_env p [ excl p.Peer.local_peer ])) (403, "capability_denied");
  row ~check "X5d wire: exclude:[FE, 33-byte digest] (not a peer-id) -> the grant is unreadable"
    (wire port (echo_env p [ excl fe_33 ])) (403, "capability_denied");
  (* X5e -- the peer must VERIFY the identity: hello / authenticate (step 7) *)
  row ~check "X5e hello.peer_id = FE (this peer does not implement 0xFE) -> step 7" (hello_answer fe) (400, "unsupported_key_type");
  row ~check "X5e hello ANTECEDENT: hello.peer_id = canonical Ed25519" (hello_answer xi) (200, "");
  row ~check "X5e signed authenticate claiming FE -> step 0 (key type)" (auth_answer ~sign:true fe) (400, "unsupported_key_type");
  (* X5f -- configure *)
  let stored pp = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  row ~check "X5f configure wire: peer_pattern = FE" (mint_wire p port "configure" ~pp:fe (Some (Cbor.Array []))) (200, "");
  rowv ~check "X5f ... and it is stored" (b (stored fe)) "true";
  row ~check "X5h configure in-process: peer_pattern = 0xF0 (decodes, no declared form)" (fst (configure_inproc f0))
    (400, "unsupported_key_type");
  (* X5g -- a path segment *)
  rowv ~check "X5g validate_absolute_path(/FE/app/x)" (b (Capability.validate_absolute_path ("/" ^ fe ^ "/app/x"))) "true";
  let rp = rd_peer () in
  row ~check "X5g dispatch (established): first segment FE -> the foreign-namespace answer, not invalid_path"
    (drive rp ~handlers:[ "*" ] ~ops:[ "get" ] ("/" ^ fe ^ "/app/x") "get") (400, "invalid_request");
  row ~check "X5g dispatch: first segment FE with hash_type 0x00 (declared form mismatch) -> invalid_path"
    (drive rp ~handlers:[ "*" ] ~ops:[ "get" ] ("/" ^ fe_identity ^ "/app/x") "get") (400, "invalid_path")

(* ── X-6 ───────────────────────────────────────────────────────────────── *)
let x6 ~check =
  rowv ~check "X6 decode_peer_id(Ed25519, 33-byte digest) decodes" (b (Peer.decode_peer_id ed_33 <> None)) "true";
  rowv ~check "X6 decode_peer_id(Ed25519, 31-byte digest) decodes" (b (Peer.decode_peer_id ed_31 <> None)) "true";
  rowv ~check "X6 decode_peer_id(Ed25519, empty digest) does NOT decode" (b (Peer.decode_peer_id (pidf 0x01 0x00 "") <> None)) "false";
  row ~check "X6a hello.peer_id = Base58(01 00 || 33 B)" (hello_answer ed_33) (400, "unsupported_key_type");
  row ~check "X6b hello.peer_id = Base58(01 00 || 31 B)" (hello_answer ed_31) (400, "unsupported_key_type");
  row ~check "X6c hello.peer_id not Base58 (contains 0) -> step 4 unchanged" (hello_answer ("0" ^ String.sub xi 1 (String.length xi - 1)))
    (400, "invalid_request");
  row ~check "X6d hello.peer_id a truncated varint (Base58 of 81) -> step 4" (hello_answer (Base58.encode "\x81")) (400, "invalid_request");
  row ~check "X6d hello.peer_id = Base58(01 00), empty digest -> step 4" (hello_answer (pidf 0x01 0x00 "")) (400, "invalid_request");
  row ~check "X6 hello ANTECEDENT: canonical Ed25519" (hello_answer xi) (200, "");
  row ~check "X6e signed authenticate claiming Base58(01 00 || 33 B) -> step 3's place" (auth_answer ~sign:true ed_33)
    (400, "unsupported_key_type");
  row ~check "X6e UNSIGNED authenticate claiming the same -> 401 (after the signature)" (auth_answer ~sign:false ed_33)
    (401, "authentication_failed");
  row ~check "X6e authenticate ANTECEDENT: signed, claiming its own canonical id"
    (auth_answer ~sign:true (Identity.of_seed (String.make 32 '\xb3')).Identity.peer_id) (200, "")

(* ── X-7 ───────────────────────────────────────────────────────────────── *)
let x7 ~check =
  let ab49 = String.concat "" (List.init 49 (fun _ -> "ab")) in
  rowv ~check "X7a \"ab\"x49: 98 lowercase hex chars that ALSO decode as Base58"
    (Printf.sprintf "%d %b %b" (String.length ab49) (lower_hex ab49) (decodes ab49)) "98 true true";
  rowv ~check "X7b Base58(01 00 || 31 B) is 44 chars (under is_peer_id's 46 floor) and decodes"
    (Printf.sprintf "%d %b" (String.length ed_31) (decodes ed_31)) "44 true";
  let own = (Peer.create ~seed ~open_grants:false ()).Peer.local_peer in
  List.iter
    (fun (what, pp, want, st) -> row ~check ("X7 configure: " ^ what) (fst (configure_inproc pp)) want;
                                 rowv ~check ("X7 configure: " ^ what ^ " -- stored?") (b (snd (configure_inproc pp))) (b st))
    [ ("X7a \"ab\"x49 (step 3)", ab49, (400, "invalid_request"), false);
      ("X7b Base58(01 00 || 31 B) (step 4)", ed_31, (400, "unsupported_key_type"), false);
      ("X7c Base58(01 00 || 33 B) (step 4)", ed_33, (400, "unsupported_key_type"), false);
      ("X7d own canonical id (step 2)", own, (200, ""), true);
      ("X7d \"00\"+64 hex (step 3)", hex66, (200, ""), true);
      ("X7d default (step 1)", "default", (200, ""), true);
      ("X7e \"a/b\" (step 5)", "a/b", (400, "invalid_request"), false);
      ("X7e \"\" (step 5)", "", (400, "invalid_request"), false);
      ("X7e \"00abc*\" (step 5)", "00abc*", (400, "invalid_request"), false);
      ("X7e \"*\" (step 5)", "*", (400, "invalid_request"), false);
      ("X7f Base58(01 01 || 32 B), Ed25519 SHA-256 form (step 4)", ed_sha, (400, "unsupported_key_type"), false);
      ("X7 \"1\"x46: all lowercase hex digits, also decodes (step 3)", String.make 46 '1', (400, "invalid_request"), false);
      ("X7 \"AB\"x33: hex but UPPERCASE, decodes (step 4)", String.concat "" (List.init 33 (fun _ -> "AB")), (400, "unsupported_key_type"), false) ]

(* ── X-2 / X-3 -- the address before verify_request ─────────────────────── *)
let x2 ~check =
  let p = rd_peer () in
  let est = establish p caller in
  let me = Identity.of_seed (String.make 32 '\xb4') in
  let on ~(conn : Peer.conn) ?(signed = true) ?(good = true) ?(grants = [ grant ~handlers:[ "*" ] ~operations:[ "get" ] ~resources:[ "*" ] ]) uri =
    let cap, capsig = Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash ~grants () in
    let ex =
      Wire.make_execute ~request_id:"x2" ~uri ~operation:"get" ~params:Wire.empty_params ~author:caller.Identity.identity_hash
        ~capability:cap.Model.hash ()
    in
    let sigs = if not signed then [] else [ (if good then Identity.sign_entity caller ex else sign_as me caller.Identity.peer_entity ex) ] in
    let i = inc ([ cap; capsig; p.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity ] @ sigs) in
    match Peer.dispatch p conn { Model.root = ex; included = i } with
    | Some env ->
        ( (match Model.uint_field env.Model.root "status" with Some s -> Int64.to_int s | None -> -1),
          match Model.field env.Model.root "result" with
          | Some r -> Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code")
          | None -> "" )
    | None -> (-1, "")
  in
  let foreign = "/" ^ xi ^ "/app/x" in
  let unreadable = [ gr ~set:[ ("operations", Cbor.Uint 7L) ] () ] in
  row ~check "X2a established: foreign namespace, BAD signature" (on ~conn:est ~good:false foreign) (400, "invalid_request");
  row ~check "X2a established ANTECEDENT: a local uri, BAD signature -> verification answers" (on ~conn:est ~good:false (abs p "app/x"))
    (401, "authentication_failed");
  row ~check "X2b established: foreign namespace + a capability whose grant is unreadable" (on ~conn:est ~grants:unreadable foreign)
    (400, "invalid_request");
  row ~check "X2b established ANTECEDENT: a local handler + the same unreadable capability -> authorization answers"
    (on ~conn:est ~grants:unreadable (abs p "system/tree")) (403, "capability_denied");
  (* On this peer a ROOT capability's grants are judged at check_permission, after
     handler resolution; the refusal INSIDE verify_request is a chain link whose grant
     is unreadable (Q-R R7). That is the input the order can see. *)
  let wp = M1_qr.who in
  let west = establish p wp in
  let chain_env uri =
    let other = Identity.of_seed (String.make 32 '\xb5') in
    let x_e = peer_entity_as ~key_type:"ed25519" other in
    let tok ~granter ~grantee ?parent gs =
      Model.make ~typ:"system/capability/token"
        (m ([ ("granter", Cbor.Bytes granter); ("grantee", Cbor.Bytes grantee); ("grants", Cbor.Array gs);
              ("created_at", Cbor.Uint (Peer.now_ms ())) ]
            @ match parent with Some q -> [ ("parent", Cbor.Bytes q) ] | None -> []))
    in
    let root = tok ~granter:p.Peer.identity.Identity.identity_hash ~grantee:x_e.Model.hash [ wide_chain ] in
    let child = tok ~granter:x_e.Model.hash ~grantee:wp.Identity.identity_hash ~parent:root.Model.hash unreadable in
    M1_qr.signed ~cap:child ~bundle:[ root; Identity.sign_entity p.Peer.identity root; x_e; sign_as other x_e child ] p uri "get"
      Wire.empty_params
  in
  let disp env =
    match Peer.dispatch p west env with
    | Some e ->
        ( (match Model.uint_field e.Model.root "status" with Some s -> Int64.to_int s | None -> -1),
          match Model.field e.Model.root "result" with
          | Some r -> Option.value ~default:"" (Model.text_field (Model.of_cbor r) "code")
          | None -> "" )
    | None -> (-1, "")
  in
  row ~check "X2b established: foreign namespace + a delegated chain whose child grant is unreadable" (disp (chain_env foreign))
    (400, "invalid_request");
  row ~check "X2b established ANTECEDENT: the same chain on a local handler -> verify_request refuses"
    (disp (chain_env (abs p "system/tree"))) (403, "capability_denied");
  row ~check "X2c established: /foo/app/x (fails validate_absolute_path), BAD signature" (on ~conn:est ~good:false "/foo/app/x")
    (400, "invalid_path");
  row ~check "X2c established: the local SHA-256 form, BAD signature" (on ~conn:est ~good:false ("/" ^ sha256_form p.Peer.identity ^ "/app/x"))
    (400, "invalid_path");
  row ~check "X2c established: /foo/app/x, UNSIGNED" (on ~conn:est ~signed:false "/foo/app/x") (400, "invalid_path");
  (* X-3 -- before the handshake, a RELATIVE own-namespace EXECUTE canonicalizes first *)
  let pre () = Peer.new_conn () in
  row ~check "X3a pre-establishment: relative app/x, signed" (on ~conn:(pre ()) "app/x") (401, "authentication_failed");
  row ~check "X3a pre-establishment: relative app/x, UNSIGNED" (on ~conn:(pre ()) ~signed:false "app/x") (401, "authentication_failed");
  row ~check "X3a pre-establishment: relative system/tree, signed" (on ~conn:(pre ()) "system/tree") (401, "authentication_failed");
  row ~check "X3a pre-establishment control: /foo/app/x -> invalid_path (address first)" (on ~conn:(pre ()) "/foo/app/x") (400, "invalid_path")

(* ── X-9 -- ECF well-formedness ────────────────────────────────────────────── *)
let x9 ~check =
  let cls s =
    match Cbor.decode s with
    | _ -> "decoded"
    | exception Cbor.Decode_error _ -> "invalid_request"
    | exception (Cbor.Non_canonical _ | Cbor.Tag_rejected) -> "non_canonical_ecf"
    | exception e -> "other " ^ Printexc.to_string e
  in
  List.iter
    (fun (what, bytes, want) -> rowv ~check ("X9 codec: " ^ what) (cls bytes) want)
    [ ("X9a a stray break ff", "\xff", "invalid_request");
      ("X9a a stray break inside a definite array (82 01 ff)", "\x82\x01\xff", "invalid_request");
      ("X9b major 0, ai 31 (1f)", "\x1f", "invalid_request");
      ("X9b major 1, ai 31 (3f)", "\x3f", "invalid_request");
      ("X9b major 6, ai 31 (df)", "\xdf\x01", "invalid_request");
      ("X9c f8 00", "\xf8\x00", "invalid_request");
      ("X9c f8 1f", "\xf8\x1f", "invalid_request");
      ("X9d f8 20 (control)", "\xf8\x20", "non_canonical_ecf");
      ("X9 ANTECEDENT: 01", "\x01", "decoded") ];
  (* over the wire, spliced into a canonical hello as Q-6 does *)
  let _, port = M1_rx.serve () in
  let enc = Cbor.encode in
  let xint = enc (Cbor.Text "xint") ^ "\x05" in
  let at_xint rid repl = M1_rx.splice (M1_rx.hello_payload rid) xint (enc (Cbor.Text "xint") ^ repl) in
  let drive payload =
    let fd = M1_rx.dial port in
    let a = M1_rx.send fd payload in
    let after = M1_rx.send fd (M1_rx.hello_payload "x9-after") in
    (try Unix.close fd with _ -> ());
    ((a.M1_rx.status, a.M1_rx.acode), a.M1_rx.arid, after.M1_rx.got && after.M1_rx.status = 200)
  in
  List.iter
    (fun (what, rid, repl, want) ->
      let a, arid, ok_after = drive (at_xint rid repl) in
      row ~check ("X9 wire: " ^ what) a want;
      rowv ~check ("X9 wire: " ^ what ^ " -- correlated iff non_canonical, then the stream serves")
        (b ((arid = rid) = (snd want = "non_canonical_ecf") && ok_after)) "true")
    [ ("X9a a stray ff", "x9-ff", "\xff", (400, "invalid_request"));
      ("X9b ai 31 on major 0 (1f)", "x9-1f", "\x1f", (400, "invalid_request"));
      ("X9b ai 31 on major 1 (3f)", "x9-3f", "\x3f", (400, "invalid_request"));
      ("X9b ai 31 on major 6 (df 01)", "x9-df", "\xdf\x01", (400, "invalid_request"));
      ("X9c f8 00", "x9-f800", "\xf8\x00", (400, "invalid_request"));
      ("X9d f8 20 (control)", "x9-f820", "\xf8\x20", (400, "non_canonical_ecf")) ]

(* ── X-10 -- the generic 503 ─────────────────────────────────────────────────
   The grep of every emission at 401 / 409 / 429 / 503 is in the recipe SITES. The one
   generic emission was dispatch-outbound's no-seam arm (`no_outbound_seam`, a code no
   spec defines); a connection that closes before the response is §6.12's
   `connection_broken`, more specific. Expiry stays `recv_timeout` (R-h's row). *)
let x10 ~check =
  let cp = Peer.create ~seed ~open_grants:false ~conformance:true () in
  let call ?deadline (setup : Peer.conn -> unit) =
    let conn = Peer.new_conn () in
    setup conn;
    let params =
      Model.make ~typ:"primitive/any"
        (Cbor.Map
           ([ (Cbor.Text "target", Cbor.Text "system/validate/echo"); (Cbor.Text "operation", Cbor.Text "echo");
              (Cbor.Text "value", Cbor.Map [ (Cbor.Text "x", Cbor.Uint 1L) ]) ]
            @ match deadline with Some d -> [ (Cbor.Text "deadline_ms", Cbor.Uint d) ] | None -> []))
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map [ (Cbor.Text "operation", Cbor.Text "dispatch"); (Cbor.Text "params", Model.to_cbor params) ])
    in
    match Peer.validate_own_grant cp "system/validate/dispatch-outbound" with
    | None -> (-1, "own grant did not validate")
    | Some own_grant -> code_of (Peer.dispatch_outbound_handler cp conn exec ~own_grant ~included:[])
  in
  let reply _ = { Model.root = Wire.make_response ~request_id:"x" ~status:200 ~result:Wire.empty_params; included = [] } in
  row ~check "X10a dispatch-outbound, no reentry seam at all -> generic 503" (call (fun _ -> ())) (503, "service_unavailable");
  row ~check "X10a ... with deadline_ms, no seam" (call ~deadline:250L (fun _ -> ())) (503, "service_unavailable");
  row ~check "X10b the connection closed before the response (plain seam) -> 503 connection_broken"
    (call (fun c -> c.Peer.outbound <- Some (fun _ -> None))) (503, "connection_broken");
  row ~check "X10b the connection closed before the response (deadline seam) -> 503 connection_broken"
    (call ~deadline:250L (fun c -> c.Peer.outbound_within <- Some (fun _ _ -> `Closed))) (503, "connection_broken");
  row ~check "X10 ANTECEDENT: the seam answers -> 200" (call (fun c -> c.Peer.outbound <- Some (fun r -> Some (reply r)))) (200, "")

let x25 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let p, port = serve () in
  x1 ~check p port;
  x5 ~check p port;
  x6 ~check;
  x7 ~check;
  x2 ~check;
  x9 ~check;
  x10 ~check
