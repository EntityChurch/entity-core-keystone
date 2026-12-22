(* SWEEP-RECIPE-proposal-post-23-rev1-to-0.8.3.24 (2026-10-05) -- the folded text
   (ENTITY-CORE-PROTOCOL 0.8.3.24) read against what M1 built. Every gap fails OPEN.

     V-1 a peer-id has the digest length its form fixes (§1.5, §5.2 in_declared_form)
     V-2 a non-map constraints / allowances makes the grant unreadable at EVERY check
     V-3 ONE grant_readable -- with the peers-value test -- at every grant loop
     V-4 no rescue of an unreadable grant through the PD-2 relaxation
     V-5 a hex peer_pattern is the ACTIVE content_hash_format's length (row only)

   NO ORACLE CHECK SEES ANY OF THIS (candidate go ab75f1a, 798 checks). Wire rows go
   over a REAL SOCKET through M1_qr's client; in-process rows call the one function
   the dispatcher calls. Every refusal row has its ANTECEDENT. Values are built with
   the peer's own encoders (Peer_id.format, Cbor).

   V24_TABLE=1 prints what each row observed (the BEFORE column in the recipe SITES
   was measured with it against the unchanged peer).

   PLANTS (each run in a per-run scratch copy, recipe SITES):
     V1p1 no length test in Peer_id.in_declared_form   -> V1a, V1b, V1c, V1d, V1g rows
     V1p2 length tested for hash_type 0x00 only        -> the V1e rows
     V2p  drop the constraints/allowances clause       -> V2a, V2b, V2d, V2e (V2c green)
     V3p  listing site skips the peers-value test      -> V3a
     V4p  PD-2 handler grants filtered without the peers-value test -> V4b *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules
open M1_qr

let tbl = Sys.getenv_opt "V24_TABLE" = Some "1"

let rowv ~check name got want =
  if tbl then Printf.printf "V24 | %-110s | got %s\n%!" name got;
  check (Printf.sprintf "%s -> %s" name want) (String.equal got want)

let row ~check name got want =
  if tbl then Printf.printf "V24 | %-110s | got %s\n%!" name (show got);
  check (Printf.sprintf "%s -> %s" name (show want)) (got = want)

let b = function true -> "true" | false -> "false"
let allow = function true -> "ALLOW" | false -> "DENY"

(* ── the values ─────────────────────────────────────────────────────────── *)
let x = Identity.of_seed (String.make 32 '\xd1')
let xi = x.Identity.peer_id
let pidf kt ht digest = Peer_id.format { Peer_id.key_type = kt; hash_type = ht; digest }
(* Ed25519 (0x01, identity form) with a 33-byte and a 31-byte digest *)
let ed_long = pidf 0x01 0x00 (x.Identity.public_key ^ "\x07")
let ed_short = pidf 0x01 0x00 (String.sub x.Identity.public_key 0 31)
(* Ed448 (0x02, SHA-256 form) with a 31-byte and a 33-byte digest *)
let ed448_short = pidf 0x02 0x01 (String.make 31 '\x5a')
let ed448_long = pidf 0x02 0x01 (String.make 33 '\x5a')
(* a key_type with NO declared form (0x0B), two lengths *)
let undeclared_33 = pidf 0x0B 0x00 (String.make 33 '\x5a')
let undeclared_40 = pidf 0x0B 0x00 (String.make 40 '\x5a')

(* ── V-1 ───────────────────────────────────────────────────────────────── *)
let v1 ~check (p : Peer.t) port =
  (* unit: §5.2 is_canonical_peer_id, and the positive controls (V1i) *)
  rowv ~check "V1 is_canonical_peer_id: Ed25519 identity form, 33-byte digest" (b (Capability.is_canonical_peer_id ed_long)) "false";
  rowv ~check "V1 is_canonical_peer_id: Ed25519 identity form, 31-byte digest" (b (Capability.is_canonical_peer_id ed_short)) "false";
  rowv ~check "V1e is_canonical_peer_id: Ed448 SHA-256 form, 31-byte digest" (b (Capability.is_canonical_peer_id ed448_short)) "false";
  rowv ~check "V1e is_canonical_peer_id: Ed448 SHA-256 form, 33-byte digest" (b (Capability.is_canonical_peer_id ed448_long)) "false";
  let ed448_pk = "\x26\x01\x85\x0d\xc7\x7a\xaf\x14\x1e\x06\x5b\x2f\xe8\x3e\xcf\xe0\x8b\x6c\x15\xba\x93\x08\x86\xe9\xf1\x11\xb6\xf0\xfd\x8f\x9f\x24\x6b\x16\x7e\x03\x98\xf9\x57\xdf\x61\xc9\xce\xad\x93\x9c\xdf\x5b\xc9\xfe\x43\xc9\x43\x2f\x3b\x0e\x00" in
  let positives =
    [ ("this peer's own id", p.Peer.local_peer); ("a fixture Ed25519 id (X)", xi); ("the wire client's id", who.Identity.peer_id);
      ("agility Ed448 peer_id (key-type-ed448.2, 3dR1g...)", "3dR1gAppfHXSGMvPRuAfYkkt4P2C1fvnFYpxPBSQP8RLs4");
      ("Ed448 derived by Peer_id.derive from the same key", Option.value ~default:"" (Peer_id.derive ~key_type:0x02 ed448_pk));
      ("agility Ed25519 peer_id 2K68e...", "2K68ekpdm3sTCUfTs39tpNxowivTsXpRsukodvtqwZmudX");
      ("agility Ed25519 peer_id 2KJGi...", "2KJGifeh6LynPNnmyQqHrugjm7iW8YPQ4VpWSGgYvHp2VM");
      ("agility Ed25519 peer_id 2KATq...", "2KATqnFJZboriNzCpVQ6nx7oCtc2qcTBToin4muxqo3ja5") ]
  in
  List.iter (fun (what, v) -> rowv ~check ("V1i still canonical: " ^ what) (b (Capability.is_canonical_peer_id v)) "true") positives;
  rowv ~check "V1i the Ed448 derivation equals the agility vector"
    (Option.value ~default:"" (Peer_id.derive ~key_type:0x02 ed448_pk)) "3dR1gAppfHXSGMvPRuAfYkkt4P2C1fvnFYpxPBSQP8RLs4";
  (* V1a / V1b -- a `peers` value at mint *)
  List.iter
    (fun (op, f) ->
      row ~check (Printf.sprintf "V1a %s: peers [Ed25519 identity, 33-byte digest]" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ ed_long ]) ] () ]))) (400, "unsupported_key_type");
      row ~check (Printf.sprintf "V1b %s: peers [Ed25519 identity, 31-byte digest]" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ ed_short ]) ] () ]))) (400, "unsupported_key_type");
      row ~check (Printf.sprintf "V1a %s ANTECEDENT: peers [X canonical]" op)
        (f (Some (Cbor.Array [ rg ~set:[ ("peers", scope [ xi ]) ] () ]))) (200, ""))
    (ops_at p port);
  rowv ~check "V1a the 33-byte value is >= 46 Base58 chars (a peer-id-shaped value)" (b (String.length ed_long >= 46)) "true";
  (* V1c -- a RECEIVED signed grant whose exclude carries the bad value *)
  let excl v = gr ~set:[ ("peers", m [ ("include", text_arr [ "*" ]); ("exclude", text_arr [ v ]) ]) ] () in
  rowv ~check "V1c check_permission: peers {include:[*], exclude:[33-byte Ed25519]}, target foreign"
    (M1_qr.permits ~target:`Foreign (excl ed_long)) "DENY";
  rowv ~check "V1c check_permission ANTECEDENT: exclude [X canonical], target foreign" (M1_qr.permits ~target:`Foreign (excl xi)) "ALLOW";
  row ~check "V1c wire: echo with a cap whose peers exclude carries the 33-byte value" (wire port (echo_env p [ excl ed_long ]))
    (403, "capability_denied");
  row ~check "V1c wire ANTECEDENT: the same cap with exclude [X canonical]" (wire port (echo_env p [ excl xi ])) (200, "");
  (* V1d / V1e / V1f -- the path guard *)
  let rp = rd_peer () in
  let ask seg = drive rp ~handlers:[ "*" ] ~ops:[ "get" ] ("/" ^ seg ^ "/app/x") "get" in
  row ~check "V1d dispatch: first segment Ed25519 identity, 33-byte digest" (ask ed_long) (400, "invalid_path");
  row ~check "V1d dispatch ANTECEDENT: first segment the local peer's canonical id (no handler)" (ask rp.Peer.local_peer)
    (404, "handler_not_found");
  rowv ~check "V1d validate_absolute_path: 33-byte Ed25519 segment" (b (Capability.validate_absolute_path ("/" ^ ed_long ^ "/x"))) "false";
  rowv ~check "V1d path_flex_ok (the tree target's guard): 33-byte Ed25519 segment" (b (Peer.path_flex_ok ("/" ^ ed_long ^ "/x"))) "false";
  row ~check "V1e dispatch: first segment Ed448 SHA-256 form, 31-byte digest" (ask ed448_short) (400, "invalid_path");
  row ~check "V1e dispatch: first segment Ed448 SHA-256 form, 33-byte digest (>= 46 chars)" (ask ed448_long) (400, "invalid_path");
  rowv ~check "V1e non_canonical_peer_segment: Ed448 31-byte digest" (b (Capability.non_canonical_peer_segment ("/" ^ ed448_short ^ "/x"))) "true";
  rowv ~check "V1e non_canonical_peer_segment: Ed448 33-byte digest" (b (Capability.non_canonical_peer_segment ("/" ^ ed448_long ^ "/x"))) "true";
  rowv ~check "V1e ANTECEDENT: the agility Ed448 id is not a non-canonical segment"
    (b (Capability.non_canonical_peer_segment "/3dR1gAppfHXSGMvPRuAfYkkt4P2C1fvnFYpxPBSQP8RLs4/x")) "false";
  rowv ~check "V1f both 0x0B values are >= 46 Base58 chars (peer-id-shaped)"
    (b (String.length undeclared_33 >= 46 && String.length undeclared_40 >= 46)) "true";
  List.iter
    (fun (what, v) ->
      rowv ~check ("V1f validate_absolute_path: key_type 0x0B (no declared form), " ^ what) (b (Capability.validate_absolute_path ("/" ^ v ^ "/x"))) "true";
      row ~check ("V1f dispatch: key_type 0x0B, " ^ what ^ " -> addressable (the foreign-namespace answer, not invalid_path)") (ask v)
        (400, "invalid_request"))
    [ ("33-byte digest", undeclared_33); ("40-byte digest", undeclared_40) ];
  (* V1g / V1h -- configure's peer_pattern *)
  let stored pp = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  let conf pp = mint_wire p port "configure" ~pp (Some (Cbor.Array [])) in
  row ~check "V1g configure: peer_pattern = Ed25519 identity, 33-byte digest" (conf ed_long) (400, "unsupported_key_type");
  rowv ~check "V1g ... and nothing is stored for it" (b (stored ed_long)) "false";
  row ~check "V1g configure ANTECEDENT: peer_pattern = X canonical" (conf xi) (200, "");
  rowv ~check "V1h the 31-byte Ed25519 value is < 46 chars (under is_peer_id's floor)" (b (String.length ed_short < 46)) "true";
  (* RE-POINTED 2026-10-05 (post-0.8.3.24 rev 1 X-7, = X7b): is_peer_id's floor is no
     longer asked at configure; the value decodes, so step 4. Was invalid_request. *)
  row ~check "V1h configure: peer_pattern = Ed25519 identity, 31-byte digest (decodes; X-7 step 4)" (conf ed_short) (400, "unsupported_key_type")

(* ── V-2 / V-3 / V-4 -- the grant loops ──────────────────────────────────── *)
let echo = "system/handler/system/validate/echo"
let echo_res = Cbor.Map [ (Cbor.Text "targets", text_arr [ echo ]) ]
let fresh () = Peer.create ~seed ~open_grants:false ()

(* the PD-2 gate: [g] is the executing handler's grant, target X (foreign) *)
let at_pd2 ?cred ?(carried = []) g =
  let p = fresh () in
  Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
    ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store ~handler_grant:(token_of [ g ])
    ~resource:echo_res ~cred carried

(* the listing site *)
let at_listing g =
  let p = fresh () in
  Capability.check_path_permission ~local_peer:p.Peer.local_peer ~operation:"get" ~path:(abs p "app/x")
    ~token:(token_of [ g ]) ~handler_pattern:(abs p "system/tree")

let v2 ~check (p : Peer.t) port =
  let with_ k v = gr ~set:[ (k, v); ("peers", scope [ "*" ]) ] () in
  let control = gr ~set:[ ("peers", scope [ "*" ]) ] () in
  let cases =
    [ ("V2a constraints: 7", with_ "constraints" (Cbor.Uint 7L), false);
      ("V2b allowances: \"x\"", with_ "allowances" (Cbor.Text "x"), false);
      ("V2c constraints: null (absent)", with_ "constraints" Cbor.Null, true);
      ("V2c allowances: null (absent)", with_ "allowances" Cbor.Null, true);
      ("V2 ANTECEDENT: no constraints / allowances", control, true);
      ("V2 ANTECEDENT: constraints {} and allowances {k: 1}", gr ~set:[ ("peers", scope [ "*" ]); ("constraints", m []); ("allowances", m [ ("k", Cbor.Uint 1L) ]) ] (), true) ]
  in
  List.iter
    (fun (what, g, want) ->
      rowv ~check (what ^ " [check_permission, target local]") (allow (M1_qr.permits g = "ALLOW")) (allow want);
      rowv ~check (Printf.sprintf "V2d %s [check_path_permission: listable]" what) (allow (at_listing g)) (allow want);
      rowv ~check (Printf.sprintf "V2e %s [PD-2 gate, target foreign]" what) (allow (at_pd2 g)) (allow want))
    cases;
  row ~check "V2a wire: echo with a cap whose grant carries constraints: 7" (wire port (echo_env p [ with_ "constraints" (Cbor.Uint 7L) ]))
    (403, "capability_denied");
  row ~check "V2b wire: echo with a cap whose grant carries allowances: \"x\"" (wire port (echo_env p [ with_ "allowances" (Cbor.Text "x") ]))
    (403, "capability_denied");
  row ~check "V2c wire: echo with constraints: null" (wire port (echo_env p [ with_ "constraints" Cbor.Null ])) (200, "");
  row ~check "V2 wire ANTECEDENT: echo with the control grant" (wire port (echo_env p [ control ])) (200, "")

let v3 ~check (p : Peer.t) port =
  let with_peers incl = gr ~set:[ ("peers", scope incl) ] () in
  List.iter
    (fun (what, incl, want) ->
      rowv ~check (Printf.sprintf "V3a listing: peers {include:%s}" what) (allow (at_listing (with_peers incl))) (allow want))
    [ ("[\"garbage\"]", [ "garbage" ], false);
      ("[Ed25519 33-byte]", [ ed_long ], false);
      ("[Ed25519 SHA-256 form]", [ sha256_form x ], false);
      ("[*] (ANTECEDENT)", [ "*" ], true);
      (* RE-POINTED by core -G G1 (2026-12-07): the path check matches `peers` against the
         LOCAL peer, so a readable canonical id naming a FOREIGN peer X denies. BEFORE: "[X
         canonical] (ANTECEDENT)" -> ALLOW, which asserted the three-dimension reading -G
         withdraws (the fixture, not G1, was wrong). The readability antecedent moves to
         the local peer's canonical id. *)
      ("[X canonical, foreign] (-G G1: the peer under test is local)", [ xi ], false);
      ("[local canonical] (ANTECEDENT)", [ (fresh ()).Peer.local_peer ], true) ];
  (* V3b -- delegation: child peers {include:["garbage"]} under a parent ["*"] *)
  let parent = gr ~set:[ ("resources", scope [ "/*/*" ]); ("peers", scope [ "*" ]) ] () in
  let child incl = gr ~set:[ ("resources", scope [ "/*/*" ]); ("peers", scope incl) ] () in
  rowv ~check "V3b chain: child peers {include:[\"garbage\"]} under a parent [*]" (chain_verdict [ child [ "garbage" ] ] [ parent ]) "DENY";
  rowv ~check "V3b chain: child peers {include:[Ed25519 33-byte]} under a parent [*]" (chain_verdict [ child [ ed_long ] ] [ parent ]) "DENY";
  rowv ~check "V3b chain ANTECEDENT: child peers {include:[X canonical]} under a parent [*]" (chain_verdict [ child [ xi ] ] [ parent ]) "ALLOW";
  rowv ~check "V3b chain: a parent whose ONLY grant has peers [\"garbage\"] covers nothing"
    (chain_verdict [ child [ xi ] ] [ gr ~set:[ ("resources", scope [ "/*/*" ]); ("peers", scope [ "garbage" ]) ] () ]) "DENY";
  row ~check "V3b wire: the leaf of a chain whose child link carries peers [\"garbage\"] (parent [*]), on echo"
    (wire port (chain_echo_env p [ gr ~set:[ ("resources", scope [ "/*/*" ]); ("peers", scope [ "garbage" ]) ] () ] [ parent ]))
    (403, "capability_denied");
  row ~check "V3b wire ANTECEDENT: the same chain, child peers absent (default: the serving peer)"
    (wire port (chain_echo_env p [ gr ~set:[ ("resources", scope [ "/*/*" ]) ] () ] [ parent ])) (200, "");
  (* V3c -- ONE predicate: the dispatch site and the listing site answer the same for
     every readability defect (the predicate is Capability.grant_readable) *)
  List.iter
    (fun (what, g) ->
      rowv ~check ("V3c grant_readable: " ^ what) (b (Capability.grant_readable g)) "false")
    [ ("peers [\"garbage\"]", with_peers [ "garbage" ]); ("peers [Ed25519 33-byte]", with_peers [ ed_long ]);
      ("constraints: 7", gr ~set:[ ("constraints", Cbor.Uint 7L) ] ()); ("allowances: \"x\"", gr ~set:[ ("allowances", Cbor.Text "x") ] ()) ];
  rowv ~check "V3c grant_readable ANTECEDENT: peers [X canonical], constraints null" (b (Capability.grant_readable (gr ~set:[ ("peers", scope [ xi ]); ("constraints", Cbor.Null) ] ()))) "true"

let v4 ~check =
  (* a credential minted by the TARGET (X) naming the local peer as grantee; the
     handler's own grant does not cover X, so only the relaxation can admit *)
  let p = fresh () in
  let me = p.Peer.identity in
  let cred_with peers_v =
    Model.make ~typ:"system/capability/token"
      (m [ ("granter", Cbor.Bytes x.Identity.identity_hash); ("grantee", Cbor.Bytes me.Identity.identity_hash);
           ("grants", Cbor.Array [ gr ~base:[ ("handlers", scope [ "*" ]); ("operations", scope [ "*" ]); ("resources", scope [ "*" ]) ]
                                     ~set:[ ("peers", peers_v) ] () ]) ])
  in
  let carried c = inc [ me.Identity.peer_entity; x.Identity.peer_entity; Identity.sign_entity x c ] in
  let gate ~handler c =
    Capability.check_outbound_sub_dispatch ~local_peer:p.Peer.local_peer ~target_peer:xi
      ~handler_pattern:"system/validate/echo" ~operation:"echo" ~store:p.Peer.store ~handler_grant:(token_of [ handler ])
      ~resource:echo_res ~cred:(Some c) (carried c)
  in
  let h ?peers () =
    gr ~base:[ ("handlers", scope [ "system/validate/echo" ]); ("operations", scope [ "echo" ]); ("resources", scope [ echo ]) ]
      ~set:(match peers with Some v -> [ ("peers", v) ] | None -> []) ()
  in
  let good = cred_with (scope [ xi ]) in
  rowv ~check "V4a ANTECEDENT: handler grant (peers default), credential peers [X] -> relaxes, admitted" (allow (gate ~handler:(h ()) good)) "ALLOW";
  (* core -I I1 (2026-11-19): a target-minted credential's own grants are the TARGET's to
     read -- readability included (-I §6, "sent; refused at the target"). These three rows
     were "-> refused ... DENY". The V4b rows below (the HANDLER grant unreadable) stand. *)
  rowv ~check "V4a credential whose grant has peers [\"garbage\"] -> -I: sent" (allow (gate ~handler:(h ()) (cred_with (scope [ "garbage" ])))) "ALLOW";
  rowv ~check "V4a credential whose grant has peers {include:[X], exclude:[Ed25519 33-byte]} -> -I: sent"
    (allow (gate ~handler:(h ()) (cred_with (m [ ("include", text_arr [ xi ]); ("exclude", text_arr [ ed_long ]) ])))) "ALLOW";
  rowv ~check "V4a credential whose grant has constraints: 7 -> -I: sent"
    (allow (gate ~handler:(h ()) (Model.make ~typ:"system/capability/token"
       (m [ ("granter", Cbor.Bytes x.Identity.identity_hash); ("grantee", Cbor.Bytes me.Identity.identity_hash);
            ("grants", Cbor.Array [ gr ~set:[ ("peers", scope [ xi ]); ("constraints", Cbor.Uint 7L) ] () ]) ])))) "ALLOW";
  (* lean's shape: the HANDLER grant is unreadable in `peers`; a valid credential must
     not rescue it *)
  rowv ~check "V4b handler grant with peers [\"garbage\"] + a valid credential relaxing to X -> refused"
    (allow (gate ~handler:(h ~peers:(scope [ "garbage" ]) ()) good)) "DENY";
  rowv ~check "V4b handler grant with peers {include:[*], exclude:[Ed25519 33-byte]} + the valid credential -> refused"
    (allow (gate ~handler:(h ~peers:(m [ ("include", text_arr [ "*" ]); ("exclude", text_arr [ ed_long ]) ]) ()) good)) "DENY";
  rowv ~check "V4b handler grant with constraints: 7 + the valid credential -> refused"
    (allow (gate ~handler:(gr ~base:[ ("handlers", scope [ "system/validate/echo" ]); ("operations", scope [ "echo" ]); ("resources", scope [ echo ]) ]
                            ~set:[ ("constraints", Cbor.Uint 7L) ] ()) good)) "DENY"

(* ── V-5 -- a hex peer_pattern of another format's length ──────────────────── *)
let v5 ~check (p : Peer.t) port =
  let stored pp = Store.get_at p.Peer.store ~path:("/" ^ p.Peer.local_peer ^ "/system/capability/policy/" ^ pp) <> None in
  let conf pp = mint_wire p port "configure" ~pp (Some (Cbor.Array [])) in
  (* an ECFv1-SHA-384 content hash's hex: format byte then 48 digest bytes *)
  let sha384_hex = "01" ^ String.concat "" (List.init 48 (fun i -> Printf.sprintf "%02x" ((i * 37 + 11) land 0xff))) in
  let sha256_hex = "00" ^ String.concat "" (List.init 32 (fun i -> Printf.sprintf "%02x" ((i * 37 + 11) land 0xff))) in
  rowv ~check "V5a the SHA-384 hex is 98 lowercase hex chars" (string_of_int (String.length sha384_hex)) "98";
  row ~check "V5a configure: a 98-char lowercase hex peer_pattern (SHA-384's length, not the active format's)" (conf sha384_hex) (400, "invalid_request");
  rowv ~check "V5a ... and nothing is stored for it" (b (stored sha384_hex)) "false";
  row ~check "V5b configure ANTECEDENT: the 66-char hex (the active ecfv1-sha256 length)" (conf sha256_hex) (200, "");
  rowv ~check "V5b ... and it is stored" (b (stored sha256_hex)) "true"

let v24 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let p, port = serve () in
  v1 ~check p port;
  v2 ~check p port;
  v3 ~check p port;
  v4 ~check;
  v5 ~check p port
