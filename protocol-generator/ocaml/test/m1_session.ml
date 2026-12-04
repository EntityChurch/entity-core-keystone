(* The encrypted session (core 0.8.3.26 §4), and the serve bound it rode in with.

     S0  an empty own grant serves nothing (§6.2, §6.8 row 1)
     S1  the session layer: offer, flights, refusals, transport (§4.0)
     S2  the connect exchange: the responder's first frame, the initiator's eight
         checks, authenticate, pipelining, renew, the pre-authentication bounds
         (§4.1, §4.2, §4.4-§4.7, §4.10(e)-(h))
     S3  the plaintext connection is gone (residue)
     S4  what a session carries, and symmetry (§4.1, §4.2a, §4.7's address table)
     S5  close, both directions (§4.0 Close, §6.11 (a′), §6.12)
     S6  connection state keyed by session (§3.13); the 54-type floor (§9.5)

   The seeded known-answer replay is test/kat/session_kat.ml (it needs the test-only
   seeded library). Everything here runs on the release library. *)

open Entitycore_codec

(* core -K DRAFT 2: the key holder records the own roots this file's fixtures sign
   (test/keyholder.ml). *)
module Peer = Keyholder.Peer_k
module Capability = Keyholder.Capability_k
open M1_rules

let row ~check name got want = check (name ^ " -> " ^ want) (String.equal got want)
let sc (st, code) = if st = 200 then "200" else Printf.sprintf "%d %s" st code

(* ── S0 ──────────────────────────────────────────────────────────────────── *)

(* A tree access serving a caller is bounded by the tree's serve bound: its declared
   max_scope, else its own grant (§6.8 row 1). A handler declaring nothing holds an
   empty grant (§6.2), and an empty grant bounds to nothing -- never "no ceiling". *)
let s0 ~check =
  let p = rd_peer () in
  Store.bind p.Peer.store ~path:(abs p "app/s0/x") (Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]));
  let get () =
    let conn = establish p caller in
    let cap, capsig =
      Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash
        ~grants:[ grant ~handlers:[ "system/tree" ] ~operations:[ "get" ] ~resources:[ "*" ] ] ()
    in
    let exec =
      Wire.make_execute ~request_id:"s0" ~uri:"system/tree" ~operation:"get" ~params:Wire.empty_params
        ~resource:(Cbor.Map [ (Cbor.Text "targets", text_arr [ "app/s0/x" ]) ])
        ~author:caller.Identity.identity_hash ~audience:p.Peer.local_peer ~capability:cap.Model.hash ()
    in
    match
      Peer.dispatch p conn
        { Model.root = exec;
          included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity;
                           Identity.sign_entity caller exec ] }
    with
    | Some env -> sc (Sess.answer_of env)
    | None -> "none"
  in
  row ~check "S0 ANTECEDENT: the tree's declared max_scope serves a covered caller" (get ()) "200";
  (* The tree declaring nothing: its handler entity without max_scope, its own grant []. *)
  let tree_at = abs p "system/tree" in
  Store.bind p.Peer.store ~path:tree_at
    (Model.make ~typ:"system/handler"
       (Cbor.Map [ (Cbor.Text "interface", Cbor.Text "system/handler/system/tree"); (Cbor.Text "internal_scope", Cbor.Array []) ]));
  (* Post-merge review (2026-10-16), §6.2 / §6.8 item 1 at 0.8.3.27: the tree's grant scope
     is empty, so it is minted NO grant (its max_scope "does not count"). Until then it held
     an empty grant and these rows read "serve_bound ... is the EMPTY own grant" and, with
     the grant unbound, "403 permission_denied". A compiled handler whose grant is absent
     is dispatched with no authority of its own -- never permission_denied -- and with no
     max_scope its serve bound admits nothing. *)
  check "S0 serve_bound of the tree declaring nothing (no max_scope, and no grant: B-2) is absent"
    (Capability.serve_bound ~local_peer:p.Peer.local_peer ~store:p.Peer.store "system/tree" = None);
  row ~check "S0 a handler declaring nothing, a caller whose token covers the target" (get ()) "403 capability_denied";
  row ~check "S0 ... a compiled own handler with no grant is never 403 permission_denied (§6.8 item 1)"
    (get ()) "403 capability_denied"

(* ── S1: the session layer ──────────────────────────────────────────────── *)

let read_all ?(secs = 3.0) fd =
  Unix.setsockopt_float fd Unix.SO_RCVTIMEO secs;
  let b = Buffer.create 64 and buf = Bytes.create 4096 in
  let rec go () =
    match Unix.read fd buf 0 4096 with
    | 0 -> ()
    | n -> Buffer.add_subbytes b buf 0 n; go ()
    | exception _ -> ()
  in
  go ();
  Buffer.contents b

(* What a responder sends in answer to [bytes] (then the client's EOF). *)
let responder_reply (bytes : string) : string =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let th = Thread.create (fun () -> (try ignore (Session.respond b) with _ -> ()); (try Unix.close b with _ -> ())) () in
  (try Session.write_raw a bytes with _ -> ());
  (try Unix.shutdown a Unix.SHUTDOWN_SEND with _ -> ());
  let got = read_all a in
  Thread.join th;
  Unix.close a;
  got

(* A real M1 under [offer]. *)
let real_m1 offer =
  let n = Session.release Session.Initiator (Session.prologue offer) in
  Option.get (n.Session.write_handshake ())

(* An initiator against a scripted responder: [script] reads flight 1 and answers. *)
let initiator_vs ?(names = [ Session.suite ]) (script : Unix.file_descr -> unit) =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let th = Thread.create (fun () -> (try script b with _ -> ()); (try Unix.close b with _ -> ())) () in
  let r = match Session.initiate ~names a with _ -> `Ok | exception Session.Abort _ -> `Abort | exception _ -> `Ended in
  Thread.join th;
  (try Unix.close a with _ -> ());
  r

let s1 ~check =
  let suite = Session.suite in
  let offer = Session.encode_offer [ suite ] in
  check "S1 the offer is \"ECS\" 0x01 ‖ n ‖ len ‖ name" (offer = "ECS\x01\x01\x2c" ^ suite);
  List.iter
    (fun (what, names) ->
      check ("S1 encode_offer refuses " ^ what) (match Session.encode_offer names with _ -> false | exception Invalid_argument _ -> true))
    [ ("no name", []); ("17 names", List.init 17 (fun i -> "s" ^ string_of_int i)); ("an empty name", [ "" ]);
      ("a 65-byte name", [ String.make 65 'a' ]); ("a space", [ "a b" ]); ("a duplicate", [ suite; suite ]) ];
  (* A malformed flight 1 is closed with no byte (§4.0). *)
  let m1 = real_m1 offer in
  let l16 n = Session.len16 n in
  List.iter
    (fun (what, bytes) -> check ("S1 malformed flight 1: " ^ what ^ " -> closed with no byte") (responder_reply bytes = ""))
    [ ("wrong prefix", "XCS\x01\x01\x2c" ^ suite ^ l16 1216 ^ m1);
      ("version byte 0x02", "ECS\x02\x01\x2c" ^ suite ^ l16 1216 ^ m1);
      ("n = 0", "ECS\x01\x00" ^ l16 1216 ^ m1);
      ("n = 17", "ECS\x01\x11" ^ String.concat "" (List.init 17 (fun i -> "\x02s" ^ String.make 1 (Char.chr (65 + i)))));
      ("a name of length 0", "ECS\x01\x01\x00");
      ("a name of length 65", "ECS\x01\x01\x41" ^ String.make 65 'a');
      ("a name byte 0x20", "ECS\x01\x01\x03a b");
      ("a duplicate name", "ECS\x01\x02\x2c" ^ suite ^ "\x2c" ^ suite ^ l16 1216 ^ m1);
      ("a truncated offer", "ECS\x01\x01\x2c" ^ String.sub suite 0 10);
      ("M1 of 1215 bytes under a supported offer[0]", offer ^ l16 1215 ^ String.sub m1 0 1215);
      ("M1 of 1217 bytes", offer ^ l16 1217 ^ m1 ^ "\x00");
      ("an encapsulation key failing FIPS 203 7.2's modulus check",
       offer ^ l16 1216 ^ String.sub m1 0 32 ^ String.make 1152 '\xff' ^ String.sub m1 1184 32);
      ("an all-zero X25519 ephemeral (all-zero DH output)", offer ^ l16 1216 ^ String.make 32 '\x00' ^ String.sub m1 32 1184) ];
  (* Under an unsupported offer[0] the responder skips M1 and answers a retry or 0xFF. *)
  let other = "Noise_XX_Other_Suite" in
  let two = Session.encode_offer [ other; suite ] in
  check "S1 offer [unsupported, ours]: the responder skips M1 by its len16 and answers retry 0x01"
    (responder_reply (two ^ l16 7 ^ "1234567") = "\x01");
  check "S1 offer [unsupported] only: the responder answers 0xFF, then closes"
    (responder_reply (Session.encode_offer [ other ] ^ l16 3 ^ "abc") = "\xff");
  (* A retry runs end to end: fresh ephemerals under offer[1], prologue P ‖ 0x01. *)
  check "S1 a retry completes: both ends hold the same binding"
    (let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
     let r = ref None in
     let th = Thread.create (fun () -> r := (try Some (Session.respond b) with _ -> None)) () in
     let i = try Some (Session.initiate ~names:[ other; suite ] a) with _ -> None in
     Thread.join th;
     match i, !r with
     | Some i, Some r -> Session.binding i = Session.binding r
     | _ -> false);
  (* The initiator's aborts. *)
  let read_flight1 ?(names = [ suite ]) fd =
    ignore (Session.read_raw fd (String.length (Session.encode_offer names)));
    ignore (Session.read_raw fd (2 + 1216))
  in
  check "S1 initiator: a retry naming a k it did not offer (0x01, one-suite offer) -> abort"
    (initiator_vs (fun fd -> read_flight1 fd; Session.write_raw fd "\x01") = `Abort);
  check "S1 initiator: 0xFF -> abort" (initiator_vs (fun fd -> read_flight1 fd; Session.write_raw fd "\xff") = `Abort);
  check "S1 initiator: any other byte (0x10) -> abort" (initiator_vs (fun fd -> read_flight1 fd; Session.write_raw fd "\x10") = `Abort);
  check "S1 initiator: M2 of 1151 bytes -> abort"
    (initiator_vs (fun fd -> read_flight1 fd; Session.write_raw fd ("\x00" ^ l16 1151 ^ String.make 1151 '\x01')) = `Abort);
  check "S1 initiator: an M2 that does not verify -> abort"
    (initiator_vs (fun fd -> read_flight1 fd; Session.write_raw fd ("\x00" ^ l16 1152 ^ String.make 1152 '\x07')) = `Abort);
  let after_retry = ref "" in
  check "S1 initiator: a second retry -> abort"
    (initiator_vs ~names:[ other; suite ]
       (fun fd ->
         read_flight1 ~names:[ other; suite ] fd;
         Session.write_raw fd "\x01";
         after_retry := Session.read_raw fd (2 + 1216);
         Session.write_raw fd "\x01")
     = `Abort);
  check "S1 initiator: after a retry it sends len16(M1') ‖ M1' only -- it does not re-offer (never narrows)"
    (String.length !after_retry = 1218 && String.sub !after_retry 0 2 = l16 1216);
  (* Fresh ephemerals per handshake; exact lengths on the wire. *)
  let capture () =
    let got = ref "" in
    ignore (initiator_vs (fun fd -> got := Session.read_raw fd (String.length offer + 2 + 1216)));
    !got
  in
  let f1 = capture () and f1' = capture () in
  check "S1 flight 1 is offer ‖ len16(1216) ‖ M1" (String.length f1 = String.length offer + 1218
                                                  && String.sub f1 (String.length offer) 2 = l16 1216);
  check "S1 every handshake has fresh ephemerals (two M1s differ in e and in ek)"
    (String.sub f1 (String.length offer + 2) 32 <> String.sub f1' (String.length offer + 2) 32
     && String.sub f1 (String.length offer + 34) 1184 <> String.sub f1' (String.length offer + 34) 1184);
  (* Transport. *)
  let i, r = Sess.pair () in
  Session.send_data i "abc";
  check "S1 DATA round trip" (Session.recv_message r = `Data "abc");
  Session.send_data i "";
  check "S1 a DATA with an empty body is well-formed" (Session.recv_message r = `Data "");
  check "S1 nonce = messages in that direction (2 sent, 2 received; 0 the other way)"
    (i.Session.noise.Session.counter `Send = 2L && r.Session.noise.Session.counter `Recv = 2L
     && r.Session.noise.Session.counter `Send = 0L);
  let big = String.init 200_000 (fun k -> Char.chr (k land 0xff)) in
  Session.write_frame i big;
  check "S1 a frame larger than one message crosses as several DATA messages, reassembled"
    (Session.read_frame r = `Frame big);
  let msg = Option.get (i.Session.noise.Session.seal Session.type_data "x") in
  check "S1 the empty-body DATA ciphertext is 17 bytes (type + tag)"
    (String.length (Option.get (i.Session.noise.Session.seal Session.type_data "")) = 2 + 17);
  Session.write_raw i.Session.fd msg;
  check "S1 ANTECEDENT: a sealed message opens" (Session.recv_message r = `Data "x");
  Session.write_raw i.Session.fd msg;
  check "S1 the same message again (a replay) -> the session ends" (match Session.recv_message r with _ -> false | exception Session.Abort _ -> true);
  let i, r = Sess.pair () in
  let msg = Option.get (i.Session.noise.Session.seal Session.type_data "y") in
  Session.write_raw i.Session.fd (String.sub msg 0 (String.length msg - 1) ^ String.make 1 (Char.chr (Char.code msg.[String.length msg - 1] lxor 1)));
  check "S1 a tampered ciphertext -> the session ends" (match Session.recv_message r with _ -> false | exception Session.Abort _ -> true);
  let i, r = Sess.pair () in
  Session.write_raw i.Session.fd (Session.len16 16 ^ String.make 16 '\x00');
  check "S1 a ciphertext shorter than 17 bytes -> the session ends" (match Session.recv_message r with _ -> false | exception Session.Abort _ -> true);
  let i, r = Sess.pair () in
  Session.send_close i;
  check "S1 CLOSE closes its direction: nothing is sealed after it"
    (match Session.send_data i "z" with () -> false | exception Session.Ended -> true);
  check "S1 ... and the receiver reads it as CLOSE" (Session.recv_message r = `Close);
  check "S1 ... and the other direction stays open" (Session.send_data r "w"; Session.recv_message i = `Data "w");
  check "S1 the seeded constructor is not reachable from the peer: no src/ file names it"
    (M1_rev11.src_mentions "new_seeded" = [] && M1_rev11.src_mentions "kat_" = [])

(* ── S2: the connect exchange ───────────────────────────────────────────── *)

let who = Identity.of_seed (String.make 32 '\x61')
let other = Identity.of_seed (String.make 32 '\x62')

(* A first frame by [id] over [binding], with [f] applied to (root, proof, peer, signature). *)
let frame_by ?(root = fun r -> r) ?(proof = fun p -> p) ?(peer = fun p -> p) ?(sign = true) ?signer (id : Identity.t) ~binding =
  let hello =
    root
      (Model.make ~typ:"system/protocol/connect/hello"
         (Cbor.Map
            [ (Cbor.Text "peer_id", Cbor.Text id.Identity.peer_id); (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]);
              (Cbor.Text "timestamp", Cbor.Uint (Peer.now_ms ())) ]))
  in
  (* K-1/K-2 (always on since the fold): the proof names ecs and covers its hello *)
  let pr =
    proof
      (Peer.session_proof ~channel:"ecs" ~declarations:hello.Model.hash ~role:"responder" ~peer_id:id.Identity.peer_id
         ~binding ())
  in
  let pe = peer id.Identity.peer_entity in
  let sg = Identity.sign_entity (Option.value ~default:id signer) pr in
  let sg =
    match signer with
    | Some s when s != id ->
        (* signed by another key, naming [pe] as the signer *)
        sign_as s pe pr
    | _ -> sg
  in
  { Model.root = hello; included = inc ([ pe; pr ] @ if sign then [ sg ] else []) }

let s2 ~check =
  let b = String.make 32 'h' in
  let v ?(expect = who.Identity.peer_id) env =
    match Peer.verify_first_frame ~expect ~binding:b env with Ok _ -> "ok" | Error _ -> "end"
  in
  row ~check "S2 initiator ANTECEDENT: a well-formed first frame is accepted" (v (frame_by who ~binding:b)) "ok";
  row ~check "S2 initiator check 1: the root is not a hello"
    (v (frame_by ~root:(fun h -> { h with Model.typ = "system/protocol/execute" } |> fun e -> Model.make ~typ:e.Model.typ e.Model.data) who ~binding:b)) "end";
  row ~check "S2 initiator check 2: the proof names a peer other than the one dialed"
    (v ~expect:other.Identity.peer_id (frame_by who ~binding:b)) "end";
  row ~check "S2 initiator check 3: the included system/peer is another key"
    (v (frame_by ~peer:(fun _ -> other.Identity.peer_entity) who ~binding:b)) "end";
  row ~check "S2 initiator check 4: a key_type it cannot verify"
    (v (frame_by ~peer:(fun _ -> peer_entity_as ~key_type:"ed448" who) who ~binding:b)) "end";
  row ~check "S2 initiator check 5: the proof's role is initiator (a reflected proof)"
    (v (frame_by ~proof:(fun _ -> Peer.session_proof ~role:"initiator" ~peer_id:who.Identity.peer_id ~binding:b ()) who ~binding:b)) "end";
  row ~check "S2 initiator check 5: the proof binds another session's h"
    (v (frame_by who ~binding:(String.make 32 'z'))) "end";
  row ~check "S2 initiator check 6: no signature over the proof" (v (frame_by ~sign:false who ~binding:b)) "end";
  row ~check "S2 initiator check 6: a signature by another key" (v (frame_by ~signer:other who ~binding:b)) "end";
  row ~check "S2 initiator check 7: the hello's peer_id is not the proof's"
    (v (frame_by ~root:(fun _ -> Model.make ~typ:"system/protocol/connect/hello"
                                   (Cbor.Map [ (Cbor.Text "peer_id", Cbor.Text other.Identity.peer_id);
                                               (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]);
                                               (Cbor.Text "timestamp", Cbor.Uint 1L) ])) who ~binding:b)) "end";
  row ~check "S2 initiator check 8: the hello lacks timestamp"
    (v (frame_by ~root:(fun _ -> Model.make ~typ:"system/protocol/connect/hello"
                                   (Cbor.Map [ (Cbor.Text "peer_id", Cbor.Text who.Identity.peer_id);
                                               (Cbor.Text "protocols", text_arr [ "entity-core/1.0" ]) ])) who ~binding:b)) "end";
  (* over the wire *)
  let p, port = M1_rx.serve ~conformance:true () in
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let h = c.Sess.first.Model.root in
  check "S2 the responder's first frame: root hello naming the responder, skew_ms and timestamp declared"
    (h.Model.typ = "system/protocol/connect/hello" && Model.text_field h "peer_id" = Some p.Peer.local_peer
     && Model.uint_field h "skew_ms" = Some Capability.skew_ms && Model.uint_field h "timestamp" <> None);
  check "S2 ... its included carries the system/peer, a responder proof over this session's h, and the signature"
    (match Peer.the_proof c.Sess.first.Model.included with
     | Some pr -> Model.text_field pr "role" = Some "responder" && Model.bytes_field pr "binding" = Some (Session.binding c.Sess.s)
                  && List.length c.Sess.first.Model.included = 3
     | None -> false);
  Sess.close c;
  check "S2 a dial naming another peer ends the session at the first frame"
    (match Transport.open_session ~port ~expect:other.Identity.peer_id () with Error _ -> true | Ok _ -> false);
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let (st, _), resp = Sess.authenticate_wire c who in
  check "S2 authenticate -> 200, the grant's token carried in included"
    (st = 200
     && match resp with
        | Some e -> (
            match Option.bind (Model.field e.Model.root "result") (fun r -> Model.bytes_field (Model.of_cbor r) "token") with
            | Some th -> List.mem_assoc th e.Model.included
            | None -> false)
        | None -> false);
  row ~check "S2 a second authenticate on the established session" (sc (fst (Sess.authenticate_wire c who))) "409 connection_already_established";
  let conn_exec op = { Model.root = Sess.connect_exec ~rid:op op Wire.empty_params; included = [] } in
  row ~check "S2 an unimplemented connect operation" (sc (Sess.rpc c (conn_exec "frobnicate"))) "501 unsupported_operation";
  row ~check "S2 the retired hello request" (sc (Sess.rpc c (conn_exec "hello"))) "501 unsupported_operation";
  check "S2 connect:renew on the live session -> 200, a fresh grant"
    (match Sess.rpc_env c (conn_exec "renew") with
     | Some e -> Sess.answer_of e = (200, "")
                 && Option.bind (Model.field e.Model.root "result") (fun r -> Model.bytes_field (Model.of_cbor r) "token") <> None
     | None -> false);
  Sess.close c;
  (* pipelining *)
  let echo_by ?(rid = "echo") ?(uri = "system/validate/echo") ?(audience = `Local) ?(bad = false) (by : Identity.t) =
    let cap, capsig =
      Peer.mint_token p ~grantee_hash:by.Identity.identity_hash ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] ()
    in
    let audience = match audience with `Local -> Some p.Peer.local_peer | `None -> None | `Other -> Some other.Identity.peer_id in
    let exec =
      Wire.make_execute ~request_id:rid ~uri ~operation:"echo" ~params:(Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ]))
        ~author:by.Identity.identity_hash ?audience ~capability:cap.Model.hash ()
    in
    let sg = if bad then sign_as other by.Identity.peer_entity exec else Identity.sign_entity by exec in
    { Model.root = exec; included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; by.Identity.peer_entity; sg ] }
  in
  let auth_env ?set c =
    let params = Sess.auth_params ?set who in
    { Model.root = Sess.connect_exec "authenticate" params;
      included = Sess.proof_inc who ~declared:params ~binding:(Session.binding c.Sess.s) } in
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  Sess.send c (auth_env c);
  Sess.send c (echo_by ~rid:"piped" who);
  let a1 = Sess.next c and a2 = Sess.next c in
  check "S2 an EXECUTE pipelined behind authenticate is served once it establishes"
    (match a1, a2 with
     | `Env e1, `Env e2 -> Sess.answer_of e1 = (200, "") && Sess.answer_of e2 = (200, "")
                           && Model.text_field e2.Model.root "request_id" = Some "piped"
     | _ -> false);
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  Sess.send c (auth_env ~set:[ ("protocols", text_arr [ "entity-core/9" ]) ] c);
  Sess.send c (echo_by ~rid:"piped" who);
  let a1 = Sess.next c and a2 = Sess.next c in
  check "S2 a refused authenticate is answered with its code, then the responder's CLOSE"
    (match a1 with `Env e -> Sess.answer_of e = (400, "incompatible_protocol") | _ -> false);
  check "S2 ... and what was pipelined behind it is discarded, never answered" (a2 = `Close);
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let bad_params = Sess.auth_params who in
  let bad = { Model.root = Sess.connect_exec "authenticate" bad_params;
              included = Sess.proof_inc who ~declared:bad_params ~binding:(String.make 32 'q') } in
  row ~check "S2 an authenticate whose proof binds another session -> coded before the close"
    (sc (Sess.rpc c bad)) "401 authentication_failed";
  check "S2 ... then CLOSE" (Sess.next c = `Close);
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  check "S2 before establishment, connect:renew ends the session with no frame" (Sess.rpc c (conn_exec "renew") = (-1, "NO FRAME"));
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  check "S2 before establishment, bytes that never become an envelope end the session with no frame"
    (Sess.send_payload c "\xff\xff"; Sess.next c = `Gone);
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let tagged = "\xd9\xd9\xf7" ^ Wire.frame_of_envelope (auth_env c) in
  check "S2 a non-canonical authenticate is still an authenticate: coded 400 non_canonical_ecf, then CLOSE"
    (Sess.send_payload c tagged;
     let a = Sess.next c in
     (match a with `Env e -> Sess.answer_of e = (400, "non_canonical_ecf") | _ -> false) && Sess.next c = `Close);
  Sess.close c;
  (* The initiator's `grant` is recorded (§4.4: both ends grant by one rule). *)
  let conn = Peer.new_conn () in
  let g, carried = Peer.mint_session_grant p ~remote_peer:who.Identity.peer_entity ~remote_peer_id:who.Identity.peer_id in
  let gparams = Sess.auth_params ~set:[ ("grant", g.Model.data) ] who in  (* the bare record, NTS §2.8 *)
  let o =
    Peer.connect_handler p conn (Sess.connect_exec "authenticate" gparams)
      ~included:(Sess.proof_inc who ~declared:gparams ~binding:conn.Peer.binding @ carried)
  in
  check "S2 an authenticate carrying `grant` establishes and the grant is kept for the session"
    (o.Peer.status = 200 && match conn.Peer.remote_grant with Some (e, _) -> e.Model.hash = g.Model.hash | None -> false);
  (* renew mints as the handshake does, a dead matched entry included. *)
  let q = rd_peer () in
  let x = Identity.of_seed (String.make 32 '\x63') in
  Store.bind q.Peer.store ~path:(abs q ("system/capability/policy/" ^ Model.hex x.Identity.identity_hash))
    (Model.make ~typ:"system/capability/policy-entry"
       (Cbor.Map [ (Cbor.Text "peer_pattern", Cbor.Text (Model.hex x.Identity.identity_hash));
                   (Cbor.Text "grants", Cbor.Array [ grant ~handlers:[ "app/gx" ] ~operations:[ "*" ] ~resources:[ "*" ] ]);
                   (Cbor.Text "ttl_ms", Cbor.Uint 60_000L); (Cbor.Text "expires_at", Cbor.Uint 1L) ]));
  let conn = Peer.new_conn () in
  let tok (o : Peer.outcome) =
    Option.bind (Model.bytes_field o.Peer.result "token") (fun th -> List.assoc_opt th o.Peer.included)
  in
  let a = Sess.authenticate q conn x in
  let rn = Peer.connect_handler q conn (Sess.connect_exec "renew" Wire.empty_params) ~included:[] in
  let shape t =
    match t with
    | Some t -> (Model.field t "grants",
                 match Model.uint_field t "expires_at", Model.uint_field t "created_at" with
                 | Some e, Some c -> Some (Int64.sub e c) | _ -> None)
    | None -> (None, None)
  in
  check "S2 renew under a DEAD matched entry: no grants from it, its ttl_ms kept, its expires_at not applied"
    (a.Peer.status = 200 && rn.Peer.status = 200
     && (match shape (tok rn) with
         | Some (Cbor.Array gs), Some 60_000L -> not (List.exists (fun g -> g = grant ~handlers:[ "app/gx" ] ~operations:[ "*" ] ~resources:[ "*" ]) gs)
         | _ -> false));
  check "S2 ... exactly what the handshake minted under the same entry" (fst (shape (tok rn)) = fst (shape (tok a)));
  (* §4.10(h) *)
  let lim = { Peer.lock = Mutex.create (); window = 0.; count = 0; per_second = 2 } in
  check "S2 §4.10(h): handshakes past the declared per-second bound are refused"
    (Peer.admit lim && Peer.admit lim && not (Peer.admit lim));
  let r = rd_peer () in
  let conn = establish r caller in
  while Peer.admit r.Peer.handshakes do () done;
  row ~check "S2 §4.10(h): connect:renew past the bound"
    (sc (Sess.code_of (Peer.connect_handler r conn (Sess.connect_exec "renew" Wire.empty_params) ~included:[]))) "429 rate_limited";
  (* §4.10(f), (g), (e) at the listener *)
  Transport.pre_auth_seconds := 0.4;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  Thread.delay 1.2;
  check "S2 §4.10(f): no authenticate within the declared time -> the session ends, no frame" (Sess.next c = `Gone);
  Transport.pre_auth_seconds := 10.0;
  Sess.close c;
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  check "S2 §4.10(g): more than 64 KiB before establishment -> the session ends, no frame"
    ((try Sess.send_payload c (String.make 70_000 'a') with _ -> ()); Sess.next c = `Gone);
  Sess.close c;
  Transport.max_pre_auth_sessions := 2;
  let c1 = Sess.connect ~port ~expect:p.Peer.local_peer in
  let c2 = Sess.connect ~port ~expect:p.Peer.local_peer in
  let c3 = Sess.connect ~port ~expect:p.Peer.local_peer in
  Thread.delay 0.2;
  check "S2 §4.10(e): past the bound on unauthenticated sessions the OLDEST is dropped" (Sess.next c1 = `Gone);
  check "S2 ... and the newest still authenticates" (fst (fst (Sess.authenticate_wire c3 who)) = 200);
  Transport.max_pre_auth_sessions := 256;
  List.iter Sess.close [ c1; c2; c3 ];
  (* ── S4 on the same listener ── *)
  let c = M1_rx.dial ~who port in
  row ~check "S4 ANTECEDENT: an EXECUTE authored by the session's peer" (sc (Sess.rpc c (echo_by who))) "200";
  (* Re-pointed 2026-10-16 (carried-request DRAFT 7, §4.2a replaced): 401
     not_session_author is DELETED. Another identity's request on this session is a
     CARRIED request: with no expires_at it is refused at the structure step, 400
     invalid_request, before the signature is read. *)
  row ~check "S4 an EXECUTE authored by another identity on this session, no expires_at" (sc (Sess.rpc c (echo_by other))) "400 invalid_request";
  row ~check "S4 ... with a bad signature too: structure answers before the signature"
    (sc (Sess.rpc c (echo_by ~bad:true other))) "400 invalid_request";
  row ~check "S4 order: an invalid path answers before authorship" (sc (Sess.rpc c (echo_by ~uri:"/foo/app/x" other))) "400 invalid_path";
  row ~check "S4 order: a foreign namespace answers before authorship"
    (sc (Sess.rpc c (echo_by ~uri:("/" ^ other.Identity.peer_id ^ "/app/x") other))) "400 invalid_request";
  row ~check "S4 order: an audience that is not this peer answers before authorship"
    (sc (Sess.rpc c (echo_by ~audience:`Other other))) "400 invalid_request";
  row ~check "S4 audience naming another peer" (sc (Sess.rpc c (echo_by ~audience:`Other who))) "400 invalid_request";
  row ~check "S4 audience absent beside author" (sc (Sess.rpc c (echo_by ~audience:`None who))) "400 invalid_request";
  let stray = { Model.root = Wire.make_response ~request_id:"stray" ~status:200 ~result:Wire.empty_params; included = [] } in
  Sess.send c stray;
  check "S4 an EXECUTE_RESPONSE answering nothing outstanding is discarded (the next frame answers the next request)"
    (match Sess.rpc_env c (conn_exec "renew") with
     | Some e -> Model.text_field e.Model.root "request_id" = Some "renew"
     | None -> false);
  Sess.close c

(* ── S3: residue ─────────────────────────────────────────────────────────── *)

(* Re-pointed 2026-11-27 (count unchanged): core 0.8.3.34 puts a `nonce` back in src/, on
   system/capability/token (§3.6 / §5.1), which is not the session's. BEFORE: the first
   needle was the bare "nonce" over all of src/; it now asks that neither connect frame's
   type carries one, which is what the residue row was for. *)
let s3 ~check =
  let fields name =
    match List.assoc_opt name Type_defs_data.core_types with
    | Some d -> (match Model.map_get d "fields" with Some (Cbor.Map kvs) -> List.map fst kvs | _ -> [])
    | None -> []
  in
  check "S3 neither connect frame's type carries a session nonce"
    (not (List.mem (Cbor.Text "nonce") (fields "system/protocol/connect/hello" @ fields "system/protocol/connect/authenticate")));
  List.iter
    (fun needle -> check (Printf.sprintf "S3 no src/ file mentions %S" needle) (M1_rev11.src_mentions needle = []))
    [ "invalid_nonce"; "connection_sequence_error"; "compression"; "encryption"; "issued_nonce" ]

(* ── S4 symmetry, S5 close, S6 state: two peers in one process ──────────── *)

let pa () = Peer.create ~seed:(String.make 32 '\x71') ~open_grants:false ~conformance:true ()
let pb () = Peer.create ~seed:(String.make 32 '\x72') ~open_grants:false ~conformance:true ()

(* An echo EXECUTE from [src] to [dst], with a capability [dst] minted for [src]. *)
let echo_to ~(src : Peer.t) ~(dst : Peer.t) rid =
  let cap, capsig =
    Peer.mint_token dst ~grantee_hash:src.Peer.identity.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] ()
  in
  let exec =
    Wire.make_execute ~request_id:rid ~uri:"system/validate/echo" ~operation:"echo"
      ~params:(Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Text rid) ]))
      ~author:src.Peer.identity.Identity.identity_hash ~audience:dst.Peer.local_peer ~capability:cap.Model.hash ()
  in
  { Model.root = exec;
    included = inc [ cap; capsig; dst.Peer.identity.Identity.peer_entity; src.Peer.identity.Identity.peer_entity;
                     Identity.sign_entity src.Peer.identity exec ] }

let ok_reply rid = function
  | `Reply (e : Model.envelope) -> Sess.answer_of e = (200, "") && Model.text_field e.Model.root "request_id" = Some rid
  | _ -> false

let conn_state (p : Peer.t) (remote : string) (conn : Peer.conn) =
  let path = "/" ^ p.Peer.local_peer ^ "/system/connection/" ^ remote ^ "/" ^ Transport.session_id conn in
  Option.bind (Store.get_at p.Peer.store ~path) (fun e -> Model.text_field e "status")

let wait_until ~secs f =
  let until = Unix.gettimeofday () +. secs in
  let rec go () = f () || (Unix.gettimeofday () < until && (Thread.delay 0.02; go ())) in
  go ()

let s456 ~check =
  let a = pa () and b = pb () in
  let sock, port = Transport.listen ~port:0 in
  let _ : Thread.t = Thread.create (fun () -> Transport.accept_loop b sock) () in
  match Transport.dial a ~port ~expect:b.Peer.local_peer () with
  | Error e -> check ("S4 the initiator dials and authenticates (" ^ e ^ ")") false
  | Ok link ->
      check "S4 ANTECEDENT: the initiator dials B by name, authenticates B and is granted" link.Transport.conn.Peer.established;
      check "S4 the initiator (as client) is answered by the responder"
        (ok_reply "a1" (Transport.request ~deadline_s:5. link.Transport.io (echo_to ~src:a ~dst:b "a1")));
      let b_side = match Transport.sessions_with a.Peer.local_peer with (io, conn) :: _ -> Some (io, conn) | [] -> None in
      check "S4 the responder holds the session with the initiator" (b_side <> None);
      (match b_side with
       | None -> ()
       | Some (bio, bconn) ->
           check "S4 symmetric: the RESPONDER sends an EXECUTE and the INITIATOR serves it"
             (ok_reply "b1" (Transport.request ~deadline_s:5. bio (echo_to ~src:b ~dst:a "b1")));
           (* both directions at once, correlated by request_id per session *)
           let results = Array.make 20 false in
           let ths =
             List.init 20 (fun k ->
                 Thread.create
                   (fun () ->
                     let rid = Printf.sprintf "x%d" k in
                     results.(k) <-
                       (if k mod 2 = 0 then ok_reply rid (Transport.request ~deadline_s:10. link.Transport.io (echo_to ~src:a ~dst:b rid))
                        else ok_reply rid (Transport.request ~deadline_s:10. bio (echo_to ~src:b ~dst:a rid))))
                   ())
           in
           List.iter Thread.join ths;
           check "S4 20 requests in both directions at once each get their own answer" (Array.for_all Fun.id results);
           check "S6 connection state keyed by session at the initiator: system/connection/{B}/{session} active"
             (conn_state a b.Peer.local_peer link.Transport.conn = Some "active");
           check "S6 ... and at the responder: system/connection/{A}/{session} active" (conn_state b a.Peer.local_peer bconn = Some "active");
           (* S5: B closes; nothing admitted is outstanding, so its CLOSE goes at once. *)
           Transport.begin_close bio;
           check "S5 after the other end's CLOSE, a request is not admitted"
             (wait_until ~secs:3. (fun () ->
                  match Transport.request ~deadline_s:2. link.Transport.io (echo_to ~src:a ~dst:b "late") with
                  | `Not_admitted | `Closed -> true
                  | _ -> false));
           (* close-out B C-2: the entry lives as long as the session -- removed, not
              updated to `closed`. *)
           check "S5 both ends remove the session's connection entry"
             (wait_until ~secs:5. (fun () -> conn_state a b.Peer.local_peer link.Transport.conn = None && conn_state b a.Peer.local_peer bconn = None)))

(* A served session over a pair whose handler for "slow" blocks until released. *)
let slow_server () =
  let c, s = Sess.pair () in
  let io = Transport.make_io s in
  let release = Atomic.make false and started = Atomic.make false in
  let on_execute (env : Model.envelope) =
    let rid = Option.value ~default:"" (Model.text_field env.Model.root "request_id") in
    if rid = "slow" then begin
      Atomic.set started true;
      let until = Unix.gettimeofday () +. 10. in
      while not (Atomic.get release) && Unix.gettimeofday () < until do Thread.delay 0.005 done
    end;
    (try Transport.write_framed io { Model.root = Wire.make_response ~request_id:rid ~status:200 ~result:Wire.empty_params; included = [] }
     with _ -> ())
  in
  let ended = Atomic.make false in
  let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute); Atomic.set ended true) () in
  ({ Sess.s = c; first = { Model.root = Wire.empty_params; included = [] } }, io, started, release, ended)

let rq rid = { Model.root = Wire.make_execute ~request_id:rid ~uri:"system/validate/echo" ~operation:"echo"
                              ~params:Wire.empty_params ~author:(String.make 33 '\000') ();
               included = [] }

let s5 ~check =
  (* (1)-(4): our close, with an admitted request in flight *)
  let c, io, started, release, ended = slow_server () in
  Sess.send c (rq "slow");
  ignore (wait_until ~secs:3. (fun () -> Atomic.get started));
  Transport.begin_close io;
  row ~check "S5 a peer that intends to close stops admitting: a later EXECUTE" (sc (Sess.rpc c (rq "next"))) "503 session_closing";
  Atomic.set release true;
  let a1 = Sess.next c in
  check "S5 the admitted request is still answered" (match a1 with `Env e -> Model.text_field e.Model.root "request_id" = Some "slow" | _ -> false);
  check "S5 ... and only then CLOSE (nothing admitted is unanswered)" (Sess.next c = `Close);
  Sess.send c (rq "after");
  Session.send_close c.Sess.s;
  check "S5 after its CLOSE an EXECUTE is read and discarded; our CLOSE then ends the transport"
    (Sess.next c = `Gone && wait_until ~secs:3. (fun () -> Atomic.get ended));
  (* (5) the drain deadline *)
  let c, io, started, _release, _ = slow_server () in
  Sess.send c (rq "slow");
  ignore (wait_until ~secs:3. (fun () -> Atomic.get started));
  let t0 = Unix.gettimeofday () in
  Transport.begin_close ~deadline:0.3 io;
  check "S5 a drain is cut off at its declared deadline: CLOSE, then the transport ends"
    (Sess.next c = `Close && Sess.next c = `Gone && Unix.gettimeofday () -. t0 < 3.);
  (* (6) the other end's CLOSE: we answer what we admitted, then send ours *)
  let c, _io, started, release, _ = slow_server () in
  Sess.send c (rq "slow");
  ignore (wait_until ~secs:3. (fun () -> Atomic.get started));
  Session.send_close c.Sess.s;
  Atomic.set release true;
  let a1 = Sess.next c in
  check "S5 on the other end's CLOSE, what was admitted is answered, then CLOSE"
    ((match a1 with `Env e -> Model.text_field e.Model.root "request_id" = Some "slow" | _ -> false) && Sess.next c = `Close);
  (* (7) our outstanding request at the other end's CLOSE was not admitted *)
  let i, r = Sess.pair () in
  let io = Transport.make_io i in
  let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let _ : Thread.t = Thread.create (fun () -> ignore (Session.read_frame r); Session.send_close r) () in
  check "S5 a request outstanding at the other end's CLOSE was not admitted"
    (Transport.request ~deadline_s:5. io (rq "o1") = `Not_admitted);
  (* (8) a transport that ends without CLOSE: truncated *)
  let i, r = Sess.pair () in
  let io = Transport.make_io i in
  let _ : Thread.t = Thread.create (fun () -> Transport.finish io (Transport.read_loop io ~on_execute:(fun _ -> ()))) () in
  let _ : Thread.t = Thread.create (fun () -> ignore (Session.read_frame r); Session.close_transport r) () in
  check "S5 a transport that ends without CLOSE is truncated: outstanding fail as connection_broken"
    (Transport.request ~deadline_s:5. io (rq "o2") = `Closed);
  (* (9) encrypt-and-write is one step under one lock: concurrent large frames never interleave *)
  let i, r = Sess.pair () in
  let n_threads = 6 and per = 8 in
  let payload k j = String.make (100_000 + (k * 7) + j) (Char.chr (65 + k)) in
  let ths = List.init n_threads (fun k -> Thread.create (fun () -> for j = 0 to per - 1 do Session.write_frame i (payload k j) done) ()) in
  let got = ref 0 and ok = ref true in
  for _ = 1 to n_threads * per do
    match Session.read_frame r with
    | `Frame f -> incr got; if not (String.for_all (fun ch -> ch = f.[0]) f) then ok := false
    | _ -> ok := false
  done;
  List.iter Thread.join ths;
  check "S5 frames written concurrently on one session arrive whole (encrypt-and-write under one lock)"
    (!ok && !got = n_threads * per)

let s6 ~check =
  check "S6 the type floor is 54" (List.length Type_defs.all = 54);
  check "S6 system/protocol/connect/session-proof is served"
    (let p = rd_peer () in Store.get_at p.Peer.store ~path:(abs p "system/type/system/protocol/connect/session-proof") <> None);
  check "S6 the hello type declares skew_ms and no nonce"
    (match List.assoc_opt "system/protocol/connect/hello" Type_defs.all with
     | Some e -> (
         match Model.field e "fields" with
         | Some f -> Model.map_get f "skew_ms" <> None && Model.map_get f "nonce" = None
         | None -> false)
     | None -> false)

(* ── SA: the cohort's reading of three silent or conflicting spots ──────────

     A1  exactly one session proof (§4.6 step 1, §4.7 "the included proof"): zero or
         two-plus -> 401 authentication_failed on `authenticate`; the initiator ends
         the session on such a first frame.
     A2  close-out B C-14: an established-session EXECUTE to a non-connect path with
         no `author` is 401 authentication_failed (§5.2's signature step is what an
         absent author fails), after the address gate; a present foreign `author` is a
         carried request since carried-request DRAFT 7 (S4; test/m1_draft7.ml).
     A3  close-out B C-2: system/connection/{peer_id}/{session} lives exactly as long
         as its session -- written on establishment, REMOVED at close or failure, no
         closed entry kept, none at boot.
     B2  close-out B B-2: a handler this peer installs itself that declares no scope
         holds no grant, and the absence admits nothing; a caller's register always
         writes its grant. *)

(* ── B2: close-out B B-2 ─────────────────────────────────────────────────── *)

let sa_b2 ~check =
  let p = rd_peer () in
  let grant_at pat = Store.get_at p.Peer.store ~path:(abs p ("system/capability/grants/" ^ pat)) in
  (* PLANT: mint every built-in's grant again -> these two rows. *)
  check "SA B2 the own no-scope built-in system/type holds NO grant entity" (grant_at "system/type" = None);
  check "SA B2 ... nor does system/validate/echo (--validate)" (grant_at "system/validate/echo" = None);
  check "SA B2 ANTECEDENT: a built-in that declares a scope keeps its grant"
    (grant_at "system/capability" <> None && grant_at "system/validate/dispatch-outbound" <> None);
  (* Until the post-merge review: "... and system/tree, which declares a max_scope, keeps
     its (empty) grant". §6.2 at 0.8.3.27: max_scope does not count toward the grant scope,
     so writes 3 and 4 (the grant and its signature) do not occur for the tree either. *)
  check "SA B2 ... nor does system/tree: its max_scope is a serve bound, not a grant scope (0.8.3.27)"
    (grant_at "system/tree" = None);
  (* The absence admits nothing: a sub-dispatch under its own authority is refused. *)
  let tree_put pat = match Peer.own_tree_access p ~pattern:pat ~operation:"put" (abs p "app/b2/x") with
    | Ok () -> "200" | Error o -> sc (Sess.code_of o) in
  row ~check "SA B2 own no-scope handler's sub-dispatch is refused" (tree_put "system/type") "403 capability_denied";
  (* A grant planted at its path is never consulted: the handler is compiled no-scope.
     PLANT: read the store for an own no-scope handler -> this row. *)
  let wide, wsig = Peer.mint_token p ~grantee_hash:p.Peer.identity.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  Store.bind p.Peer.store ~path:(abs p "system/capability/grants/system/type") wide;
  Store.bind p.Peer.store ~path:(abs p ("system/signature/" ^ Model.hex wide.Model.hash)) wsig;
  row ~check "SA B2 ... a wide grant planted at its path admits nothing" (tree_put "system/type") "403 capability_denied";
  Store.unbind p.Peer.store ~path:(abs p "system/capability/grants/system/type");
  (* Its serve bound is EMPTY, never "no ceiling". PLANT: answer true for an absent grant. *)
  let cap, _ = Peer.mint_token p ~grantee_hash:caller.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  check "SA B2 own no-scope handler's serve bound admits nothing"
    (not (Peer.caller_path_allowed p ~caller_cap:(Some cap) ~pattern:(abs p "system/type") ~operation:"get" (abs p "app/b2/x")));
  (* Dispatch accepts the absence only for an own no-scope handler: any other missing
     grant is 403 permission_denied. *)
  Store.unbind p.Peer.store ~path:(abs p "system/capability/grants/system/capability");
  check "SA B2 any other missing grant is still 403 permission_denied"
    (match Peer.own_grant_verdict p "system/capability" with Error o -> sc (Sess.code_of o) = "403 permission_denied" | Ok _ -> false);
  (* Over the session: echo (own, no scope, no grant) still serves its caller. *)
  let q, port = M1_rx.serve ~conformance:true () in
  let echo_exec () =
    let cap, capsig =
      Peer.mint_token q ~grantee_hash:who.Identity.identity_hash ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] ()
    in
    let exec =
      Model.make ~typ:"system/protocol/execute"
        (Cbor.Map
           [ (Cbor.Text "request_id", Cbor.Text "b2"); (Cbor.Text "uri", Cbor.Text "system/validate/echo");
             (Cbor.Text "operation", Cbor.Text "echo");
             (Cbor.Text "params", Model.to_cbor (Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ])));
             (Cbor.Text "audience", Cbor.Text q.Peer.local_peer); (Cbor.Text "capability", Cbor.Bytes cap.Model.hash);
             (Cbor.Text "author", Cbor.Bytes who.Identity.identity_hash) ])
    in
    { Model.root = exec;
      included = inc [ cap; capsig; q.Peer.identity.Identity.peer_entity; who.Identity.peer_entity; Identity.sign_entity who exec ] }
  in
  let c = M1_rx.dial ~who port in
  row ~check "SA B2 wire: an own no-scope handler with no grant is dispatched" (sc (Sess.rpc c (echo_exec ()))) "200";
  Sess.close c;
  (* A grant minted at a CALLER's register request is always written, even empty: its
     `parent` is the revocation link. *)
  let r = rd_peer () in
  let rcap, rsig = Peer.mint_token r ~grantee_hash:caller.Identity.identity_hash
      ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] () in
  let req = Model.make ~typ:"system/handler/register-request"
      (Cbor.Map [ (Cbor.Text "manifest", Cbor.Map [ (Cbor.Text "name", Cbor.Text "b2"); (Cbor.Text "operations", Cbor.Map []) ]) ]) in
  let exec = Model.make ~typ:"system/protocol/execute"
      (Cbor.Map
         [ (Cbor.Text "operation", Cbor.Text "register");
           (Cbor.Text "resource", Cbor.Map [ (Cbor.Text "targets", text_arr [ "system/handler/app/b2" ]) ]);
           (Cbor.Text "params", Model.to_cbor req) ]) in
  let o = Peer.handlers_handler r ~caller_cap:rcap
      ~included:(inc [ rcap; rsig; r.Peer.identity.Identity.peer_entity; caller.Identity.peer_entity ]) exec in
  row ~check "SA B2 ANTECEDENT: a caller registers a no-scope handler" (sc (Sess.code_of o)) "200";
  check "SA B2 ... and its grant IS written, empty, with the caller's token as parent"
    (match Store.get_at r.Peer.store ~path:(abs r "system/capability/grants/app/b2") with
     | Some g -> Model.field g "grants" = Some (Cbor.Array []) && Model.bytes_field g "minted_under" = Some rcap.Model.hash
     | None -> false);
  check "SA B2 ... and register-result.grant is present" (Model.field o.Peer.result "grant" <> None)

let sa ~check =
  (* A1, in-process *)
  let p = rd_peer () in
  (* [included] is built from the params the authenticate carries (the proof covers them) *)
  let auth_with conn included =
    let params = Sess.auth_params who in
    sc (Sess.code_of (Peer.connect_handler p conn (Sess.connect_exec "authenticate" params) ~included:(included params)))
  in
  let two_proofs conn params =
    let stray = Peer.session_proof ~role:"initiator" ~peer_id:who.Identity.peer_id ~binding:(String.make 32 's') () in
    Sess.proof_inc who ~declared:params ~binding:conn.Peer.binding @ inc [ stray; Identity.sign_entity who stray ]
  in
  let conn = Peer.new_conn () in
  row ~check "SA A1 ANTECEDENT: one valid session proof establishes"
    (auth_with conn (fun params -> Sess.proof_inc who ~declared:params ~binding:conn.Peer.binding)) "200";
  let conn = Peer.new_conn () in
  row ~check "SA A1 two session proofs, one valid" (auth_with conn (two_proofs conn)) "401 authentication_failed";
  check "SA A1 ... and the session is not established" (not conn.Peer.established);
  let conn = Peer.new_conn () in
  row ~check "SA A1 zero session proofs"
    (auth_with conn (fun params ->
         List.filter (fun (_, (e : Model.entity)) -> e.Model.typ <> "system/protocol/connect/session-proof")
           (Sess.proof_inc who ~declared:params ~binding:conn.Peer.binding)))
    "401 authentication_failed";
  (* A1, the initiator's view of the responder's first frame *)
  let b = String.make 32 'h' in
  let v env = match Peer.verify_first_frame ~expect:who.Identity.peer_id ~binding:b env with Ok _ -> "ok" | Error _ -> "end" in
  let good = frame_by who ~binding:b in
  row ~check "SA A1 initiator ANTECEDENT: one responder proof" (v good) "ok";
  let stray = Peer.session_proof ~role:"responder" ~peer_id:who.Identity.peer_id ~binding:(String.make 32 's') () in
  row ~check "SA A1 initiator: two responder proofs, one valid -> the session ends"
    (v { good with Model.included = good.Model.included @ inc [ stray; Identity.sign_entity who stray ] }) "end";
  row ~check "SA A1 initiator: zero responder proofs -> the session ends"
    (v { good with Model.included = List.filter (fun (_, (e : Model.entity)) -> e.Model.typ <> "system/protocol/connect/session-proof") good.Model.included })
    "end";
  (* A1 + A2 on the wire *)
  let p, port = M1_rx.serve ~conformance:true () in
  let c = Sess.connect ~port ~expect:p.Peer.local_peer in
  let stray = Peer.session_proof ~role:"initiator" ~peer_id:who.Identity.peer_id ~binding:(String.make 32 's') () in
  let wparams = Sess.auth_params who in
  let env = { Model.root = Sess.connect_exec "authenticate" wparams;
              included = Sess.proof_inc who ~declared:wparams ~binding:(Session.binding c.Sess.s) @ inc [ stray; Identity.sign_entity who stray ] } in
  row ~check "SA A1 wire: two proofs, one valid -> coded" (sc (Sess.rpc c env)) "401 authentication_failed";
  check "SA A1 wire: ... then CLOSE" (Sess.next c = `Close);
  Sess.close c;
  let echo ?(author = true) ?(uri = "system/validate/echo") (by : Identity.t) =
    let cap, capsig =
      Peer.mint_token p ~grantee_hash:by.Identity.identity_hash ~grants:[ grant ~handlers:[ "*" ] ~operations:[ "*" ] ~resources:[ "*" ] ] ()
    in
    let fields =
      [ (Cbor.Text "request_id", Cbor.Text "sa"); (Cbor.Text "uri", Cbor.Text uri); (Cbor.Text "operation", Cbor.Text "echo");
        (Cbor.Text "params", Model.to_cbor (Model.make ~typ:"primitive/any" (Cbor.Map [ (Cbor.Text "v", Cbor.Uint 1L) ])));
        (Cbor.Text "audience", Cbor.Text p.Peer.local_peer); (Cbor.Text "capability", Cbor.Bytes cap.Model.hash) ]
      @ if author then [ (Cbor.Text "author", Cbor.Bytes by.Identity.identity_hash) ] else []
    in
    let exec = Model.make ~typ:"system/protocol/execute" (Cbor.Map fields) in
    { Model.root = exec;
      included = inc [ cap; capsig; p.Peer.identity.Identity.peer_entity; by.Identity.peer_entity; Identity.sign_entity by exec ] }
  in
  let c = M1_rx.dial ~who port in
  row ~check "SA A2 ANTECEDENT: author = the session's peer proceeds" (sc (Sess.rpc c (echo who))) "200";
  row ~check "SA A2 no author, own namespace" (sc (Sess.rpc c (echo ~author:false who))) "401 authentication_failed";
  row ~check "SA A2 no author, a foreign namespace: the address answers first"
    (sc (Sess.rpc c (echo ~author:false ~uri:("/" ^ other.Identity.peer_id ^ "/app/x") who))) "400 invalid_request";
  row ~check "SA A2 no author, an invalid path: the address answers first"
    (sc (Sess.rpc c (echo ~author:false ~uri:"/foo/app/x" who))) "400 invalid_path";
  row ~check "SA A2 no author on the connect path is still connect's (renew)"
    (sc (Sess.rpc c { Model.root = Sess.connect_exec ~rid:"renew" "renew" Wire.empty_params; included = [] })) "200";
  Sess.close c;
  (* A3 *)
  let q = rd_peer () in
  let conn = establish q who in
  let at sid = "/" ^ q.Peer.local_peer ^ "/system/connection/" ^ who.Identity.peer_id ^ "/" ^ sid in
  let status sid = Option.bind (Store.get_at q.Peer.store ~path:(at sid)) (fun e -> Model.text_field e "status") in
  Peer.record_connection q conn ~session:"sa-0" ~address:"x" ~status:"active";
  row ~check "SA A3 on establishment the entry is active" (Option.value ~default:"absent" (status "sa-0")) "active";
  check "SA A3 ... typed system/connection"
    (match Store.get_at q.Peer.store ~path:(at "sa-0") with Some e -> e.Model.typ = "system/connection" | None -> false);
  Peer.record_connection q conn ~session:"sa-0" ~address:"x" ~status:"closed";
  row ~check "SA A3 after close the entry is REMOVED, not updated" (Option.value ~default:"absent" (status "sa-0")) "absent";
  (* PLANT: drop [ended] -> a late active write after the close resurrects the entry. *)
  Peer.record_connection q conn ~session:"sa-0" ~address:"x" ~status:"active";
  row ~check "SA A3 ... a late active write after the close does not resurrect it"
    (Option.value ~default:"absent" (status "sa-0")) "absent";
  let live = establish q who in
  Peer.record_connection q live ~session:"sa-live" ~address:"x" ~status:"active";
  for k = 1 to 100 do
    let c = establish q who in
    let sid = Printf.sprintf "sa-%d" k in
    Peer.record_connection q c ~session:sid ~address:"x" ~status:"active";
    Peer.record_connection q c ~session:sid ~address:"x" ~status:"failed"
  done;
  let entries = Store.listing q.Peer.store ~prefix:("/" ^ q.Peer.local_peer ^ "/system/connection/" ^ who.Identity.peer_id ^ "/") in
  check "SA A3 under churn no closed or failed entry is kept: only the live session's"
    (List.map (fun (sid, _, _) -> sid) (List.filter (fun (_, h, _) -> h <> None) entries) = [ "sa-live" ]);
  check "SA A3 ... the live session's entry is still active" (status "sa-live" = Some "active");
  (* None at boot: a fresh peer holds no system/connection entry. *)
  let fresh = rd_peer () in
  check "SA A3 a peer holds no system/connection entry at boot"
    (List.for_all (fun (_, h, _) -> h = None)
       (Store.listing fresh.Peer.store ~prefix:("/" ^ fresh.Peer.local_peer ^ "/system/connection/"))
     && Store.listing fresh.Peer.store ~prefix:("/" ^ fresh.Peer.local_peer ^ "/system/connection/") = []);
  (* A3 on the wire: the responder's entry for a dialed session is present while it is
     live and gone once it closes. *)
  let p, port = M1_rx.serve ~conformance:true () in
  let prefix = "/" ^ p.Peer.local_peer ^ "/system/connection/" ^ who.Identity.peer_id ^ "/" in
  let bound () = List.filter (fun (_, h, _) -> h <> None) (Store.listing p.Peer.store ~prefix) in
  let rec wait_until f n = if f () || n = 0 then () else (Thread.delay 0.02; wait_until f (n - 1)) in
  let c = M1_rx.dial ~who port in
  wait_until (fun () -> bound () <> []) 100;
  check "SA A3 wire: the live session has its entry at the responder" (List.length (bound ()) = 1);
  Sess.close c;
  wait_until (fun () -> bound () = []) 100;
  check "SA A3 wire: ... and it is removed once the session closes" (bound () = []);
  sa_b2 ~check

let run ~check =
  s0 ~check;
  s1 ~check;
  s2 ~check;
  s3 ~check;
  s456 ~check;
  s5 ~check;
  s6 ~check;
  sa ~check
