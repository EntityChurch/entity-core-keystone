(* The §4.0 known-answer replay (core 0.8.3.26): protocol-generator/shared/test-vectors/
   session/session-vectors.json, replayed from BOTH roles, byte for byte.

   For the handshake and the retry_k1 set: the prologue this peer derives, M1, M2,
   h after M1 and the final h at each end, and both Split() keys at each end. For the
   seven transport rows: the sender's [Session] writes exactly [t]; the receiver's
   [Session] reads [t] back to the row's type and body. And the flights end to end:
   [Session.initiate] and [Session.respond] over a relay that captures their bytes.

   The seeded constructor is the test-only build (kat_stubs.c); the peer cannot reach
   it. Every field is a check; the count is asserted. *)

open Entitycore_codec

(* ── a minimal JSON reader (objects, arrays, strings, integers) ─────────── *)

type json = O of (string * json) list | A of json list | S of string | N of int | Lit

let parse_json (s : string) : json =
  let i = ref 0 in
  let peek () = s.[!i] in
  let rec ws () = if !i < String.length s && String.contains " \n\r\t" (peek ()) then (incr i; ws ()) in
  let expect c = ws (); if peek () <> c then failwith (Printf.sprintf "json: want %c at %d" c !i); incr i in
  let rec value () =
    ws ();
    match peek () with
    | '{' ->
        incr i; ws ();
        if peek () = '}' then (incr i; O [])
        else
          let rec fields acc =
            let k = (match value () with S k -> k | _ -> failwith "json: key") in
            expect ':';
            let v = value () in
            ws ();
            match peek () with
            | ',' -> incr i; fields ((k, v) :: acc)
            | '}' -> incr i; O (List.rev ((k, v) :: acc))
            | _ -> failwith "json: object"
          in
          fields []
    | '[' ->
        incr i; ws ();
        if peek () = ']' then (incr i; A [])
        else
          let rec items acc =
            let v = value () in
            ws ();
            match peek () with
            | ',' -> incr i; items (v :: acc)
            | ']' -> incr i; A (List.rev (v :: acc))
            | _ -> failwith "json: array"
          in
          items []
    | '"' ->
        incr i;
        let b = Buffer.create 16 in
        while peek () <> '"' do
          if peek () = '\\' then (incr i; Buffer.add_char b (peek ())) else Buffer.add_char b (peek ());
          incr i
        done;
        incr i;
        S (Buffer.contents b)
    | c when (c >= '0' && c <= '9') || c = '-' ->
        let st = !i in
        while !i < String.length s && (let c = peek () in (c >= '0' && c <= '9') || c = '-') do incr i done;
        N (int_of_string (String.sub s st (!i - st)))
    | _ ->
        while !i < String.length s && not (String.contains ",}] \n" (peek ())) do incr i done;
        Lit
  in
  value ()

let get k = function O l -> List.assoc k l | _ -> failwith ("json: no " ^ k)
let str k j = match get k j with S s -> s | _ -> failwith k
let int k j = match get k j with N n -> n | _ -> failwith k

let unhex h = String.init (String.length h / 2) (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (i * 2) 2)))
let hex s = String.concat "" (List.map (Printf.sprintf "%02x") (List.map Char.code (List.of_seq (String.to_seq s))))

(* ── the seeded backend ──────────────────────────────────────────────────── *)

type handle
external seeded : int -> string -> string -> string -> string -> handle = "ockat_session_new_seeded"
external split_keys : handle -> string * string = "ockat_session_split_keys"
external free : handle -> unit = "ockat_session_free"
external write_handshake : handle -> string option = "ockat_session_write_handshake"
external read_handshake : handle -> string -> bool = "ockat_session_read_handshake"
external handshake_hash : handle -> string option = "ockat_session_handshake_hash"
external seal : handle -> int -> string -> string option = "ockat_session_seal"
external open_ : handle -> string -> (int * string) option = "ockat_session_open"
external counter : handle -> int -> int64 = "ockat_session_counter"

let noise_of h : Session.noise =
  { Session.write_handshake = (fun () -> write_handshake h);
    read_handshake = read_handshake h;
    handshake_hash = (fun () -> handshake_hash h);
    seal = seal h;
    open_ = open_ h;
    counter = (fun d -> counter h (match d with `Send -> 1 | `Recv -> 2));
    free = (fun () -> free h) }

let ran = ref 0
let fails = ref 0
let check name ok = incr ran; if not ok then (incr fails; Printf.printf "FAIL %s\n%!" name)
let eq name want got = check name (String.equal want got);
  if not (String.equal want got) then Printf.printf "   want %s\n   got  %s\n%!" (hex want) (hex got)

let () =
  let path =
    if Array.length Sys.argv > 1 then Sys.argv.(1)
    else "/work/protocol-generator/shared/test-vectors/session/session-vectors.json"
  in
  let v = parse_json (In_channel.with_open_bin path In_channel.input_all) in
  let inputs = get "inputs" v in
  let x_i = unhex (str "initiator_x25519_private" inputs) in
  let x_r = unhex (str "responder_x25519_private" inputs) in
  let dz = unhex (str "initiator_mlkem768_seed_d_z" inputs) in
  let m = unhex (str "responder_encaps_m" inputs) in
  let offer = unhex (str "offer" inputs) in
  check "inputs.suite is the one registered suite" (str "suite" inputs = Session.suite);
  check "the offer this peer encodes is the corpus offer" (Session.encode_offer [ Session.suite ] = offer);
  let mk_i p = seeded 1 p x_i dz (String.make 32 '\000') in
  let mk_r p = seeded 2 p x_r (String.make 64 '\000') m in
  let replay name ?retry sect =
    let w k = unhex (str k sect) in
    let p = Session.prologue ?retry offer in
    eq (name ^ ".prologue") (w "prologue") p;
    let i = mk_i p and r = mk_r p in
    let m1 = Option.value ~default:"" (write_handshake i) in
    eq (name ^ ".m1 (initiator writes)") (w "m1") m1;
    check (name ^ ".m1 is 1216 bytes") (String.length m1 = Session.m1_len);
    eq (name ^ ".h_after_m1 (initiator)") (w "h_after_m1") (Option.value ~default:"" (handshake_hash i));
    check (name ^ ".m1 read by the responder") (read_handshake r (w "m1"));
    eq (name ^ ".h_after_m1 (responder)") (w "h_after_m1") (Option.value ~default:"" (handshake_hash r));
    let m2 = Option.value ~default:"" (write_handshake r) in
    eq (name ^ ".m2 (responder writes)") (w "m2") m2;
    check (name ^ ".m2 is 1152 bytes") (String.length m2 = Session.m2_len);
    eq (name ^ ".h (responder)") (w "h") (Option.value ~default:"" (handshake_hash r));
    check (name ^ ".m2 read by the initiator") (read_handshake i (w "m2"));
    eq (name ^ ".h (initiator)") (w "h") (Option.value ~default:"" (handshake_hash i));
    let k1i, k2i = split_keys i and k1r, k2r = split_keys r in
    eq (name ^ ".k1 (initiator)") (w "k1") k1i;
    eq (name ^ ".k2 (initiator)") (w "k2") k2i;
    eq (name ^ ".k1 (responder)") (w "k1") k1r;
    eq (name ^ ".k2 (responder)") (w "k2") k2r;
    (i, r)
  in
  let i, r = replay "handshake" (get "handshake" v) in
  let _ = replay "retry_k1" ~retry:1 (get "retry_k1" v) in
  (* transport: each row through the peer's own [Session] framing at both ends *)
  let session_on noise role =
    let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
    (Session.make ~fd:a ~noise ~role (), b)
  in
  let si, si_far = session_on (noise_of i) Session.Initiator in
  let sr, sr_far = session_on (noise_of r) Session.Responder in
  Session.established si;
  Session.established sr;
  let rows = match get "transport" v with A l -> l | _ -> failwith "transport" in
  List.iteri
    (fun n row ->
      let dir = str "dir" row and typ = int "type" row and body = unhex (str "body" row) and t = unhex (str "t" row) in
      let sender, sender_far, receiver, receiver_far =
        if dir = "i2r" then (si, si_far, sr, sr_far) else (sr, sr_far, si, si_far)
      in
      let label = Printf.sprintf "transport[%d] %s type %d" n dir typ in
      if typ = Session.type_close then Session.send_close sender else Session.send_data sender body;
      eq (label ^ " sealed") t (Session.read_raw sender_far (String.length t));
      Session.write_raw receiver_far t;
      let got = match Session.recv_message receiver with `Data b -> (Session.type_data, b) | `Close -> (Session.type_close, "") in
      check (label ^ " opened") (got = (typ, body)))
    rows;
  (* Malformed transport messages, crafted with k1 directly (ChaCha20-Poly1305,
     nonce = 0^32 ‖ LE64(n), empty AD): the session API cannot seal them. Each ends
     the receiving session with no byte (§4.0). *)
  let k1 = unhex (str "k1" (get "handshake" v)) in
  let craft n pt =
    let nonce = String.make 4 '\000' ^ String.init 8 (fun b -> Char.chr ((n lsr (8 * b)) land 0xff)) in
    let ct = Mirage_crypto.Chacha20.authenticate_encrypt ~key:(Mirage_crypto.Chacha20.of_secret k1) ~nonce pt in
    Session.len16 (String.length ct) ^ ct
  in
  let fresh_responder () =
    let p = Session.prologue offer in
    let i = mk_i p and r = mk_r p in
    ignore (write_handshake i);
    ignore (read_handshake r (unhex (str "m1" (get "handshake" v))));
    ignore (write_handshake r);
    let s, far = session_on (noise_of r) Session.Responder in
    Session.established s;
    (s, far)
  in
  let ends s = match Session.recv_message s with _ -> false | exception Session.Abort _ -> true in
  let s, far = fresh_responder () in
  Session.write_raw far (craft 0 "\x01ok");
  check "crafted: ANTECEDENT a DATA sealed with k1 at counter 0 opens" (Session.recv_message s = `Data "ok");
  Session.write_raw far (craft 1 "\x03x");
  check "crafted: an unknown type (0x03) ends the session" (ends s);
  let s, far = fresh_responder () in
  Session.write_raw far (craft 0 "\x02x");
  check "crafted: a CLOSE with a body ends the session" (ends s);
  let s, far = fresh_responder () in
  Session.write_raw far (craft 0 "\x02");
  check "crafted: ANTECEDENT a CLOSE" (Session.recv_message s = `Close);
  Session.write_raw far (craft 1 "\x01late");
  check "crafted: anything after CLOSE in that direction ends the session" (ends s);
  let s, far = fresh_responder () in
  Session.write_raw far (craft 1 "\x01skip");
  check "crafted: a message at the wrong counter (1 before 0) ends the session" (ends s);
  (* the flights end to end, through a relay that records each direction's bytes *)
  let seeded_factory role p = noise_of (match role with Session.Initiator -> mk_i p | Session.Responder -> mk_r p) in
  let i_fd, i_relay = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r_fd, r_relay = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let up = Buffer.create 1300 and down = Buffer.create 1300 in
  let pump src dst buf n =
    let got = Session.read_raw src n in
    Buffer.add_string buf got;
    Session.write_raw dst got
  in
  let hs = get "handshake" v in
  let flight1 = String.length offer + 2 + Session.m1_len and flight2 = 1 + 2 + Session.m2_len in
  let relay = Thread.create (fun () -> pump i_relay r_relay up flight1; pump r_relay i_relay down flight2) () in
  let responder = ref None in
  let rt = Thread.create (fun () -> responder := Some (Session.respond ~factory:seeded_factory r_fd)) () in
  let initiator = Session.initiate ~factory:seeded_factory i_fd in
  Thread.join rt;
  Thread.join relay;
  let w k = unhex (str k hs) in
  eq "flight 1 = offer ‖ len16(M1) ‖ M1" (offer ^ "\x04\xc0" ^ w "m1") (Buffer.contents up);
  eq "flight 2 = 0x00 ‖ len16(M2) ‖ M2" ("\x00\x04\x80" ^ w "m2") (Buffer.contents down);
  eq "initiator binding = h" (w "h") (Session.binding initiator);
  eq "responder binding = h" (w "h") (Session.binding (Option.get !responder));
  let want = 42 + 2 * List.length rows in
  if !ran < want then (Printf.printf "session_kat: ran %d checks, want %d\n" !ran want; exit 1);
  if !fails = 0 then Printf.printf "session_kat: all %d known-answer checks PASS\n" !ran
  else (Printf.printf "session_kat: %d of %d FAILED\n" !fails !ran; exit 1)
