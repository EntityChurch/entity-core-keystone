(* Core PROPOSAL-POST-0.8.3.42-A DRAFT 5 (2026-12-02, not folded): what P4 counts, holds and
   drains. DRAFT 5 §4.2:

     "The `authenticate` the responder refuses ... is answered with §4.7's coded refusal,
      then the responder drains and closes; the drain discards what it reads and holds none
      of it, so §4.10(g) does not end it: it ends at the initiator's `CLOSE`, at the
      transport's end, or at the drain deadline (§4.0). ... the responder decides the
      `authenticate` before it acts on any byte past it, and until then holds no input past
      the transport message that carries the `authenticate`'s last byte, which it reads
      whole, as its binding requires."

     H  (K-02b-3, hold) a session reads the first frame and nothing past the transport
        message carrying its last byte -- under tls13 the TLS RECORD, not §3's len16 ‖
        message inside TLS, which may span records. Not wire-observable: the bytes the
        responder has NOT taken off the socket are measured (MSG_PEEK) after the frame is
        read. Each binding: the frame's tail shares one DATA message with 20,000 bytes
        behind it (tls13: that message spans three records), then a separate 10,000-byte
        message.
     D  (K-02b-4, drain) a refused authenticate with input well past (g) behind it: the
        drain keeps reading, takes more input sent after the refusal and the CLOSE, and
        ends at the initiator's CLOSE.
     F5 (obligation 5) a valid authenticate pipelined behind a refused one is never
        answered: refused by its proof, and at the receive boundary. Held already.
     DD (K-02b-4, drain deadline) a refused authenticate and then silence: the drain ends at
        the declared drain deadline, not at §4.10(f)'s (which bounds the time to a verified
        authenticate, and the authenticate has been decided).

   RED BEFORE (2026-12-02, the DRAFT 3 build): H tls13 (§3's message read whole: the third
   record taken before the decision), D at every binding (the drain ended at (g): "ended:
   ...4.10(g)"), DD at every binding (ended at (f)'s 0.5 s). *)

open Entitycore_codec

let peek_unread (fd : Unix.file_descr) =
  let b = Bytes.create (1 lsl 20) in
  match Unix.recv fd b 0 (Bytes.length b) [ Unix.MSG_PEEK ] with
  | n -> n
  | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> 0

(* H: the responder holds nothing past the message (tls13: the record) carrying the first
   frame's last byte. *)
let hold ~check ~binding =
  let name = Session.binding_name binding in
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r = ref None in
  let th = Thread.create (fun () -> r := Some (try Ok (Session.respond_on binding b) with e -> Error e)) () in
  let i = Session.initiate_on binding a in
  Thread.join th;
  match !r with
  | Some (Ok r) ->
      let frame = M1_p4.hdr 20_000 ^ String.make 20_000 'a' in
      Session.send_data i (frame ^ String.make 20_000 'b');
      Session.send_data i (String.make 10_000 'c');
      Thread.delay 0.2;
      let got = match Session.read_frame r with `Frame p -> String.length p | _ -> -1 | exception _ -> -2 in
      check (Printf.sprintf "D5 H %s: ANTECEDENT the first frame is read (%d)" name got) (got = 20_000);
      let unread = peek_unread b in
      (* Exactly what lies past the transport message carrying the frame's end, on the wire.
         ecs: the next message, len16 ‖ 10,000 ‖ 17 (type and tag) = 10,019. plain: len16 ‖
         type ‖ 10,000 = 10,003. tls13: the record carrying the tail ends at plaintext 32,768
         of the first §3 message's 40,007, so its third record (7,239 + 22) and the next
         (10,003 + 22) = 17,286. One byte read ahead of the decision is red. *)
      let floor = match binding with Session.Tls13 -> 17_286 | Session.Ecs -> 10_019 | Session.Plain -> 10_003 in
      check
        (Printf.sprintf "D5 H %s: nothing past the transport message carrying the frame's end is read (%d unread, floor %d)"
           name unread floor)
        (unread >= floor);
      Session.close_transport i;
      Session.close_transport r
  | _ ->
      check (Printf.sprintf "D5 H %s: ANTECEDENT the sessions open" name) false;
      (try Unix.close a with _ -> ());
      (try Unix.close b with _ -> ())

let await (r : string ref) secs =
  let until = Unix.gettimeofday () +. secs in
  while !r = "" && Unix.gettimeofday () < until do Thread.delay 0.02 done

(* D: the drain is not ended by (g). *)
let drain ~check ~binding =
  let name = Session.binding_name binding in
  M1_p4.with_budget 16_384 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let ended = ref "" in
  Transport.refused_drain_ended := (fun s -> ended := s);
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  (* 60,000 bytes behind the refused authenticate: (g) is 16 KiB *)
  let w = M1_p4.pipelined c (M1_p4.auth_frame ~sign:false c ^ M1_p4.noncanonical 60_000) in
  let a = M1_p4.next_s c in
  check (Printf.sprintf "D5 D %s: ANTECEDENT the refused authenticate is answered (%s)" name a) (a = "401 authentication_failed");
  let b = M1_p4.next_s c in
  check (Printf.sprintf "D5 D %s: ANTECEDENT ... then the responder's CLOSE (%s)" name b) (b = "CLOSE");
  Thread.join w;
  Thread.delay 0.3;
  (* the drain is still reading: more input, then the initiator's CLOSE *)
  let wrote =
    try Session.send_data c.Sess.s (M1_p4.noncanonical 30_000); Session.send_close c.Sess.s; true with _ -> false
  in
  check (Printf.sprintf "D5 D %s: input sent well past (g) after the refusal is still read" name) wrote;
  await ended 5.0;
  check (Printf.sprintf "D5 D %s: the drain ends at the initiator's CLOSE, not at (g) (%s)" name !ended) (!ended = "close");
  Transport.refused_drain_ended := (fun _ -> ());
  Sess.close c

(* DD: the drain's own deadline, not (f)'s. *)
let drain_deadline ~check ~binding =
  let name = Session.binding_name binding in
  let f = !Transport.pre_auth_seconds and dd = !Transport.refused_drain_seconds in
  Transport.pre_auth_seconds := 0.5;
  Transport.refused_drain_seconds := 1.5;
  Fun.protect ~finally:(fun () ->
      Transport.pre_auth_seconds := f;
      Transport.refused_drain_seconds := dd;
      Transport.refused_drain_ended := (fun _ -> ()))
  @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let ended = ref "" in
  Transport.refused_drain_ended := (fun s -> ended := s);
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  let w = M1_p4.pipelined c (M1_p4.auth_frame ~sign:false c) in
  let a = M1_p4.next_s c in
  let b = M1_p4.next_s c in
  let t0 = Unix.gettimeofday () in
  check (Printf.sprintf "D5 DD %s: ANTECEDENT 401 then CLOSE (%s, %s)" name a b) (a = "401 authentication_failed" && b = "CLOSE");
  Thread.join w;
  await ended 5.0;
  let dt = Unix.gettimeofday () -. t0 in
  check
    (Printf.sprintf "D5 DD %s: a silent drain ends at the drain deadline (1.5 s), not at (f) (0.5 s) (%s after %.2f s)" name
       !ended dt)
    (String.length !ended > 0 && !ended <> "close" && dt > 0.9 && dt < 4.0);
  Sess.close c

(* F5 (§4.2, obligation 5): only the session's first authenticate is answered. Behind a
   refused one -- by its proof, or at the receive boundary (its bytes not canonical) -- a
   valid authenticate is pipelined: it is discarded by the drain, never answered. Held
   already (the drain admits nothing); a guard, not a red->green row. *)
let only_first ~check ~binding =
  let name = Session.binding_name binding in
  let p, port = Sess.serve ~binding () in
  let noncanonical_auth (c : Sess.client) =
    let params = Sess.auth_params M1_p4.who in
    let env =
      { Model.root = Sess.connect_exec ~rid:"p5rid" "authenticate" params;
        included =
          Sess.proof_inc ~channel:(Session.channel c.Sess.s) M1_p4.who ~declared:params
            ~binding:(Session.binding c.Sess.s) }
    in
    let p = M1_rx.splice (Wire.frame_of_envelope env) "\x65p5rid" "\x78\x05p5rid" in
    M1_p4.hdr (String.length p) ^ p
  in
  List.iter
    (fun (what, first, want) ->
      let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
      let w = M1_p4.pipelined c (first c ^ M1_p4.auth_frame c) in
      let a = M1_p4.next_s c in
      let b = M1_p4.next_s c in
      check
        (Printf.sprintf "D5 F5 %s: an authenticate refused %s is answered (%s) and the valid one behind it is not (%s)"
           name what a b)
        (a = want && b = "CLOSE");
      Thread.join w;
      Sess.close c)
    [ ("by its proof", (fun c -> M1_p4.auth_frame ~sign:false c), "401 authentication_failed");
      ("at the receive boundary", noncanonical_auth, "400 non_canonical_ecf") ]

let d5 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  List.iter (fun binding -> hold ~check ~binding) [ Session.Ecs; Session.Tls13; Session.Plain ];
  List.iter (fun binding -> drain ~check ~binding) [ Session.Ecs; Session.Tls13; Session.Plain ];
  List.iter (fun binding -> drain_deadline ~check ~binding) [ Session.Ecs; Session.Tls13; Session.Plain ]
  ;
  List.iter (fun binding -> only_first ~check ~binding) [ Session.Ecs; Session.Tls13; Session.Plain ]
