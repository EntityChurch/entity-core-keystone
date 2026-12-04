(* Core PROPOSAL-POST-0.8.3.42-A DRAFT 6 (2026-12-02, not folded): the unit a binding reads
   whole, the refusal closed CLOSE-first, the drain's closed list of ends, (f) met at the
   decision, and P7. DRAFT 6 §4.2:

     "The `authenticate` the responder refuses -- for any §4.7 or §4.11 cause -- is answered
      with §4.7's coded refusal, and the responder then closes as §4.0 closes a session: it
      sends `CLOSE`, then drains, discarding each transport message as it reads it and
      assembling no frame. The drain holds nothing, so §4.10(g) does not end it, and
      §4.10(f) was met when the `authenticate` was decided; it ends at the initiator's
      `CLOSE`, at the transport's end, at a message §4.0 ends a session on, at the drain
      deadline (§4.0), or when §4.10(e) drops the session, and at nothing else."
   §4.10(g): "counting through the last byte of the session's first `authenticate` and the
      protection that follows it in the unit its binding reads whole (§4.0), and none of the
      bytes that unit carries after it (§4.2)".
   §4.10(f): "time from accept to the responder's decision on the session's first
      `authenticate`".

     G  (K-02c-1, count) a first frame whose unit (ecs: the transport message; tls13: the TLS
        record; plain: the transport message) ends EXACTLY at the bound once the bytes it
        carries after the frame are given back -- under tls13 a later §3 message's len16 ‖
        type, or a whole CLOSE, in the same record; under ecs and plain a later frame's
        bytes in the same DATA body -- is within (g); the same frame one byte longer is not.
        Counting the later bytes turns the first red; not counting the unit's protection
        turns the second red.
     F4 (K-02c obligation 4) (f) is met at the decision: an answer slow to be written after
        the decision (accepted and refused) is not cut by (f).
     X  (K-02c-3) the drain assembles no frame: a DATA message whose bytes declare a frame
        past every size bound, and a CLOSE arriving where a frame reader would be mid-frame,
        do not end it; it ends at the initiator's CLOSE.
     M  (K-02c-3 (iii)) the drain ends promptly at a message §4.0 ends a session on: an
        unknown type, a CLOSE with a body, and (ecs, tls13) bytes that fail the binding's
        protection -- not at the drain deadline.
     E  (K-02c-3 (v)) a draining refused session still counts toward §4.10(e): when the bound
        is reached it is dropped, and its drain ends.
     P7 (P7-a) a CLOSE received before the authenticate, after the responder's first frame,
        ends the session with no byte: never a CLOSE in reply.
     R  (K-02c-3, the end) after the drain ends at the initiator's CLOSE, the initiator's
        transport ends cleanly (EOF, never a reset) even when it sends tls13's close_notify
        behind its CLOSE (tls13 §3).

   D5 D (test/m1_d5.ml) already proves (i): the drain ends AT the initiator's CLOSE, within
   5 s, under a 30 s drain deadline; X and R here prove it again.

   RED BEFORE (2026-12-02, the DRAFT 5 build, with only the [Transport.after_decision] seam
   added): F4 at every binding, 6 rows ("no byte": (f) ran past the decision and cut the
   answer). Every other row held already; each is proved by a plant (the fix reverted or
   the defect planted, src restored after; logs in the session's scratch):
     P-D6F  [Transport] [decided] without its [Atomic.set until]  -> F4 x6 red
     P-D6G  [Session.first_frame_within_bound] without [buffered] -> G tls13 "exactly at" x2
            red (the later message's len16 ‖ type / the whole CLOSE counted)
     P-D6G2 the same, 17 bytes of protection not counted           -> G "one byte past" x4 red
     P-D6CF [refused_then_close] without its [send_close]         -> every refused row's
            "401 then CLOSE" antecedent red, and F4's refusal x3
     P-D6C  [Session.drain] reading on past the initiator's CLOSE  -> X x6, R x3 red
     P-D6X  the drain as DRAFT 3 built it (frames, via read_frame) -> X "mid-frame" x3 red
     P-D6M  the drain reading raw to its deadline on a §4.0 end    -> M x5 red
     P-D6E  [pre_auth_leave] at the refusal (out of (e))           -> E x3 red
     P-D6P7 the `Close arm before establishment answering CLOSE    -> P7 x3 red *)

open Entitycore_codec

let await (r : string ref) secs =
  let until = Unix.gettimeofday () +. secs in
  while !r = "" && Unix.gettimeofday () < until do Thread.delay 0.02 done

let starts_with p s = String.length s >= String.length p && String.sub s 0 (String.length p) = p

(* G: what (g) counts in the unit carrying the first frame's last byte. *)
let count ~check ~binding =
  let name = Session.binding_name binding in
  M1_p4.with_budget 16_384 @@ fun () ->
  (* the unit's bytes that are not the frame and not given back: ecs len16 ‖ type ‖ tag (19);
     tls13 the record header (5) ‖ §3's len16 ‖ type (3) ‖ inner content type (1) ‖ tag (16);
     plain len16 ‖ type (3) *)
  let overhead = match binding with Session.Tls13 -> 25 | Session.Ecs -> 19 | Session.Plain -> 3 in
  let extras =
    match binding with
    | Session.Tls13 ->
        [ ("a later DATA message's len16 ‖ type", Session.len16 11 ^ "\x01"); ("a whole CLOSE", "\x00\x01\x02") ]
    | _ -> [ ("a later frame's first bytes", "xyz") ]
  in
  List.iter
    (fun (what, extra) ->
      List.iter
        (fun (delta, want) ->
          let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
          let r = ref None in
          let th = Thread.create (fun () -> r := Some (try Ok (Session.respond_on binding b) with e -> Error e)) () in
          let i = Session.initiate_on binding a in
          Thread.join th;
          match !r with
          | Some (Ok r) ->
              let left = match Session.pre_auth_remaining r with Some n -> n | None -> -1 in
              let f = left - overhead + delta in
              let frame = M1_p4.hdr (f - 4) ^ String.make (f - 4) 'a' in
              (match binding with
               | Session.Tls13 ->
                   (* one SSL_write: one record carrying the frame's message and [extra] *)
                   Session.stream_write i (Session.len16 (1 + f) ^ "\x01" ^ frame ^ extra)
               | _ -> Session.send_data i (frame ^ extra));
              let got = match Session.read_frame r with `Frame p -> String.length p + 4 | _ -> -1 | exception _ -> -2 in
              check (Printf.sprintf "D6 G %s, %s, delta %d: ANTECEDENT the first frame is read (%d of %d)" name what delta got f)
                (got = f);
              let within = Session.first_frame_within_bound r in
              check
                (Printf.sprintf "D6 G %s, %s behind it: a unit ending %s the bound once those bytes are given back -> %s (%b)"
                   name what (if delta = 0 then "exactly at" else "one byte past")
                   (if want then "within (g)" else "past (g)") within)
                (within = want);
              Session.close_transport i;
              Session.close_transport r
          | _ ->
              check (Printf.sprintf "D6 G %s: ANTECEDENT the sessions open" name) false;
              (try Unix.close a with _ -> ());
              (try Unix.close b with _ -> ()))
        [ (0, true); (1, false) ])
    extras

(* F4: (f) is met at the decision. *)
let decision ~check ~binding =
  let name = Session.binding_name binding in
  let f = !Transport.pre_auth_seconds in
  Transport.pre_auth_seconds := 1.0;
  Transport.after_decision := (fun () -> Thread.delay 2.0);
  Fun.protect ~finally:(fun () ->
      Transport.pre_auth_seconds := f;
      Transport.after_decision := (fun () -> ()))
  @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  let w = M1_p4.pipelined c (M1_p4.auth_frame ~sign:false c) in
  let a = M1_p4.next_s c in
  let b = M1_p4.next_s c in
  check
    (Printf.sprintf "D6 F4 %s: a refusal written 2 s after the decision is not cut by (f) (1 s): (%s, %s)" name a b)
    (a = "401 authentication_failed" && b = "CLOSE");
  Thread.join w;
  Sess.close c;
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  let w = M1_p4.pipelined c (M1_p4.auth_frame c) in
  let a = M1_p4.next_s c in
  check (Printf.sprintf "D6 F4 %s: an acceptance written 2 s after the decision is not cut by (f) (1 s): (%s)" name a)
    (a = "200 ");
  Thread.join w;
  Sess.close c

(* A refused authenticate on a fresh session, the drain's end reported into [ended]. *)
let refused ~check ~binding ~port ~expect ~tag ended =
  Transport.refused_drain_ended := (fun s -> ended := s);
  let c = Sess.connect_on ~binding ~port ~expect in
  let w = M1_p4.pipelined c (M1_p4.auth_frame ~sign:false c) in
  let a = M1_p4.next_s c in
  let b = M1_p4.next_s c in
  check (Printf.sprintf "%s: ANTECEDENT 401 then CLOSE (%s, %s)" tag a b) (a = "401 authentication_failed" && b = "CLOSE");
  Thread.join w;
  c

let with_drain_deadline secs f =
  let dd = !Transport.refused_drain_seconds in
  Transport.refused_drain_seconds := secs;
  Fun.protect ~finally:(fun () ->
      Transport.refused_drain_seconds := dd;
      Transport.refused_drain_ended := (fun _ -> ()))
    f

(* X: the drain assembles no frame. *)
let no_frame ~check ~binding =
  let name = Session.binding_name binding in
  with_drain_deadline 10.0 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  List.iter
    (fun (what, bytes) ->
      let tag = Printf.sprintf "D6 X %s, %s" name what in
      let ended = ref "" in
      let c = refused ~check ~binding ~port ~expect:p.Peer.local_peer ~tag ended in
      let wrote = try Session.send_data c.Sess.s bytes; Session.send_close c.Sess.s; true with _ -> false in
      await ended 5.0;
      check (Printf.sprintf "%s: the drain reads past it and ends at the initiator's CLOSE (%b, %s)" tag wrote !ended)
        (wrote && !ended = "close");
      Sess.close c)
    [ ("a frame declaring 2 GiB", M1_p4.hdr 0x7fff_ffff ^ String.make 1000 'j');
      ("a CLOSE where a frame reader is mid-frame", M1_p4.hdr 100_000 ^ String.make 10 'j') ]

(* M: the drain ends at a message §4.0 ends a session on, not at its deadline. *)
let ends_on ~check ~binding =
  let name = Session.binding_name binding in
  with_drain_deadline 6.0 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let garbage (c : Sess.client) =
    match binding with
    | Session.Ecs -> Session.write_raw c.Sess.s.Session.fd (Session.len16 40 ^ String.make 40 'z')
    | _ -> Session.write_raw c.Sess.s.Session.fd ("\x17\x03\x03\x00\x28" ^ String.make 40 'z')
  in
  List.iter
    (fun (what, act) ->
      let tag = Printf.sprintf "D6 M %s, %s" name what in
      let ended = ref "" in
      let c = refused ~check ~binding ~port ~expect:p.Peer.local_peer ~tag ended in
      let t0 = Unix.gettimeofday () in
      (try act c with _ -> ());
      await ended 8.0;
      let dt = Unix.gettimeofday () -. t0 in
      check (Printf.sprintf "%s: the drain ends there, not at its deadline (6 s) (%s after %.2f s)" tag !ended dt)
        (starts_with "ended" !ended && dt < 3.0);
      Sess.close c)
    ((* ecs: the C-ABI's ec_session_seal seals neither an unknown type nor a CLOSE with a
        body, so an initiator built on it cannot send them; ecs's (iii) is driven by the
        message that fails its protection *)
     (if binding = Session.Ecs then []
      else
        [ ("an unknown message type", fun (c : Sess.client) -> Session.send_message_locked c.Sess.s 0x07 "x");
          ("a CLOSE with a body", fun (c : Sess.client) -> Session.send_message_locked c.Sess.s Session.type_close "x") ])
    @ if binding = Session.Plain then [] else [ ("bytes failing the binding's protection", garbage) ])

(* E: a draining refused session counts toward (e). *)
let evicted ~check ~binding =
  let name = Session.binding_name binding in
  let m = !Transport.max_pre_auth_sessions in
  Fun.protect ~finally:(fun () -> Transport.max_pre_auth_sessions := m) @@ fun () ->
  with_drain_deadline 10.0 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let tag = Printf.sprintf "D6 E %s" name in
  let ended = ref "" in
  let c = refused ~check ~binding ~port ~expect:p.Peer.local_peer ~tag ended in
  Thread.delay 0.2;
  Transport.max_pre_auth_sessions := 1;
  let t0 = Unix.gettimeofday () in
  let c2 = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  await ended 5.0;
  let dt = Unix.gettimeofday () -. t0 in
  check
    (Printf.sprintf "%s: a draining refused session is dropped by (e) when a new one passes the bound (%s after %.2f s)" tag
       !ended dt)
    (starts_with "ended" !ended && dt < 4.0);
  Sess.close c2;
  Sess.close c

(* P7: a CLOSE before the authenticate ends the session with no byte. *)
let p7 ~check ~binding =
  let name = Session.binding_name binding in
  let p, port = Sess.serve ~binding () in
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  Session.send_close c.Sess.s;
  let got = M1_p4.no_byte c in
  check (Printf.sprintf "D6 P7 %s: a CLOSE before the authenticate -> no byte, never a CLOSE in reply (%s)" name got)
    (got = "no byte");
  Sess.close c

(* R: the initiator's transport ends cleanly after the drain ends at its CLOSE. *)
let clean_end ~check ~binding =
  let name = Session.binding_name binding in
  with_drain_deadline 10.0 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  let tag = Printf.sprintf "D6 R %s" name in
  let ended = ref "" in
  let c = refused ~check ~binding ~port ~expect:p.Peer.local_peer ~tag ended in
  Session.send_data c.Sess.s (M1_p4.noncanonical 30_000);
  Session.send_close c.Sess.s;
  (* tls13 §3: "After sending and receiving CLOSE, a peer sends close_notify" *)
  (try c.Sess.s.Session.stream.close_notify () with _ -> ());
  let fd = c.Sess.s.Session.fd in
  let buf = Bytes.create 65536 in
  let until = Unix.gettimeofday () +. 5.0 in
  (* the tls13 descriptor is non-blocking (tls_stubs.c polls): wait for it *)
  let rec raw () =
    let l = until -. Unix.gettimeofday () in
    if l <= 0.0 then "timeout" else
    match Unix.select [ fd ] [] [] l with
    | [], _, _ -> raw ()
    | exception Unix.Unix_error (Unix.EINTR, _, _) -> raw ()
    | _ ->
    match Unix.read fd buf 0 (Bytes.length buf) with
    | 0 -> "EOF"
    | _ -> raw ()
    | exception Unix.Unix_error (Unix.ECONNRESET, _, _) -> "reset"
    | exception Unix.Unix_error ((Unix.EAGAIN | Unix.EWOULDBLOCK), _, _) -> raw ()
    | exception Unix.Unix_error (e, _, _) -> Unix.error_message e
  in
  let got = raw () in
  await ended 5.0;
  check (Printf.sprintf "%s: the drain ends at the CLOSE (%s) and the transport ends cleanly (%s)" tag !ended got)
    (!ended = "close" && got = "EOF");
  Sess.close c

let d6 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  let all f = List.iter (fun binding -> f ~check ~binding) [ Session.Ecs; Session.Tls13; Session.Plain ] in
  all count;
  all decision;
  all no_frame;
  all ends_on;
  all evicted;
  all p7;
  all clean_end
