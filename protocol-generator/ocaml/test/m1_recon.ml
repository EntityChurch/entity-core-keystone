(* K-30 reconciliation round (2026-10-16): the five M1 peers made uniform at 0.8.3.28
   (vendored v0.8.3.28) and its three channel bindings.

     G   core §4.10(g) (0.8.3.27): "bytes received before establishment, counting every
         byte of the session's input from its first, the channel binding's own exchange
         included"; ENTITY-CHANNEL-TLS13.md §1: "One full TLS 1.3 handshake, counted from
         its first byte against §4.10 (g)". tls13 counts at the socket, under TLS (the
         review's item 7: it counted only the transport messages after the handshake);
         ecs and plain count their own exchange on the reads it makes.
     D   a closed tls13 session never touches its descriptor number again: the number is
         reused by the next socket, and a reader still inside the old session took the
         next dial's ServerHello (found by the channel-interop rows 22-24, which each dial a
         session of their own).

   PLANTS (each executed against a scratch copy; see the reconciliation report):
     P-G13 tls_stubs.c [count_cb] returns [ret] unconditionally -> G1, G2, G3 red
     P-GX  Session.counted skips the subtraction               -> G6, G7, G8, G9 red
     P-DT  ocec_tls_detach a no-op                             -> D1 red *)

open Entitycore_codec

let contains (s : string) (sub : string) =
  let n = String.length s and m = String.length sub in
  let rec go i = i + m <= n && (String.sub s i m = sub || go (i + 1)) in
  go 0

let budget = 64 * 1024

(* A pair over a socketpair: [respond] on one end in a thread, [initiate] on the other. *)
let pair respond initiate =
  let a, b = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
  let r = ref (Error "none") in
  let th =
    Thread.create
      (fun () ->
        r :=
          match respond b with
          | s -> Ok s
          | exception e -> (try Unix.shutdown b Unix.SHUTDOWN_ALL with _ -> ()); Error (Printexc.to_string e))
      ()
  in
  let i = match initiate a with s -> Ok s | exception e -> Error (Printexc.to_string e) in
  (match i with Error _ -> (try Unix.shutdown a Unix.SHUTDOWN_ALL with _ -> ()) | Ok _ -> ());
  Thread.join th;
  (i, !r, a, b)

let tls () = pair (fun fd -> Session.respond_tls fd) (fun fd -> Session.initiate_tls fd)
let ecs () = pair (fun fd -> Session.respond fd) (fun fd -> Session.initiate fd)
let plain () = pair Session.respond_plain Session.initiate_plain

let closed (i, r, a, b) =
  (match i with Ok s -> Session.close_transport s | Error _ -> ());
  (match r with Ok s -> Session.close_transport s | Error _ -> ());
  List.iter (fun fd -> try Unix.close fd with _ -> ()) [ a; b ]

let with_budget n f =
  Session.pre_auth_bytes := n;
  Fun.protect ~finally:(fun () -> Session.pre_auth_bytes := budget) f

let rem = function Some n -> string_of_int n | None -> "none"

let g_rows ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  (* G1: the handshake is counted at the socket, from the ClientHello's first byte *)
  (match tls () with
   | (Ok i, Ok r, _, _) as p ->
       let rr = Session.pre_auth_remaining r and ri = Session.pre_auth_remaining i in
       check
         (Printf.sprintf "G1 tls13: the responder's (g) budget after the handshake is below 64 KiB by the handshake (%s left)"
            (rem rr))
         (match rr with Some n -> n > 0 && budget - n >= 1200 | None -> false);
       check (Printf.sprintf "G1 ... and the initiator's too (%s left)" (rem ri))
         (match ri with Some n -> n > 0 && n < budget | None -> false);
       closed p
   | p -> check "G1 tls13: a pair is established" false; closed p);
  (* G2: a budget smaller than one ClientHello ends the handshake, as (g) *)
  with_budget 512 (fun () ->
      let (_, r, _, _) as p = tls () in
      check
        (Printf.sprintf "G2 tls13: a 512-byte budget ends the tls13 handshake at the responder, as (g) (%s)"
           (match r with Ok _ -> "established" | Error e -> e))
        (match r with Error e -> contains e "4.10(g)" | Ok _ -> false);
      closed p);
  (* G3: past the budget after the handshake (and before establishment) the session ends
     with no byte: the reader's answer is Abort, never a frame and never a truncation *)
  (match tls () with
   | (Ok i, Ok r, _, _) as p ->
       let w = Thread.create (fun () -> try Session.write_frame i (String.make 70_000 'a') with _ -> ()) () in
       let got =
         match Session.read_frame r with
         | `Frame _ -> "a frame"
         | `Oversize _ -> "oversize"
         | `Close -> "close"
         | exception Session.Abort why -> "abort: " ^ why
         | exception e -> Printexc.to_string e
       in
       check (Printf.sprintf "G3 tls13: 70,000 bytes before establishment end the session at the socket (%s)" got)
         (contains got "abort" && contains got "4.10(g)");
       Session.close_transport r;
       Thread.join w;
       check "G3 ... with no byte to the initiator: its next read is the end of the stream"
         (match Session.read_frame i with exception Session.Ended -> true | _ -> false);
       closed p
   | p -> check "G3 tls13: a pair is established" false; closed p);
  (* G4 (control): once established the bound is lifted at the socket *)
  (match tls () with
   | (Ok i, Ok r, _, _) as p ->
       Session.established r;
       check "G4 tls13: established, the socket count is lifted" (Session.pre_auth_remaining r = None);
       let big = String.make 70_000 'b' in
       let w = Thread.create (fun () -> try Session.write_frame i big with _ -> ()) () in
       check "G4 ... and 70,000 bytes cross" (match Session.read_frame r with `Frame f -> f = big | _ | (exception _) -> false);
       Thread.join w;
       closed p
   | p -> check "G4 tls13: a pair is established" false; closed p);
  (* G6/G7: ecs and plain count their own exchange: exactly the bytes each end read *)
  (match ecs () with
   | (Ok i, Ok r, _, _) as p ->
       (* responder: offer (4 + 1 + 1 + 44) + len16 + M1 1216; initiator: 0x00 + len16 + M2 1152 *)
       let rr = Session.pre_auth_remaining r and ri = Session.pre_auth_remaining i in
       check (Printf.sprintf "G6 ecs: the responder's budget is 64 KiB less its exchange, 1,268 bytes (%s left)" (rem rr))
         (rr = Some (budget - 1268));
       check (Printf.sprintf "G6 ... the initiator's, less 1,155 bytes (%s left)" (rem ri)) (ri = Some (budget - 1155));
       closed p
   | p -> check "G6 ecs: a pair is established" false; closed p);
  (match plain () with
   | (Ok i, Ok r, _, _) as p ->
       let rr = Session.pre_auth_remaining r and ri = Session.pre_auth_remaining i in
       check (Printf.sprintf "G7 plain: the responder's budget is 64 KiB less its 36-byte opening (%s left)" (rem rr))
         (rr = Some (budget - 36));
       check (Printf.sprintf "G7 ... the initiator's, less 33 bytes (%s left)" (rem ri)) (ri = Some (budget - 33));
       closed p
   | p -> check "G7 plain: a pair is established" false; closed p);
  (* G8/G9: a budget the exchange cannot fit ends it, with no byte. Each budget covers
     every single read of the exchange and not their sum, so it is the COUNT that ends
     it: ecs's largest read is M1 (1,216 bytes), plain's is r_i (32). *)
  with_budget 1250 (fun () ->
      let (_, r, _, _) as p = ecs () in
      check
        (Printf.sprintf "G8 ecs: a 1,250-byte budget (under its 1,268) ends the ecs exchange at the responder, as (g) (%s)"
           (match r with Ok _ -> "established" | Error e -> e))
        (match r with Error e -> contains e "4.10(g)" | Ok _ -> false);
      closed p);
  with_budget 34 (fun () ->
      let (_, r, _, _) as p = plain () in
      check
        (Printf.sprintf "G9 plain: a 34-byte budget (under its 36) ends the plain opening at the responder, as (g) (%s)"
           (match r with Ok _ -> "established" | Error e -> e))
        (match r with Error e -> contains e "4.10(g)" | Ok _ -> false);
      closed p)

(* D1: after close_transport, the descriptor number belongs to the next socket. A read
   through the closed session's stream (a reader thread already past its own checks)
   must leave that socket's bytes alone. *)
let d_rows ~check =
  match tls () with
  | (Ok i, Ok r, a, b) ->
      Session.close_transport i;
      let x, y = Unix.socketpair Unix.PF_UNIX Unix.SOCK_STREAM 0 in
      Unix.dup2 x a;   (* the closed session's number now names a new connection *)
      ignore (Unix.write_substring y "probe" 0 5);
      let n = (try i.Session.stream.Session.read (Bytes.create 64) 0 64 with _ -> -9) in
      Unix.set_nonblock x;
      let left = (try Unix.read x (Bytes.create 64) 0 64 with Unix.Unix_error _ -> 0) in
      check
        (Printf.sprintf "D1 tls13: a closed session's reader never reads the descriptor's next owner (read %d, %d bytes left)" n
           left)
        (n <= 0 && left = 5);
      Session.close_transport r;
      List.iter (fun fd -> try Unix.close fd with _ -> ()) [ a; b; x; y ]
  | p -> check "D1 tls13: a pair is established" false; closed p

let recon ~check =
  g_rows ~check;
  d_rows ~check
