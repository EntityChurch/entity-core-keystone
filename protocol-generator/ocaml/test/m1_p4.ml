(* Core PROPOSAL-POST-0.8.3.42-A DRAFT 3, P4 (2026-12-02, not folded): what is pipelined
   behind an `authenticate` is judged after it.

     §4.2   "the responder decides the first `authenticate` before it acts on, or counts
            toward §4.10(g), any byte past it. If the `authenticate` is accepted, what
            follows is a frame on the established session; if it is refused, what follows
            is discarded unanswered, never admitted."
     §4.10(g) counts "up to the end of the session's first `authenticate` frame, what
            follows it being judged after that `authenticate` is decided".

   THE DEFECT (a wire probe, ecs): an `authenticate` and, in the SAME transport message, the
   start of an ~80 KiB non-canonical frame taking the session's input past 64 KiB. The peer
   closed without answering the authenticate: (g) was counted per whole transport message
   (ecs, plain) and per whole TLS record at the socket (tls13), so the bytes riding behind
   the authenticate's tail were counted before it was decided.

     P4-a   accepted: 200, then the pipelined frame answered on the established session
            (400 non_canonical_ecf)
     P4-b   refused (an unsigned proof): 401, then no frame -- the pipelined bytes discarded
     P4-c   (control) an authenticate whose OWN end lies past (g): the session ends with no
            byte, no CLOSE -- also when more is pipelined behind it

   Each at every binding the peer serves, under a 16 KiB budget (so tls13's 16 KiB record
   can straddle the bound), and P4-a/P4-b at ecs under the default 64 KiB too: the probe's
   own shape.

   RED BEFORE (2026-12-02, the old count): 12 of 2827 -- every P4-a and P4-b row at every
   binding, each "(no byte)"; the P4-c controls held.
   PLANT P-P4 (2026-12-02, src/session.ml [first_frame_within_bound] answering true):
   exactly the 6 P4-c rows red ("a frame": the authenticate past the bound was answered). *)

open Entitycore_codec

let who = Identity.of_seed (String.make 32 '\x71')

let hdr n = String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 0xff))

(* The authenticate as a framed byte string, over [c]'s binding. [pad] adds a text param of
   that many bytes (the control's authenticate whose own end lies past the bound). *)
let auth_frame ?(sign = true) ?(pad = 0) (c : Sess.client) =
  let set = if pad > 0 then [ ("zz_pad", Cbor.Text (String.make pad 'p')) ] else [] in
  let params = Sess.auth_params ~set who in
  let env =
    { Model.root = Sess.connect_exec "authenticate" params;
      included =
        Sess.proof_inc ~sign ~channel:(Session.channel c.Sess.s) who ~declared:params ~binding:(Session.binding c.Sess.s) }
  in
  let p = Wire.frame_of_envelope env in
  hdr (String.length p) ^ p

(* A frame of about [n] bytes that is not canonical: "p4"'s text head is non-minimal. *)
let noncanonical n =
  let v = Cbor.Map [ (Cbor.Text "zz", Cbor.Bytes (String.make n 'z')); (Cbor.Text "request_id", Cbor.Text "p4") ] in
  let p = M1_rx.splice (Cbor.encode v) "\x62p4" "\x78\x02p4" in
  hdr (String.length p) ^ p

(* Write [bytes] as ONE call of the session's DATA writer: everything up to the binding's
   largest message rides in the first transport message, behind the authenticate. A thread,
   since the responder may stop reading. *)
let pipelined (c : Sess.client) bytes = Thread.create (fun () -> try Session.send_data c.Sess.s bytes with _ -> ()) ()

let next_s c = match Sess.next c with `Env e -> let st, code = Sess.answer_of e in Printf.sprintf "%d %s" st code | `Close -> "CLOSE" | `Gone -> "no byte"

(* The control's reading: after the authenticate, nothing at all -- the transport ends with
   no CLOSE message and no frame. *)
let no_byte (c : Sess.client) =
  match Session.read_frame c.Sess.s with exception Session.Ended -> "no byte" | exception e -> Printexc.to_string e | `Close -> "CLOSE" | `Frame _ -> "a frame" | `Oversize _ -> "oversize"

let with_budget n f =
  let saved = !Session.pre_auth_bytes in
  Session.pre_auth_bytes := n;
  Fun.protect ~finally:(fun () -> Session.pre_auth_bytes := saved) f

let rows ~check ~binding ~budget ~big =
  let name = Session.binding_name binding in
  let tag = Printf.sprintf "P4 %s, (g) %d, %d bytes pipelined" name budget big in
  with_budget budget @@ fun () ->
  let p, port = Sess.serve ~binding () in
  (* P4-a *)
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  let w = pipelined c (auth_frame c ^ noncanonical big) in
  let a = next_s c in
  check (Printf.sprintf "%s: P4-a the authenticate is answered (%s)" tag a) (a = "200 ");
  let b = next_s c in
  check (Printf.sprintf "%s: P4-a ... and the pipelined frame is a frame on the established session (%s)" tag b)
    (b = "400 non_canonical_ecf");
  Thread.join w;
  Sess.close c;
  (* P4-b *)
  let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
  let w = pipelined c (auth_frame ~sign:false c ^ noncanonical big) in
  let a = next_s c in
  check (Printf.sprintf "%s: P4-b a refused authenticate is answered (%s)" tag a) (a = "401 authentication_failed");
  let b = next_s c in
  check (Printf.sprintf "%s: P4-b ... then the close; the pipelined frame is never answered (%s)" tag b)
    (b = "CLOSE" || b = "no byte");
  Thread.join w;
  Sess.close c

(* P4-c: the authenticate's own end lies past (g). *)
let control ~check ~binding =
  let name = Session.binding_name binding in
  with_budget 16_384 @@ fun () ->
  let p, port = Sess.serve ~binding () in
  List.iter
    (fun (what, behind) ->
      let c = Sess.connect_on ~binding ~port ~expect:p.Peer.local_peer in
      let w = pipelined c (auth_frame ~pad:20_000 c ^ behind) in
      let got = no_byte c in
      check (Printf.sprintf "P4-c %s: an authenticate ending past (g)%s ends the session with no byte (%s)" name what got)
        (got = "no byte");
      Thread.join w;
      Sess.close c)
    [ ("", ""); (", a frame behind it", noncanonical 4_000) ]

let p4 ~check =
  Sys.set_signal Sys.sigpipe Sys.Signal_ignore;
  List.iter
    (fun binding ->
      rows ~check ~binding ~budget:16_384 ~big:20_000;
      control ~check ~binding)
    [ Session.Ecs; Session.Tls13; Session.Plain ];
  rows ~check ~binding:Session.Ecs ~budget:(64 * 1024) ~big:80_000
