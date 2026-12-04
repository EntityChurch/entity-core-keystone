(* The session layer (core §4.0, §4.0a, 0.8.3.28): every connection runs over a
   channel provided by one REGISTERED binding, named by the address and never
   negotiated. This module implements all three bindings §4.0a registers:

     ecs    ENTITY-CHANNEL-ECS.md    (the floor; [initiate] / [respond], below)
     tls13  ENTITY-CHANNEL-TLS13.md  ([initiate_tls] / [respond_tls]; tls_stubs.c)
     plain  ENTITY-CHANNEL-PLAIN.md  ([initiate_plain] / [respond_plain])

   Every binding hands the session the same thing: a binding value (C-0), whole
   transport messages (C-5), its name (each session proof names it, §4.6) and whether it
   is secure (the core reads that in exactly three places, §4.0). Above [t] nothing
   knows which binding it runs on except through [channel] and [secure].

   The ecs binding (ENTITY-CHANNEL-ECS.md §2-§3; until the fold these bytes were core
   0.8.3.26 §4.0, and they are unchanged):

     initiator flight 1:  offer ‖ len16(M1) ‖ M1
     responder flight 2:  0x00 ‖ len16(M2) ‖ M2 ‖ T…   continue under offer[0]
                      or  k (0x01–0x0F)                retry under offer[k]
                      or  0xFF, then close             no offered suite is supported
     T         = len16 ‖ ciphertext   (17 ≤ ciphertext ≤ 65,535, tag included)
     plaintext = type (1 byte) ‖ body; 0x01 DATA (frame-stream bytes), 0x02 CLOSE (empty)

   The Noise state machine (Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256) is the codec
   C-ABI's (session_stubs.c over libentitycore_codec). Everything on the wire around
   it -- the offer, the flight bytes, the transport framing and every refusal -- is
   here. Every refusal in this module ends the session with NO byte sent (§4.0:
   "nothing the receiver could send would be authenticated as an answer"). *)

let suite = "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
let prologue_label = "entity-core-session/1"
let m1_len = 1216
let m2_len = 1152
let min_ct = 17
let max_ct = 65535
let tag_len = 16
let type_data = 0x01
let type_close = 0x02

(* The largest DATA body one message carries: ciphertext = type + body + tag. *)
let max_body = max_ct - 1 - tag_len

(* ── the Noise primitive set ───────────────────────────────────────────────

   Abstract over its constructor so a test can install seeded ephemerals (the
   known-answer replay in test/kat/). The peer only ever builds [release]. *)
type noise = {
  write_handshake : unit -> string option;
  read_handshake : string -> bool;
  handshake_hash : unit -> string option;
  seal : int -> string -> string option;           (* len16 ‖ ciphertext *)
  open_ : string -> (int * string) option;          (* ciphertext without its len16 *)
  counter : [ `Send | `Recv ] -> int64;
  free : unit -> unit;
}

type role = Initiator | Responder

type factory = role -> string -> noise

module Ffi = struct
  type handle
  external create : int -> string -> handle = "ocec_session_new"
  external free : handle -> unit = "ocec_session_free"
  external write_handshake : handle -> string option = "ocec_session_write_handshake"
  external read_handshake : handle -> string -> bool = "ocec_session_read_handshake"
  external handshake_hash : handle -> string option = "ocec_session_handshake_hash"
  external seal : handle -> int -> string -> string option = "ocec_session_seal"
  external open_ : handle -> string -> (int * string) option = "ocec_session_open"
  external counter : handle -> int -> int64 = "ocec_session_counter"
end

let role_code = function Initiator -> 1 | Responder -> 2

(* The release constructor: fresh X25519 and ML-KEM ephemerals from the library's
   CSPRNG on every call (ENTITY-CHANNEL-ECS.md §2 "Ephemerals are single-use"). *)
let release : factory =
 fun role prologue ->
  let h = Ffi.create (role_code role) prologue in
  { write_handshake = (fun () -> Ffi.write_handshake h);
    read_handshake = (fun m -> Ffi.read_handshake h m);
    handshake_hash = (fun () -> Ffi.handshake_hash h);
    seal = (fun t b -> Ffi.seal h t b);
    open_ = (fun c -> Ffi.open_ h c);
    counter = (fun d -> Ffi.counter h (match d with `Send -> 1 | `Recv -> 2));
    free = (fun () -> Ffi.free h) }

(* ── the offer ─────────────────────────────────────────────────────────────
   offer = "ECS" 0x01 ‖ n (1–16) ‖ n × (len (1–64) ‖ name, bytes 0x21–0x7E) *)

let offer_magic = "ECS\x01"

let name_ok (s : string) =
  let l = String.length s in
  l >= 1 && l <= 64 && String.for_all (fun c -> c >= '\x21' && c <= '\x7e') s

let encode_offer (names : string list) : string =
  let n = List.length names in
  if n < 1 || n > 16 then invalid_arg "encode_offer: 1-16 names";
  List.iteri
    (fun i s ->
      if not (name_ok s) then invalid_arg "encode_offer: name";
      if List.exists (String.equal s) (List.filteri (fun j _ -> j < i) names) then invalid_arg "encode_offer: duplicate")
    names;
  offer_magic ^ String.make 1 (Char.chr n)
  ^ String.concat "" (List.map (fun s -> String.make 1 (Char.chr (String.length s)) ^ s) names)

(* The prologue P = "entity-core-session/1" ‖ offer (as sent); after a retry, P ‖ k. *)
let prologue ?retry (offer : string) =
  prologue_label ^ offer ^ match retry with Some k -> String.make 1 (Char.chr k) | None -> ""

(* ── refusals ───────────────────────────────────────────────────────────── *)

(* The session ends with no byte sent (§4.0): a malformed flight, a failed or
   malformed transport message, an initiator abort. *)
exception Abort of string

(* The transport ended without a CLOSE having been received (§4.0 Close (4):
   "ended otherwise, it was truncated"). *)
exception Ended

(* (a2), 0.8.3.26 CORE-PREADMISSION-REFUSAL-1 as keystone reads it (sent to arch,
   ruled at carried-request DRAFT 5 §12b): the underlying transport ended MID-FRAME --
   EOF with part of a frame (its length prefix or body) read and no CLOSE. Distinct from
   [Ended] (EOF at a frame boundary: truncated, nothing to refuse) and from a CLOSE off a
   frame boundary ([Abort]: §4.0, the session ends with no byte). *)
exception Truncated

let no_sigpipe () =
  match Sys.signal Sys.sigpipe Sys.Signal_ignore with
  | Sys.Signal_default | Sys.Signal_ignore -> ()
  | installed -> Sys.set_signal Sys.sigpipe installed

let rec read_into fd buf off n =
  if n > 0 then
    match Unix.read fd buf off n with
    | 0 -> raise Ended
    | r -> read_into fd buf (off + r) (n - r)
    | exception Unix.Unix_error (Unix.EINTR, _, _) -> read_into fd buf off n
    | exception Unix.Unix_error _ -> raise Ended

let read_raw fd n =
  let b = Bytes.create n in
  read_into fd b 0 n;
  Bytes.unsafe_to_string b

(* §4.10(g) RECOMMENDED 64 KiB received before establishment, "counting every byte of
   the session's input from its first, the channel binding's own exchange included"
   (0.8.3.27). A ref so a test can lower it; the peer never moves it. *)
let pre_auth_bytes = ref (64 * 1024)

(* The (g) count over a binding's own exchange (ecs, plain), taken on the socket reads
   that exchange makes: a read the budget cannot cover is refused before it is made, and
   the session closes with no byte. What is left is the session's [pre_auth_left]. (tls13
   counts at its socket BIO instead: tls_stubs.c.)
   PLANT P-GX: [counted] skips the subtraction -> "G4 an ecs exchange counts" red. *)
type budget = { mutable left : int }

let new_budget () = { left = !pre_auth_bytes }

let counted (b : budget) fd n =
  if n > b.left then raise (Abort "pre-establishment byte bound (4.10(g)) in the binding's exchange");
  b.left <- b.left - n;
  read_raw fd n

let write_raw fd (s : string) =
  no_sigpipe ();
  let rec go off =
    if off < String.length s then
      match Unix.write_substring fd s off (String.length s - off) with
      | w -> go (off + w)
      | exception Unix.Unix_error (Unix.EINTR, _, _) -> go off
  in
  go 0

let len16 n = String.init 2 (fun i -> Char.chr ((n lsr (8 * (1 - i))) land 0xff))
let read_len16 ?(bud = { left = max_int }) fd = let s = counted bud fd 2 in (Char.code s.[0] lsl 8) lor Char.code s.[1]

(* ── a live session ────────────────────────────────────────────────────── *)

(* The byte stream a session reads and writes once its channel is established: the
   socket itself (ecs, plain), or TLS's application data stream (tls13). [read] answers
   0 at the end of the stream. *)
type stream = {
  read : Bytes.t -> int -> int -> int;
  write : string -> int -> int -> int;
  close_notify : unit -> unit;
  lift : unit -> unit;              (* §4.6 established: a socket-level (g) count is lifted *)
  detach : unit -> unit;            (* the descriptor is about to close: never touch it again *)
  remaining : unit -> int option;   (* a socket-level (g) count: bytes left, None when lifted *)
  buffered : unit -> int;           (* bytes read and counted below the session, not yet taken *)
}

let fd_stream (fd : Unix.file_descr) : stream =
  { read = (fun b o n -> Unix.read fd b o n);
    write = (fun s o n -> Unix.write_substring fd s o n);
    close_notify = (fun () -> ());
    lift = (fun () -> ());
    detach = (fun () -> ());
    remaining = (fun () -> None);
    buffered = (fun () -> 0) }

type t = {
  fd : Unix.file_descr;
  noise : noise;                    (* the binding's message protection: seal / open one T *)
  role : role;
  binding : string;                 (* the binding value (C-0): ecs h, tls13 the exporter, plain SHA-256(..) *)
  channel : string;                 (* the binding's registered name (§4.0a) *)
  secure : bool;                    (* §4.0a's "secure" column *)
  min_msg : int;                    (* the shortest protected message the binding admits *)
  max_body : int;                   (* the binding's largest DATA body *)
  suite : string option;            (* system/connection.parameters.suite, where the binding has one *)
  stream : stream;
  write_lock : Mutex.t;             (* encrypt-and-write is one step, in message-counter order (§6.11 (a′)) *)
  mutable sent_close : bool;
  mutable recv_close : bool;
  mutable dead : bool;
  mutable pending : string;         (* DATA bytes received and not yet consumed *)
  mutable pre_auth_left : int option;  (* §4.10(g): bytes still accepted before establishment *)
  by_record : bool;                 (* tls13: the transport message is the TLS record below §3's *)
  mutable msg_left : int;           (* ... the body bytes of the §3 DATA message being read, not yet read *)
  fd_closed : bool Atomic.t;        (* the descriptor is closed exactly once *)
}

let binding t = t.binding
let channel t = t.channel
let secure t = t.secure

(* [pre_auth_left]: what the binding's exchange left of the (g) budget ([Some n]), or
   [None] where the count is taken below the session (tls13, at its socket). *)
let make ?(channel = "ecs") ?(secure = true) ?(min_msg = min_ct) ?(max_body = max_body)
    ?(suite = Some suite) ?stream ?(pre_auth_left = Some !pre_auth_bytes) ?(by_record = false) ~fd ~noise ~role () =
  match noise.handshake_hash () with
  | None -> raise (Abort "no handshake hash")
  | Some binding ->
      let stream = match stream with Some s -> s | None -> fd_stream fd in
      { fd; noise; role; binding; channel; secure; min_msg; max_body; suite; stream; write_lock = Mutex.create ();
        sent_close = false; recv_close = false; dead = false; pending = ""; pre_auth_left; by_record;
        msg_left = 0; fd_closed = Atomic.make false }

(* An established session reads and writes through its [stream]. *)
let rec stream_read_into t buf off n =
  if n > 0 then
    if Atomic.get t.fd_closed then raise Ended else
    match t.stream.read buf off n with
    | 0 -> raise Ended
    | r when r < 0 -> t.dead <- true; raise (Abort "pre-establishment byte bound (4.10(g)) at the socket")
    | r -> stream_read_into t buf (off + r) (n - r)
    | exception Unix.Unix_error (Unix.EINTR, _, _) -> stream_read_into t buf off n
    | exception Unix.Unix_error _ -> raise Ended

(* One read of at most [n] bytes: under tls13 one SSL_read, which never goes past the TLS
   record it is reading (read-ahead is off: OpenSSL reads a record's header, then exactly
   its body). *)
let rec stream_read_some t buf off n =
  if Atomic.get t.fd_closed then raise Ended else
  match t.stream.read buf off n with
  | 0 -> raise Ended
  | r when r < 0 -> t.dead <- true; raise (Abort "pre-establishment byte bound (4.10(g)) at the socket")
  | r -> r
  | exception Unix.Unix_error (Unix.EINTR, _, _) -> stream_read_some t buf off n
  | exception Unix.Unix_error _ -> raise Ended

let stream_read t n =
  let b = Bytes.create n in
  stream_read_into t b 0 n;
  Bytes.unsafe_to_string b

let stream_write t (s : string) =
  no_sigpipe ();
  let rec go off =
    if off < String.length s then
      match t.stream.write s off (String.length s - off) with
      | w when w < 0 -> raise Ended
      | w -> go (off + w)
      | exception Unix.Unix_error (Unix.EINTR, _, _) -> go off
  in
  go 0

let stream_len16 t = let s = stream_read t 2 in (Char.code s.[0] lsl 8) lor Char.code s.[1]

(* §4.10(g): the bytes this session still accepts before establishment, wherever the
   count is taken (the session's own count for ecs and plain, the socket for tls13);
   [None] once established. *)
let pre_auth_remaining t = match t.pre_auth_left with Some n -> Some n | None -> t.stream.remaining ()

(* PROPOSAL-POST-0.8.3.42-A DRAFT 3 P4 (§4.2, §4.10(g)): (g) counts "up to the end of the
   session's first `authenticate` frame, what follows it being judged after that
   `authenticate` is decided". The count is taken a whole transport message at a time
   ([recv_message]; tls13: a whole record, at its socket), so when the first frame is
   complete the count may run past its end by what rode behind it in the same message --
   bytes received and not yet taken ([pending], and under tls13 what TLS holds decrypted).
   Those are given back here: true when the first frame's own end lies within the bound.
   False ends the session with no byte. What was given back is judged after the
   authenticate: a frame on the established session, or discarded behind a refusal.
   BEFORE (until 2026-12-02): the message carrying the authenticate's tail was refused
   whole when it ran past the bound, and the authenticate was never answered.
   PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-2 (§4.10(g): "through the end of the transport
   message carrying the first frame's last byte, that message's own framing and tag
   included, less the bytes of later frames it carries"): what this computes -- the count
   is through the end of that message (ecs: len16 ‖ AEAD ‖ tag; plain: len16 ‖ type ‖ body;
   tls13: the TLS RECORD, counted whole at the socket, since [recv_message] never reads past
   it now), and [pending] + [buffered] are exactly the plaintext behind the frame's last
   byte in it. Under tls13 that includes the len16 ‖ type of a §3 message beginning in the
   same record, read as a later frame's bytes.
   PROPOSAL-POST-0.8.3.42-A DRAFT 6 K-02c-1 (§4.10(g): "counting through the last byte of the
   session's first `authenticate` and the protection that follows it in the unit its binding
   reads whole (§4.0), and none of the bytes that unit carries after it"; the bindings' "Read
   whole" rows: ecs the transport message, its len16 and tag the protection; tls13 the TLS
   record, its header, inner content type, padding and tag; plain the transport message, no
   protection): held as DRAFT 5 built it -- the unit is counted whole at the read, and what it
   carries after the frame (a later message's len16 ‖ type or a whole CLOSE, tls13's
   [buffered]; a later frame's bytes, [pending]) is given back. No behaviour moved.
   test/m1_d6.ml "D6 G"; PLANTS P-D6G (drop [buffered]) and P-D6G2 (protection uncounted). *)
let first_frame_within_bound t =
  match pre_auth_remaining t with
  | None -> true
  | Some left -> left + String.length t.pending + t.stream.buffered () >= 0

(* The session is established (§4.6): the pre-establishment byte bound is lifted. *)
let established t = t.pre_auth_left <- None; t.stream.lift ()

let kill t = t.dead <- true

(* Seal and write one transport message. Raises [Ended] when the transport is gone. *)
let send_message_locked t typ body =
  if t.dead || t.sent_close then raise Ended;
  match t.noise.seal typ body with
  | None -> t.dead <- true; raise Ended   (* includes a counter at 2^64 - 1: the session closes first *)
  | Some msg ->
      (try stream_write t msg with _ -> t.dead <- true; raise Ended);
      if typ = type_close then t.sent_close <- true

(* One §1.6 frame's bytes, as as many DATA messages as it needs, under ONE hold of the
   write lock so two frames never interleave (§6.11 (a′)). *)
let send_data t (bytes : string) =
  Mutex.lock t.write_lock;
  Fun.protect ~finally:(fun () -> Mutex.unlock t.write_lock) (fun () ->
      let n = String.length bytes in
      if n = 0 then send_message_locked t type_data ""
      else
        let rec go off =
          if off < n then begin
            let k = min t.max_body (n - off) in
            send_message_locked t type_data (String.sub bytes off k);
            go (off + k)
          end
        in
        go 0)

let send_close t =
  Mutex.lock t.write_lock;
  Fun.protect ~finally:(fun () -> Mutex.unlock t.write_lock) (fun () ->
      if not t.sent_close then send_message_locked t type_close "")

(* Read and open one transport message. [Abort]: it failed to decrypt or was
   malformed (§4.0: an unknown type, a CLOSE with a body, anything after CLOSE in
   that direction; a ciphertext shorter than 17 bytes); the library has ended the
   session. [Ended]: the transport ended. *)
let rec recv_message t : [ `Data of string | `Close ] =
  if t.dead then raise Ended;
  if t.recv_close then (t.dead <- true; raise (Abort "message after CLOSE"));
  (* §4.10(g): a message is counted whole, and one is refused only when the bound is
     already spent -- the message carrying the first `authenticate`'s tail may run past it,
     and what it carries behind that tail is given back once the frame is complete
     ([first_frame_within_bound], P4). The overshoot is bounded by one message. A message
     is only begun while the first frame is incomplete, so every byte counted and taken
     so far is the frame's: spent means its end lies past the bound. *)
  (match pre_auth_remaining t with
   | Some left when left + t.stream.buffered () <= 0 ->
       t.dead <- true; raise (Abort "pre-establishment byte bound (4.10(g))")
   | _ -> ());
  if t.by_record then recv_by_record t
  else begin
  let n = stream_len16 t in
  (match t.pre_auth_left with
   | Some left -> t.pre_auth_left <- Some (left - (2 + n))
   | None -> ());
  if n < t.min_msg then (t.dead <- true; raise (Abort "a transport message shorter than the binding admits"));
  (* ecs, plain: the transport message is this len16 ‖ message, read whole (ecs opens it only
     whole) and nothing past it: the stream is the socket, read for exactly these bytes. *)
  let ct = stream_read t n in
  match t.noise.open_ ct with
  | None -> t.dead <- true; raise (Abort "message failed to open or was malformed")
  | Some (typ, body) when typ = type_data -> `Data body
  | Some (typ, "") when typ = type_close -> t.recv_close <- true; `Close
  | Some (typ, _) when typ = type_close -> t.dead <- true; raise (Abort "a CLOSE with a body (4.0)")
  | Some _ -> t.dead <- true; raise (Abort "unknown message type")
  end

(* tls13 (ENTITY-CHANNEL-TLS13.md §3): len16 ‖ type ‖ body inside TLS, where a §3 message may
   span records and the TRANSPORT message is the record. A DATA message's body is delivered
   as it is read, a record at a time, so nothing past the record carrying a frame's last
   byte is read before that frame is taken.
   PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-3 (§4.2: "until then holds no input past the
   transport message that carries the `authenticate`'s last byte"; tls13: the record).
   BEFORE (until 2026-12-02): §3's message was read whole, so the records after the one
   carrying the authenticate's tail -- up to 64 KiB of what was pipelined behind it -- were
   read before it was decided, and counted toward (g) with their record overhead. *)
and recv_by_record t : [ `Data of string | `Close ] =
  let some () =
    let k = min t.msg_left 16_384 in
    let b = Bytes.create k in
    let r = stream_read_some t b 0 k in
    t.msg_left <- t.msg_left - r;
    `Data (Bytes.sub_string b 0 r)
  in
  if t.msg_left > 0 then some ()
  else begin
    let n = stream_len16 t in
    if n < t.min_msg then (t.dead <- true; raise (Abort "a transport message shorter than the binding admits"));
    let typ = Char.code (stream_read t 1).[0] in
    if typ = type_data then (t.msg_left <- n - 1; if t.msg_left = 0 then `Data "" else some ())
    else if typ = type_close then
      if n = 1 then (t.recv_close <- true; `Close) else (t.dead <- true; raise (Abort "a CLOSE with a body (4.0)"))
    else (t.dead <- true; raise (Abort "unknown message type"))
  end

(* A refused authenticate's drain (§4.2), after its coded refusal and our CLOSE: every message
   is read and discarded until the initiator's CLOSE or the transport's end, nothing kept.
   PROPOSAL-POST-0.8.3.42-A DRAFT 5 K-02b-4 (§4.2: "the drain discards what it reads and
   holds none of it, so §4.10(g) does not end it: it ends at the initiator's `CLOSE`, at
   the transport's end, or at the drain deadline (§4.0)"): the (g) count is lifted, and a
   message at a time, so no frame's size bounds it either (the deadline is the caller's).
   BEFORE (until 2026-12-02): the drain read frames under the (g) count and ended at it,
   closing the transport with input unread -- which may destroy the refusal already sent.
   PROPOSAL-POST-0.8.3.42-A DRAFT 6 K-02c-3 (§4.2: "discarding each transport message as it
   reads it and assembling no frame ... it ends at the initiator's `CLOSE`, at the transport's
   end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or when §4.10(e)
   drops the session, and at nothing else"): held as DRAFT 5 built it. [recv_message] returns
   at the initiator's CLOSE (i), raises [Ended] at the transport's end and at an (e) drop's
   shutdown (ii, v), and [Abort] on what §4.0 ends a session on -- a message failing the
   binding's protection, an unknown type, a CLOSE with a body (iii); the deadline is the
   caller's watchdog (iv). No frame is assembled, so no frame's size or decoding ends it.
   test/m1_d6.ml "D6 X", "D6 M", "D6 E", "D6 R"; PLANTS P-D6C, P-D6X, P-D6M. *)
let drain t : [ `Close | `Ended of exn ] =
  t.pending <- "";
  t.pre_auth_left <- None;
  (try t.stream.lift () with _ -> ());
  let rec go () = match recv_message t with `Data _ -> go () | `Close -> `Close in
  try go () with e -> `Ended e

(* [take t n]: [n] bytes of the DATA stream. A CLOSE arriving while the frame reader
   is MID-FRAME is "not on a frame boundary" and malformed (§4.0); at a boundary it is
   the other end's close. *)
let take t ~(at_boundary : bool) (n : int) : [ `Bytes of string | `Close ] =
  let split () =
    let s = String.sub t.pending 0 n in
    t.pending <- String.sub t.pending n (String.length t.pending - n);
    `Bytes s
  in
  if String.length t.pending >= n then split ()
  else begin
    let b = Buffer.create (min n (16 * 65536)) in
    Buffer.add_string b t.pending;
    t.pending <- "";
    let rec fill () =
      if Buffer.length b >= n then (t.pending <- Buffer.contents b; split ())
      else
        match recv_message t with
        | exception Ended when (not at_boundary) || Buffer.length b > 0 -> raise Truncated
        | `Data body -> Buffer.add_string b body; fill ()
        | `Close ->
            if at_boundary && Buffer.length b = 0 then `Close
            else (t.dead <- true; raise (Abort "CLOSE not on a frame boundary"))
    in
    fill ()
  end

(* One §1.6 frame from the DATA stream. [`Oversize len] when the 4-byte prefix
   declares more than [Wire.max_frame] (§4.10(a)): the caller answers 413 and either
   [discard]s [len] bytes or ends. [`Close]: the other end's CLOSE at a frame
   boundary. Raises [Abort] / [Ended]. *)
let read_frame t : [ `Frame of string | `Oversize of int | `Close ] =
  match take t ~at_boundary:true 4 with
  | `Close -> `Close
  | `Bytes hdr -> (
      let len =
        (Char.code hdr.[0] lsl 24) lor (Char.code hdr.[1] lsl 16) lor (Char.code hdr.[2] lsl 8) lor Char.code hdr.[3]
      in
      if len < 0 || len > Wire.max_frame then `Oversize len
      else
        match take t ~at_boundary:false len with
        | `Bytes b -> `Frame b
        | `Close -> raise (Abort "CLOSE not on a frame boundary"))

(* Discard [n] bytes of the DATA stream without buffering more than one message. *)
let discard t (n : int) =
  let rec go left =
    if left > 0 then begin
      if t.pending = "" then
        (match recv_message t with
         | `Data body -> t.pending <- body
         | `Close -> t.dead <- true; raise (Abort "CLOSE not on a frame boundary"));
      let k = min left (String.length t.pending) in
      t.pending <- String.sub t.pending k (String.length t.pending - k);
      go (left - k)
    end
  in
  go n

let write_frame t (payload : string) =
  let n = String.length payload in
  let hdr = String.init 4 (fun i -> Char.chr ((n lsr (8 * (3 - i))) land 0xff)) in
  send_data t (hdr ^ payload)

(* Ends the transport. Idempotent: a descriptor number is reused as soon as it is
   closed, so a second close would close someone else's connection. *)
let close_transport t =
  t.dead <- true;
  if Atomic.compare_and_set t.fd_closed false true then begin
    (* tls13 §3: "After sending and receiving CLOSE, a peer sends close_notify" -- and only
       then: a session that ended any other way (an abort, a truncation) ends with no
       byte sent (core §4.0). Post-merge review: it was sent on every end. *)
    if t.sent_close && t.recv_close then (try t.stream.close_notify () with _ -> ());
    (* before the descriptor number can be reused: a reader thread still in this
       session's stream must not reach the next socket that gets the number *)
    (try t.stream.detach () with _ -> ());
    (try Unix.shutdown t.fd Unix.SHUTDOWN_ALL with _ -> ());
    (try Unix.close t.fd with _ -> ())
  end

(* ── the responder's flights ──────────────────────────────────────────────

   Reads flight 1 (closing with no byte on a malformed one), answers a retry or 0xFF
   when offer[0] is not this suite, and on success writes 0x00 ‖ len16(M2) ‖ M2.
   Raises [Abort] / [Ended]; nothing has been written when it does, except the retry
   byte or 0xFF the flights prescribe. *)
let supported (name : string) = String.equal name suite

let read_offer ?(bud = { left = max_int }) fd : string * string list =
  let read_raw = counted bud in
  let magic = Buffer.create 4 in
  (* "a stream that is not this protocol is refused at its first byte" *)
  String.iter
    (fun c ->
      let b = read_raw fd 1 in
      if b.[0] <> c then raise (Abort "not this protocol");
      Buffer.add_string magic b)
    offer_magic;
  let nb = read_raw fd 1 in
  let n = Char.code nb.[0] in
  if n < 1 || n > 16 then raise (Abort "offer count outside 1-16");
  let raw = Buffer.create 64 in
  Buffer.add_string raw (Buffer.contents magic);
  Buffer.add_string raw nb;
  let rec names i acc =
    if i = n then List.rev acc
    else begin
      let lb = read_raw fd 1 in
      let l = Char.code lb.[0] in
      if l < 1 || l > 64 then raise (Abort "offer name length outside 1-64");
      let name = read_raw fd l in
      if not (name_ok name) then raise (Abort "offer name byte outside 0x21-0x7E");
      if List.exists (String.equal name) acc then raise (Abort "duplicate offer name");
      Buffer.add_string raw lb;
      Buffer.add_string raw name;
      names (i + 1) (name :: acc)
    end
  in
  let names = names 0 [] in
  (Buffer.contents raw, names)

let respond ?(factory = release) (fd : Unix.file_descr) : t =
  let bud = new_budget () in
  let read_raw = counted bud and read_len16 = read_len16 ~bud in
  let offer, names = read_offer ~bud fd in
  let m1_under suite_ok =
    let l = read_len16 fd in
    if suite_ok then (if l <> m1_len then raise (Abort "M1 of the wrong length"); read_raw fd l)
    else (ignore (read_raw fd l); "")
  in
  let finish ~prologue m1 =
    let noise = factory Responder prologue in
    if not (noise.read_handshake m1) then (noise.free (); raise (Abort "M1 refused"));
    match noise.write_handshake () with
    | None -> noise.free (); raise (Abort "M2 not produced")
    | Some m2 ->
        let s = make ~pre_auth_left:(Some bud.left) ~fd ~noise ~role:Responder () in
        (try write_raw fd ("\x00" ^ len16 (String.length m2) ^ m2) with _ -> raise Ended);
        s
  in
  if supported (List.hd names) then finish ~prologue:(prologue offer) (m1_under true)
  else begin
    ignore (m1_under false);
    (* The responder selects the first offered suite it supports. *)
    let rec first i = function
      | [] -> None
      | s :: rest -> if supported s then Some i else first (i + 1) rest
    in
    match first 0 names with
    | Some k when k >= 1 && k <= 0x0f ->
        (try write_raw fd (String.make 1 (Char.chr k)) with _ -> raise Ended);
        let l = read_len16 fd in
        if l <> m1_len then raise (Abort "retry M1 of the wrong length");
        finish ~prologue:(prologue ~retry:k offer) (read_raw fd l)
    | _ ->
        (try write_raw fd "\xff" with _ -> ());
        raise (Abort "no offered suite is supported")
  end

(* ── the initiator's flights ──────────────────────────────────────────────

   Sends offer ‖ len16(M1) ‖ M1 and processes the answer. Aborts (no byte) on a
   second retry, a [k] it did not offer, 0xFF, any other byte, an M2 of the wrong
   length or one that fails. A retry runs fresh ephemerals under offer[k] with the
   prologue P ‖ k. It never narrows or reorders its offer: it offers only the one
   registered suite, so every retry names a [k] it did not offer. *)
let initiate ?(factory = release) ?(names = [ suite ]) (fd : Unix.file_descr) : t =
  let offer = encode_offer names in
  let bud = new_budget () in
  let read_raw = counted bud and read_len16 = read_len16 ~bud in
  let start ~prologue =
    let noise = factory Initiator prologue in
    match noise.write_handshake () with
    | None -> noise.free (); raise (Abort "M1 not produced")
    | Some m1 -> (noise, m1)
  in
  let take_m2 noise =
    let l = read_len16 fd in
    if l <> m2_len then (noise.free (); raise (Abort "M2 of the wrong length"));
    let m2 = read_raw fd l in
    if not (noise.read_handshake m2) then (noise.free (); raise (Abort "M2 refused"));
    make ~pre_auth_left:(Some bud.left) ~fd ~noise ~role:Initiator ()
  in
  let noise, m1 = start ~prologue:(prologue offer) in
  (try write_raw fd (offer ^ len16 (String.length m1) ^ m1) with _ -> noise.free (); raise Ended);
  let b = Char.code (read_raw fd 1).[0] in
  if b = 0x00 then take_m2 noise
  else begin
    noise.free ();
    if b >= 0x01 && b <= 0x0f && b < List.length names && supported (List.nth names b) then begin
      let noise', m1' = start ~prologue:(prologue ~retry:b offer) in
      (try write_raw fd (len16 (String.length m1') ^ m1') with _ -> noise'.free (); raise Ended);
      let b' = Char.code (read_raw fd 1).[0] in
      if b' <> 0x00 then (noise'.free (); raise (Abort "second retry or refusal"));
      take_m2 noise'
    end
    else raise (Abort (Printf.sprintf "responder answered 0x%02x" b))
  end

(* ── binding-neutral pieces ───────────────────────────────────────────────── *)

let urandom (n : int) : string =
  let fd = Unix.openfile "/dev/urandom" [ Unix.O_RDONLY ] 0 in
  Fun.protect ~finally:(fun () -> Unix.close fd) (fun () -> read_raw fd n)

(* plain §2 and tls13 §3: T = len16 ‖ message, message = type ‖ body, 1 ≤ len ≤ 65,535.
   Nothing protects it (plain) or TLS does (tls13); either way the session sees whole
   messages. [binding] is the value both proofs sign. *)
let framed_messages ~(binding : string) : noise =
  { write_handshake = (fun () -> None);
    read_handshake = (fun _ -> false);
    handshake_hash = (fun () -> Some binding);
    seal = (fun typ body -> Some (len16 (1 + String.length body) ^ String.make 1 (Char.chr typ) ^ body));
    open_ = (fun m -> if String.length m < 1 then None else Some (Char.code m.[0], String.sub m 1 (String.length m - 1)));
    counter = (fun _ -> 0L);
    free = (fun () -> ()) }

(* plain §1 / tls13 §1: largest DATA body 65,534 bytes. *)
let framed_max_body = 65534

(* ── plain (ENTITY-CHANNEL-PLAIN.md) ───────────────────────────────────────

     initiator:  "ECP" 0x01 ‖ r_i          r_i = 32 random bytes
     responder:  0x00 ‖ r_r                r_r = 32 random bytes
     binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)

   NOT secure (§1): C-0 and C-5 only. It is spoken only to an address that names it and
   accepted only by a responder whose operator enabled it (§4 rules 1-3); this module
   never chooses it, and nothing here redials. *)
let plain_magic = "ECP\x01"
let plain_label = "entity-core-plain/1"

let plain_binding ~(r_i : string) ~(r_r : string) = Hash.sha256 (plain_label ^ r_i ^ r_r)

let plain_session ~fd ~role ~binding ~(bud : budget) =
  make ~channel:"plain" ~secure:false ~min_msg:1 ~max_body:framed_max_body ~suite:None ~pre_auth_left:(Some bud.left) ~fd
    ~noise:(framed_messages ~binding) ~role ()

(* The responder checks each byte of the opening as it arrives and closes at the first
   that fits no binding it serves (§2, core §4.0a), with no byte sent. *)
let respond_plain (fd : Unix.file_descr) : t =
  let bud = new_budget () in
  let read_raw = counted bud in
  String.iter (fun c -> if (read_raw fd 1).[0] <> c then raise (Abort "not a plain opening")) plain_magic;
  let r_i = read_raw fd 32 in
  let r_r = urandom 32 in
  (try write_raw fd ("\x00" ^ r_r) with _ -> raise Ended);
  plain_session ~fd ~role:Responder ~binding:(plain_binding ~r_i ~r_r) ~bud

(* A responder that does not accept plain closes with no byte: [Ended] here. *)
let initiate_plain (fd : Unix.file_descr) : t =
  let bud = new_budget () in
  let read_raw = counted bud in
  let r_i = urandom 32 in
  (try write_raw fd (plain_magic ^ r_i) with _ -> raise Ended);
  if (read_raw fd 1).[0] <> '\x00' then raise (Abort "the responder's plain opening is not 0x00");
  let r_r = read_raw fd 32 in
  plain_session ~fd ~role:Initiator ~binding:(plain_binding ~r_i ~r_r) ~bud

(* ── tls13 (ENTITY-CHANNEL-TLS13.md) ───────────────────────────────────────

   TLS 1.3 over OpenSSL (tls_stubs.c): X25519MLKEM768 only, the negotiated group checked
   after the handshake, no early data, no resumption, ALPN entity-core/1 at both ends,
   the certificate never read. The binding value is the RFC 9266 exporter (§4). Each
   transport message rides the TLS application data stream as len16 ‖ message (§3). *)
module Tls = struct
  type conn
  external open_ : bool -> Unix.file_descr -> string -> int -> conn = "ocec_tls_open"
  external established : conn -> unit = "ocec_tls_established"
  external detach : conn -> unit = "ocec_tls_detach"
  external budget_left : conn -> int = "ocec_tls_budget_left"
  external pending : conn -> int = "ocec_tls_pending"
  external read : conn -> Bytes.t -> int -> int -> int = "ocec_tls_read"
  external write : conn -> string -> int -> int -> int = "ocec_tls_write"
  external close_notify : conn -> unit = "ocec_tls_close_notify"
  external exporter : conn -> string = "ocec_tls_exporter"
  (* group, cipher suite, ALPN, the key log's EXPORTER_SECRET (hex), resumed *)
  external info : conn -> string * string * string * string * bool = "ocec_tls_info"

  (* The test kit's looser end (never the peer's): server?, fd, groups, alpn ("" none),
     tickets, early data, a session to resume. *)
  type session
  external adv : bool -> Unix.file_descr -> string -> string -> bool -> string -> session option -> conn
    = "ocec_tls_adv_bc" "ocec_tls_adv"
  external adv_session : conn -> session option = "ocec_tls_adv_session"
  external adv_early_status : conn -> int = "ocec_tls_adv_early_status"

  let hybrid = "X25519MLKEM768"
end

let tls_stream (c : Tls.conn) : stream =
  { read = (fun b o n -> Tls.read c b o n);
    write = (fun s o n -> Tls.write c s o n);
    close_notify = (fun () -> Tls.close_notify c);
    lift = (fun () -> Tls.established c);
    detach = (fun () -> Tls.detach c);
    remaining = (fun () -> match Tls.budget_left c with n when n = min_int -> None | n -> Some n);
    buffered = (fun () -> Tls.pending c) }

(* The conn of the most recent tls13 session this process opened: a test's evidence. *)
let tls_last : Tls.conn option ref = ref None

let tls_session ~fd ~role (c : Tls.conn) : t =
  tls_last := Some c;
  let _, cipher, _, _, _ = Tls.info c in
  (* §4.10(g) is counted at the socket, under TLS, from the ClientHello's first byte
     (tls_stubs.c [count_cb]); the messages inside TLS are not counted a second time. *)
  make ~channel:"tls13" ~secure:true ~min_msg:1 ~max_body:framed_max_body ~suite:(Some cipher) ~pre_auth_left:None
    ~by_record:true ~fd
    ~stream:(tls_stream c) ~noise:(framed_messages ~binding:(Tls.exporter c)) ~role ()

let tls_open ~server ?(groups = Tls.hybrid) fd =
  match Tls.open_ server fd groups !pre_auth_bytes with
  | c -> c
  | exception Failure why -> raise (Abort ("tls13: " ^ why))

(* A responder serving only tls13 closes at a first byte that is not a TLS handshake
   record (0x16), before any TLS processing (core §4.0a). *)
let respond_tls ?groups (fd : Unix.file_descr) : t =
  let b = Bytes.create 1 in
  (match Unix.recv fd b 0 1 [ Unix.MSG_PEEK ] with
   | 1 when Bytes.get b 0 = '\x16' -> ()
   | _ -> raise (Abort "not a TLS opening")
   | exception Unix.Unix_error _ -> raise Ended);
  tls_session ~fd ~role:Responder (tls_open ~server:true ?groups fd)

let initiate_tls ?groups (fd : Unix.file_descr) : t = tls_session ~fd ~role:Initiator (tls_open ~server:false ?groups fd)

(* ── a binding by name (core §4.0a: named by the address, never negotiated) ── *)

type binding = Ecs | Tls13 | Plain

let binding_name = function Ecs -> "ecs" | Tls13 -> "tls13" | Plain -> "plain"

let binding_of_name = function
  | "ecs" -> Some Ecs
  | "tls13" -> Some Tls13
  | "plain" -> Some Plain
  | _ -> None

let respond_on (b : binding) fd = match b with Ecs -> respond fd | Tls13 -> respond_tls fd | Plain -> respond_plain fd
let initiate_on (b : binding) fd = match b with Ecs -> initiate fd | Tls13 -> initiate_tls fd | Plain -> initiate_plain fd
