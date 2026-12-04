(* The session layer (core §4.0, 0.8.3.26): every connection begins with a key
   exchange and nothing crosses it in the clear. There is no plaintext mode.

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
   CSPRNG on every call (§4.0 "Ephemerals are single-use"). *)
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
let read_len16 fd = let s = read_raw fd 2 in (Char.code s.[0] lsl 8) lor Char.code s.[1]

(* ── a live session ────────────────────────────────────────────────────── *)

type t = {
  fd : Unix.file_descr;
  noise : noise;
  role : role;
  binding : string;                 (* the final handshake hash h (§4.0 Keys) *)
  write_lock : Mutex.t;             (* encrypt-and-write is one step, in message-counter order (§6.11 (a′)) *)
  mutable sent_close : bool;
  mutable recv_close : bool;
  mutable dead : bool;
  mutable pending : string;         (* DATA bytes received and not yet consumed *)
  mutable pre_auth_left : int option;  (* §4.10(g): bytes still accepted before establishment *)
  fd_closed : bool Atomic.t;        (* the descriptor is closed exactly once *)
}

let binding t = t.binding

(* §4.10(g) RECOMMENDED 64 KiB received before establishment. *)
let pre_auth_bytes = 64 * 1024

let make ~fd ~noise ~role =
  match noise.handshake_hash () with
  | None -> raise (Abort "no handshake hash")
  | Some binding ->
      { fd; noise; role; binding; write_lock = Mutex.create (); sent_close = false; recv_close = false;
        dead = false; pending = ""; pre_auth_left = Some pre_auth_bytes; fd_closed = Atomic.make false }

(* The session is established (§4.6): the pre-establishment byte bound is lifted. *)
let established t = t.pre_auth_left <- None

let kill t = t.dead <- true

(* Seal and write one transport message. Raises [Ended] when the transport is gone. *)
let send_message_locked t typ body =
  if t.dead || t.sent_close then raise Ended;
  match t.noise.seal typ body with
  | None -> t.dead <- true; raise Ended   (* includes a counter at 2^64 - 1: the session closes first *)
  | Some msg ->
      (try write_raw t.fd msg with _ -> t.dead <- true; raise Ended);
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
            let k = min max_body (n - off) in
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
let recv_message t : [ `Data of string | `Close ] =
  if t.dead then raise Ended;
  if t.recv_close then (t.dead <- true; raise (Abort "message after CLOSE"));
  let n = read_len16 t.fd in
  (match t.pre_auth_left with
   | Some left ->
       let left = left - (2 + n) in
       if left < 0 then (t.dead <- true; raise (Abort "pre-establishment byte bound (4.10(g))"));
       t.pre_auth_left <- Some left
   | None -> ());
  if n < min_ct then (t.dead <- true; raise (Abort "ciphertext shorter than 17 bytes"));
  let ct = read_raw t.fd n in
  match t.noise.open_ ct with
  | None -> t.dead <- true; raise (Abort "message failed to open or was malformed")
  | Some (typ, body) when typ = type_data -> `Data body
  | Some (typ, _) when typ = type_close -> t.recv_close <- true; `Close
  | Some _ -> t.dead <- true; raise (Abort "unknown message type")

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
    (try Unix.shutdown t.fd Unix.SHUTDOWN_ALL with _ -> ());
    (try Unix.close t.fd with _ -> ())
  end

(* ── the responder's flights ──────────────────────────────────────────────

   Reads flight 1 (closing with no byte on a malformed one), answers a retry or 0xFF
   when offer[0] is not this suite, and on success writes 0x00 ‖ len16(M2) ‖ M2.
   Raises [Abort] / [Ended]; nothing has been written when it does, except the retry
   byte or 0xFF the flights prescribe. *)
let supported (name : string) = String.equal name suite

let read_offer fd : string * string list =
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
  let offer, names = read_offer fd in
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
        let s = make ~fd ~noise ~role:Responder in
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
    make ~fd ~noise ~role:Initiator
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
