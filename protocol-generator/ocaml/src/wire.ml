(* Wire framing (§1.6) and the two message builders (§3.2 EXECUTE, §3.3
   EXECUTE_RESPONSE). Frame := [4-byte BE length][CBOR payload]. The payload is a
   CBOR-encoded system/protocol/envelope (§3.1). *)

let max_frame = 16 * 1024 * 1024   (* §1.6 SHOULD bound — 16 MiB *)

(* ── fd read/write of a full frame ────────────────────────────────────────── *)

exception Closed

(* [Frame_too_large] — the length prefix declares more than [max_frame], detected
   BEFORE the body is buffered (§4.10(a)). Since 0.8.2.25 (N14) the 413 MUST be
   EMITTED: §4.10(a)'s "SHOULD ... and otherwise MAY close after a best-effort
   coded frame" became a MUST, because the condition is detected at the prefix with
   the connection intact and nothing spent. Close-without-frame is no longer
   licensed. *)
exception Frame_too_large

(* [Truncated_frame] — the stream ended MID-FRAME: a partial length prefix, or a
   prefix declaring N bytes followed by fewer. §4.11's framing arm names this input
   explicitly ("un-parseable, truncated or non-canonical CBOR, or a length prefix
   that never completes") and answers [400 invalid_request].

   IT IS A SEPARATE VALUE FROM [Closed] BECAUSE THE TWO ARE DIFFERENT EVENTS AND
   [read_exact] COLLAPSED THEM. A clean close at a frame BOUNDARY is an ordinary
   hangup and is owed nothing; a stream that ends mid-frame is a REFUSAL and is
   owed a coded frame. Without the distinction, a prefix declaring 100 bytes
   followed by an immediate close is indistinguishable from an idle disconnect --
   and it can only be made HERE, where the frame boundary is known. *)
exception Truncated_frame

(* [~at_boundary] says whether a zero-byte read at offset 0 is a CLEAN close or a
   truncation. It is true only for the length prefix: once the prefix has been
   consumed the peer has committed to a frame, so a body that never arrives is a
   truncation even if not one byte of it was read.

   Passing it explicitly rather than inferring from [off = 0] is the whole point:
   the inference is right for the prefix and wrong for the body, and getting it
   wrong reports a mid-frame hangup as an ordinary disconnect. *)
let read_exact ?(at_boundary = false) (fd : Unix.file_descr) (n : int) : string =
  let buf = Bytes.create n in
  let rec loop off =
    if off = n then Bytes.unsafe_to_string buf
    else
      let r = Unix.read fd buf off (n - off) in
      if r = 0 then (if at_boundary && off = 0 then raise Closed else raise Truncated_frame)
      else loop (off + r)
  in
  loop 0

(* [read_frame_declared fd] is [read_frame] that answers an oversize prefix as a
   VALUE carrying the DECLARED length instead of raising [Frame_too_large]: an
   oversize refusal needs that length to resynchronize the stream (R-j, §4.11
   0.8.2.29) -- the prefix completed, so discarding exactly that many bytes lands on
   the next frame. Every other failure raises exactly as [read_frame] does. *)
let read_frame_declared (fd : Unix.file_descr) : [ `Frame of string | `Oversize of int ] =
  let hdr = read_exact ~at_boundary:true fd 4 in
  let len =
    (Char.code hdr.[0] lsl 24) lor (Char.code hdr.[1] lsl 16)
    lor (Char.code hdr.[2] lsl 8) lor Char.code hdr.[3]
  in
  if len < 0 || len > max_frame then `Oversize len
  else `Frame (read_exact fd len)

let read_frame (fd : Unix.file_descr) : string =
  match read_frame_declared fd with
  | `Frame payload -> payload
  | `Oversize _ -> raise Frame_too_large

(* [discard_exact fd n] STREAMS [n] bytes off [fd] into a fixed 64 KiB buffer and
   throws them away -- never buffering the declared body, because §4.10(a)'s
   allocation-safety still binds the frame being refused. A stream that ends first
   is [Truncated_frame]. *)
let discard_exact (fd : Unix.file_descr) (n : int) : unit =
  let buf = Bytes.create 65536 in
  let rec loop left =
    if left > 0 then begin
      let r = Unix.read fd buf 0 (min left (Bytes.length buf)) in
      if r = 0 then raise Truncated_frame else loop (left - r)
    end
  in
  loop n

(* A write to a connection the remote already reset raises SIGPIPE, whose DEFAULT
   action kills the whole host -- every connection, not this one. A client that sends
   two refusable frames and hangs up with SO_LINGER 0 took the peer down in three
   rounds (R-S1). [Unix.write] has no MSG_NOSIGNAL, so the disposition is the only
   lever: a DEFAULT one is upgraded to ignore, and the write then fails with EPIPE,
   which every caller already treats as the connection ending. Checked at every write
   rather than once at start-up, so nothing that resets the disposition later (an
   embedder, a test) can reopen it; a handler someone installed on purpose is left
   alone. *)
let no_sigpipe_death () =
  match Sys.signal Sys.sigpipe Sys.Signal_ignore with
  | Sys.Signal_default | Sys.Signal_ignore -> ()
  | installed -> Sys.set_signal Sys.sigpipe installed

let write_frame (fd : Unix.file_descr) (payload : string) : unit =
  no_sigpipe_death ();
  let len = String.length payload in
  let hdr = Bytes.create 4 in
  Bytes.set hdr 0 (Char.chr ((len lsr 24) land 0xff));
  Bytes.set hdr 1 (Char.chr ((len lsr 16) land 0xff));
  Bytes.set hdr 2 (Char.chr ((len lsr 8) land 0xff));
  Bytes.set hdr 3 (Char.chr (len land 0xff));
  let full = Bytes.to_string hdr ^ payload in
  let total = String.length full in
  let rec loop off =
    if off < total then
      let w = Unix.write_substring fd full off (total - off) in
      loop (off + w)
  in
  loop 0

(* ── envelope <-> frame ───────────────────────────────────────────────────── *)

let envelope_of_frame (payload : string) : Model.envelope =
  Model.envelope_of_cbor (Cbor.decode payload)

(* [pre_admission_refusal exn] maps a pre-admission failure to the (status, code)
   §4.11 (0.8.2.25) assigns its CAUSE. "The frame obligation belongs to the class;
   the CODE belongs to the cause [MUST]" -- a single code for the whole class
   answers an honest caller under the wrong reason and sends them to the wrong
   layer.

     connect-auth proof-of-possession   401 authentication_failed  (§4.6/§4.7 -- the
                                                                    connect handler's,
                                                                    not this function's)
     envelope over the configured max    413 payload_too_large      (§4.10(a), N14)
     resolution integrity (mis-keyed)    400 hash_mismatch          (§5.2a, §1.8)
     unsupported format in an address    400 unsupported_content_hash_format (§1.2)
     framing / never becomes an Envelope 400 invalid_request        (§4.7, §4.11)
     root neither EXECUTE nor
       EXECUTE_RESPONSE                  400 invalid_request        (§3.3, §4.11 -- in
                                                                    dispatch, not here)
     bytes that decode, not canonical    400 non_canonical_ecf      (§1.11, §4.7, §4.11;
                                                                    ENTITY-CBOR-ENCODING §9.2)

   THE NON-CANONICAL ROW IS A CLASS (§4.7, 0.8.2.27), mapped here by CLASS and not by
   member: a tag at any position ([Cbor.Tag_rejected]) and every other member
   ([Cbor.Non_canonical]) take the one code, because they take the one remedy --
   re-encode. Until R-x (0.8.3.23 sweep) only the tag reached it, read as "§5.4
   defines that code for tag-policy violations specifically"; §4.7 retired that
   reading at 0.8.2.27 and the frame-position scope was widened at 0.8.3.23. *)
let pre_admission_refusal (e : exn) : int * string =
  match e with
  | Frame_too_large -> (413, "payload_too_large")
  | Model.Hash_mismatch _ -> (400, "hash_mismatch")
  (* §1.2 (0.8.3.8/.12): a format code in an address this peer does not support. *)
  | Model.Unsupported_hash_format _ -> (400, "unsupported_content_hash_format")
  | Cbor.Tag_rejected | Cbor.Non_canonical _ -> (400, "non_canonical_ecf")
  (* P-7 (post-0.8.3.23 proposal rev 1, §4.10(d)): nested past [Cbor.max_nesting_depth].
     Named, not left to the default arm, so a refactor of the default cannot move it. *)
  | Cbor.Too_deep -> (400, "invalid_request")
  | _ -> (400, "invalid_request")

(* [is_framing_refusal exn] reports whether a [read_frame] failure is a REFUSAL
   owed a coded frame (§4.11) rather than an ordinary end of connection. A closed
   or reset socket is not a refusal of anything and there is nobody left to
   answer. *)
let is_framing_refusal (e : exn) : bool =
  match e with Frame_too_large | Truncated_frame -> true | _ -> false

(* [salvage_request_id payload] recovers ONLY the [request_id] from a frame the
   decoder rejected, so the rejection can be delivered as a CORRELATED response
   rather than as the uncorrelated best-effort frame §4.11 falls back to.

   The frame stays rejected. Nothing else is read out of it: no entity is built,
   nothing is stored, and no tag is interpreted. It reads through
   [Cbor.decode_liberal], which accepts every member of the non-canonical class --
   a tag at ANY position (the whole frame, the envelope, the request_id itself), a
   non-minimal head, an indefinite length, out-of-order or duplicate keys -- so the
   id survives wherever the defect sits (§4.11: "correlated by request_id where the
   id is available"). Until R-x it looked through tags only, so a tag wrapping the
   whole frame or a non-minimal request_id answered uncorrelated. Returns [None]
   when the bytes do not decode at all; the caller then emits the UNCORRELATED
   best-effort frame §4.11 prescribes, NOT silence.

   P-7: the salvage walk is a walk of the received bytes too, so it is BOUNDED -- it is
   [Cbor.walk], and a frame nested past [Cbor.max_nesting_depth] raises [Too_deep]
   here as well: the id is "recoverable without walking past the bound" only if the
   walk reaches it, and a bounded walk that stops early recovers nothing, so such a
   frame is answered uncorrelated. PLANT N2' (salvage walks unbounded) -> the Q-7
   "bound+1 ... uncorrelated" row.

   P-6: a request_id that is not valid UTF-8 is NOT recovered -- echoing it would put
   invalid UTF-8 into our own response, which is then not ECF. *)
let salvage_request_id (payload : string) : string option =
  match Cbor.decode_liberal payload with
  | exception _ -> None
  | c -> (
      match Model.map_get c "root" with
      | Some r -> (
          match Model.map_get r "data" with
          | Some d -> (
              match Model.map_get d "request_id" with
              | Some (Cbor.Text rid) when String.is_valid_utf_8 rid -> Some rid
              | _ -> None)
          | None -> None)
      | None -> None)

let frame_of_envelope (env : Model.envelope) : string =
  Cbor.encode (Model.envelope_to_cbor env)

(* ── EXECUTE_RESPONSE builder (§3.3) ──────────────────────────────────────── *)

let make_response ~(request_id : string) ~(status : int) ~(result : Model.entity) : Model.entity =
  Model.make ~typ:"system/protocol/execute/response"
    (Cbor.Map
       [ (Cbor.Text "request_id", Cbor.Text request_id);
         (Cbor.Text "status", Cbor.Uint (Int64.of_int status));
         (Cbor.Text "result", Model.to_cbor result) ])

(* ── EXECUTE builder (§3.2) — used by the §6.13(b) handler outbound seam ──── *)

(* [capability] is OPTIONAL because §1.4's PD-2 AMBIENT arm carries no credential at
   all: the sub-dispatch is authorized by the executing handler's own grant and there
   is nothing to name. An empty string would NOT do — that is a present field holding
   a hash that resolves to nothing, which §5.2 reads as an unresolvable capability
   rather than as its absence. *)
let make_execute ~(request_id : string) ~(uri : string) ~(operation : string)
    ~(params : Model.entity) ?(resource : Cbor.t option) ~(author : string) ?(capability : string option) () : Model.entity =
  Model.make ~typ:"system/protocol/execute"
    (Cbor.Map
       ([ (Cbor.Text "request_id", Cbor.Text request_id);
          (Cbor.Text "uri", Cbor.Text uri);
          (Cbor.Text "operation", Cbor.Text operation);
          (Cbor.Text "params", Model.to_cbor params);
          (Cbor.Text "author", Cbor.Bytes author) ]
        @ (match capability with Some c -> [ (Cbor.Text "capability", Cbor.Bytes c) ] | None -> [])
        @ (match resource with Some r -> [ (Cbor.Text "resource", r) ] | None -> [])))

(* system/protocol/error result entity (§3.3). *)
let error_result ?message (code : string) : Model.entity =
  let fields =
    (Cbor.Text "code", Cbor.Text code)
    :: (match message with Some m -> [ (Cbor.Text "message", Cbor.Text m) ] | None -> [])
  in
  Model.make ~typ:"system/protocol/error" (Cbor.Map fields)

(* Empty-params shape (§3.2): primitive/any whose data is the canonical empty map. *)
let empty_params : Model.entity = Model.make ~typ:"primitive/any" (Cbor.Map [])
