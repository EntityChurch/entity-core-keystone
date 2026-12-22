(* Wire framing (§1.6) and the two message builders (§3.2 EXECUTE, §3.3
   EXECUTE_RESPONSE). Frame := [4-byte BE length][CBOR payload]. The payload is a
   CBOR-encoded system/protocol/envelope (§3.1). *)

let max_frame = 16 * 1024 * 1024   (* §1.6 SHOULD bound — 16 MiB *)

(* [Frame_too_large] — a frame's 4-byte length prefix declares more than
   [max_frame], detected BEFORE the body is buffered (§4.10(a)): the 413 is emitted
   (Session.read_frame answers it as [`Oversize]). *)
exception Frame_too_large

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
(* [audience] names the peer the request is for, required with [author] (§3.2,
   0.8.3.26): inside the signed entity, so the request is valid at no other peer. *)
(* Amendment DRAFT 2 D-8, the sender's half: "a sender MUST NOT write the empty string as
   a `request_id`" -- the empty string is what a refusal that read no `request_id` carries.
   Every EXECUTE this peer builds passes through one of the two builders below, and
   [Transport.request] (the one register-and-send point) refuses one again, so the empty
   id is impossible by construction rather than by every caller drawing a random one. *)
exception Empty_request_id

let require_request_id (request_id : string) : unit = if String.equal request_id "" then raise Empty_request_id

(* Does [uri] name a peer's connection path, `system/protocol/connect`, in any §1.4
   spelling -- peer-relative, `/{peer}/...` or `entity://{peer}/...` -- for ANY peer? The
   sender's test (D-6): it is not asking whether the path is local. *)
let names_connect_path (uri : string) : bool =
  let u = if String.length uri >= 9 && String.sub uri 0 9 = "entity://" then "/" ^ String.sub uri 9 (String.length uri - 9) else uri in
  String.equal u "system/protocol/connect"
  || (String.length u > 0 && u.[0] = '/'
      && match String.index_from_opt u 1 '/' with
         | Some i -> String.equal (String.sub u (i + 1) (String.length u - i - 1)) "system/protocol/connect"
         | None -> false)

(* A connect EXECUTE (D-6): no `author`, no `capability`, no `audience` -- by construction,
   since this builder has no argument for them. *)
let make_connect_execute ~(request_id : string) ~(operation : string) ~(params : Model.entity) () : Model.entity =
  require_request_id request_id;
  Model.make ~typ:"system/protocol/execute"
    (Cbor.Map
       [ (Cbor.Text "request_id", Cbor.Text request_id);
         (Cbor.Text "uri", Cbor.Text "system/protocol/connect");
         (Cbor.Text "operation", Cbor.Text operation);
         (Cbor.Text "params", Model.to_cbor params) ])

let make_execute ~(request_id : string) ~(uri : string) ~(operation : string)
    ~(params : Model.entity) ?(resource : Cbor.t option) ?(expires_at : int64 option) ~(author : string)
    ?(audience : string option) ?(capability : string option) () : Model.entity =
  require_request_id request_id;
  if names_connect_path uri then invalid_arg "Wire.make_execute: a connect EXECUTE is built by make_connect_execute (no author)";
  Model.make ~typ:"system/protocol/execute"
    (Cbor.Map
       ([ (Cbor.Text "request_id", Cbor.Text request_id);
          (Cbor.Text "uri", Cbor.Text uri);
          (Cbor.Text "operation", Cbor.Text operation);
          (Cbor.Text "params", Model.to_cbor params);
          (Cbor.Text "author", Cbor.Bytes author) ]
        @ (match audience with Some a -> [ (Cbor.Text "audience", Cbor.Text a) ] | None -> [])
        @ (match capability with Some c -> [ (Cbor.Text "capability", Cbor.Bytes c) ] | None -> [])
        @ (match resource with Some r -> [ (Cbor.Text "resource", r) ] | None -> [])
        (* core §4.2a: an unprotected request carries `expires_at` (K-09c-3; the caller
           decides whether its binding protects it). *)
        @ (match expires_at with Some e -> [ (Cbor.Text "expires_at", Cbor.Uint e) ] | None -> [])))

(* system/protocol/error result entity (§3.3). *)
let error_result ?message (code : string) : Model.entity =
  let fields =
    (Cbor.Text "code", Cbor.Text code)
    :: (match message with Some m -> [ (Cbor.Text "message", Cbor.Text m) ] | None -> [])
  in
  Model.make ~typ:"system/protocol/error" (Cbor.Map fields)

(* Empty-params shape (§3.2): primitive/any whose data is the canonical empty map. *)
let empty_params : Model.entity = Model.make ~typ:"primitive/any" (Cbor.Map [])
