(* Entity Canonical Form (ECF) — hand-rolled canonical CBOR.

   Why hand-rolled and not an opam CBOR library: ECF (ENTITY-CBOR-ENCODING.md
   §4, RFC 8949 §4.2 with Entity clarifications) needs (a) length-then-lex map
   key ordering, (b) shortest-float minimisation incl. f16, (c) recursive
   major-type-6 tag rejection on decode, (d) full uint64/nint range. No surveyed
   OCaml CBOR lib offers these out of the box, and a faithful ECF codec must own
   the canonical layer regardless (the A-005 pattern that C# and TS both hit).

   Integer representation note (OCaml-specific, ambiguity A-OC-001): OCaml's
   native [int] is 63-bit, so it cannot hold uint/​nint values in the top bit of
   the 64-bit range (e.g. corpus vector int.10 = 2^63-1). CBOR integers are
   therefore carried as [Int64.t] interpreted as an *unsigned* 64-bit pattern,
   with all width decisions made via [Int64.unsigned_compare]. This covers the
   full 0 .. 2^64-1 (uint) and -1 .. -2^64 (nint) spec range, including values
   above i64-max that the corpus does not yet exercise. *)

type t =
  | Uint of int64   (* major 0; value = unsigned interpretation of the bits *)
  | Nint of int64   (* major 1; encodes -1 - (unsigned n); stores n's bits   *)
  | Bytes of string (* major 2 *)
  | Text of string  (* major 3 *)
  | Array of t list (* major 4 *)
  | Map of (t * t) list (* major 5; keys are Text or Bytes *)
  | Bool of bool
  | Null
  | Float of float  (* major 7; 0xf9/0xfa/0xfb *)

(* Decode failures, SEPARATED BY CLASS because the peer layer maps them to
   different codes (§4.7, §4.11; ENTITY-CBOR-ENCODING §9.2): "the frame obligation
   belongs to the class; the CODE belongs to the cause [MUST]".

   [Decode_error] is bytes that are not WELL-FORMED CBOR (RFC 8949 §3) -- truncation,
   a reserved additional-info value, a misplaced break, a two-byte simple below 32,
   trailing bytes -- input
   that never becomes an Envelope at all. §4.11's framing arm answers those [400
   invalid_request].

   [Tag_rejected] and [Non_canonical] are the NON-CANONICAL CLASS: bytes that DO
   decode as CBOR and are not canonical ECF. Both answer [400 non_canonical_ecf]
   (§4.7's row, 0.8.2.27: "names a CLASS, and the tag-policy rule is one member of
   it"). The tag member keeps its own exception for the callers that pin it;
   [Non_canonical] carries the name of every other member (a non-minimal head, an
   indefinite length, keys out of order, a duplicate key, a non-shortest float or
   NaN, a simple value ECF has no value for, invalid UTF-8 in a text string -- the
   last since P-6 of the post-0.8.3.23 proposal). Until R-x (0.8.3.23 sweep) this
   decoder treated the tag as the ONLY member and answered the rest
   invalid_request -- or, for key order, duplicates and floats, admitted them. *)
exception Decode_error of string
exception Tag_rejected
exception Non_canonical of string

(* [max_nesting_depth] -- the RECEIVED-NESTING-DEPTH BOUND (post-0.8.3.23 proposal
   rev 1, P-7: §4.10(d) "a finite, declared bound ... enforced at or before EVERY walk
   of the received bytes, including the canonical-form check, so that no walk's cost or
   stack depth is chosen by the sender"; default 64, ECF §10.2's figure).

   COUNTING: each array, map and tag HEAD is one level; the frame's outermost item is
   depth 1; a scalar adds no level. So [81]x64 [00] is depth 64 (admitted) and
   [81]x65 [00] is depth 65 (refused). The same counting as go's fxamacker
   MaxNestedLevels.

   ENFORCED IN [walk], which is the ONLY walk of received bytes in this peer: it is
   the decoder AND the canonical-form check (the re-encode compare runs on the value
   the walk returned, so it is bounded by it), and [decode_liberal] -- the salvage
   walk of a frame being refused -- is the same function. The check runs on ENTERING
   a level, before the recursion, so no recursion deeper than the bound ever starts.

   PROBE, unchanged peer (2026-10-03): a 20 000-deep frame answered 400
   invalid_request uncorrelated and the peer kept serving (the walk recursed 20 000
   deep -- OCaml 5's growable fiber stack absorbed it); a 16 MiB nest (16 777 215
   levels) raised Stack_overflow after ~33 s of CPU in EACH of two walks (decode,
   then salvage) and a ~1 GiB stack, and was answered 400 invalid_request -- no
   crash, but the sender chose the cost. *)
let max_nesting_depth = 64

(* [Too_deep] -- a received frame nested past [max_nesting_depth]. The frame may well
   be well-formed; the responder cannot act on it as a request: 400 invalid_request,
   pre-admission (§4.11). Its own exception so it can never be mistaken for a member
   of the non-canonical class (a tag at depth 65 is THIS, not non_canonical_ecf). *)
exception Too_deep

(* ── half-precision (float16) helpers ─────────────────────────────────────── *)

(* Exact float16 → double. Used both on decode and for the encoder's
   round-trip representability check. *)
let half_to_double (h : int) : float =
  let sign = (h lsr 15) land 1 in
  let exp = (h lsr 10) land 0x1f in
  let mant = h land 0x3ff in
  let s = if sign = 1 then -1.0 else 1.0 in
  if exp = 0 then
    if mant = 0 then s *. 0.0                                  (* ±0 *)
    else s *. float_of_int mant *. (2.0 ** -24.0)              (* subnormal *)
  else if exp = 0x1f then
    if mant = 0 then s *. infinity else nan                    (* ±inf / nan *)
  else
    s *. (1.0 +. float_of_int mant /. 1024.0) *. (2.0 ** float_of_int (exp - 15))

(* Round-to-nearest-even double → float16 bits. The encoder only *emits* the
   result when it round-trips bit-exactly through [half_to_double], so an
   imperfect subnormal rounding can never produce wrong canonical bytes — it
   only falls back to f32/f64. (Corpus exercises f16 normals + specials; explicit
   subnormal vectors are a documented future addition, Appendix E.) *)
let double_to_half_bits (x : float) : int =
  let bits = Int64.bits_of_float x in
  let sign = Int64.to_int (Int64.shift_right_logical bits 63) land 1 in
  let sbit = sign lsl 15 in
  let exp = Int64.to_int (Int64.shift_right_logical bits 52) land 0x7ff in
  let mant = Int64.logand bits 0xFFFFFFFFFFFFFL in
  if exp = 0x7ff then (if Int64.equal mant 0L then sbit lor 0x7c00 else 0x7e00)
  else
    let e = exp - 1023 in
    if e > 15 then sbit lor 0x7c00
    else if e >= -14 then begin
      (* normal half: take top 10 of the 52 mantissa bits, round half-to-even *)
      let drop = 42 in
      let m = Int64.to_int (Int64.shift_right_logical mant drop) in
      let rem = Int64.logand mant (Int64.sub (Int64.shift_left 1L drop) 1L) in
      let halfway = Int64.shift_left 1L (drop - 1) in
      let c = Int64.unsigned_compare rem halfway in
      let round_up = c > 0 || (c = 0 && m land 1 = 1) in
      let m = if round_up then m + 1 else m in
      let half_exp, m = if m = 1024 then (e + 15 + 1, 0) else (e + 15, m) in
      if half_exp >= 0x1f then sbit lor 0x7c00
      else sbit lor (half_exp lsl 10) lor (m land 0x3ff)
    end
    else if e < -25 then sbit                                   (* underflow → ±0 *)
    else begin
      (* subnormal half: value = m * 2^-24 *)
      let full = Int64.logor (Int64.shift_left 1L 52) mant in   (* 53-bit significand *)
      let shift = 28 - e in                                      (* >= 43 *)
      if shift >= 64 then sbit
      else begin
        let m = Int64.to_int (Int64.shift_right_logical full shift) in
        let rem = Int64.logand full (Int64.sub (Int64.shift_left 1L shift) 1L) in
        let halfway = Int64.shift_left 1L (shift - 1) in
        let c = Int64.unsigned_compare rem halfway in
        let round_up = c > 0 || (c = 0 && m land 1 = 1) in
        let m = if round_up then m + 1 else m in
        if m >= 1024 then sbit lor (1 lsl 10) else sbit lor (m land 0x3ff)
      end
    end

(* ── big-endian integer emit helpers ──────────────────────────────────────── *)

let add_be buf (v : int64) nbytes =
  for i = nbytes - 1 downto 0 do
    Buffer.add_char buf
      (Char.chr (Int64.to_int (Int64.logand (Int64.shift_right_logical v (i * 8)) 0xFFL)))
  done

(* Emit a CBOR head: major type (0..7) + minimal-length unsigned argument. *)
let add_head buf major (arg : int64) =
  let mt = major lsl 5 in
  let lt a = Int64.unsigned_compare arg a < 0 in
  if lt 24L then Buffer.add_char buf (Char.chr (mt lor Int64.to_int arg))
  else if lt 256L then (Buffer.add_char buf (Char.chr (mt lor 24)); add_be buf arg 1)
  else if lt 65536L then (Buffer.add_char buf (Char.chr (mt lor 25)); add_be buf arg 2)
  else if lt 4294967296L then (Buffer.add_char buf (Char.chr (mt lor 26)); add_be buf arg 4)
  else (Buffer.add_char buf (Char.chr (mt lor 27)); add_be buf arg 8)

(* ── canonical encode ─────────────────────────────────────────────────────── *)

(* RFC 8949 §4.2.1 deterministic key ordering: compare the *encoded* key bytes
   by length first, then bytewise-lexicographically. *)
let compare_canon a b =
  let la = String.length a and lb = String.length b in
  if la <> lb then compare la lb else String.compare a b

let rec encode_to buf = function
  | Uint n -> add_head buf 0 n
  | Nint n -> add_head buf 1 n
  | Bytes s -> add_head buf 2 (Int64.of_int (String.length s)); Buffer.add_string buf s
  | Text s -> add_head buf 3 (Int64.of_int (String.length s)); Buffer.add_string buf s
  | Array l -> add_head buf 4 (Int64.of_int (List.length l)); List.iter (encode_to buf) l
  | Map kvs ->
      let encoded = List.map (fun (k, v) -> (encode k, v)) kvs in
      let sorted = List.sort (fun (a, _) (b, _) -> compare_canon a b) encoded in
      (* Rule 5: reject duplicate keys (adjacent after sort). *)
      let rec dup = function
        | (a, _) :: ((b, _) :: _ as r) ->
            if String.equal a b then raise (Decode_error "duplicate map key") else dup r
        | _ -> ()
      in
      dup sorted;
      add_head buf 5 (Int64.of_int (List.length kvs));
      List.iter (fun (kb, v) -> Buffer.add_string buf kb; encode_to buf v) sorted
  | Bool false -> Buffer.add_char buf '\xf4'
  | Bool true -> Buffer.add_char buf '\xf5'
  | Null -> Buffer.add_char buf '\xf6'
  | Float x -> encode_float buf x

and encode_float buf (x : float) =
  let bits_eq a b = Int64.equal (Int64.bits_of_float a) (Int64.bits_of_float b) in
  if x <> x then (Buffer.add_char buf '\xf9'; add_be buf 0x7e00L 2) (* canonical NaN *)
  else begin
    let h = double_to_half_bits x in
    if bits_eq (half_to_double h) x then
      (Buffer.add_char buf '\xf9'; add_be buf (Int64.of_int h) 2)
    else
      let s32 = Int32.bits_of_float x in
      if bits_eq (Int32.float_of_bits s32) x then
        (Buffer.add_char buf '\xfa';
         add_be buf (Int64.logand (Int64.of_int32 s32) 0xFFFFFFFFL) 4)
      else
        (Buffer.add_char buf '\xfb'; add_be buf (Int64.bits_of_float x) 8)
  end

and encode (v : t) : string =
  let buf = Buffer.create 64 in
  encode_to buf v;
  Buffer.contents buf

(* ── decode: well-formed CBOR first, then canonical ECF (R-x, 0.8.3.23) ─────── *)

(* The first non-canonical MEMBER a walk met. [`Tag] is kept apart only so the
   tag member keeps its own exception ([Tag_rejected]); both answer the one code. *)
type nc_member = [ `Tag | `Member of string ]

(* [walk s] reads ONE item of any WELL-FORMED CBOR and answers its value together
   with the first non-canonical member it met, if any.

   THE PARTITION (§1.11, §4.7, §4.11; ENTITY-CBOR-ENCODING §6.3, §9.2). Bytes that
   do NOT decode as CBOR raise [Decode_error] here, wherever they sit -- truncation
   (an item, a length or a string that runs past the end), a reserved additional
   info 28-30, a break outside an indefinite item, an indefinite head on an integer
   or tag, a chunk of another type inside an indefinite string, a two-byte simple
   value below 32, trailing bytes -- and §4.11 answers them 400 invalid_request.
   (P-6 of the post-0.8.3.23 proposal rev 1 pins the line at RFC 8949 §3
   WELL-FORMEDNESS; invalid UTF-8 moved to the other side, see [utf8].) A frame
   nested past [max_nesting_depth] raises [Too_deep] (P-7), also invalid_request. Every member of the non-canonical class is
   READ, not refused, and recorded: a tag (major 6, 55799 included -- its inner item
   is what the walk returns), a non-minimal integer or length argument, an indefinite
   length, map keys out of length-then-lex order, a duplicate key, a float that is
   not the shortest form of its value or a NaN other than F9 7E00, and a simple value
   ECF has no value for (undefined, an unassigned simple), invalid UTF-8 in a text
   string (P-6). Reading them is what puts
   well-formedness FIRST: a frame that is both tagged and truncated is the framing
   arm, because "your bytes are truncated" is not "re-encode".

   Invalid UTF-8 WAS classed as does-not-decode here (an UNSURE call matching the go
   vanguard); P-6 moves it to non-canonical with duplicate keys, the other RFC 8949
   validity (not well-formedness) failure. [undefined] and the unassigned simples are
   well-formed CBOR with no ECF value: non-canonical.

   The value returned for an unassignable simple is a placeholder ([Null]); a walk
   that met a member is never admitted, so the placeholder is never read as data. *)
let walk (s : string) : t * nc_member option =
  let pos = ref 0 in
  (* P-7: one more level is entered -- refused BEFORE recursing into it. *)
  let deeper d = if d >= max_nesting_depth then raise Too_deep else d + 1 in
  let n = String.length s in
  let first : nc_member option ref = ref None in
  let note m = if !first = None then first := Some m in
  let need k = if k < 0 || k > n - !pos then raise (Decode_error "truncated") in
  let u8 () = need 1; let c = Char.code s.[!pos] in incr pos; c in
  let take k = need k; let r = String.sub s !pos k in pos := !pos + k; r in
  let be k = need k; let v = ref 0L in
    for _ = 1 to k do v := Int64.logor (Int64.shift_left !v 8) (Int64.of_int (Char.code s.[!pos])); incr pos done;
    !v
  in
  (* Rule 1: the shortest argument. A longer head still DECODES, so it is a member. *)
  let read_arg ai =
    if ai < 24 then Int64.of_int ai
    else if ai <= 27 then begin
      let v = be (1 lsl (ai - 24)) in
      let floor = match ai with 24 -> 24L | 25 -> 256L | 26 -> 65536L | _ -> 4294967296L in
      if Int64.unsigned_compare v floor < 0 then note (`Member "non-minimal integer or length argument");
      v
    end
    else raise (Decode_error "reserved additional information (28-31)")
  in
  (* A declared count must fit what is left: every element is at least one byte, so
     a larger count is a truncation -- and is refused before anything is allocated. *)
  let count v =
    if Int64.unsigned_compare v (Int64.of_int (n - !pos)) > 0 then raise (Decode_error "truncated");
    Int64.to_int v
  in
  (* P-6 (post-0.8.3.23 proposal rev 1): invalid UTF-8 in a text string is WELL-FORMED
     CBOR (RFC 8949 §3 -- the head and the length frame it; §5.3.1 makes it INVALID,
     which is a different property), so it is a member of the non-canonical class:
     noted and read through, 400 non_canonical_ecf, correlated. It was Decode_error
     (400 invalid_request) until P-6 -- the go vanguard's call, logged UNSURE. The test
     is one [String.is_valid_utf_8] over the string the walk already took, in the
     same pass: no second pass is needed to tell it from a malformed frame.
     PLANT E1 (raise Decode_error again) -> the Q-6 invalid-UTF-8 rows. *)
  let utf8 str = if not (String.is_valid_utf_8 str) then note (`Member "invalid UTF-8 in a text string") in
  let at_break () = !pos < n && s.[!pos] = '\xff' in
  let rec item d =
    let start = !pos in
    let ib = u8 () in
    let major = ib lsr 5 and ai = ib land 0x1f in
    match major with
    | 0 | 1 | 6 when ai = 31 -> raise (Decode_error "indefinite-length head on an integer or tag")
    | 0 -> Uint (read_arg ai)
    | 1 -> Nint (read_arg ai)
    | 2 | 3 when ai = 31 ->
        note (`Member "indefinite length");
        let buf = Buffer.create 16 in
        let rec chunks () =
          if at_break () then incr pos
          else begin
            let cb = u8 () in
            if cb lsr 5 <> major || cb land 0x1f = 31 then
              raise (Decode_error "indefinite string chunk of another type");
            let c = take (count (read_arg (cb land 0x1f))) in
            if major = 3 then utf8 c;
            Buffer.add_string buf c;
            chunks ()
          end
        in
        chunks ();
        if major = 2 then Bytes (Buffer.contents buf) else Text (Buffer.contents buf)
    | 2 -> Bytes (take (count (read_arg ai)))
    | 3 -> let str = take (count (read_arg ai)) in utf8 str; Text str
    | 4 ->
        let d = deeper d in
        let items =
          if ai = 31 then begin
            note (`Member "indefinite length");
            let rec loop acc = if at_break () then (incr pos; List.rev acc) else loop (item d :: acc) in
            loop []
          end
          else
            let len = count (read_arg ai) in
            let rec loop i acc = if i = 0 then List.rev acc else loop (i - 1) (item d :: acc) in
            loop len []
        in
        Array items
    | 5 ->
        (* Rule 2 / Rule 5: each key's ENCODED bytes, as they sit on the wire, strictly
           above the previous key's -- equal is a duplicate. *)
        let d = deeper d in
        let prev = ref None in
        let entry () =
          let k0 = !pos in
          let k = item d in
          let kb = String.sub s k0 (!pos - k0) in
          (match !prev with
           | Some p ->
               let c = compare_canon p kb in
               if c = 0 then note (`Member "duplicate map key")
               else if c > 0 then note (`Member "map keys out of order")
           | None -> ());
          prev := Some kb;
          let v = item d in
          (k, v)
        in
        let pairs =
          if ai = 31 then begin
            note (`Member "indefinite length");
            let rec loop acc = if at_break () then (incr pos; List.rev acc) else loop (entry () :: acc) in
            loop []
          end
          else
            let len = count (read_arg ai) in
            let rec loop i acc = if i = 0 then List.rev acc else loop (i - 1) (entry () :: acc) in
            loop len []
        in
        Map pairs
    | 6 ->
        (* §6.3: any tag, any position, 55799 included. Read its argument (Rule 1
           applies to it too) and return the item it wraps. *)
        ignore (read_arg ai);
        let d = deeper d in
        note `Tag;
        item d
    | _ -> (
        (* major 7 *)
        let float x =
          (* Rule 4 / 4a: the bytes must be this value's one canonical float. *)
          let b = Buffer.create 9 in
          encode_float b x;
          if not (String.equal (Buffer.contents b) (String.sub s start (!pos - start))) then
            note (`Member "non-shortest or non-canonical float");
          Float x
        in
        match ai with
        | 20 -> Bool false
        | 21 -> Bool true
        | 22 -> Null
        | 23 -> note (`Member "undefined (simple 23)"); Null
        | 24 ->
            if Int64.compare (be 1) 32L < 0 then raise (Decode_error "two-byte simple value below 32");
            note (`Member "unassigned simple value"); Null
        | 25 -> float (half_to_double (Int64.to_int (be 2)))
        | 26 -> float (Int32.float_of_bits (Int64.to_int32 (be 4)))
        | 27 -> float (Int64.float_of_bits (be 8))
        | 31 -> raise (Decode_error "break outside an indefinite-length item")
        | a when a < 20 -> note (`Member "unassigned simple value"); Null
        | _ -> raise (Decode_error "reserved additional information (28-30)"))
  in
  let v = item 0 in
  if !pos <> n then raise (Decode_error "trailing bytes after top-level item");
  (v, !first)

(* [decode_liberal s] -- any well-formed CBOR, non-canonical members read through
   (tags skipped). For two callers only: [Wire.salvage_request_id], which reads ONE
   string out of a frame it is REJECTING, and the ECF corpus harness, whose fixture
   carries non-canonical inputs on purpose. Never an ingestion route. *)
let decode_liberal (s : string) : t = fst (walk s)

(* [decode s] parses one canonical-ECF item, or raises by CLASS:
     [Decode_error]           does not decode as CBOR      -> 400 invalid_request
     [Tag_rejected]           a tag was the first member   -> 400 non_canonical_ecf
     [Non_canonical member]   any other member             -> 400 non_canonical_ecf
   After the walk, §10.3's detection rule itself: RE-ENCODE AND COMPARE
   (ENTITY-CBOR-ENCODING §9.2). Any byte the walk let through that is not the
   canonical encoding of the value is the class -- the backstop that does not
   depend on the walk naming every member. Until 0.8.3.23's sweep this decoder
   refused only tags as non-canonical, answered non-minimal heads and indefinite
   lengths invalid_request, and ADMITTED keys out of order, duplicate keys,
   non-shortest floats and non-canonical NaNs. *)
let decode (s : string) : t =
  match walk s with
  | _, Some `Tag -> raise Tag_rejected
  | _, Some (`Member m) -> raise (Non_canonical m)
  | v, None -> (
      match encode v with
      | e when String.equal e s -> v
      | _ -> raise (Non_canonical "bytes differ from their canonical re-encoding")
      | exception _ -> raise (Non_canonical "value does not re-encode"))
