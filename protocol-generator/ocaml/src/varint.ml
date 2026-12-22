(* Multicodec-style LEB128 varints (V7 §1.5, §7.3 — NORMATIVE).

   Invariant N1: format codes, key_type and hash_type are framed as LEB128
   varints, NOT fixed bytes. Every currently-allocated code is < 0x80 (one
   byte), so this is byte-identical to a fixed field today — the point is that a
   future code >= 0x80 extends to 2+ bytes and a fixed-width impl breaks
   silently. Corpus vectors content_hash.4 (format_code 128) and peer_id.3
   (key_type 128) prove the multi-byte path. *)

let encode (n : int) : string =
  if n < 0 then invalid_arg "Varint.encode: negative";
  let buf = Buffer.create 4 in
  let rec go n =
    if n < 0x80 then Buffer.add_char buf (Char.chr n)
    else (Buffer.add_char buf (Char.chr ((n land 0x7f) lor 0x80)); go (n lsr 7))
  in
  go n;
  Buffer.contents buf

(* Decode one varint at [pos]; returns (value, bytes_consumed).

   ONE ENCODING PER VARINT (core proposal Y-2): a non-minimal encoding -- a final
   byte 0x00 after a continuation byte, e.g. key_type 0x81 0x00 for 0x01 -- is
   REFUSED here, so every decode site inherits it: Peer_id.parse (hello /
   authenticate peer_id, path segments, `peers` values, peer_pattern) and the
   content_hash format code (Model.of_cbor, Peer.admit_put). Until 2026-10-07 this
   accepted 81 00 as 1, so a hello whose peer_id carried it was answered 200 where
   §4.7 pins 400 invalid_request (candidate oracle go@6e786f7,
   connect_hello_non_minimal_varint_peer_id_invalid_request).

   AT MOST NINE BYTES (core §7.3 *One encoding*, ENTITY-CBOR-ENCODING §4.5): "A varint of
   more than one byte whose final byte is 0x00, or of more than nine bytes, is malformed".
   A minimal NINE-byte varint DECODES: it is a code, one no allocation names, so at a
   content_hash it is a format this peer does not run (400 unsupported_content_hash_format),
   not a malformed hash. Its value is up to 2^63 - 1, one bit wider than OCaml's int: a
   value at or above 2^62 is read as [max_int] -- it names no allocated code either way, and
   no caller does arithmetic on a code it does not run.
   BEFORE (until 2026-12-09): an eighth continuation byte was "overflow", so the nine-byte
   minimal 80x8 01 was malformed (400 invalid_request at an included key; oracle d5f4d5cb,
   format_agility/varint_format_code_one_encoding_at_three_sites). PLANT P-V9: test/m1_r13.ml. *)
let decode (s : string) (pos : int) : int * int =
  let rec go i shift acc =
    if i >= String.length s then failwith "Varint.decode: truncated";
    if i - pos >= 9 then failwith "Varint.decode: more than nine bytes";
    let b = Char.code s.[i] in
    let acc =
      if shift = 56 && b land 0x7f >= 0x40 then max_int   (* >= 2^62: wider than int *)
      else acc lor ((b land 0x7f) lsl shift)
    in
    if b land 0x80 = 0 then begin
      if b = 0 && i > pos then failwith "Varint.decode: non-minimal encoding (Y-2)";
      (acc, i - pos + 1)
    end
    else go (i + 1) (shift + 7) acc
  in
  go pos 0 0
