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
   connect_hello_non_minimal_varint_peer_id_invalid_request). A value wider than
   OCaml's 63-bit int is refused too (it cannot name an allocated code). *)
let decode (s : string) (pos : int) : int * int =
  let rec go i shift acc =
    if i >= String.length s then failwith "Varint.decode: truncated";
    if shift >= 56 then failwith "Varint.decode: overflow";
    let b = Char.code s.[i] in
    let acc = acc lor ((b land 0x7f) lsl shift) in
    if b land 0x80 = 0 then begin
      if b = 0 && i > pos then failwith "Varint.decode: non-minimal encoding (Y-2)";
      (acc, i - pos + 1)
    end
    else go (i + 1) (shift + 7) acc
  in
  go pos 0 0
