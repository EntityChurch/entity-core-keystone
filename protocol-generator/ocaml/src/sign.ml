(* Ed25519 signing over canonical-ECF bytes (Appendix E `signature` category;
   V7 §1.5 key_type 0x01). RFC 8032 Ed25519 is deterministic, so a fixed 32-byte
   seed + fixed message yields a fixed 64-byte signature — reproducible across
   impls without an RNG. (Ed448 is NOT available in mirage-crypto-ec 2.1.0,
   issue mirage/mirage-crypto#112 — see ambiguity A-OC-002; agility corpus only.) *)

module Ed = Mirage_crypto_ec.Ed25519

let priv_of_seed (seed : string) : Ed.priv =
  match Ed.priv_of_octets seed with
  | Ok p -> p
  | Error _ -> failwith "Sign.priv_of_seed: invalid Ed25519 seed (need 32 bytes)"

let sign ~(seed : string) (msg : string) : string =
  Ed.sign ~key:(priv_of_seed seed) msg

let public_of_seed (seed : string) : string =
  Ed.pub_to_octets (Ed.pub_of_priv (priv_of_seed seed))

(* ── strict verification (core proposal C DRAFT 5 item 7, §7.3 [MUST]) ──────────

   "Ed25519 verification is RFC 8032 §5.1.7 with exactly these refusals, at every
   verification of a signature this protocol defines: S >= L; an encoding of the public
   key A or of R that is not canonical (its y is not below p, or x = 0 with the sign bit
   set); A or R of small order ([8]P is the identity); and a signature for which the
   cofactorless equation [S]B = R + [k]A does not hold. ... a verifier that refuses more
   or fewer is non-conformant."

   MEASURED, not assumed (mirage-crypto-ec 2.1.0, per vector of
   shared/test-vectors/ed25519-strict, 2026-10-25): the library alone refuses S + L, both
   non-canonical R encodings (it re-encodes [S]B - [k]A and compares bytes, so a
   non-canonical R never matches) and both mixed-order refusals (cofactorless), and
   accepts mixed_order_A_k_multiple_of_8 (no subgroup check -- right). It ACCEPTS
   small_order_R, small_order_A, identity_A_and_R_S0 and noncanonical_A: it decodes A
   without a canonicality or small-order test, and has no small-order test on R. So the
   S, encoding and small-order refusals are explicit pre-checks here, and the library is
   asked only the cofactorless equation. test/m1_c5.ml "C5-STRICT" runs every vector
   through [verify] (the one entry point -- Identity.verify_over is its only caller).
   Ed448 is NOT verified by this peer (see the header). *)

(* L = 2^252 + 27742317777372353535851937790883648493, little-endian. *)
let l_le =
  "\xed\xd3\xf5\x5c\x1a\x63\x12\x58\xd6\x9c\xf7\xa2\xde\xf9\xde\x14"
  ^ String.make 15 '\000' ^ "\x10"

(* [lt_le a b]: the 32-byte little-endian integers a < b. *)
let lt_le (a : string) (b : string) : bool =
  let rec go i = if i < 0 then false else
      let x = Char.code a.[i] and y = Char.code b.[i] in
      if x < y then true else if x > y then false else go (i - 1)
  in
  go 31

(* A 32-byte point encoding is canonical when its y (the low 255 bits) is below
   p = 2^255 - 19, and it does not set the sign bit on a point with x = 0 (those are
   exactly y = 1 and y = p - 1, whose x^2 = 0). *)
let canonical_point (e : string) : bool =
  let y = Bytes.of_string e in
  Bytes.set y 31 (Char.chr (Char.code e.[31] land 0x7f));
  let y = Bytes.to_string y in
  let p_le = "\xed" ^ String.make 30 '\xff' ^ "\x7f" in
  let sign = Char.code e.[31] land 0x80 <> 0 in
  let y_one = "\x01" ^ String.make 31 '\000' in
  let y_pm1 = "\xec" ^ String.make 30 '\xff' ^ "\x7f" in
  lt_le y p_le && not (sign && (String.equal y y_one || String.equal y y_pm1))

(* The eight points of small order ([8]P = identity) are the curve's 8-torsion; their
   canonical encodings are these eight (the identity, the order-2 point, the two order-4
   points and the four order-8 points). Checked AFTER [canonical_point], so a non-canonical
   spelling of one of them is already refused. *)
let small_order_encodings =
  List.map
    (fun h -> String.init 32 (fun i -> Char.chr (int_of_string ("0x" ^ String.sub h (2 * i) 2))))
    [ "0100000000000000000000000000000000000000000000000000000000000000";
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f";
      "0000000000000000000000000000000000000000000000000000000000000000";
      "0000000000000000000000000000000000000000000000000000000000000080";
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a";
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa";
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85" ]

let small_order (e : string) : bool = List.exists (String.equal e) small_order_encodings

let verify ~(pub : string) ~(signature : string) ~(msg : string) : bool =
  String.length pub = 32
  && String.length signature = 64
  &&
  let r = String.sub signature 0 32 and s = String.sub signature 32 32 in
  lt_le s l_le                                   (* S < L *)
  && canonical_point pub && canonical_point r    (* canonical A, R *)
  && (not (small_order pub)) && not (small_order r)  (* A, R not small-order *)
  && (match Ed.pub_of_octets pub with           (* the cofactorless equation *)
      | Ok key -> Ed.verify ~key signature ~msg
      | Error _ -> false)
