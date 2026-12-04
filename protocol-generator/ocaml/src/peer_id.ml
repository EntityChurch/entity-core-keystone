(* Peer identifier (§1.5 / §7.4):

     peer_id = Base58(varint(key_type) || varint(hash_type) || digest)

   key_type/hash_type are LEB128 varints (N1). key_type 0x01 = ed25519; hash_type
   0x00 = identity-multihash, 0x01 = SHA-256 form. A synthetic key_type >= 0x80
   exercises the multi-byte varint prefix (corpus peer_id.3). *)

type components = { key_type : int; hash_type : int; digest : string }

let format { key_type; hash_type; digest } : string =
  Base58.encode (Varint.encode key_type ^ Varint.encode hash_type ^ digest)

(* [parse] is §7.4's decode_peer_id (0.8.3.21): Base58 -> varint key_type -> varint
   hash_type -> the rest as the digest, which MUST be non-empty. Raises on
   does-not-decode. It does NOT check the form; [is_canonical] does. *)
let parse (s : string) : components =
  let raw = Base58.decode s in
  let key_type, k1 = Varint.decode raw 0 in
  let hash_type, k2 = Varint.decode raw k1 in
  let off = k1 + k2 in
  if off >= String.length raw then failwith "Peer_id.parse: empty digest (§7.4)";
  { key_type; hash_type; digest = String.sub raw off (String.length raw - off) }

(* §1.5's CANONICAL-FORM TABLE, declared ONCE, as data (0.8.3.24): key_type ->
   (canonical hash_type, declared digest length). The length is the one that
   hash_type fixes -- the public-key size for identity-multihash (0x00), 32 bytes for
   SHA-256-form (0x01) -- "a digest of any other length names no key" (§5.2
   in_declared_form). Every code the table lists, Reserved 0x04-0x0A and the
   experimental-test 0xFE included ("fixed in advance for reserved ones so that
   allocation needs no second decision"). A key_type not listed has NO declared form
   (0x00, 0x0B-0xFD, 0xFF, anything wider). *)
let canonical_form_table : (int * (int * int)) list =
  [ (0x01, (0x00, 32));   (* Ed25519: identity-multihash, 32 B public key *)
    (0x02, (0x01, 32));   (* Ed448: SHA-256 form *)
    (0x03, (0x01, 32));   (* ML-DSA-65 *)
    (0x04, (0x00, 32));   (* SLH-DSA-SHA2-128s (Reserved): identity, 32 B *)
    (0x05, (0x01, 32)); (0x06, (0x01, 32)); (0x07, (0x01, 32)); (0x08, (0x01, 32));
    (0x09, (0x00, 33));   (* secp256k1 (Reserved): identity, 33 B compressed *)
    (0x0A, (0x00, 33));   (* P-256 (Reserved): identity, 33 B compressed *)
    (0xFE, (0x01, 32)) ]  (* experimental-test: SHA-256 form *)

(* ALLOCATED, for [is_canonical] and [canonical_hash_type]: listed in §1.5's `key_type`
   seed table with a status other than Reserved -- 0x01 Production, 0x02 Validated,
   0x03 Allocated, the experimental range 0xF0-0xFD, and 0xFE experimental-test. A
   FACT ABOUT THE PROTOCOL'S TABLES, never about what this peer implements
   (post-0.8.3.24 proposal rev 1, X-5; §5.2 is_canonical_peer_id's comment, 0.8.3.24:
   "experimental codes, 0xFE included, are allocated"): two peers MUST decide one
   grant's readability identically. 0xF0-0xFD have no declared form, so
   [in_declared_form] is false for them and they stay non-canonical; a declared-form
   0xFE id IS a peer-id in a `peers` value, a policy peer_pattern and a path segment.
   Where this peer must VERIFY the identity -- a peer_id field at hello / authenticate
   (§4.7 step 7, §4.6 step 0) -- it still refuses 0xFE 400 unsupported_key_type,
   because it implements Ed25519 only; that test reads the IMPLEMENTED key type, never
   this set (Peer.connect_handler).
   UNTIL X-5 this was [0x01; 0x02; 0x03] ("0xFE is deployment-local and refused
   here"), so a received grant whose `peers.exclude` named a declared-form 0xFE id was
   void here and honoured at a peer reading the comment the other way.
   PLANT X5p1: drop 0xFE from this set. *)
let is_allocated (key_type : int) : bool =
  key_type = 0x01 || key_type = 0x02 || key_type = 0x03 || (key_type >= 0xF0 && key_type <= 0xFE)

(* §5.2 has_declared_form (0.8.3.24): [key_type] is listed in the table above. *)
let has_declared_form (key_type : int) : bool = List.mem_assoc key_type canonical_form_table

(* [declared_hash_type key_type] -- the table's hash_type for ANY declared code. *)
let declared_hash_type (key_type : int) : int option =
  Option.map fst (List.assoc_opt key_type canonical_form_table)

(* [canonical_hash_type key_type] -- the same, for ALLOCATED codes only; what
   [derive] and [is_canonical] read. [None]: not allocated. *)
let canonical_hash_type (key_type : int) : int option =
  if is_allocated key_type then declared_hash_type key_type else None

(* §5.2 in_declared_form (0.8.3.24): the table's hash_type AND the table's digest
   length. UNTIL 0.8.3.24 this peer compared the hash_type only, so an Ed25519 id with
   a 33-byte (or 31-byte) identity digest was a peer-id at every peer-id position.
   PLANTS V1p1 (no length test) / V1p2 (length tested for hash_type 0x00 only). *)
let in_declared_form ~(key_type : int) ~(hash_type : int) (digest : string) : bool =
  match List.assoc_opt key_type canonical_form_table with
  | Some (h, n) -> hash_type = h && String.length digest = n
  | None -> false

(* [is_canonical p] is §5.2's is_canonical_peer_id (0.8.3.24; post-0.8.3.24 rev 1
   X-5: a function of §1.5's tables and the value only): [p] decodes, its
   key_type is allocated ([is_allocated]), and it is in its declared form -- canonical hash_type AND
   declared digest length. One form per key_type (§1.5): a value that decodes in any
   other form -- the SHA-256 form of an Ed25519 key, or a digest of the wrong length --
   is NOT a peer-id, so equal identities are equal strings and no comparison needs a
   public key. *)
let is_canonical (p : string) : bool =
  match parse p with
  | exception _ -> false
  | { key_type; hash_type; digest } ->
      is_allocated key_type && in_declared_form ~key_type ~hash_type digest

(* [derive ~key_type public_key] is §7.4's derive_peer_id: the hash_type is
   canonical_hash_type(key_type) from the §1.5 TABLE, never chosen by key size, and
   an unallocated key_type derives nothing. "Implementations MUST NOT construct" a
   non-canonical id (§1.5, 0.8.3.21). *)
let derive ~(key_type : int) (public_key : string) : string option =
  match canonical_hash_type key_type with
  | Some 0x00 -> Some (format { key_type; hash_type = 0x00; digest = public_key })
  | Some h -> Some (format { key_type; hash_type = h; digest = Digestif.SHA256.(to_raw_string (digest_string public_key)) })
  | None -> None
