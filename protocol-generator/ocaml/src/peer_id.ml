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

(* [canonical_hash_type key_type] is §1.5's canonical-form table for the ALLOCATED
   key types (§1.5 seed table: Production 0x01, Validated 0x02, Allocated 0x03).
   Reserved codes have a form fixed in advance but are not usable (§1.2's Status
   force), and the experimental range (0xF0-0xFE) is deployment-local and refused
   here; neither is a peer-id this peer recognizes. [None]: not allocated. The same
   reading as the go vanguard, so the cohort answers one way. *)
let canonical_hash_type (key_type : int) : int option =
  match key_type with
  | 0x01 -> Some 0x00           (* Ed25519: identity-multihash *)
  | 0x02 | 0x03 -> Some 0x01    (* Ed448, ML-DSA-65: SHA-256 form *)
  | _ -> None

(* [declared_hash_type key_type] is §1.5's CANONICAL-FORM TABLE, whole: every code it
   lists, the Reserved 0x04-0x0A included ("fixed in advance for reserved ones so that
   allocation needs no second decision") and the experimental-test 0xFE. [None]: the
   key_type has NO declared form (0x00, 0x0B-0xFD, 0xFF, anything wider).

   This is the post-0.8.3.23 proposal's has_declared_form / canonical_hash_type pair
   for §5.4's path guard (P-3), and it is DELIBERATELY a different function from
   [canonical_hash_type] above: "allocated" (what [is_canonical] asks -- is this value
   a peer-id at a peer_id field, a `peers` value, mint) excludes Reserved codes and
   0xFE, which is the conformant refusal arm (§1.5); "declared" (what a PATH asks --
   is this a second spelling of a key whose form is known) includes them. The path
   guard must never call [is_canonical]. *)
let declared_hash_type (key_type : int) : int option =
  match key_type with
  | 0x01 | 0x04 | 0x09 | 0x0A -> Some 0x00                       (* identity-multihash *)
  | 0x02 | 0x03 | 0x05 | 0x06 | 0x07 | 0x08 | 0xFE -> Some 0x01  (* SHA-256 form *)
  | _ -> None

(* [is_canonical p] is §5.2's is_canonical_peer_id (0.8.3.21): [p] decodes, its
   key_type is allocated, and its hash_type is that key_type's canonical one. One
   form per key_type (§1.5): a value that decodes in any other form -- the SHA-256
   form of an Ed25519 key, say -- is NOT a peer-id, so equal identities are equal
   strings and no comparison needs a public key. *)
let is_canonical (p : string) : bool =
  match parse p with
  | exception _ -> false
  | { key_type; hash_type; _ } -> canonical_hash_type key_type = Some hash_type

(* [derive ~key_type public_key] is §7.4's derive_peer_id: the hash_type is
   canonical_hash_type(key_type) from the §1.5 TABLE, never chosen by key size, and
   an unallocated key_type derives nothing. "Implementations MUST NOT construct" a
   non-canonical id (§1.5, 0.8.3.21). *)
let derive ~(key_type : int) (public_key : string) : string option =
  match canonical_hash_type key_type with
  | Some 0x00 -> Some (format { key_type; hash_type = 0x00; digest = public_key })
  | Some h -> Some (format { key_type; hash_type = h; digest = Digestif.SHA256.(to_raw_string (digest_string public_key)) })
  | None -> None
