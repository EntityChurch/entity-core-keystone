(* Identity (L1) — a peer's keypair and the entities derived from it (§1.5, §3.5,
   §7.3, §7.4). The peer's identity is an Ed25519 seed; everything else derives:

     public_key   = Ed25519 pub of seed                       (32 bytes)
     peer_id      = Base58(varint(1) ‖ varint(1) ‖ SHA256(pub))  (§7.4)
     peer entity  = system/peer { public_key, key_type }       (§3.5; v7.65 —
                    NO peer_id in the hashable basis)
     identity_hash = content_hash(peer entity)

   Signing is over the full 33-byte content_hash (format byte + digest, §7.3),
   so a signature is bound to the hash format. *)

type t = {
  seed : string;            (* 32-byte Ed25519 seed *)
  public_key : string;      (* 32 bytes *)
  peer_id : string;         (* Base58 *)
  peer_entity : Model.entity;
  identity_hash : string;   (* content_hash(peer_entity), 33 bytes *)
}

let peer_entity_of_pubkey (public_key : string) : Model.entity =
  Model.make ~typ:"system/peer"
    (Cbor.Map
       [ (Cbor.Text "public_key", Cbor.Bytes public_key);
         (Cbor.Text "key_type", Cbor.Text "ed25519") ])

(* Ed25519 canonical peer_id is identity-multihash form (§1.5 table): key_type=0x01,
   hash_type=0x00 (identity), digest = the RAW public_key. §7.4's derive_peer_id
   takes the hash_type from that table (canonical_hash_type), never from the key's
   size -- [Peer_id.derive] -- and this is its Ed25519 row. *)
let peer_id_of_pubkey (public_key : string) : string =
  Option.get (Peer_id.derive ~key_type:0x01 public_key)

(* [peer_id_of] is §7.4's peer_id_of (0.8.3.1): the peer_id of a RESOLVED system/peer
   entity, DERIVED through its key_type, never read and never assumed:

     peer_id_of(peer):
       code = key_type_code(peer.data.key_type)   ; §1.5 string -> code table
       if code is null: return null               ; unallocated key_type -- no peer_id
       return derive_peer_id(peer.data.public_key, code)

   "A system/peer's peer_id is derived, never read [MUST] (0.8.3.1). ... each call
   site treats a null peer_id as it treats an unresolvable entity (a root check
   denies; ingestion does not bind). An implementation MUST derive with the same
   key_type table it verifies signatures with."

   This peer VERIFIES Ed25519 only ([Sign] is Ed25519; the agility key-type table in
   src/agility/ is not linked into the peer), so the table here is {"ed25519" -> 0x01}
   and EVERYTHING ELSE -- an absent key_type included -- has no peer_id. Every site
   derived Ed25519 from public_key and ignored key_type until 2026-10-01. *)
let key_type_code (key_type : string) : int option =
  match key_type with "ed25519" -> Some 0x01 | _ -> None

let peer_id_of (peer : Model.entity) : string option =
  match Option.bind (Model.text_field peer "key_type") key_type_code, Model.bytes_field peer "public_key" with
  | Some 0x01, Some pk -> Some (peer_id_of_pubkey pk)
  | _ -> None

(* [is_identity_entity peer] is §4.5a item 1a's derive-to-meet identity entity, as
   post-0.8.3.29 DRAFT 3 (F170) makes §4.7's candidate: a system/peer "whose content hash
   is the floor hash of its own {public_key, key_type}". The entity is REBUILT from that
   candidate's own two fields under the floor format (Model.make is ecfv1-sha256) and the
   hashes compared: a system/peer with any further data member derives the same peer_id
   under another hash and is not the identity entity. Absent either field: false.
   PLANT P-F170: drop this guard at Peer.verify_first_frame -> m1_post29 "F170" rows red. *)
let is_identity_entity (peer : Model.entity) : bool =
  String.equal peer.Model.typ "system/peer"
  &&
  match Model.field peer "public_key", Model.field peer "key_type" with
  | Some (Cbor.Bytes _ as pk), Some (Cbor.Text _ as kt) ->
      let rebuilt =
        Model.make ~typ:"system/peer" (Cbor.Map [ (Cbor.Text "public_key", pk); (Cbor.Text "key_type", kt) ])
      in
      String.equal rebuilt.Model.hash peer.Model.hash
  | _ -> false

(* [binds_peer_id presented public_key] is §4.6 step 3 (0.8.3.21): "derives and
   compares in the one form". §1.5 admits one peer-id per identity, so the binding is
   BYTE EQUALITY with the canonical derivation. A non-canonical spelling never
   reaches this step -- it is 400 unsupported_key_type at step 3's place -- so false
   here means only that the peer-id names different key material (401
   identity_mismatch). 0.8.2.29-0.8.3.20 ran the derivation in the presented
   hash_type and canonicalized on acceptance; 0.8.3.21 withdrew both. *)
let binds_peer_id (presented : string) (public_key : string) : bool =
  String.equal presented (peer_id_of_pubkey public_key)

let of_seed (seed : string) : t =
  let public_key = Sign.public_of_seed seed in
  let peer_entity = peer_entity_of_pubkey public_key in
  { seed;
    public_key;
    peer_id = peer_id_of_pubkey public_key;
    peer_entity;
    identity_hash = peer_entity.hash }

(* Sign an entity's content_hash; produce the system/signature entity (§3.5):
   target = signed entity hash, signer = our identity hash. No `algorithm` member: core
   proposal C DRAFT 5 item 7a removes the field from system/signature ("Never emit it");
   until then this emitted "algorithm": "ed25519". *)
let sign_entity (t : t) (target : Model.entity) : Model.entity =
  let sig_bytes = Sign.sign ~seed:t.seed target.hash in
  Model.make ~typ:"system/signature"
    (Cbor.Map
       [ (Cbor.Text "target", Cbor.Bytes target.hash);
         (Cbor.Text "signer", Cbor.Bytes t.identity_hash);
         (Cbor.Text "signature", Cbor.Bytes sig_bytes) ])

(* [verify_over ~target signature signer_peer] is §3.5's test (core proposal C DRAFT 5
   items 2 / 2a / 7): the `signature` BYTES of [signature] verify over [target] -- the hash
   the caller is ASKING about, never the entity's own `target` field -- under the key of
   [signer_peer], the identity the caller EXPECTS (never one the signature names or
   carries), the verifier dispatched from that identity's `key_type` (§7.3). "The fields
   locate; the math judges": no field of [signature] is compared here -- not `target`, not
   `signer`, and not `algorithm`, which the type no longer has and which a received entity
   that still carries it has ignored under MUST-ignore.

   The verifier table is the one [key_type_code] uses: "ed25519" -> [Sign.verify], strict
   (RFC 8032 §5.1.7 with exactly C item 7's refusals -- see src/sign.ml). Every other
   key_type, an absent one included, has no verifier and fails closed. This peer does NOT
   verify Ed448 (mirage-crypto-ec has none; A-OC-002). Every verification of a signature
   the protocol defines in this peer reaches the primitive through here. *)
(* core 0.8.4.14 §1.5 *Where this binds* (-L): whether this peer VERIFIES the key type of
   an identity it is asked to verify alone (§7.3) -- an author (§5.2 step 2), a single-sig
   granter (§5.5), keep's signer (§6.2). The one verifier this peer has is Ed25519
   ([verify_over]); a key_type string the §1.5 table lists as Reserved, one it does not
   list, and one this peer does not implement (Ed448, ML-DSA-65: A-OC-002) are all one it
   does not verify (400 unsupported_key_type at those sites; not counted at a
   multi-granter). An absent or non-text key_type is [names_key_type]'s (row 69). *)
let verifies_key_type (peer : Model.entity) : bool =
  Model.text_field peer "key_type" = Some "ed25519"

(* core -C Am. 9 row 69 (§1.5 *Where this binds*, §5.2 step 2, §5.5's single-sig signature):
   "An identity entity that names no `key_type` string is not refused for its key type. It
   verifies nothing: `401` as an `author`, `403 capability_denied` as a granter." The 400 is
   for a key_type the caller can act on (a string naming an algorithm this peer does not
   verify); an absent or non-text one names no algorithm, so the request has no verified
   signer. Asked BEFORE [verifies_key_type] at those two sites. BEFORE (until 2026-12-14):
   an absent key_type was one this peer does not verify, 400 unsupported_key_type. *)
let names_key_type (peer : Model.entity) : bool =
  match Model.text_field peer "key_type" with Some _ -> true | None -> false

let verify_over ~(target : string) (signature : Model.entity) (signer_peer : Model.entity) : bool =
  match Model.text_field signer_peer "key_type",
        Model.bytes_field signature "signature",
        Model.bytes_field signer_peer "public_key" with
  | Some "ed25519", Some sig_bytes, Some pub -> Sign.verify ~pub ~signature:sig_bytes ~msg:target
  | _ -> false

(* [verify_signature signature signer_peer]: [verify_over] at the signature's own `target`
   field -- for a caller that has already located the candidate by that field (a test, a
   fixture). A reader asking "did B sign H" calls [verify_over ~target:H]. *)
let verify_signature (signature : Model.entity) (signer_peer : Model.entity) : bool =
  match Model.bytes_field signature "target" with
  | Some target -> verify_over ~target signature signer_peer
  | None -> false
