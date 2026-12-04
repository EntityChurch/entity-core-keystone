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
   target = signed entity hash, signer = our identity hash. *)
let sign_entity (t : t) (target : Model.entity) : Model.entity =
  let sig_bytes = Sign.sign ~seed:t.seed target.hash in
  Model.make ~typ:"system/signature"
    (Cbor.Map
       [ (Cbor.Text "target", Cbor.Bytes target.hash);
         (Cbor.Text "signer", Cbor.Bytes t.identity_hash);
         (Cbor.Text "algorithm", Cbor.Text "ed25519");
         (Cbor.Text "signature", Cbor.Bytes sig_bytes) ])

(* Verify a system/signature entity against the signer's system/peer entity.
   Reads public_key from the peer entity; the §5.2 signer-hash check is the
   caller's responsibility. *)
let verify_signature (signature : Model.entity) (signer_peer : Model.entity) : bool =
  match Model.bytes_field signature "target",
        Model.bytes_field signature "signature",
        Model.bytes_field signer_peer "public_key" with
  | Some target, Some sig_bytes, Some pub ->
      Sign.verify ~pub ~signature:sig_bytes ~msg:target
  | _ -> false
