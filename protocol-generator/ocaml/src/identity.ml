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

(* Ed25519 canonical peer_id is identity-multihash form (§1.5 v7.65 table):
   key_type=0x01, hash_type=0x00 (identity), digest = the RAW public_key (≤32 B
   fits below the Base58 floor). NOTE: §7.4's "NORMATIVE" pseudocode still shows
   the pre-v7.65 SHA-256-form (hash_type=0x01, SHA256(public_key)) — that
   contradicts the §1.5 canonical-form table for Ed25519. We follow §1.5 (the
   later, specific contract); the §7.4/§1.5 divergence is logged as A-OC-007. *)
let peer_id_of_pubkey (public_key : string) : string =
  Peer_id.format { key_type = 0x01; hash_type = 0x00; digest = public_key }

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

(* [binds_peer_id presented public_key] is §4.6 step 3 (0.8.2.29): "This step tests
   the BINDING, not the FORM [MUST]. The derivation is run in the hash_type the
   presented peer_id declares, not in the canonical one" -- so a well-formed
   SHA-256-form id (hash_type 0x01) for this Ed25519 key binds, as does the identity
   form. On a binding it answers the CANONICAL form ("canonicalize on acceptance",
   §1.5); [None] is different key material or an unparseable id, which the caller
   answers 401 identity_mismatch exactly as before. Until 2026-10-01 the presented
   string was compared to the canonical derivation, refusing a correct binding. *)
let binds_peer_id (presented : string) (public_key : string) : string option =
  match Peer_id.parse presented with
  | exception _ -> None
  | { Peer_id.key_type = 0x01; hash_type = 0x00; digest } when String.equal digest public_key ->
      Some (peer_id_of_pubkey public_key)
  | { Peer_id.key_type = 0x01; hash_type = 0x01; digest } when String.equal digest (Hash.sha256 public_key) ->
      Some (peer_id_of_pubkey public_key)
  | _ -> None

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
