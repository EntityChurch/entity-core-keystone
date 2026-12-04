(* Entity model — the materialized {type, data, content_hash} form (V7 §1.1,
   §3.4) and the protocol envelope (§3.1). Sits directly on the S2 codec:
   [content_hash] is [Hash.content_hash] (varint(0x00) ‖ SHA256(ECF{type,data}))
   and entities serialize through [Cbor].

   Spec-first note: an entity's content_hash covers only {type, data} (§1.1);
   the wire form additionally carries [content_hash] as a field so entities are
   self-describing across serialization (§3.1 included-map redundancy). We keep
   the two forms distinct: [hash_of] never sees the content_hash field. *)

type entity = {
  typ : string;
  data : Cbor.t;
  hash : string;        (* 33 bytes: format byte 0x00 ‖ 32-byte SHA-256 digest *)
}

(* Construct a materialized entity, computing its content_hash under the
   ecfv1-sha256 floor (format_code 0). *)
let make ~typ (data : Cbor.t) : entity =
  { typ; data; hash = Hash.content_hash ~typ ~data () }

(* ── CBOR field helpers (data is a Map) ───────────────────────────────────── *)

let map_get (c : Cbor.t) (key : string) : Cbor.t option =
  match c with
  | Cbor.Map kvs ->
      List.find_map
        (fun (k, v) -> match k with Cbor.Text t when String.equal t key -> Some v | _ -> None)
        kvs
  | _ -> None

let field e key = map_get e.data key

let text_field e key =
  match field e key with Some (Cbor.Text s) -> Some s | _ -> None

let bytes_field e key =
  match field e key with Some (Cbor.Bytes s) -> Some s | _ -> None

let uint_field e key =
  match field e key with Some (Cbor.Uint n) -> Some n | _ -> None

(* ── wire form: entity carries its content_hash ───────────────────────────── *)

let to_cbor (e : entity) : Cbor.t =
  Cbor.Map
    [ (Cbor.Text "type", Cbor.Text e.typ);
      (Cbor.Text "data", e.data);
      (Cbor.Text "content_hash", Cbor.Bytes e.hash) ]

(* Parse a wire entity, recomputing the hash from {type,data} and validating it
   against the carried content_hash per entity fidelity (§1.8). Returns the
   recomputed-canonical entity (we trust our hash, not the wire bytes — §5.2
   validate-before-trust). *)
exception Bad_entity of string

(* [Hash_mismatch] is a §1.8 / §3.1 RESOLUTION-INTEGRITY failure, and it is a
   DIFFERENT CAUSE from [Bad_entity] taking a different code: an entity whose
   carried content_hash is not content_hash({type, data}), or an `included` entry
   whose MAP KEY does not bind to the entity filed under it.

   §5.2a pins this arm: "A peer that refuses at the decode boundary MUST answer
   `400 hash_mismatch` [MUST]" (mood corrected 0.8.2.24), and in the same breath
   "`400 non_canonical_ecf` is NOT conformant here [MUST]". That code is
   ENTITY-CBOR-ENCODING §5.4's, for a CBOR TAG-POLICY violation, and a mis-keyed
   included entry carries no tag at all -- its encoding is canonical. What is
   false is the claim the KEY makes, so the remedy `non_canonical_ecf` selects
   (*re-encode*) sends an honest caller to the wrong layer. This peer answered
   non_canonical_ecf for every decode-boundary refusal until 0.8.2.24 (measured on
   the wire: arc-probe B1/B2).

   [Bad_entity] keeps the STRUCTURAL faults -- a missing/ill-typed `type`, an
   absent `data`, a non-map root, an `included` key that is not a byte string --
   which §4.11 answers `400 invalid_request`. *)
exception Hash_mismatch of string

(* [Unsupported_hash_format] -- §1.2 (0.8.3.8 / 0.8.3.12): a carried content_hash
   whose FORMAT CODE this peer does not recompute. "A peer MUST NOT emit a reserved
   code and MUST refuse one it receives with the table's unsupported code -- 400
   unsupported_content_hash_format here ... What is emitted and refused is a CODE in
   an address -- a hash, a key, a peer_id (0.8.3.12)." An `included` entity's or the
   root's content_hash IS an address, and nothing about it was mis-hashed: the format
   is what we lack. This peer answered hash_mismatch here until 2026-10-01 (it
   recomputed under 0x00 and compared), including for a valid 0x01 hash, which is
   Validated (MAY support) and so may be refused -- but under this code. *)
exception Unsupported_hash_format of string

let of_cbor (c : Cbor.t) : entity =
  let typ = match map_get c "type" with
    | Some (Cbor.Text s) -> s
    | _ -> raise (Bad_entity "entity: missing/invalid type") in
  let data = match map_get c "data" with
    | Some d -> d
    | None -> raise (Bad_entity "entity: missing data") in
  let e = make ~typ data in
  (match map_get c "content_hash" with
   | Some (Cbor.Bytes h) ->
       (* The format is decided BEFORE the recompute, and it is a VARINT (§7.3 N1):
          decoded with the codec, never by reading the first byte, or a truncated
          varint would read as "unsupported" rather than as a malformed hash. A
          malformed varint keeps its old answer (the digest comparison below). A
          supported format (0x00) with a wrong digest stays hash_mismatch. *)
       (match Varint.decode h 0 with
        | exception _ -> ()
        | code, _ when code <> 0 ->
            raise (Unsupported_hash_format "entity: unsupported content_hash_format")
        | _ -> ());
       if not (String.equal h e.hash) then
         raise (Hash_mismatch "entity: content_hash mismatch (§1.8 fidelity)")
   | _ -> ());
  e

let hex (s : string) : string =
  let b = Buffer.create (String.length s * 2) in
  String.iter (fun c -> Buffer.add_string b (Printf.sprintf "%02x" (Char.code c))) s;
  Buffer.contents b

(* ── envelope (§3.1) ──────────────────────────────────────────────────────── *)

type envelope = {
  root : entity;
  included : (string * entity) list;   (* key = entity content_hash bytes *)
}

let included_get (env : envelope) (h : string) : entity option =
  List.find_map (fun (k, e) -> if String.equal k h then Some e else None) env.included

(* The wire map (§3.1). Carried-request DRAFT 7 (F121, F122): `included` is present
   ONLY when it has entries. {root} and {root, included: {}} are two envelopes with one
   name, so a receiver refuses the second, and this encoder -- the ONE envelope encoder
   every send path goes through ([Wire.frame_of_envelope]) -- never writes it. A
   session operation (renew, a refusal, a response with nothing to carry) is {root}. *)
let envelope_to_cbor (env : envelope) : Cbor.t =
  let inc =
    List.map (fun (k, e) -> (Cbor.Bytes k, to_cbor e)) env.included in
  Cbor.Map
    ((Cbor.Text "root", to_cbor env.root)
     :: (match inc with [] -> [] | _ -> [ (Cbor.Text "included", Cbor.Map inc) ]))

(* The DRAFT 7 width rule (§6.3 `put` step 1, §1.2) on one carried system/hash -- a
   root's or an included entity's content_hash, or an included KEY. A length is checked
   only against a code this peer runs:
     does not decode (empty, a truncated varint, a NON-MINIMAL varint such as 80 00,
       or a format code with an EMPTY digest -- the format byte alone)  -> invalid_request
     a code this peer does not run at the wire (anything but 0x00, reserved or
       unallocated), WHATEVER ITS LENGTH                               -> unsupported_content_hash_format
     0x00 at a total length other than 33                              -> invalid_request *)
let hash_form (h : string) : unit =
  match Varint.decode h 0 with
  | exception _ -> raise (Bad_entity "hash: does not decode as a system/hash (empty, truncated or non-minimal varint)")
  | _, n when String.length h - n = 0 -> raise (Bad_entity "hash: a format code with an empty digest")
  | code, _ when code <> 0 -> raise (Unsupported_hash_format "hash: a format code this peer does not run")
  | _, n when String.length h - n <> 32 -> raise (Bad_entity "hash: wrong length for ecfv1-sha256")
  | _ -> ()

(* One entity DIRECTLY in the wire wrapper, after the closed-wrapper shape check: the
   core/entity test (§6.3 `put` step 1: a non-empty text `type`, `data` present, a
   `content_hash` byte string -- F119: a root with no content_hash is NOT an entity and
   is never run, which this peer did until DRAFT 7: [of_cbor] skips an absent hash),
   the width rule on its content_hash, then [of_cbor], which recomputes and binds. *)
let wire_entity (c : Cbor.t) : entity =
  (match map_get c "type" with
   | Some (Cbor.Text t) when String.length t > 0 -> ()
   | _ -> raise (Bad_entity "entity: type absent, not text, or empty"));
  (match map_get c "data" with Some _ -> () | None -> raise (Bad_entity "entity: missing data"));
  (match map_get c "content_hash" with
   | Some (Cbor.Bytes h) -> hash_form h
   | _ -> raise (Bad_entity "entity: content_hash absent or not a byte string (F119)"));
  of_cbor c

(* Amendment DRAFT 2 D-2: a `core/entity` VALUE (an EXECUTE's `params`) is of its declared
   type only when it is one and its `content_hash` BINDS it (§1.8): the entity test, the
   hash's form, and the recompute. Total -- answers, never raises. *)
let binds_as_entity (c : Cbor.t) : bool =
  match c with
  | Cbor.Map _ -> (match wire_entity c with _ -> true | exception _ -> false)
  | _ -> false

(* §3.1 after DRAFT 7 (F121): THE WIRE WRAPPER IS CLOSED. The envelope map holds `root`
   and, when it has entries, `included`, and NOTHING ELSE; every entity map DIRECTLY in
   it (the root, each `included` value) holds exactly `type`, `data`, `content_hash`.
   Keys are matched on their ENCODED form: [Cbor.Text "root"] is `root`; a byte string or
   an integer spelling it is a key the wrapper does not define. A key count on map
   heads, never a pass over content, and NEVER applied below the wrapper: an envelope
   or entity held in `data` is content, open as content (§2.10). *)
let wrapper_shape (c : Cbor.t) : Cbor.t * (Cbor.t * Cbor.t) list =
  let fail why = raise (Bad_entity ("envelope: " ^ why)) in
  let entity_shape = function
    | Cbor.Map kvs ->
        let ok k = List.mem k [ Cbor.Text "type"; Cbor.Text "data"; Cbor.Text "content_hash" ] in
        if List.length kvs <> 3 || not (List.for_all (fun (k, _) -> ok k) kvs) then
          fail "an entity map holds a key beside type, data and content_hash, or lacks one (F121)"
    | _ -> fail "an entity is not a map"
  in
  match c with
  | Cbor.Map kvs ->
      if not (List.for_all (fun (k, _) -> k = Cbor.Text "root" || k = Cbor.Text "included") kvs) then
        fail "a key the wire wrapper does not define (F121)";
      let root = match List.assoc_opt (Cbor.Text "root") kvs with Some r -> r | None -> fail "missing root" in
      let inc =
        match List.assoc_opt (Cbor.Text "included") kvs with
        | None -> []
        | Some (Cbor.Map []) -> fail "included present with no entries (DRAFT 7)"
        | Some (Cbor.Map ikvs) -> ikvs
        | Some _ -> fail "included not a map"
      in
      if List.length kvs <> 1 + (if inc = [] then 0 else 1) then fail "a repeated wrapper key";
      entity_shape root;
      List.iter (fun (_, v) -> entity_shape v) inc;
      (root, inc)
  | _ -> fail "not a map"

(* The receive boundary's envelope parse (§3.1; carried-request DRAFT 7 §3.1, §3a, §6.3
   `put` step 1), in DESIGN order: the closed wrapper (400 invalid_request) -> the root a
   core/entity (400 invalid_request) -> the width rule on every content_hash and every
   included key (400 invalid_request / 400 unsupported_content_hash_format) -> binding
   (400 hash_mismatch). Every failure here is refused before admission and the refusal
   names NO `request`: each is something anyone on the path can make from an honest
   request. Only an envelope that passes is named ([envelope_name]). *)
(* Amendment DRAFT 2 D-4 (PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-
   ITSELF): the receive boundary's causes are CAUSE-MAJOR -- size -> framing -> depth ->
   non-canonical ECF (the decoder) -> closed wrapper -> the entity test over EVERY entity ->
   hash format over EVERY hash -> root binding -> `included` key bindings -- and the first
   failing CAUSE's code is emitted, whatever order the entries sort in. Until DRAFT 2 this
   ran entry-major (each entry's hash form, entity test and key binding before the next
   entry's), so a not-entity entry and a mis-keyed entry together answered invalid_request
   or hash_mismatch by which key sorted first.
   PLANT P-D4: restore the per-entry walk -> test/m1_amend2.ml "D4 ... not-entity sorting
   last" red. *)
let entity_test (c : Cbor.t) : unit =
  (match map_get c "type" with
   | Some (Cbor.Text t) when String.length t > 0 -> ()
   | _ -> raise (Bad_entity "entity: type absent, not text, or empty"));
  (match map_get c "data" with Some _ -> () | None -> raise (Bad_entity "entity: missing data"));
  match map_get c "content_hash" with
  | Some (Cbor.Bytes _) -> ()
  | _ -> raise (Bad_entity "entity: content_hash absent or not a byte string (F119)")

let envelope_of_cbor (c : Cbor.t) : envelope =
  let root_c, inc_kvs = wrapper_shape c in
  (* the entity test over every entity *)
  entity_test root_c;
  List.iter (fun (_, v) -> entity_test v) inc_kvs;
  (* hash format over every hash: every content_hash, then every included key *)
  (* Amendment DRAFT 3 D-12 (F154): inside this cause, MALFORMED WINS, order-independently.
     Every hash is classified (undecodable or a supported format at the wrong width ->
     malformed; a format this peer does not run -> unsupported, whatever its length), and
     the cause answers 400 invalid_request if ANY is malformed, else
     400 unsupported_content_hash_format. Until DRAFT 3 the first failing hash in walk
     order decided, so an unsupported hash sorting first beat a malformed one.
     PLANT P-D12: raise the first failure in walk order -> m1_amend3 "D12" rows red. *)
  let carried v = match map_get v "content_hash" with Some (Cbor.Bytes h) -> h | _ -> "" in
  let verdict h = match hash_form h with () -> None | exception (Bad_entity _ as e) -> Some (true, e)
                                         | exception (Unsupported_hash_format _ as e) -> Some (false, e) in
  let verdicts =
    List.filter_map Fun.id
      (verdict (carried root_c)
       :: List.map (fun (_, v) -> verdict (carried v)) inc_kvs
       @ List.map
           (fun (k, _) ->
             match k with
             | Cbor.Bytes h -> verdict h
             | _ -> Some (true, Bad_entity "envelope: included key not a byte string"))
           inc_kvs)
  in
  (match List.find_opt fst verdicts, verdicts with
   | Some (_, e), _ -> raise e
   | None, (_, e) :: _ -> raise e
   | None, [] -> ());
  (* root binding, then the included key bindings *)
  let root = wire_entity root_c in
  let included =
        List.map
          (fun (k, v) ->
            match k with
            | Cbor.Bytes h ->
                let e = wire_entity v in
                (* §3.1: included content_hash MUST match the map key. *)
                if not (String.equal h e.hash) then
                  (* §3.1 key != content_hash -- §1.8's resolution-integrity
                     obligation, mechanism (a) "bind the key": refuse the entry
                     whose key is not content_hash({type, data}) of the entity
                     under it, which fails the envelope closed at ONE site.
                     §5.2a's code for this arm is hash_mismatch, not the
                     structural invalid_request beside it. *)
                  raise (Hash_mismatch "envelope: included key != entity content_hash");
                (h, e)
            | _ -> raise (Bad_entity "envelope: included key not a byte string"))
          inc_kvs
  in
  { root; included }

(* Carried-request DRAFT 6/7 §3a: the envelope's NAME, carried as `request` by every
   response to it and matched by the caller. ONE function, used by the caller (over the
   envelope it wrote) and the responder (over an envelope [envelope_of_cbor] accepted):

     0x00 || SHA-256( ECF( [ root.content_hash, k_1, ..., k_n ] ) )

   an ECF definite-length array of byte strings: the root's content_hash, then every
   `included` key in ECF §1.3 order -- ENCODED length first, then bytewise, which is
   [Cbor.compare_canon] on the encoded keys (a 33-byte key sorts before a 49-byte one
   whatever their bytes). With no included entries the array has one element. It reuses
   the hashes the envelope carries: one SHA-256 over a few dozen bytes per entity, never
   a second pass over content. *)
let envelope_name_preimage (env : envelope) : string =
  let enc k = Cbor.encode (Cbor.Bytes k) in
  let keys = List.sort_uniq (fun a b -> Cbor.compare_canon (enc a) (enc b)) (List.map fst env.included) in
  Cbor.encode (Cbor.Array (List.map (fun k -> Cbor.Bytes k) (env.root.hash :: keys)))

let envelope_name (env : envelope) : string = "\x00" ^ Hash.sha256 (envelope_name_preimage env)
