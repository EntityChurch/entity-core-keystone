(* A-OC-006 — type-registry byte-diff. Renders all 54 core types (§9.5) from the
   in-code model and diffs each content_hash against the canonical
   type-registry-vectors (.diag source-of-truth). The peer-side dual of the
   S2 codec corpus: proves the render-from-model output is byte-identical to the
   cross-impl Go-rendered registry. Argv: path to type-registry-vectors.diag. *)

open Entitycore_codec

(* Parse name → expected content_hash hex (64 chars, digest only) from the .diag.
   Lines look like: { "name": "X", "tree_path": "...", "content_hash":
   "ecf-sha256:<64hex>", "data": h'...' }. *)
let parse_diag (path : string) : (string, string) Hashtbl.t =
  let tbl = Hashtbl.create 256 in
  let ic = open_in path in
  (try
     while true do
       let line = input_line ic in
       match
         ( Str.string_match (Str.regexp {|.*"name": "\([^"]*\)".*"content_hash": "ecf-sha256:\([0-9a-f]+\)"|}) line 0 )
       with
       | true -> Hashtbl.replace tbl (Str.matched_group 1 line) (Str.matched_group 2 line)
       | false -> ()
     done
   with End_of_file -> ());
  close_in ic;
  tbl

(* ONE DECLARED DIVERGENCE FROM THE SHARED CORPUS (2026-10-12, M1 to proposal revision 14).
   system/capability/policy-entry carries the optional `expires_at` (primitive/uint) and
   `parent` (system/hash) revision 14 S-15 adds: `configure` sets both from the caller's
   presented capability; an entry the peer writes itself carries neither. The digest below
   is THIS PEER'S RENDER of revision 14's shape, NOT a shared corpus vector: computed
   OUTSIDE this codec -- the corpus's own data bytes for the type decoded, the two entries
   added, re-encoded in RFC 8949 canonical key order and hashed as
   {data, type: "system/type"} by hand in Python, which reproduces the corpus digest
   35b8798e... for the unmodified bytes first. It is a pin, not a skip: the row still fails
   if the rendering moves. Delete this entry when the shared vectors carry it.
   system/capability/revocation is NOT overridden: revision 13 section 0.4 withdrew the
   marker's expires_at, and it pins the corpus digest
   959ece5551c92f303fda84e8cf9025030eb0f9229e5f107e9d350fa898945584 again. *)
(* THE THREE CONNECT TYPES (core 0.8.3.26, ENTITY-NATIVE-TYPE-SYSTEM 4.7 §9.2/§9.3): hello
   (skew_ms added; nonce, compression and encryption gone), authenticate (protocols,
   timestamp, hash_formats, key_types and grant added; nonce gone) and the new
   session-proof. The shared vectors predate the session. These digests are THIS PEER'S
   RENDER of 4.7, computed OUTSIDE this codec by the same hand method, which first
   reproduces the corpus digest 5c107209... for the pre-session hello. Diffed against the
   oracle's render at the re-pin. *)
(* B C-10, K-1, K-2 (2026-10-15, M1 re-pinned to go 03e8b27). policy-entry's S-15 field is
   `minted_under`, no longer `parent` (fd7e1f50... -> 37895a0d...); system/capability/token
   gains the optional `minted_under` (corpus a5e7ebbd... -> f0f4b7e7...); session-proof gains
   the optional `channel` (primitive/string) and `declarations` (system/hash)
   (f5a4482d... -> 251c1e50...). `channel` and `declarations` were OPTIONAL in the type
   while absence was accepted on the wire (A-79); REQUIRED since the fold (below). Same hand method, outside this codec, which first reproduces
   the three earlier pins and the corpus token digest from the pre-change definitions. *)
(* K-29-1 (2026-10-16, M1 to carried-request DRAFT 7, §3 / §6 / §3a): system/protocol/execute
   gains the optional `expires_at` (primitive/uint) and `once` (primitive/bool)
   (corpus 71dd3207... -> 19c7f122...); system/protocol/execute/response gains the optional
   `request` (system/hash) (corpus abb33f58... -> 10774ace...). Same hand method, outside this
   codec (Python cbor2, canonical), which first reproduces both corpus digests from the
   unmodified bytes. *)
(* K-29-1 alignment AL-7 (2026-10-16): execute gains `audience` (system/peer-id, optional;
   19c7f122... -> 43e08459...), hello and authenticate gain `once_max_ms` (primitive/uint,
   optional; 71cc75da... -> 83872d91..., c3b51a03... -> 5fc0a6a1...). These three digests
   are the ORACLE'S render (validate-peer at go 8dab8b9, the `local:` hash its
   type_system_*_match WARN printed against our previous render), not a hand computation. *)
(* 0.8.3.40 (`once` leaves the core, 2026-12-01; TYPE-SYSTEM 4.12 §9.2, §9.3): authenticate
   and hello lose `once_max_ms`, execute loses `once` (5fc0a6a1... -> c3b51a03...,
   83872d91... -> 71cc75da..., 0168a521... -> 002dedb6...). Each is the oracle's own render at
   go 934d066e (its type_system_*_match "local" hash). *)
let overrides =
  (* EXTENSION-DURABILITY retired (2026-11-19; deprecated and archived by architecture
     2026-11-17): execute loses `durability_request` (43e08459... -> 0168a521...) and
     execute/response loses `durability` (10774ace... -> 5dc73695...). Computed by this
     codec from the edited definitions, and equal to the `local:` digests the candidate
     oracle (go 77673ac) printed in its type_system_protocol_execute{,_response}_match WARN
     against the previous render. *)
  [ ("system/protocol/execute", "002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3");
    (* arch -27-a §3.2 (2026-11-27, core §3.3): + `budget_consumed` (primitive/uint,
       optional). Equal to go's render, which is the oracle's render of the spec's block
       (go 14ac2151's type_system_*_match "local" hash); without it, 5dc73695...15c2. *)
    ("system/protocol/execute/response", "defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c");
    ("system/capability/policy-entry", "37895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c");
    (* core 0.8.3.34 (§3.6, §5.1, 2026-11-27): + `nonce` (primitive/bytes, optional). Equal
       to go's render; without it, f0f4b7e7...5326. *)
    ("system/capability/token", "a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960");
    (* arch -27-a §3.2's ruled core rows (2026-11-27), each equal to go's render, which is
       the oracle's render of the spec's block (go 14ac2151): system/peer has no `peer_id`
       (NATIVE §10.1 [MUST]; with it, the corpus 47772b56...f322); delivery-spec's
       `operation` is optional (core §3.11, NATIVE §10.7; required, the corpus
       dd3caa62...a70c); system/protocol/error is core §3.3's {code, message?} (with
       EXTENSION-CONTINUATION's `rejected_marker`, the corpus 5b20c13a...9e5e). *)
    ("system/peer", "fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553");
    ("system/delivery-spec", "dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e");
    ("system/protocol/error", "9d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7");
    (* F354 / -C Am. 5 row 57 (2026-12-09): `"fields": {}` as NTS 4.9 writes it, equal to the
       type floor rendered from the text (type-registry-core-vectors); the harvest corpus omits
       `fields` (2a887a7e...), which arch ruled wrong. *)
    ("system/deletion-marker", "e165826008b460b1dc812e3a592621df068490aa8edf4a4cfb104e721c7e342f");
    ("system/protocol/connect/hello", "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3");
    ("system/protocol/connect/authenticate", "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371");
    (* The fold (0.8.3.28 §3.8) declares `channel` and `declarations` WITHOUT optional:
       absence is refused on the wire now, so the type says so (251c1e50... ->
       2a6b5a26...). Hand method, Python cbor2 canonical, outside this codec, which first
       reproduces f5a4482d... (pre-K-1) and 251c1e50... from their definitions. The
       oracle's render at go's fold cut is NOT yet known: a type_system WARN there means
       the oracle still renders the pre-fold optional shape, and is a finding, not ours. *)
    ("system/protocol/connect/session-proof", "2a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd");
    (* Core proposal C DRAFT 5 item 7a (2026-10-25): "the `algorithm` field is removed" from
       system/signature (corpus a15f82c8... -> 7f2fdbed...). Hand method, Python cbor2
       canonical, outside this codec: the corpus data bytes decoded (reproducing a15f82c8...
       first), `algorithm` deleted, re-encoded and hashed as {data, type: "system/type"}. *)
    ("system/signature", "7f2fdbed6e49e3fc43fa9081f8305fa9245028d769a5fba629b514d9d262001c");
    (* -E E2a (2026-12-07; §3.7's blocks are the home): + `constraint_keys` (array of
       primitive/string, optional) on system/handler, and the manifest as its block states
       it -- no `extends`, `pattern` optional, + `constraint_keys`. Each equal to the go
       pilot's pin, the oracle's render of the spec's block at go 92d8350d (the shared corpus
       still carries dd2302c2...9935 and cae7ff32...e2e7). *)
    (* core 0.8.4.13 §3.7 (-J, 2026-12-09): system/handler gains `expression` (system/hash,
       optional) -- ff85b74c...1719 -> 580b25a3...7c25, the digest of the type floor rendered
       from the 0.8.4.13 text, given to this round as the expected floor. The oracle
       at go d5f4d5cb still publishes ff85b74c...: its type census reads 1 FAIL here until go
       publishes the new block. *)
    ("system/handler", "580b25a301788f341c39355fe73bc437b75f6969aca52271f622cbc4e12c7c25");
    ("system/handler/manifest", "c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9");
    (* core 0.8.4.11 §3.11 (2026-12-08, K-08r-1 R4; oracle f87c55c8's
       type_system_bounds_match: "field chain_depth: in the block (primitive/uint?), not
       published"): system/bounds is the spec's block, + `chain_depth` (primitive/uint,
       optional). Hand method, Python cbor2 canonical, outside this codec: the corpus data
       bytes for system/bounds decoded and re-encoded byte-equal, reproducing the corpus
       digest cd0b0a87...422d first; `chain_depth` added, hashed as {data, type:
       "system/type"}. The oracle's own render of the block is NOT yet read here: the
       overseer's census at f87c55c8 is the check. *)
    ("system/bounds", "af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e") ]

let () =
  let diag = Sys.argv.(1) in
  let expected = parse_diag diag in
  List.iter
    (fun (name, digest) ->
      Printf.printf "OVERRIDE %s: expected %s (shared corpus: %s)\n" name digest
        (Option.value ~default:"absent" (Hashtbl.find_opt expected name));
      Hashtbl.replace expected name digest)
    overrides;
  let pass = ref 0 and fail = ref 0 in
  List.iter
    (fun (name, e) ->
      (* our hash is 33 bytes: format byte 0x00 ‖ 32-byte digest. Compare digest. *)
      let digest_hex = Model.hex (String.sub e.Model.hash 1 (String.length e.Model.hash - 1)) in
      match Hashtbl.find_opt expected name with
      | Some exp when String.equal exp digest_hex -> incr pass
      | Some exp ->
          incr fail;
          Printf.printf "FAIL %s\n  expected %s\n  got      %s\n" name exp digest_hex
      | None ->
          incr fail;
          Printf.printf "FAIL %s — not found in vectors\n" name)
    Type_defs.all;
  Printf.printf "type-registry: %d/%d byte-identical\n" !pass (!pass + !fail);
  if !fail > 0 then exit 1
