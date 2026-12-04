# Sweep recipe — the post-`.23` proposal revision 1 → `0.8.3.24` (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), after `SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1.md` (Q-1…Q-8,
Q-R) is landed on all five (it is: `8351ba93`). The other 41 peers catch up to `0.8.3.24` separately.

**Text:** `spec-data/v0.8.3.24/` — `ENTITY-CORE-PROTOCOL` `0.8.3.24` (`065d11e2…`), `ENTITY-CBOR-ENCODING` 1.11
(`b9ec0ce4…`), type system 4.6 unchanged. It is the proposal's revision 2, folded (`entity-core-protocol` `dev` @
`2df3768`), delivered by arch's
`ROUTING-2026-10-03-b-entity-core-go-0-8-3-24-is-folded-probe-the-missing-dimension-grant-now-and-rust-and-py-build-it-first-time`.

**Why this recipe exists.** Arch's packet §2 says *"Nothing in revision 2 differs from what M1 built."* A per-peer read
of the folded text against all five (2026-10-05) says otherwise: three rules are built on none of the five and two
are partial. **Every gap below fails OPEN** (a grant or a value is honoured that the text says satisfies nothing).
The rest of revision 2 (G-2, G-3, G-4, G-6, P-3's `has_declared_form`, the pre-establishment order, P-4…P-8) was
checked and is built as folded on all five.

**Oracle:** candidate go `ab75f1a` (`8eb83ba0…`, 798 checks), on which all five measure
`798 · 347P/336W/0F/115S` before this recipe. No check in it drives any item below, so the unit gates are the evidence.

## The items

Each item: RULE · EVIDENCE (rows the unit gate drives, each with its expected answer, plus the antecedent control —
the same input with the defect removed is admitted) · PLANTS (named defects that must each turn named rows red).

### V-1 — a peer-id has the digest length its form fixes (U-1)

**RULE.** `is_canonical_peer_id(p)` (§5.2) = decodes, `key_type` allocated, and `in_declared_form`:
`hash_type == canonical_hash_type(key_type)` **and** `len(digest) == declared_digest_length(key_type)`. Lengths from
§1.5's canonical-form table: identity-multihash (`0x00`) → the public-key size (`0x01` Ed25519 32, `0x04` 32, `0x09`
33, `0x0A` 33); SHA-256-form (`0x01`) → 32 (`0x02`, `0x03`, `0x05`–`0x08`, `0xFE`). Declare the table once, as data.
§5.4's path guard uses the same `in_declared_form` for a `key_type` that `has_declared_form` (an undeclared
`key_type` stays addressable, as today).

Every surface that calls the canonical test inherits it: `peers` at mint, `peer_pattern` (Base58 arm) at `configure`,
a received grant's `peers` (→ grant unreadable), the path guard, a `peer_id` presented in `hello`/`authenticate`.

**Keep the allocated set as it is** (`0x01`–`0x03`). The folded pseudocode now calls `0xFE` allocated; whether a peer
that does not implement it still answers `false` here is a question to arch (report §4), not a choice for the porter.

**EVIDENCE**, Ed25519 (`key_type 0x01`, identity) unless named:
| row | input | answer |
|---|---|---|
| V1a | `peers: {include:[Base58(01 00 ‖ 33 B)]}` at `configure`/`request`/`delegate` (≥46 chars) | `400 unsupported_key_type` |
| V1b | same, digest 31 B | `400 unsupported_key_type` |
| V1c | `peers: {include:["*"], exclude:[Base58(01 00 ‖ 33 B)]}` in a RECEIVED signed grant, at dispatch | grant satisfies nothing (403 / not authorized), with a control grant lacking the bad value → 200 |
| V1d | first path segment `Base58(01 00 ‖ 33 B)` | `400 invalid_path` |
| V1e | first path segment `Base58(02 01 ‖ 33 B)` (Ed448, SHA-256-form, long; ≥46 chars). ⚠ *Corrected 2026-10-05 (swift's porter): this row first said `‖ 31 B`, which is 44 chars — under `is_peer_id`'s floor, so the floor refuses it whatever the guard does and the row tests nothing* | `400 invalid_path` |
| V1f | first path segment with an undeclared `key_type` (`0x0B`), any length | addressable (as today; not `invalid_path`) |
| V1g | `peer_pattern` = `Base58(01 00 ‖ 33 B)` at `configure` | `400 unsupported_key_type` |
| V1h | a short value that is under `is_peer_id`'s length floor, at `peer_pattern` | `400 invalid_request` (R5, unchanged; record both codes in SITES — the code for a short wrong-length value differs between `peers` and `peer_pattern`, which is report §4) |
| V1i | every canonical id the peer already uses (own id, oracle fixture ids, Ed448 `peer_id.1`/`.2`) | still canonical (positive control) |

**PLANTS.** V1p1 drop the length test from `in_declared_form` (V1a, V1c, V1d, V1g go red). V1p2 make the length test
apply only to `hash_type 0x00` (V1e goes red).

### V-2 — a non-map `constraints`/`allowances` makes the grant unreadable at EVERY authority check (go's P-1, folded)

**RULE.** §5.2 `grant_readable`: `constraints` and `allowances`, if present and not null, are maps; otherwise the
grant is unreadable. It is the same predicate at every site that filters by grant: `check_permission`,
`check_grant_covers`, `check_path_permission` (and every listing through it), `grant_subset`, and the PD-2 /
outbound sub-dispatch gate. Today the five refuse it only at mint and in `grant_subset`.

**EVIDENCE:** V2a `constraints: 7` on an otherwise granting received grant → dispatch not authorized; control (no
`constraints`) → 200. V2b `allowances: "x"` likewise. V2c `constraints: null` → absent, grants (R1's rule). V2d the
V2a grant does not make a path listable. V2e the V2a grant does not authorize the PD-2 / outbound path.

**PLANTS.** V2p drop the clause from the predicate (V2a, V2b, V2d, V2e red; V2c stays green).

### V-3 — ONE `grant_readable`, called at every grant loop (I-2, G-1; rev 1 for `grant_subset`)

**RULE.** The listing path (`check_path_permission`) and `grant_subset` call the same `grant_readable` that dispatch
calls, with the `peers`-value test included. A child grant `peers:{include:["garbage"]}` under a parent `["*"]` is
NOT covered (rev 1 already required this in `scope_subset`). **go, lean, ocaml** are known to lack it; **haskell,
swift**: verify with the rows, change nothing if green.

**EVIDENCE:** V3a a grant with an unreadable `peers` value does not make a path listable (control without it does).
V3b the delegation above does not verify; control child `peers:{include:[<canonical id>]}` does. V3c one predicate:
the SITES entry names the single function every site calls.

**PLANTS.** V3p skip the `peers` test at the listing site only (V3a red).

### V-4 — no rescue of an unreadable grant (lean)

**RULE.** Readability is a precondition: an unreadable grant satisfies nothing, including through a target-minted
relaxation (lean's `checkOutboundSubDispatch`, `peersMatch(g.peers) || peersMatch(relaxTo)`). Check readability
before the relaxation. **Others:** confirm the PD-2 gate checks readability before any relaxation; record the site.

**EVIDENCE:** V4a a target-minted credential whose grant has an unreadable `peers` → refused; control readable → admitted.
**PLANTS.** V4p the relaxation before the readability test (V4a red).

### V-5 — a hex `peer_pattern` is the ACTIVE `content_hash_format`'s length (U-2; haskell)

**RULE.** §6.2: a hex string of any length other than the active format's → `400 invalid_request`. The peer's active
format is `ecfv1-sha256`, so only that hex length counts as the hex form. haskell accepts SHA-384's (98) and must
not. **Others:** a row, no change if green.

**EVIDENCE:** V5a 98-char lowercase hex → `400 invalid_request`. V5b the active length → stored (control).
**PLANTS.** V5p accept every allocated format's length (V5a red).

### Housekeeping

Rewrite any comment or SITES note that now describes the old behaviour (known: haskell's Q-2 note and the comment above
`mintReadabilityRefusal`; ocaml's finding 7). Cite `0.8.3.24` at each changed site.

## Not built here — reported to arch instead

- **`0xFE` and "allocated"** (V-1).
- **The established-connection order.** All five answer a foreign-namespace request before `verify_request` on an
  established connection; §6.5's chain verifies first. Unchanged at the fold; the text and §4.7's "address before
  authentication" rationale read two ways. Ask, do not move.
- **The code for a short wrong-length value** (V1h): `peers` says `unsupported_key_type`, `peer_pattern`'s
  `is_peer_id` floor says `invalid_request`.
- **Pre-establishment canonicalization** is implied (§5.4's comment), not drawn in §6.5's pre-establishment arm.
- **ECF §3.5 vs §9.2** on `f8 00`–`f8 1f`; a stray `0xff` is not enumerated in §9.2.
- **The response `hello`'s `peer_id` form** — P-4 binds §3.8's declarations only.

## Apply order

V-1 → V-2 → V-3 → V-4 → V-5 → housekeeping. Each peer's work stays inside `protocol-generator/<peer>/`.

## Rules for the porter

- **Every podman invocation runs under the shared lock**: `flock /tmp/keystone-podman.lock ./run-s2.sh` (likewise
  `run-s3.sh` and any other container run). Five porters run at once, every run bind-mounts the repo root with `:Z`,
  and two relabels of one path race (`tools/run-cohort-census.sh`'s header).
- **Plants never touch the working tree in place without a per-run backup** in `output/scratch/<peer>-<item>-<random>/`
  (or plant in a scratch copy); a revert verifies the sha256 of the restored file before writing it.
- **Raise the unit-count floor in `run-s2.sh`** (and the selftest floor where the peer has one) in the same change, with
  a dated line naming the items.
- **Do not run `run-s4.sh` or the census.** The coordinating session does, once, after all five land.
- **Do not edit `spec-data/`, `reference/`, the oracle, `shared/`, or anything outside the peer's directory.** Do not commit.
- A reading the text does not settle is a finding, not a choice: record it under the peer's SITES with the input.

## Done means

Every item on all five, each with its unit gate and every plant caught; `run-s2.sh` and `run-s3.sh` green; the census
on all five with P/W/F/S and the `budget_exhausted` grep; the report to arch states each item built / not built and
carries the "not built here" list.

## SITES

_Filled per peer by the porter, then by the coordinating session._

### Coordinating session — what the five porters found (2026-10-05)

- **The audit under-reported V-4.** It named lean only. **ocaml had the same rescue** (a handler grant with `peers:["garbage"]`
  or `constraints: 7` was rescued by a valid target-minted credential → ALLOW), and **go's `targetMintedPeersRelaxation`
  took the credential's first grant whatever its readability**, so `constraints: 7` relaxed Dimension 4. swift's porter
  measured the same on swift BEFORE V-2 (`allowances:"x"` relaxed Dimension 4). All closed; each has a plant.
- **V1e was mis-specified** (corrected in place above). All five gate the 33 B row.
- **V1i's "Ed448 `peer_id.1`/`.2`" do not exist**: in the ECF corpus those are Ed25519 SHA-256-form encode vectors, never
  canonical. Porters used the agility corpus's Ed448 id and in-place 32 B values.
- **Rows re-pointed, not added** (each asserted behaviour `.24` withdraws): a 40-byte Ed25519 key no longer derives a
  peer-id (go `TestRuIsCanonicalPeerID`, haskell `OneFormSpec`, lean R-u, ocaml `m1_sweep23.ml`); haskell
  `PolicyPatternSpec` (9) 98-hex → 400; haskell `ConstraintAttenuationSpec` caller-side non-map → `403 capability_denied`.
- **Unsettled, for the report (all five agree on the behaviour; the text reads two ways):**
  1. A wrong-length `peer_id` at `hello`/`authenticate`: §1.2 *"does not decode"* → `invalid_request`; §1.5 (`.24`) *"in a
     `peer_id` field … `unsupported_key_type`"*. Peers answer `invalid_request` for Ed25519 (the step-4 decode) and, on go and
     lean, `unsupported_key_type` for other key types. Input: `hello.peer_id = Base58(01 00 ‖ 33 B)`.
  2. A 98-char lowercase-hex `peer_pattern` with no `0` is also a decoding Base58 value: §6.2 says `invalid_request`, the
     Base58 arm says `unsupported_key_type`. go/lean/swift/ocaml answer by the Base58 arm (go measured; others by read).
  3. lean `peerIdOfPubkey` / go `PeerIDFromPublicKey` vs *"MUST NOT construct"*: go now returns no id for a wrong-length
     identity key; lean still formats one (never canonical). Not a wire difference.

### go
- One table: `canonicalFormTable` (src/peerid.go) — §1.5 as data; `DeclaredHashType`, `DeclaredDigestLength`, `InDeclaredForm`, `CanonicalHashType` read it.
- V-1 built: `IsCanonicalPeerID` = allocated(0x01–0x03) && `InDeclaredForm`; path guard `nonCanonicalPeerSegment` (src/peer/capability.go) = has_declared_form && !InDeclaredForm; `PeerIDFromPublicKey` derives "" for a wrong-length identity key, `peerIDOf` → ok=false. V1a/V1b/V1g → 400 unsupported_key_type; V1h (44 chars) → 400 invalid_request; V1d/V1e(33 B) → 400 invalid_path; V1f addressable.
- V-2 built: `grantReadable` refuses non-map constraints/allowances. V-3 built: `grantReadable` now at checkPathPermission (→ checkCallerPath, listings) and grantSubset too.
- V-4: `targetMintedPeersRelaxation` now skips an unreadable credential grant (was: first grant whatever its readability). V-5 green.
- Gate: src/peer/fold_0824_test.go (11 tests); run-s2 floor 151 → 162; plants V1p1 V1p2 V2p V3p V4p V5p caught.

### haskell
- V-1 built: `PeerId.declaredForm` / `inDeclaredForm`; `isCanonicalPeerId` = allocated && `inDeclaredForm`; `Capability.nonCanonicalPeerSegment` = `hasDeclaredForm && not inDeclaredForm`.
- V-2 built: `Capability.grantReadable` (read via `grWellTyped` everywhere). V-3, V-4 green (rows only).
- V-5 built: `Peer.policyPatternRefusal` hex = format byte `00` + 66 chars (`activeFormatCode`, `activeDigestLen`).
- Housekeeping: `mintReadabilityRefusal`, `grConstraints` comments rewritten. **Stale in the rev-1 recipe's haskell SITES:** Q-2's caller-side "403" is now `403 capability_denied`; Q-8's "98 for 0x01, widened" is reversed by V-5.
- Gate: test/Fold24Spec.hs (+21); floor 488 → 509; run-s3 16/16; plants caught.

### lean
- V-1 built: `canonicalFormTable`, `allocatedKeyTypes`, `declaredForm`, `declaredDigestLength`, `inDeclaredForm`, `nonDeclaredFormSegment`, `isCanonicalPeerId` (src/EntityCore/PeerId.lean); `peerPatternRefusal` asks the `is_peer_id` floor before the form.
- V-2/V-3 built: one `grantReadable` (incl. `attenMapsReadable`, `peersValuesReadable`) sets `Grant.wellTyped` in `parseGrant`; every authority site reads it.
- V-4 built: `checkOutboundSubDispatch` refuses `!g.wellTyped` before any dimension or relaxation. V-5 green.
- Gate: `v24Cases` in Selftest.lean; SELFTEST_FLOOR 844 → 955; PROOF_FLOOR 44 unchanged; plants caught (scratch copies).

### ocaml
- V-1 built: `canonical_form_table`, `has_declared_form`, `in_declared_form`, `is_canonical` (src/peer_id.ml); `non_canonical_peer_segment` (src/capability.ml).
- V-2/V-3 built: `grant_readable` (renamed from `grant_well_formed`), with the peers-value test, via `grants_of_token` / `all_grants_readable` at every grant loop.
- V-4 **was open**, closed by V-3 in `check_outbound_sub_dispatch`. V-5 green.
- **Supersedes the rev-1 recipe's ocaml finding 7:** a present `null` `peers` is ABSENT (Q-R R1); a null required dimension is unreadable.
- Gate: test/m1_v24.ml; floor 776 → 872; BEFORE 44 of 871 red; plants caught.

### swift
- V-1 built: `PeerID.canonicalFormTable`, `inDeclaredForm`, `hasDeclaredForm`, `isCanonical` (PeerID.swift); `Capability.nonCanonicalPeerSegment`.
- V-2 built: `GrantEntry.wellFormed` += `extrasWellTyped` (its "dispatch does not read the field" comment rewritten). V-3, V-4, V-5 green.
- delegate: 501 on this peer, no mint column.
- Gate: FoldReadabilityTests (10); floor 251 → 261; run-s3 11/11; plants caught.
