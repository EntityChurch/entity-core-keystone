# Sweep recipe — `0.8.3.23` → the post-`.23` proposal, draft revision 1 (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), after `SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.md` is landed on all
five (it is, as the WIP commit `08481795`; re-verified before this recipe was applied). The other 41 peers stay
parked: they catch up once arch folds this proposal as `0.8.3.24`, not before.

**Text:** NOT a spec revision. Core stays `0.8.3.23` (`spec-data/v0.8.3.23/`). The target is the DRAFT
`entity-core-protocol/docs/proposals/PROPOSAL-POST-0.8.3.23-AN-UNREADABLE-SCOPE-SATISFIES-NOTHING-IN-ANY-DIMENSION-AND-THE-PATH-GUARD-READS-THE-DECLARED-FORM.md`,
revision 1 (2026-10-03), read at `entity-core-protocol` `dev` @ `5120f02`, delivered by arch's
`ROUTING-2026-10-03-a-entity-core-go-the-post-23-proposal-is-out-probe-the-scope-fail-open-now-and-the-path-guard-goes-the-cohorts-way`.
Arch: *"build from this text … fold once, after the cohort has built it and reported."* Every item may still be
amended, so **an item a peer cannot build as written is reported `amended-because`, not bent to fit.**

**Operator rulings (2026-10-03):** P-5 is accepted as written (pre-establishment invalid path → `400 invalid_path`,
not our former `401`). Nothing else needed a decision.

**Oracle:** the pinned 797-check set (`b210e9b3…`, go `765b37a`). It predates this proposal, so the unit gates are
the evidence for every item. **No movement is predicted from a source read** (the `.23` sweep's prediction was wrong);
the census is measured and every moved check is attributed by category.

## The items

Each item: RULE (what the peer does) · EVIDENCE (the rows its unit gate drives, every one with its expected answer)
· PLANTS (named defects, each of which must turn named rows red in a scratch copy).

### Q-7 — a received-nesting-depth bound (P-7) — ⛔ PROBE FIRST

**Probe before any edit, on the UNCHANGED peer:** send (a) a frame whose body nests 20 000 single-element arrays
(`0x81` × 20 000, then `0x00`) and (b) a ~16 MiB nest if the peer's frame-size limit admits it. Record per peer:
crash / connection dropped without a coded frame / coded refusal (status + code + correlated or not) / whether a
following request on the same peer succeeds. A crash or a drop is a live §4.10 violation at `.23` and is reported as
an **impl bug** whatever the fold does.

**RULE.** A finite, declared bound on the nesting depth of a received frame, **default 64**, enforced at or before
EVERY walk of the received bytes — the canonical-form check, the decoder, any validator — so no walk's recursion
depth or cost is chosen by the sender. Count each array, map and tag head as one level; the frame's outermost item is
depth 1. A frame exceeding it → `400 invalid_request`, as a pre-admission refusal (§4.11), correlated by `request_id`
only if the id is recoverable without walking past the bound. The bound is declared once as a named constant.

**EVIDENCE:** a legitimate frame at the deepest nesting the peer itself produces is admitted (positive control); depth
`bound + 1` → `400 invalid_request`; the 20 000-deep frame → `400 invalid_request` and **a following request on the
same peer succeeds** (C-1: a status-only row cannot see a crash).
**PLANTS:** N1 no bound (the 20 000 row crashes / drops / goes non-400); N2 the bound applied only in the decoder, not
in the canonical-form walk (the deep row reaches the unbounded walk); N3 off-by-a-lot bound (e.g. 4) (the positive
control goes red).

### Q-3 — §5.4's guard reads the DECLARED form (P-3)

**RULE.** `validate_absolute_path`'s `.21` arm fires only when the first segment decodes (§7.4) **and**
`has_declared_form(key_type)` **and** `hash_type != canonical_hash_type(key_type)`. `has_declared_form` is exactly the
§1.5 canonical-form table of `.23`: `0x01`–`0x0A` and `0xFE` (Reserved `0x04`–`0x0A` included — their form is fixed in
advance). A key_type with no declared form (`0x00`, `0x0B`–`0xFD`, …) is left to `is_peer_id` (Base58, ≥ 46).
**`is_canonical_peer_id` does NOT change** (arch: our *allocated* = `0x01`/`0x02`/`0x03` excludes `0xFE`, which is the
conformant refusal arm). Keep the two predicates separate in code: the path guard must not call
`is_canonical_peer_id`.

**EVIDENCE (absolute path, first segment):** (a) go's fixture `1HtVqLgPqkScVxjVN8VFGFiH7T2P3aSDwJxQ8DGEoooo2z`
(`0x00`/`0x38`) → passes `validate_absolute_path` (a dispatch to it is the foreign-namespace answer, not
`invalid_path`); (b) Ed25519 SHA-256 form → `invalid_path`; (c) `0x04` (Reserved, declared identity) with hash_type
`0x01` → `invalid_path`; (d) `0x0B` with any hash_type, ≥ 46 chars → passes; (e) `0xFE` with hash_type `0x00` →
`invalid_path`, `0xFE` with `0x01` → passes; (f) canonical Ed25519 → passes (control).
**PLANTS:** Q3a the literal guard (`!is_canonical_peer_id`) → (a), (d), (e-pass) go red; Q3b no guard → (b), (c) go
red; Q3c declared set = allocated only (`0x01`–`0x03`) → (c), (e-refuse) go red.

### Q-1 / Q-2 — unreadable scopes (P-1, already built) and the mint code (P-2)

**P-1 is built on all five** (`.23` sweep R-y/R-z rows). Re-confirm only: a present `null` `constraints`/`allowances`
is ABSENT in `grant_subset`; an ABSENT dimension takes its default; a PRESENT non-map dimension is unreadable and does
not take the default. Add a row for any of the three a peer has no row for.

**RULE (P-2).** `configure`, `request` and `delegate` refuse a requested grant any of whose dimensions is unreadable
(`scope_readable`: not a map · `include` not an array · `exclude` present, non-null, not an array · a non-text
element · a `peers` element neither `*` nor a decoding peer-id), or whose `constraints`/`allowances` is present, not
null and not a map: **`400 invalid_request`, BEFORE the subset bound**, so `403 scope_exceeds_authority` is only real
excess. A `peers` element that decodes but is not canonical → `400 unsupported_key_type` (unchanged).

**EVIDENCE**, at each of `configure`, `request`, `delegate` where the peer implements the op: non-map `operations`;
`operations.exclude: "delete"`; `operations.include: [7]`; non-map `handlers`; non-map `resources`; non-map
`peers`; `peers.include: ["foo/*"]`; non-map `constraints`; non-map `allowances` → all `400 invalid_request`;
`constraints: null` → admitted (null is absent); SHA-256-form `peers` → `400 unsupported_key_type`; a well-typed grant
exceeding the caller → `403 scope_exceeds_authority` (control: the bound still runs).
**PLANTS:** M1 readability after the subset bound (ill-typed rows go `403`); M2 readability skipped for one dimension
(its rows go `403`/`200`); M3 null treated as ill-typed (the null row goes `400`).

### Q-5 — an invalid path before establishment is `400 invalid_path` (P-5; operator accepted)

**RULE.** A pre-establishment non-connect EXECUTE whose canonicalized path fails `validate_absolute_path` →
`400 invalid_path`, evaluated before authentication and before the foreign-namespace row. On an ESTABLISHED
connection nothing changes: `verify_request` first (`401` stays `401`), then `invalid_path`. §6.5's chain gains the
same arm after canonicalization and before the local-peer test.

**EVIDENCE:** pre-est `/foo/system/tree` → `400 invalid_path`; pre-est Ed25519-SHA-256-form first segment →
`400 invalid_path`; pre-est own-namespace path → `401 authentication_failed`; pre-est canonical foreign →
`400 invalid_request`; established, bad signature, invalid path → `401`; established, valid, invalid path →
`400 invalid_path`.
**PLANTS:** P5a the invalid-path test below the verdict on pre-est (row 1 goes `401`); P5b the pre-est arm also applied
established (the bad-signature row goes `400`).

### Q-6 — the `invalid_request` / `non_canonical_ecf` line is RFC 8949 well-formedness (P-6)

**RULE.** NOT well-formed → `400 invalid_request`: truncated (including after a tag head), additional-information
28–30, a two-byte simple value below 32 (`f8 00`…`f8 1f`), a stray break `0xff`. Well-formed but not ECF →
`400 non_canonical_ecf`, correlated by `request_id` when the frame decoded: a tag, an indefinite length, a
non-minimal head, a non-shortest float, a non-canonical NaN, keys out of order, **duplicate keys**, **invalid UTF-8
in a text string**, **`undefined` (`f7`)**, any unassigned simple value (`e0`–`f3`, `f8 20`–`f8 ff`).

**EVIDENCE:** one frame per member above, each asserting its code; the `non_canonical_ecf` rows also assert the
response carries the frame's `request_id`.
**REPORT (arch asks this explicitly):** can the peer's decoder distinguish invalid UTF-8 from a malformed frame? If it
cannot without a second pass, say so and say what the second pass costs — that is evidence for the other line.
**PLANTS:** E1 invalid UTF-8 → `invalid_request` (its row goes red); E2 `undefined` admitted; E3 a two-byte simple
below 32 → `non_canonical_ecf`.

### Q-8 — the policy path's Base58 form is a peer-id (P-8)

**RULE.** `configure`'s `peer_pattern` is exactly one of §6.2's three forms (`default`, the hex form, a Base58
peer-id). A Base58 value that decodes but is not `is_canonical_peer_id` → **`400 unsupported_key_type`**; anything
that is none of the three forms (a partial prefix, a `/`, the empty string, Base58 that does not decode) →
**`400 invalid_request`**. Never emit `invalid_peer_pattern` (defined in no spec).

**EVIDENCE:** canonical Ed25519 → admitted; Ed25519 SHA-256 form → `400 unsupported_key_type`; `0x00`-keyed decoding
Base58 (go's fixture) → `400 unsupported_key_type`; `00abc*`, `a/b`, `""` → `400 invalid_request`; `default` and a
valid hex form → admitted.
**PLANTS:** P8a accept a decoding non-canonical form (row 2 goes 200); P8b the old code (`invalid_peer_pattern`).

### Q-4 — the initiator checks the response `hello` (P-4)

**RULE.** Where the peer has an initiator (the outbound dialer behind `--validate` / `dispatch-outbound`, or any other
dial path): a response `hello` failing §3.8's declarations — missing `timestamp` is the driven case — → the handshake
has failed: close, send no coded frame, surface the failure to the caller of the dial.

**EVIDENCE:** an in-process/loopback responder whose response `hello` omits `timestamp` → the dial fails and the
connection closes; the same responder with `timestamp` → the dial succeeds (control).
**PLANTS:** I1 no check (the omit row succeeds).
If a peer has no initiator at all, record that with the grep that proves it and mark the item `not built — no
initiator`.

### Q-R — reconciliation after the first port (2026-10-03)

The first port left the five answering eight inputs differently, and turned up three cohort-wide defects. Each row
below is ONE reading for all five. The basis is the `.23` grant type (§3.6): on `system/capability/grant-entry`,
`handlers`, `resources` and `operations` are **required**; `peers`, `constraints` and `allowances` are **optional**;
on `path-scope`/`id-scope`, `include` is required and `exclude` optional; and §1 makes a present `null` on an
**optional** field absent. The proposal's null-as-absent sentence for `constraints`/`allowances` is that rule
applied, so it generalises to every optional field and to nothing required.

| id | input | answer, all five | was |
|---|---|---|---|
| R1 | `peers: null` (also `exclude: null`) | **absent** → `peers` takes its default; mint admits; dispatch reads the default | go absent; haskell/swift/ocaml unreadable (400) |
| R2 | `operations` / `handlers` / `resources` **null or missing** | unreadable: mint `400 invalid_request`; at dispatch the grant satisfies nothing | null → 400 on most; missing → read as empty and minted (go, haskell, ocaml by code read) |
| R3 | a grant element that is not a map (`grants: [7]`); `grants` absent or not an array | `400 invalid_request` at `configure`/`request`/`delegate` | haskell minted; go/haskell/ocaml minted an empty token for a non-array; swift `400 bad_request` (a code in no spec) |
| R4 | one request with an unreadable dimension AND a non-canonical `peers` value | `400 invalid_request` (readability first, then the `peers` form test, then the subset bound) | lean/haskell/ocaml already; confirm go/swift |
| R5 | a Base58 `peer_pattern` that decodes canonically but is shorter than 46 chars | `400 invalid_request` (it fails `is_peer_id`, so it is none of the three forms). The hex test runs FIRST, so a string that is a valid hex form is the hex form | swift `unsupported_key_type`; lean/ocaml `invalid_request` |
| R6 | a grant with ANY unreadable dimension, at a dispatch that never consults that dimension (go's input: `{handlers:{include:["*"]}, operations:{include:["*"]}, resources: 7}`, EXECUTE with no `resource`) | **satisfies nothing** (the proposal's prose — *"a grant whose scope in any dimension is unreadable satisfies no dispatch"* — over its pseudocode, which only checks inside `matches_scope`). Readability is checked per grant up front | go refuses; others unmeasured |
| R7 | a delegation chain whose child (or parent) link carries an unreadable grant | `scope_subset` **fails** (proposal: *"an unreadable scope on either side fails the subset test"*), so the chain does not verify. Do not drop the grant and continue | ocaml drops and verifies; others unmeasured |
| R8 | a **signed** non-connect EXECUTE on a connection that never completed the handshake | **`401 authentication_failed`** (§4.2's third pre-authorization rule; §4.7's 0.8.2.5 note; `.23` text, not the proposal). Q-5's invalid-path row and the foreign-namespace row still answer first. A pre-existing defect: go, haskell, ocaml serve it (200/404) | measure lean, swift |

**Not reconciled here, reported as unsure:** the hex-form length (haskell now also accepts 98-char SHA-384 hex; the
others pin 66), and the hex/Base58 alphabet overlap (a string valid in both encodings; the hex test going first
settles a 66-char lowercase string).

**EVIDENCE:** one row per R-id, driven over the wire where the answer is a wire answer, plus the antecedent control
(the same request with the defect removed is admitted). **PLANTS:** R1p null `peers` read as unreadable; R2p a missing
required dimension read as empty; R6p readability checked only inside matching; R7p drop-and-continue in the chain;
R8p serve a signed pre-handshake EXECUTE. Each must turn its own rows red.

## Apply order

Q-7 probe → Q-7 → Q-3 → Q-2 → Q-5 → Q-6 → Q-8 → Q-4, then Q-R after all five report. Each peer's work stays inside
`protocol-generator/<peer>/`.

## Rules for the porter

- **Plants never touch the working tree in place without a per-run backup.** Backup lives in
  `output/scratch/<peer>-<item>-<random>/` (or plant in a scratch COPY of the peer); a revert verifies the sha256 of the
  restored file against the pre-plant copy before writing it. (`memory/CONTROLS-AND-PLANTS.md`, 2026-10-02.)
- **Raise the unit-count floor in `run-s2.sh` (and the selftest floor where the peer has one) in the same change as
  the tests**, with a dated line naming the items.
- **Do not run the census.** One census at a time; the coordinating session runs it after all five land.
- **Do not edit `spec-data/`, `reference/`, the oracle, or anything outside the peer's directory.** Do not commit.
- A reading the text does not settle is a finding, not a choice: record it under the peer's SITES with the input.

## Done means

Every item on all five, each with its own unit gate and every plant caught; `run-s2.sh` and `run-s3.sh` green; the
pinned census on all five with the P/W/F/S breakdown and the `budget_exhausted` grep, every moved check attributed;
the report to arch marks each P-item built / amended-because / not built.

## SITES

_Filled per peer by the porter, then by the coordinating session._

### swift

_Porter, 2026-10-03. All seven items BUILT; no `amended-because`. Plants each in a fresh scratch COPY
(`output/scratch/swift-<item>-<plant>-<random>/`, the working tree never planted); the unplanted tree is green.
`run-s2.sh` OK — **243 XCTest cases, 0 failures (floor 221 → 243)**, ECF corpus 71/71; `run-s3.sh` smoke 11 pass / 0 fail._

- **Q-7 PROBE (unchanged peer, scratch copy, real `Server` + raw socket):** the 20 000-deep frame (`0x81`×20 000, `0x00`;
  20 001 B) and the ~16 MiB frame (`0x81`×16 777 215, `0x00`; admitted by `Wire.maxFrame` = 64 MiB) → each **coded refusal
  `400 invalid_request`, uncorrelated**; no crash, no drop; a following hello on the SAME connection → 200, and on a new
  connection → 200. Swift was NOT crashable here: the 0.8.3.23 sweep's pass 1 (`CBOR.Liberal`) already carried a depth
  check. What the probe found was the COUNT: both walks counted every item, outermost at 0, against `> 64`, so a frame of
  **65 nested containers was admitted (200) when its innermost container was empty** and refused when it held a scalar
  (input: a hello whose `params.data.xdeep` is 60 nested arrays, innermost `[]` — total depth 65 → 200). Plant N1 (no
  bound) **crashes the process (SIGSEGV)** on the 20 000 / 16 MiB rows: the bound is load-bearing.
- **Q-7 built.** `CBOR.maxReceivedDepth = 64` (`Sources/EntityCoreProtocol/CBOR.swift`, the one declaration; the old
  `Decoder.maxDepth` deleted); checked at a container head (array, map, tag) BEFORE its contents are walked in
  `CBOR.Liberal.item` (pass 1, also the walk behind `Wire.salvageRequestID`) and `CBOR.Decoder.decodeItem` (pass 2);
  pass 3 re-encodes a value pass 2 bounded. `.limitExceeded` → `400 invalid_request` (`Wire.preAdmissionRefusal`
  default arm, unchanged), uncorrelated (the id is not recoverable without walking past the bound). Tests
  `DepthBoundTests.swift` (5): depth 64 admitted at two positions (unknown envelope key — outside every hash — and hello
  params) × scalar/empty innermost + the peer's own handshake and `request` mint round-trip; depth 65 ×4 and 64 tag heads
  → 400 + same-connection hello 200; 20 000-deep (bare and in an envelope) and ~16 MiB → 400 + same-connection 200; every
  walk asked alone (pass 1, pass 2, `decode`, salvage, maps, tags). Plants: **N1** → 5 failing rows + crash; **N2** (pass
  1 unbounded) → the pass-1/maps/tags unit rows + the tag row + crash on 16 MiB; **N3** (bound 4) → every positive row.
- **Q-3 built.** `PeerID.declaredCanonicalHashType` / `PeerID.hasDeclaredForm` (`PeerID.swift`; §1.5's table whole:
  `0x01 0x04 0x09 0x0A` → `0x00`, `0x02 0x03 0x05–0x08 0xFE` → `0x01`); `Capability.nonCanonicalPeerSegment`
  (`Capability.swift`) now = decodes ∧ declared ∧ `hash_type ≠ declared`, and does not call `isCanonicalPeerID`
  (`PeerID.canonicalHashType` / `isCanonical` unchanged). Feeds `validateAbsolutePath`, `pathFlexOK`, `dispatchInner`.
  Tests `PathGuardTests.swift` (4): rows (a) go fixture, (b), (c) `0x04/0x01`, (c′) `0x08/0x00`, (d) `0x0B/0x00,0x01,0x07`,
  (d′) `0xF0/0x00`, (e) `0xFE/0x00` refuse · `0xFE/0x01` pass, (f) canonical Ed25519, (f′) `0x02/0x01` — each asked of
  `validateAbsolutePath`, `pathFlexOK` and over the wire (pass → foreign `400 invalid_request`, refuse → `400
  invalid_path`), plus `is_canonical_peer_id` unchanged. Plants: **Q3a** → (a), (d)×3, (d′), (e-pass); **Q3b** → (b),
  (c), (c′), (e-refuse); **Q3c** → (c), (c′), (e-refuse) — all three surfaces.
- **Q-2 built** (configure + request; **`delegate` is `501` on this peer**, v1 self-attenuation only — pinned by a row,
  no delegate mint exists). `Capability.mintReadabilityRefusal` (`PeerScope.swift`), called first in
  `capabilityRequest` and `capabilityConfigure` (`PeerCapabilityHandler.swift`), then `mintPeersRefusal`
  (`unsupported_key_type`), then the subset bound. BEFORE (driven): ill-typed dimension / non-map extras at `request` →
  `403 scope_exceeds_authority`; at `configure` (no subset bound here) → **stored, 200**. Tests
  `MintReadabilityTests.swift` (4), all over the wire: the 9 recipe rows + not-a-map grant, `operations: null`, a scope
  with no `include`, `constraints: null` / `allowances: null` / `exclude: null` admitted, SHA-256 peers →
  `unsupported_key_type`, a second-grant-unreadable row, at both ops; `403` control at `request` and ill-typed-AND-
  exceeding → 400; delegate 501; P-1 clause rows. `ConstraintAllowanceTests`' mint helper now expects 400 for a child
  non-map extras (was 403). Plants: **M1** → 11 `request` rows + the ordering row go 403; **M2** (skip `operations`) →
  its 5 rows ×2 ops (403 / 200); **M3** → the 4 null rows go 400.
- **Q-1 re-confirmed** (null extras absent, absent dimension default, present non-map unreadable — existing rows). Two
  `scope_readable` clauses this peer read differently, now aligned to the pseudocode in `Capability.Scope.from`:
  `exclude: null` was UNREADABLE (now readable = absent); a scope map with NO `include` read as an empty include (now
  unreadable). Neither was a fail-open.
- **Q-5 built.** `dispatchInner` (`Peer.swift`): `!sess.established && !pathValid` → `400 invalid_path` before the
  foreign-namespace gate and the verdict; established order unchanged. Tests `InvalidPathPreAuthTests.swift` (2):
  pre-est raw socket `/foo/…`, `./…`, `*/…`, SHA-256 form (local and foreign key) → 400 invalid_path (correlated);
  own namespace (absolute and relative) → 401 authentication_failed; canonical foreign → 400 invalid_request;
  established: bad signature ×2 paths → 401, unauthenticated → 401, valid → 400 invalid_path. Plants: **P5a** → the 5
  pre-est invalid rows go 401; **P5b** → the bad-signature and unauthenticated established rows go 400.
- **Q-6 built.** One member moved: **invalid UTF-8** (was `invalid_request` uncorrelated). `CBOR.Liberal.item` no
  longer refuses it (a non-UTF-8 text is returned as `.bytes`, so a salvaged `request_id` is never a lossy
  re-spelling); pass 2's `.invalidUTF8` is rewrapped `.nonCanonicalECF` by `CBOR.decode`. Every other member already
  sat on its side. Tests `WellFormednessLineTests.swift` (2): 22 wire frames (8 not-well-formed, 14 not-ECF incl. two
  invalid-UTF-8 shapes, `f7`, `e0`, `f3`, `f8 20`, `f8 ff`), each code asserted, every `non_canonical_ecf` row
  correlated, every row followed by a same-connection hello → 200; a codec table. `NonCanonicalECFTests` wire + codec
  invalid-UTF-8 rows inverted. Plants: **E1** → both wire UTF-8 rows + 3 codec rows; **E3** → `f8 00`/`f8 1f` wire +
  codec; **E2 (pass 2 reads `f7` as null) SURVIVES, by construction**: the value model has no `undefined`, so pass 3's
  re-encode compare (`f6` ≠ `f7`) still refuses it `non_canonical_ecf`; **E2a** (E2 + compare dropped) → the `f7` codec
  row and the wire row (`400 hash_mismatch`). **REPORT for arch: YES, this decoder tells invalid UTF-8 from a malformed
  frame with no second pass** — the string's declared length is checked against the bytes remaining (truncation
  decided) before its bytes are inspected, so validity is a local predicate over bytes in hand; cost zero.
- **Q-8 built.** `Capability.policyPeerPatternRefusal` (`PeerScope.swift`), called by `capabilityConfigure` for
  anything not `default` / 66-hex; `invalid_peer_pattern` no longer emitted. BEFORE: decoding non-canonical → stored
  200; the rest → `invalid_peer_pattern`. Tests `PolicyPatternTests.swift` (1, 13 wire rows). Plants: **P8a** → SHA-256,
  go fixture, `0xFE/0x01` rows 200; **P8b** → the 6 invalid_request rows (`invalid_peer_pattern`) + the 3 unsupported rows (200)
  (plant run before the short-Base58 row was added; that row is pinned by the unplanted run only).
- **Q-4 built.** Initiator = `PeerClient.handshake` (`PeerClient.swift`; the only dial path — `dispatch-outbound`
  originates over the inbound connection, no handshake). New `PeerClient.helloResponseDefect` (§3.8 membership:
  hello type, decoding `peer_id`, `nonce`, non-empty text `protocols`, uint `timestamp`, optional lists typed);
  on a defect: `connection.close()`, no frame, throw `HandshakeError.helloResponseRejected`. Tests
  `InitiatorHelloTests.swift` (4): raw loopback responder omitting `timestamp` / text `timestamp` → dial throws, the
  responder's next read is the close; with `timestamp` → the initiator's next frame is `authenticate`; full handshake
  against a real `Server`; predicate rows. Plant **I1** → the omit row (dial proceeds to `authenticate`).
- **Findings (with input):**
  1. *Unsure / reading — Q-8:* `is_canonical_peer_id` judges key_type/hash_type only, so a SHORT Base58 value passes it
     (input `Base58([0x01,0x00,0xAA,0xBB])`). This peer additionally requires `is_peer_id`'s ≥ 46 floor for the Base58
     form and answers the input `400 unsupported_key_type` (pinned by a row). The text does not say whether §6.2's
     Base58 form carries the floor, or which code a decoding-but-short value takes.
  2. *Unsure / reading — Q-2:* a requested grant that is NOT A MAP (`grants: [7]`) has no dimensions to be unreadable;
     this peer answers `400 invalid_request` (unreadable in every dimension). Also a present `null` DIMENSION
     (`operations: null`) is read as a present non-map (unreadable → 400), unlike `constraints: null` (absent).
  3. *Spec gap (P-1 text):* `scope_readable`'s `scope.include is not an array → false` makes an absent `include`
     unreadable; this peer now does so literally (input `{operations: {exclude: ["delete"]}}` → mint 400, dispatch
     deny). Flagged because it is a behaviour change from an empty include, though never a fail-open.
  4. *Impl observation, not touched:* `request` with `grants` absent or not an array answers `400 bad_request`, a code
     not in §3.3's 400 enumeration; and `configure` runs no subset bound at all (stores any well-typed policy) — so the
     Q-2 `403` control row exists at `request` only.
  5. *Plant note — E2:* not plantable as a single defect here (see Q-6); arch's §P-6 point stands — admission of `f7`
     depends on the decoder's in-memory representation.

### lean

_Porter, 2026-10-03. All edits inside `protocol-generator/lean/`. Plants ran in scratch COPIES of the peer
(`output/scratch/lean-<item>-<random>/<plant>/lean`, built and run there; the working tree was never planted). Every
unplanted run green: `run-s2.sh` 71/71 corpus · selftest **725 pass · 0 fail (of 725)** · proofs **44 graded**, standard
axioms only (`PROOF_FLOOR` unchanged); `run-s3.sh` 725/0. Selftest floor (`selftest-floor.sh`) **549 → 725** with a dated
line naming the items. Rows below are `Selftest.lean` names, prefixed `P-<n>`._

- **Q-7 — built.** **Probe on the UNCHANGED peer** (real `host` binary, `--port`, Python client, same container):
  (a) `0x81`×20 000 `0x00` → `400 invalid_request` uncorrelated, same connection and a new one then served; a canonical
  EXECUTE whose `params.data.x` nests 20 000 deep → ADMITTED (walked in full; `401` correlated); 100 000 deep → `400`,
  survived; **`0x81`×1 000 000 `0x00` (1 MB) and the ~16 MiB nest (= `maxFrame`, admitted by the frame limit) → the HOST
  PROCESS ABORTED: "Stack overflow detected. Aborting.", exit 134, connection closed with no coded frame, every later
  connect refused.** ⛔ **impl bug: a live §4.10 violation at `.23`, pre-authentication, remote.** Sites:
  `Codec.maxNestingDepth := 64` (the one named constant, `Codec/CBOR.lean`); `liberalItem`/`liberalArray`/`liberalMap`
  (pass 1 = the well-formedness walk AND the salvage walk) and `decodeItem`/`decodeArray`/`decodeMap` (the strict
  canonical-form walk) each carry a depth and refuse an array/map/tag head at level > 64 before reading under it; the
  re-encode compare and every later walk read a `Value` those bounded. New `CodecError.tooDeep` (`isTooDeep`; NOT the
  non-canonical class) → `PreAdmission.malformed` → `400 invalid_request`, uncorrelated (the id is never recovered past the
  bound — salvage stops too). Rows: `q7CodecRows` 12 (bound = 64; 64 arrays / 64 maps decode; 65 refused; a tag head is a
  level at 64/65; 20 000 refused by decode, by pass 1, by salvage and by the strict walk each on its own; not the
  non-canonical class) + `q7Wire` 6 over `serveConnection` (canonical hello; hello at frame depth exactly 64 → 200; 65 →
  400 uncorrelated; bare 20 000; hello with params 20 000 deep; the 1 000 000-deep frame — each refusal followed by a
  hello on the SAME connection → 200 AND a fresh connection → 200). Re-probe of the changed host: 1 MB, 4 MB and 16 MiB
  all `400 invalid_request`, host alive. Plants: **N1** (no bound) → selftest ABORTS (exit 134, the 1 000 000 row); N1b
  (N1 minus that row) → 10 red (both 65-deep wire/codec rows, the 20 000 hello row, all walk rows); **N2** (bound in the
  strict walk only) → ABORTS (exit 134); N2b (minus the 1M row) → 5 red (pass-1 + salvage + tag-level codec rows; the 65
  and 20 000 hello rows go CORRELATED); **N3** (bound 4) → 59 red incl. every positive control. All caught.
- **Q-3 — built.** `PeerId.declaredCanonicalHashType` (§1.5's table as declared: `0x01`–`0x0A`, `0xFE`),
  `hasDeclaredForm`, `nonDeclaredFormSegment` (`PeerId.lean`); `Capability.validateAbsolutePath` and
  `Capability.nonCanonicalPeerSegment` (→ `Peer.pathFlexOk`) now ask `nonDeclaredFormSegment`, never
  `isCanonicalPeerId`; `canonicalHashType`/`isCanonicalPeerId` unchanged. Rows `q3Cases` 39: 5 predicate rows (fixture
  decodes `0x00`/`0x38`; every table segment passes `is_peer_id`; declared set exact; `isCanonicalPeerId` unchanged on
  `0xFE/0x01` and the fixture) + 11 segments × (`validate_absolute_path`, `pathFlexOk`) + 11 wire rows (signed EXECUTE at
  `/{seg}/system/validate/echo`: pass → `400 invalid_request` foreign namespace, fail → `400 invalid_path`) + local 200.
  Segments: (a) fixture, (b) Ed25519 SHA-256, (c) `0x04/0x01`, `0x09/0x01`, `0x05/0x00`, (d) `0x0B` × `0x00`/`0x01`/
  `0x38`, (e) `0xFE/0x00` refuse, `0xFE/0x01` pass, (f) canonical. Plants: Q3a (literal guard) → 15 red ((a), (d)×3,
  (e-pass) at all three sites); Q3b (no guard) → 18 ((b), (c)×3, (e-refuse) + 3 older R-u (7)); Q3c (allocated only) →
  12 ((c)×3, (e-refuse)). All caught.
- **Q-1 re-confirm + Q-2 — built.** P-1 re-confirm found **two fail-closed divergences** from `scope_readable` in
  `Capability.scopeWellTyped` (the one dispatch predicate): an ABSENT `include` read as readable-empty, a PRESENT `null`
  `exclude` read as unreadable. Aligned to the proposal's predicate (`scopeReadable` = `scopeWellTyped`, one predicate
  at every matcher and at mint), and `parsePeersScope`/`mintPeersRefusal` read a null `exclude` as absent. No allow
  answer changed except `exclude: null` (now admitted, per P-1). P-2: `Peer.mintReadabilityRefusal` (every dimension
  `scopeReadable`; `peers` elements `*` or DECODING; `constraints`/`allowances` absent, null or a map) runs first in
  `mintBounded` (request + delegate) and in `configure`, BEFORE `mintPeersRefusal` (`unsupported_key_type`) and the
  subset bound. Rows `q2Cases` 49: 3 ops × (10 ill-typed → `400 invalid_request` + null constraints/allowances → 200 +
  `exclude: null` → 200 + SHA-256 `peers` → `400 unsupported_key_type`) + request/delegate well-typed excess → `403
  scope_exceeds_authority` + 3 rows through the real `dispatch` (signed `request`) + P-1 re-confirm 5 at the three
  dispatch sites (null exclude allows; no include denies; `peers` absent → default local allows; `peers: 7` and
  `peers: null` deny). **`configure` has no subset bound in this peer** (stores policy), so its 403 control does not
  exist. Re-pinned (not counted): 4 CA mint rows (child constraints/allowances not a map: 403 → `400 invalid_request`).
  Plants: M1 (after the bound) → 21 red (request/delegate ill-typed rows go 403 — the `peers` non-map/`foo/*` rows stay
  400, `mintPeersRefusal` still runs first); M2 (skip `operations`) → 13 (configure 200, request/delegate 403); M3 (null
  constraints ill-typed) → 8. All caught.
- **Q-5 — built.** `Peer.dispatch`: after `dispatchPath`, `addr = none && !conn.established` → `400 invalid_path`,
  before the foreign-namespace gate and before `verifyRequest`; established keeps verify-first, then `invalid_path`.
  Rows `q5Cases` 20, all over a socket served by `serveConnection`: pre-est unsigned AND signed at `/foo/system/tree`,
  an Ed25519 SHA-256-form first segment, `./…` → `400 invalid_path` (6); pre-est own namespace → `401`; canonical
  foreign → `400 invalid_request`; go's fixture → `400 invalid_request`; hello + signed authenticate on the socket
  (antecedent); established unsigned and wrong-key-signed → `401`, established valid → `400 invalid_path` (9); own
  namespace → 200. Re-pinned (not counted): RZ R1's 3 unsigned pre-est rows (401 → `400 invalid_path`). Plants: P5a →
  6 red (3 P-5 + 3 RZ R1); P5b → 6 red (the established unsigned + wrong-key rows go 400). Caught.
- **Q-6 — built (one change: invalid UTF-8).** `undefined`, every unassigned simple, duplicate keys etc. were already
  `non_canonical_ecf` correlated (R-x). Invalid UTF-8 moved: `Codec.liberalText` (pass 1 no longer refuses it — and
  returns such a payload as BYTES so salvage never correlates by a mangled id), `liberalChunks` no longer checks a
  chunk's UTF-8, `CodecError.isNonCanonical` now includes `.badUtf8`. Rows: `q6Wire` 18 (truncated after a tag head ×2,
  AI 29/30/28-on-a-map, `f8 00`, `f8 1f`, stray break ×2 → `invalid_request`; `e0`, `f3`, `f8 20`, `f8 ff`, `f7` in the
  envelope, invalid UTF-8 ×4 incl. overlong, surrogate and `root.type` → `non_canonical_ecf` with the frame's
  `request_id`; every row then a hello on the same connection → 200) + `q6CodecRows` 18 (8 non-canonical incl. invalid
  UTF-8 as a map key and inside an indefinite text, 7 does-not-decode incl. "invalid UTF-8 but truncated", the strict
  pass names `undefined` and invalid UTF-8, salvage reads bad UTF-8 as bytes). Re-pinned (not counted): R-x's invalid
  UTF-8 wire row (→ `non_canonical_ecf` correlated) and codec row (moved to the non-canonical list). **REPORT: yes, this
  decoder tells invalid UTF-8 from a malformed frame with NO second pass** — pass 1 has already read the text item's
  head, its length and its complete payload when it validates the bytes, so a UTF-8 failure is classified at that
  item; a truncated payload is caught first by the length check (`63 ff 61` → does-not-decode). The cost is one UTF-8
  validation per text item in pass 1, which this peer already paid; pass 2 repeats it (it did before). Plants: E1
  (pass 1 refuses invalid UTF-8) → 12 red; **E2 (`undefined` admitted by the strict pass) → only "the STRICT pass names
  undefined"** — the re-encode compare still refuses `f7` on the wire (`null` re-encodes `f6`); E2a (E2 + no compare) →
  7 incl. both `f7` wire rows; E3 (`f8` < 32 non-canonical) → 4. All caught.
- **Q-8 — built.** `Peer.peerPatternRefusal` (called first in `configure`): `default` / 66-char lowercase hex /
  `is_peer_id` ∧ `is_canonical_peer_id` → ok; decodes but not canonical → `400 unsupported_key_type`; else → `400
  invalid_request`; `invalid_peer_pattern` no longer emitted (it was the old refusal; a decoding SHA-256-form pattern
  was STORED before). Rows `q8Cases` 14: canonical, `default`, hex → 200; SHA-256 form, go's fixture, `0xFE/0x01` →
  `unsupported_key_type`; `00abc*`, `a/b`, `""`, non-decoding Base58 (unterminated varint, ≥ 46 chars), `/{peer}/x` →
  `invalid_request`; `invalid_peer_pattern` never emitted; the refused entry not stored; antecedent. Plants: P8a → 4
  red; P8b (old code) → 10. Caught.
- **Q-4 — NOT BUILT: no initiator.** `grep -rn tcpConnect src Host.lean` → only the `@[extern]` declaration in
  `Net.lean`; no `src/` or `Host.lean` code dials, and no `src/` code builds a `system/protocol/connect` EXECUTE (the only
  `makeExecute … "system/protocol/connect"` sites are in `Selftest.lean`). `dispatch-outbound` uses the reentry seam on
  the ACCEPTED connection (`Transport.outboundWithin`), never a handshake.

**Findings (lean):**
1. ⛔ **impl bug (Q-7, `.23`):** the unchanged peer's host aborts on a 1 MB `0x81`×1 000 000 frame and on the
   ~16 MiB nest (stack overflow, exit 134, pre-auth) — a live §4.10/§4.9 violation, fixed by Q-7.
2. **unsure (Q-2 order):** a grant with an unreadable dimension AND a decoding non-canonical `peers` value (e.g.
   `{operations: 7, peers: {include: [<Ed25519 SHA-256>]}}`) — the text does not order `400 invalid_request` against
   `400 unsupported_key_type`; lean answers `invalid_request` (readability over the whole grant first). Same within
   `peers`: `include: ["<SHA-256 form>", "foo"]` → `invalid_request` here (it was `unsupported_key_type` before).
3. **unsure (Q-8):** a Base58 value that decodes AND is canonical by its key/hash type but is shorter than `is_peer_id`'s
   46 chars (a short digest) — lean answers `400 invalid_request` (not the peer-id form), not `unsupported_key_type`
   nor admitted. Also the hex form is pinned to 66 chars (the one format computed here), though §6.9a.1 says impls MUST
   NOT assume a fixed length — pre-existing, not changed.
4. **P-1 re-confirm divergences** (see Q-2): absent `include` / null `exclude`, both fail-closed; aligned.

### haskell

_Porter, 2026-10-03. All under `protocol-generator/haskell/`. Plants run in a scratch COPY
(`output/scratch/haskell-<item>-<random>/protocol-generator/haskell`, rsynced from the clean tree per plant, the working
tree's sha256 over `src/ app/ test/ *.cabal` asserted unchanged before and after every run; runner
`output/scratch/haskell-plants/plant.py`). Unplanted copy green before every plant set. `run-s2.sh` floor 399 → **462**
(dated line in the script); `./run-s2.sh` **462 examples, 0 failures, 0 pending**; `./run-s3.sh` **smoke 16/16**. No
census run. New shared test module `test/WireHarness.hs` (listening peer, raw-frame send, a real hello + authenticate
over the socket, signed EXECUTE frames)._

**Q-7 — built.** PROBE on the UNCHANGED peer (the real `host` binary, 4 GiB/0-swap cap): (a) 20 001-byte frame
(`0x81`×20 000 + `0x00`) → **coded `400 invalid_request`, uncorrelated** (nothing to correlate), a hello on the same
connection → 200, a fresh connection → 200, process alive — **no crash, no drop**. (b) 16 777 211-byte nest (admitted by
the 16 MiB frame limit) → **the same coded 400**, same-connection hello 200, alive — but only after **~8 s and a 3.1 GiB
resident peak** (VmHWM 3 263 824 kB) under the 4 GiB cap: no §4.10 crash at this cap, but the sender chose the cost (GHC's
heap-allocated stack absorbed 16 M recursion levels in three walks). AFTER the fix: (a) and (b) both < 1 s, VmHWM 21 MB /
78 MB. Sites: `src/EntityCore/Codec/CBOR.hs` — `maxReceivedDepth = 64` (the one named constant), `openLevel`, depth
threaded through `liberalItem`/`liberalPair` (the well-formedness pass AND the salvage walk `decodeSalvage`) and
`decodeItem`/`decodeArray`/`decodeMap` (the strict pass); array, map and tag heads each count one level; new test-only
`decodeStrictWalk`; `Codec/Error.hs` `TooDeep`; `Wire.hs` `preAdmissionRefusal` maps `TooDeep` → `400 invalid_request`
explicitly. A too-deep frame is never correlated (the bounded salvage walk refuses it too). Test `test/DepthBoundSpec.hs`
(5): constant + mapping; every walk alone × 8 rows (64/65/20 000 arrays, 63/64/65 maps, a tag as level 65, interleaved
65); wire positive control (own hello, and a hello nested to EXACTLY 64 → 200); wire bound+1 (65) → 400 + same-connection
hello 200; wire 20 000-deep → 400 + same-connection hello + fresh-connection hello. Plants: **N1** (no bound) → walks +
bound+1 rows red (the 20 000 wire row stays green — this peer does not crash without the bound, see the probe); **N2**
(bound only in the strict decoder, not in `liberalItem`) → the walks row (its `decodeSalvage` cells); **N3** (bound 4) →
the positive control + 19 others (corpus loading included). All caught.

**Q-3 — built.** `src/EntityCore/PeerId.hs`: new `declaredCanonicalHashType` (§1.5's canonical-form table read whole:
0x01→00, 0x02/03→01, **0x04→00**, 0x05–0x08→01, **0x09/0x0A→00**, 0xFE→01) and `hasDeclaredForm`; `isCanonicalPeerId`,
`allocatedKeyType`, `canonicalHashType` unchanged. `src/EntityCore/Capability.hs` `nonCanonicalPeerSegment` (the guard
under `validateAbsolutePath`, the dispatch foreign-namespace skip and `pathFlexOk`) now decodes and compares against the
declared form; it no longer calls `isCanonicalPeerIdT`. ⚠ Note: the old `canonicalHashType` answers `0x01` for every
non-Ed25519 code, which is WRONG for 0x04/0x09/0x0A — harmless where it is used (allocated codes only), but a guard built
on it would refuse the canonical identity form of those three; the table function exists so it is not. Test
`test/DeclaredFormSpec.hs` (19): fixtures; `has_declared_form` = exactly 0x01–0x0A, 0xFE over 0..300;
`is_canonical_peer_id` unchanged; rows (a)–(f) (with (d) at ht 0x00 and 0x01) at `validateAbsolutePath` AND over the
wire on an established connection (signed, fully granted `get /<seg>/system/tree`: pass → `400 invalid_request` foreign
namespace, refuse → `400 invalid_path`). Plants: **Q3a** → (a), (d)×2, (e-pass) red at both layers (8); **Q3b** → (b), (c),
(e-refuse) + 3 older OneFormSpec (7) rows (9); **Q3c** → (c), (e-refuse) at both layers (4). All caught.

**Q-2 — built (P-1 re-confirm amended two readings).** `src/EntityCore/Peer.hs`: new `mintReadabilityRefusal` (per grant:
each present dimension `Cap.scopeWellTyped` and, for `peers`, every element `*` or DECODING; `constraints`/`allowances`
present, non-null, non-map) runs FIRST in `mintBounded` (request + delegate) and in `configure` (after the peer_pattern
check), before `mintPeersRefusal` (unchanged → `unsupported_key_type`) and before the subset bound.
`src/EntityCore/Capability.hs` `scopeWellTyped` (dispatch, chain walk and mint all read it) is now exactly
`scope_readable` minus its peers clause: an ABSENT `include` is unreadable (was readable, granting nothing), a `null`
`exclude` is readable as `[]` (was ill-typed, the grant satisfied nothing); `parsePeersScope` reads a null exclude as `[]`.
Both were fail-closed before, neither was the text's reading. BEFORE (plant with the guard off): `configure` STORED every
ill-typed row at **200** (non-map operations/handlers/resources/constraints/allowances, exclude:"delete", include:[7]) —
policy no receiver can read; `request`/`delegate` answered **403** for all of them; with the old `scopeWellTyped`, a
requested `operations` with no include MINTED **200** at all three ops. Re-confirmed with existing rows: null
`constraints`/`allowances` absent (ConstraintAttenuationSpec null rows), absent dimension → default, present non-map →
unreadable (IllTypedScopeSpec, AttenuationTypedSpec). Test `test/MintReadableSpec.hs` (4): over the wire, established, at
configure (16 rows), request (17), delegate (17, authored by and connection authenticated as the peer's own identity —
delegate is same-peer-only here): the 9 recipe ill-typed rows → 400 `invalid_request`, include-absent and `operations:
null` → 400, `constraints: null`/`allowances: null`/`exclude: null` → 200, SHA-256-form `peers` → 400
`unsupported_key_type`, the caller's own grant → 200, and (request/delegate) a well-typed excess → 403
`scope_exceeds_authority`; plus one dispatch row (null exclude serves 200, include-absent 403). Amended in place:
`AttenuationTypedSpec` mint row (403 → 400), `ConstraintAttenuationSpec` mint rows (a non-map on the REQUESTED side → 400;
on the caller's side still 403). `configure` has **no subset bound in this peer** (no 403 control there). Plants: **M1**
(readability after the bound) → request/delegate wire rows + the 2 amended rows; **M2** (operations skipped) → all three
ops + AT row; **M3** (null ill-typed) → all three ops + CA null rows; **P1-old** (old `scopeWellTyped`) → all three ops +
the dispatch row. All caught.

**Q-5 — built.** `dispatch` (`src/EntityCore/Peer.hs`): reads `connEstablished`; pre-establishment, `not
(Cap.validateAbsolutePath addrPath)` → `400 invalid_path` ABOVE the foreign-namespace gate and `verifyRequest`;
established order unchanged (foreign gate, `verifyRequest`, then the ReqAllow arm's `invalid_path`). Test
`test/PreEstPathSpec.hs` (9, all over the wire): pre-est `/foo/system/tree` unsigned and signed → `invalid_path`; pre-est
SHA-256-form first segment → `invalid_path`; pre-est own namespace → 401 `authentication_failed`; pre-est canonical
foreign → 400 `invalid_request`; established no signature / wrong-key signature + invalid path → 401; established valid +
`/foo` and + SHA-256 form → `invalid_path`. Amended in place: `IllTypedScopeSpec` R1 (pre-est both → `invalid_path`;
established 401 / `invalid_path`). Plants: **P5a** → rows (1), (2) + R1; **P5b** → (5), (5′) + R1. All caught.

**Q-6 — built.** `src/EntityCore/Codec/CBOR.hs`: `liberalItem`'s text arm reads invalid UTF-8 (as raw `VBytes`, so a
salvaged `request_id` that is not valid text is never offered for correlation) and `liberalString` no longer refuses an
invalid chunk; the strict pass's existing `NonCanonicalEcf "text: invalid UTF-8"` now decides it → `non_canonical_ecf`,
correlated. Everything else was already on the P-6 line (undefined, unassigned simples, `f8` ≥ 32 → `non_canonical_ecf`
via the strict pass; `f8` < 32, AI 28–30, stray break, truncation → `invalid_request`). **REPORT: yes, this decoder tells
invalid UTF-8 from a malformed frame in ONE pass at no extra cost** — a text string's extent is fixed by its head, so the
well-formedness pass delimits it before its content is validated; the change was to stop classing the validation failure
as malformed, not to add a pass. Test `test/WellFormedSpec.hs` (24, over the wire, each followed by a same-connection
hello → 200): control; 8 not-well-formed rows (truncated, truncated after a tag head, AI 28/29/30, `f8 00`, `f8 1f`, stray
`ff`) → `invalid_request`; 15 well-formed-not-ECF rows (tag, indefinite, non-minimal, non-shortest float, NaN `f9 7e01`,
keys out of order, duplicate keys, invalid UTF-8 ×3 shapes, `f7`, `e0`, `f3`, `f8 20`, `f8 ff`) → `non_canonical_ecf`
correlated. Amended in place: `NonCanonicalSpec` invalid-UTF-8 wire row (→ `non_canonical_ecf`, correlated) and codec
partition row. Plants: **E1** → the 3 UTF-8 rows + 2 NonCanonicalSpec rows; **E2** (strict pass admits `f7`) → ONLY
NonCanonicalSpec's by-name pin (the re-encode-and-compare still refuses `f7` on the wire: f6 ≠ f7); **E2b** (E2 + compare
removed) → the `f7` + NaN wire rows + 3 NonCanonicalSpec rows; **E3** → the two `f8` < 32 rows + the partition row. All
caught.

**Q-8 — built.** `src/EntityCore/Peer.hs` new `policyPatternRefusal`, called by `configure` in place of the
`invalid_peer_pattern` test (now emitted nowhere): `default`; the hex form = lowercase hex, a format byte + that format's
digest (66 for `0x00`, **98 for `0x01`** — widened from 66 only, this peer computes both); a Base58 value that decodes →
admitted iff `isCanonicalPeerIdT`, else `400 unsupported_key_type`; anything else → `400 invalid_request`. Test
`test/PolicyPatternSpec.hs` (2): fixtures; 13 rows over the wire, established (canonical Ed25519 200; SHA-256 form and go's
fixture → `unsupported_key_type`; `00abc*`, `a/b`, `""`, non-decoding `3`, wrong-length hex with a `0`, uppercase hex →
`invalid_request`; `default`, 66- and 98-char hex → 200). BEFORE (plant P8b = the old code): SHA-256 form and go's fixture
were **stored at 200**, the none-of-three rows answered `invalid_peer_pattern`, the 98-char hex was refused. Plants:
**P8a** → rows (2), (3), (11′); **P8b** → 10 rows. All caught.

**Q-4 — not built — no initiator.** The library never dials and never sends a `hello`: `grep -rn 'getAddrInfo\|socket (\|
connect ' src app` → only `listenOn`'s listener (`src/EntityCore/Transport.hs`); `"hello"` in `src/` appears only in the
responder's `connectHandler` and the bootstrap manifest. `dispatch-outbound` sends over the REVERSE direction of the
already-established inbound connection (`connOutbound`, §6.11 reentry) — no handshake leg. `runWithConn` takes a socket
the caller connected; the only hello-sending client is the S3 test driver `test/Smoke.hs`, not peer code.

**Findings (with inputs):**
1. **spec gap (P-2 vs §1):** P-2 makes a PRESENT `null` dimension unreadable (`scope_readable`: "not a map") → `400
   invalid_request` at mint, while §1 (ENTITY-CORE-PROTOCOL.md, "Optional fields") says implementations MUST NOT reject an
   optional field present with null and SHOULD treat it as absent — and P-2 itself pins null-as-absent for
   `constraints`/`allowances` only. Input: `request` with `grants: [{handlers: {include: ["system/capability"]},
   operations: null, resources: …, peers: …}]` → built as written: 400 (and at dispatch such a grant satisfies nothing).
2. **unsure (P-2 ordering):** a requested grant that is BOTH unreadable in one dimension AND carries a decoding
   non-canonical `peers` value gets which code? Built: readability over every grant first (`400 invalid_request`), then
   `unsupported_key_type`. Input: `{operations: {include: [7]}, peers: {include: ["<Ed25519 SHA-256 form>"]}}`.
3. **not built, out of the text:** a requested grant that is not a map (`grants: [7]`) or a `grants` that is not an array
   is untouched by P-2 and still mints here (a token with an unreadable / empty grant list). Input: `request {grants: [7]}`.
4. **unsure (P-8 lexical overlap):** the hex and Base58 alphabets overlap (`1`–`9`, `a`–`f`), so a hex-looking value of
   the wrong length with no `0` can DECODE as Base58. Built literally: it is "a Base58 value that decodes" → `400
   unsupported_key_type`, not `invalid_request`. Input: `peer_pattern` = 64 × `a`.
5. **observed, not changed (pre-existing):** this peer authenticates a non-connect EXECUTE by its per-request signature
   whether or not the connection is established (`dispatch` reads `connEstablished` only for P-5's new arm), so a SIGNED
   pre-establishment own-namespace request is served rather than refused 401 (§4.7's 0.8.2.5 note / §4.2). Input: no
   hello; a signed `get /<own>/system/tree` with a valid capability → 200.
6. **depth counting (Q-7), stated not chosen:** built per the recipe ("each array, map and tag head is one level"), so 64
   nested arrays around a scalar are admitted and 65 refused; the proposal text does not say whether the scalar leaf is a
   level, and a seat counting items rather than heads refuses the 64-array frame. Input: `0x81`×64 `0x00`.

### go

_2026-10-03, porter (go). All eight items built; none amended. Floor `run-s2.sh` 128 → **143** (15 new top-level tests;
dated line names the items). `./run-s2.sh` OK 143 passed / 0 skipped; `./run-s3.sh` 11/11 PASS; `gofmt -l` clean. Plants
run in scratch COPIES (`output/scratch/go-<item>-<random>/`, one snapshot per run, the working tree never written;
`protocol-generator/go/output/plant_copy.py`); every unplanted control GREEN; final re-run of all plants at snapshot
`4f590f2d…` in `protocol-generator/go/output/final-plants.txt`. Every BEFORE below was DRIVEN: the new tests run against
`HEAD`'s `src/` in a scratch copy._

**Q-7 probe (unchanged peer, the `cmd/host` binary, raw socket, `podman` capped):** (a) `0x81`×20 000 `0x00` → **coded
refusal `400 invalid_request`, uncorrelated; a following hello on the same connection → 200; fresh connection → 200;
host alive.** (b) `0x81`×16 777 215 `0x00` (16 MiB = `MaxFrame`, admitted by the length check) → **CRASH: `fatal error:
stack overflow` in `cbor.(*decoder).liberalItem` (1 GB goroutine stack), process exit 2, pre-authentication; the client
saw EOF, the follow-up write got EPIPE, a fresh dial was refused.** ⛔ **impl bug at `.23` (§4.10 MUST NOT crash)** —
the 20 000 row alone cannot see it on go (Go grows stacks). AFTER, same probe: both → `400 invalid_request`, follow-up 200,
host alive.
**Q-7 built.** `cbor.MaxDepth = 64` (`src/internal/cbor/decode.go`, the one named constant) + `ErrTooDeep`; `decoder.enter`
counts array/map/tag heads and refuses BEFORE walking content, in `liberalItem` (pass 1 = well-formedness AND
`DecodeSalvage`, the request_id salvage walk) and in `decodeItem` (strict pass, also `DecodeFirst`). Re-encode compare
walks an already-bounded Value. Refusal is the framing class → `400 invalid_request` (`preAdmissionRefusal` default),
uncorrelated (the id follows `params` in ECF key order — not recoverable without walking past the bound). Tests:
`src/peer/received_depth_test.go` (5: peer-produced depth admitted — the capability frame is depth 8 —, an
otherwise-valid hello at exactly 64 → 200, at 65 + bare 65 + `0x81`×64 `0xc0 0x00` → 400 then 200, 20 000 → 400 then 200,
16 MiB → 400 then 200) + `src/internal/cbor/cbor_test.go` `TestMaxDepthBoundsEveryWalk` (Decode / DecodeSalvage /
DecodeFirst × arrays/maps 64/65/20 000, tag-as-level, class check, `MaxDepth == 64` pinned). Plants: **N1** (no bound) →
`TestQ7DepthBoundPlusOneIsRefused` (200) + `TestMaxDepthBoundsEveryWalk` + the 16 MiB row crashes the test binary;
**N2** (bound in strict pass only) → BoundPlusOne + TwentyThousand (`non_canonical_ecf`: the strict pass's refusal is
wrapped) + `TestMaxDepthBoundsEveryWalk` + crash; **N3** (bound 4) → all six Q-7 tests (full suite: the handshake HANGS —
see finding 5 — so N3 is reported from `-run 'Q7|MaxDepth'`).

**Q-3 built.** `entitycore.DeclaredHashType` (`src/peerid.go`: §1.5's table `0x01`–`0x0A` + `0xFE`, Reserved included) =
has_declared_form + canonical_hash_type; `nonCanonicalPeerSegment` (`src/peer/capability.go`) = decodes ∧ declared ∧
`ht ≠ declared` — no longer calls `isCanonicalPeerID` (which is unchanged: allocated `0x01`/`0x02`/`0x03`). Feeds
`validAbsolutePath` and `pathFlexOK`. Tests `src/peer/path_guard_declared_test.go` (2: predicate + `pathFlexOK` +
is_canonical pinned unchanged; wire on an established connection — pass = `400 invalid_request` foreign, refuse = `400
invalid_path`), rows (a) fixture, (b), (c), (c′) `0x04`/`0x00` passes, (d) `0x0B`/`0x01`, (d′) `0x0B`/`0x00`, (d″)
`0xFD`/`0x7F`, (e-refuse), (e-pass), (f). BEFORE: (a), (c′), (d)…(d″), (e-pass) → `invalid_path`. Plants **Q3a** → (a),
(c′), (d)…(d″), (e-pass) red; **Q3b** → (b), (c), (e-refuse) red (+ four `.23` tests); **Q3c** → (c), (e-refuse) red.

**Q-1 re-confirmed / Q-2 built.** `parseScope` (`capability.go`) is now scope_readable: non-map → illTyped; `include`
absent or not an array → illTyped; `exclude: null` is absent; `parseGrant` reads only PRESENT dimensions through it and a
`peers: null` as absent (default). `checkPermission` skips a grant whose `resources` is illTyped even when the request
carries no `resource` (finding 2). `mintReadabilityRefusal` (`src/peer/peer_scope.go`, new) → `400 invalid_request` for
a non-map grant, any unreadable present dimension, a present non-null non-map `constraints`/`allowances`; called in
`mintBounded` (request + delegate) BEFORE `mintPeersRefusal` and the subset bound, and in `configure`. Tests
`src/peer/mint_readability_test.go` (2): `TestQ2MintRefusesUnreadableGrant` — OVER THE WIRE at configure, request,
delegate (delegate is same-peer-only here, so its client authenticates as the responder's own identity), 15 rows × 3:
the recipe's 12 + `operations` map with no include → 400, `handlers.exclude: null` → 200, `peers: null` → 200;
`TestQ1ScopeReadability` (in-process: absent peers default, null peers default, non-map ×4 dims ×4 shapes at
check_permission and BOTH sides of scope_subset, null exclude readable, null constraints/allowances absent both ways).
`grant_attenuation_test.go`'s six non-map-CHILD mint rows now expect `400 invalid_request` (was 403). BEFORE (driven):
request/delegate **MINTED 200** a non-map operations/handlers/resources/peers and an operations map with no include;
ill-typed sides and non-map constraints/allowances → 403; `handlers.exclude: null` → 403; configure STORED every
ill-typed row 200 (except peers elements); a non-map dimension as a CHILD was attenuated `true` on all four dims;
`peers: null` denied the local target; non-map `resources` admitted a resource-less dispatch. Configure has no subset
bound (§6.2 states none), so its 403 control row is N/A and asserts 200 instead. Plants **M1** → every ill row at
request/delegate goes 403; **M2** (`operations` skipped) → its 4 rows at all three ops; **M3** → the null row 400 at
all three; extra **M4** (HEAD's non-map-is-empty) → `TestQ1ScopeReadability` + Q2; **M5** (no resources guard) → Q1.

**Q-5 built.** `runChain` (`src/peer/peer.go`): `addrPath` canonicalized once; `!c.established ∧ !validAbsolutePath` →
`400 invalid_path` before the foreign row and before `verifyRequest`; established order unchanged (verify, then
invalid_path), §6.5's arm is the same `addrPath` test before handler resolution. Test
`src/peer/preest_invalid_path_test.go` (1, socket): pre-est `/foo/…`, SHA-256-form, `./…` → 400 invalid_path; own
namespace (abs + relative) → 401; canonical foreign and go's fixture → 400 invalid_request; established bad signature ×2
invalid paths → 401; established valid → 400 invalid_path; antecedents. BEFORE: the three pre-est invalid rows and the
fixture row → 401. Plants **P5a** → rows 1–3 go 401; **P5b** → bad-signature rows go 400 (+
`TestReconWireUnauthenticatedInvalidPathKeeps401`).

**Q-6 built.** Invalid UTF-8 moved from the well-formedness pass to the strict pass (`liberalItem` reads it; `decodeItem`
refuses `ErrInvalidUTF8` → wrapped non-canonical → `400 non_canonical_ecf`, correlated); `undefined` gets its own
`ErrUndefined` (was `ErrReserved`); `salvageRequestID` (`wire.go`) does not echo a request_id that is itself invalid
UTF-8. Every other member was already on its P-6 side. Tests `src/peer/wellformed_line_test.go` (2): socket table, 24
rows (10 invalid_request: truncated ×2, after a tag head ×2, AI 28/29/30, `f8 00`, `f8 1f`, stray break; 14
non_canonical_ecf, each asserting its request_id: tag, indefinite, non-minimal, non-shortest float, NaN, key order,
duplicate key, invalid UTF-8 ×2, `f7`, `e0`, `f3`, `f8 20`, `f8 ff`), every row then a 200 on the same connection; codec
table naming each cause. `non_canonical_ecf_test.go` / `pre_admission_test.go` UTF-8 rows moved to non_canonical_ecf (+ a
`f8 10` invalid_request row). BEFORE: invalid UTF-8 → `400 invalid_request`, uncorrelated. Plants **E1** → Q6 wire +
codec + three `.23` tests; **E2a** (`f7` decodes as null) → `TestQ6CodecNamesEachMember` only — on the wire the
re-encode compare still refuses it with the right code (`f6` ≠ `f7`); **E2b** (+ compare removed) → caught on the wire
(it then answers `400 hash_mismatch`); **E3** → Q6 wire + codec + two `.23` tests.
**REPORT — can go's decoder tell invalid UTF-8 from a malformed frame? YES, with no second pass and no extra cost:** a
text string's extent is fixed by its head, so the well-formedness walk steps over the bytes; `utf8.Valid` runs on the
already-delimited slice in the strict pass (it did before, in pass 1 — moving it is the whole change).

**Q-8 built.** `configure` (`src/peer/handlers.go`): `default` | 66-hex | Base58 (`isBase58`, new) → `ParsePeerID` fails
→ `400 invalid_request`; decodes ∧ `!isCanonicalPeerID` → `400 unsupported_key_type`; anything else → `400
invalid_request`. `invalid_peer_pattern` no longer emitted (grep: only a comment names it). Test
`src/peer/policy_pattern_test.go` (1, wire, 9 rows incl. `"z"` non-decoding). BEFORE: SHA-256 form and the fixture →
**200 stored**; `00abc*`, `a/b`, `""`, `z` → `400 invalid_peer_pattern`. Plants **P8a** → rows 2–3 go 200; **P8b** → the
four none-of-the-forms rows.

**Q-4 built — go HAS an initiator** (`Dial` + `ClientConnection.Handshake`, `src/peer/transport.go`; `dispatch-outbound`
re-enters on the inbound connection and does not dial). `helloMeetsDeclarations` (new) checks the response hello's
type, `peer_id` (decodes), `nonce`, non-empty `protocols`, `timestamp` uint, optional lists typed; on failure `cc.Close()`
and a `HandshakeError` — no frame. Test `src/peer/initiator_hello_test.go` (1): a real peer behind an in-test relay that
re-mints the response hello; 2 controls (verbatim, re-minted unchanged) → handshake OK and the initiator's next frame
arrives; no timestamp / timestamp text / no protocols / no nonce → dial fails AND the relay reads EOF with no frame.
BEFORE: the first three **handshook successfully**; no-nonce sent `authenticate` anyway. Plant **I1** → caught.

**Findings (go):**
1. **impl bug at `.23`, fixed by Q-7:** the 16 MiB nest killed the process pre-authentication (above). Input: `0x81`×16 777 215 `0x00`.
2. **spec gap (P-1, real degree of freedom), go took the fail-closed side:** the proposal's widened §3.6 rule 2 ("a grant
   whose scope in ANY dimension is unreadable satisfies no dispatch") and its pseudocode (scope_readable at the top of
   `matches_scope`, which `check_permission` never calls for `resources` when the request has no `resource`) disagree.
   Input: grant `{handlers:{include:["*"]}, operations:{include:["*"]}, resources: 7}`, an EXECUTE with no `resource` →
   pseudocode admits, prose refuses. HEAD admitted; go now refuses (plant M5).
3. **unsure (null on an optional dimension):** the proposal pins null-as-absent for `constraints`/`allowances` only; go
   reads `peers: null` as absent too (§1 line "SHOULD treat as equivalent to absent" for optional fields) → the default,
   and a null on a REQUIRED dimension (handlers/operations/resources) as unreadable. Input: `peers: null` at mint → 200.
4. **unsure, not built (absent required dimension):** a requested grant with NO `operations` (or handlers/resources)
   key is read as the empty readable scope — not unreadable, so it is not refused 400 and passes the subset bound
   vacuously (by code read, not driven). scope_readable only speaks of absent dimensions that have a default. Also as
   haskell's 3: a `grants` that is not an array mints an empty token (a non-map grant ELEMENT is refused 400 here).
5. **impl, not changed (dialer):** `ClientConnection` has no deadline, and a response frame its own decoder refuses is
   never delivered (the client's read loop answers it with a pre-admission EXECUTE_RESPONSE to the server instead), so
   `Handshake`/`Execute` wait forever — measured under plant N3. Not a wire item; a dial-side robustness gap.
6. **observed, not changed (pre-existing), same as haskell's 5:** a SIGNED non-connect EXECUTE on a never-handshaken
   connection is SERVED — driven in a scratch copy: signed `get /<own>/system/tree` with a valid capability on a raw
   connection → **200**. `verifyRequest` takes no connection state; Q-5's arm reads `c.established` only for the path test.
7. **depth counting (Q-7), same reading as haskell's 6:** heads only; `0x81`×64 `0x00` admitted, ×65 refused.
8. **not driven (Q-7 emission side):** the bound is on RECEIVED frames only; nothing stops a handler (e.g. `system/validate/echo`)
   from answering deeper than its caller's bound, which a bounded caller then refuses. Raised as a question, no input measured.
9. **unsure (P-8), same as haskell's 4:** hex/Base58 overlap — a 64×`a` `peer_pattern` takes the Base58 arm here too
   (by code read, not driven: only an exactly-66 lowercase-hex string takes the hex arm).

### ocaml

_Porter, 2026-10-03. All rows in `test/m1_post23.ml` (new; `q7 q3 q1 q2 q5 q6 q8`, called from `test/selftest.ml`).
Wire rows go over a real socket to `Transport.listen`+`accept_loop` (`M1_rx.serve`, the listener `bin/host.ml` runs);
the ESTABLISHED rows drive `Peer.dispatch` on a `conn` taken through a real `hello`+`authenticate`. Plants ran in a scratch
copy (`output/scratch/ocaml-plants-8b9a080d/`, `base/` pristine + `work/` planted, every revert sha256-verified against
`base/`); the unplanted copy ran 677/677 green. BEFORE = the same rows (minus Q-7, which needs new symbols) against a
`git archive HEAD` copy: **54 of 119 red**._

**Q-7 PROBE, unchanged peer** (real `host.exe` + a separate client process, `output/scratch/ocaml-q7probe-1908e443/`):
(a) `0x81`×20 000 `0x00` → **`400 invalid_request`, uncorrelated, no crash, no drop**; a hello on the same connection →
200, a new connection → 200, host alive at the timeout. The walk DID recurse 20 000 deep (OCaml 5's growable stack absorbed
it); the frame was refused only because a bare array is not an envelope. (b) 16 MiB (`0x81`×16 777 215 `0x00`, exactly
`Wire.max_frame`, admitted by the size check) → **`400 invalid_request`, uncorrelated, survived, next requests 200** —
but in-process each walk raised `Stack_overflow` after **~33 s CPU and ~1 GiB of stack**, and the peer walks twice
(`Cbor.decode`, then `Wire.salvage_request_id`). Not a crash or drop, so **not** an impl bug by the recipe's test; it is a
sender-chosen cost, which is P-7's point. **Q-7 built.** `Cbor.max_nesting_depth = 64` + `exception Too_deep` (`src/cbor.ml`);
`Cbor.walk`'s `item` carries the depth and refuses on ENTERING an array / map / tag level past the bound, before recursing.
`walk` is this peer's only walk of received bytes — it is the decoder AND the canonical-form check (the re-encode compare
runs on the bounded value) AND `decode_liberal` (the salvage walk) — so one site covers all three. `Wire.pre_admission_refusal`
maps `Too_deep` → `400 invalid_request` by name. Correlation: the salvage walk is bounded too, so an over-deep frame is
answered UNCORRELATED (`request_id` sorts after `params` in canonical order, so a bounded walk never reaches it). Rows
(22): 11 codec (bound = 64; ×64 decodes; ×65 → `Too_deep` at `decode` and at `decode_liberal`; 64/65 maps; 64 tags →
the tag member, 65 tags → `Too_deep`; the 16 MiB nest → `Too_deep`; the mapping; the deepest frame the peer produces —
the authenticate response bundling a minted token, depth 8 — decodes) + 11 wire (hello nested to exactly 64 → 200; to 65 →
`400 invalid_request` uncorrelated, connection then serves; the bare 20 000 frame, a hello carrying a 20 000 nest, and the
16 MiB nest → `400 invalid_request` + same-connection request 200 + new-connection request 200). Plants: **N1** (no bound)
→ 10 red (the 4 codec refusals + 16 MiB codec, the 65 / embedded-20 000 / 16 MiB wire rows; the BARE 20 000 rows stay
green on this peer — they are 400 either way, see probe); **N2′** (bound on the admission decode only, salvage walk
unbounded — go's N2 has no separate canonical walk to omit here) → 4 red (`decode_liberal` row, the 65 row now correlated,
16 MiB rows); **N3** (bound 4) **hangs the full suite** (earlier wire modules block on frames that no longer decode — a red
run, but unnamed), so it was re-run with a scratch-only harness edit running `q7` alone: **16 of 22 red**, every positive
control included (the test client's own decoder is the same library, so the wire rows' answers are unreadable too).

**Q-3 built.** `Peer_id.declared_hash_type` (new, `src/peer_id.ml`): §1.5's canonical-form table whole — `0x01 0x04 0x09
0x0A` → `0x00`, `0x02 0x03 0x05–0x08 0xFE` → `0x01`, else `None`. `Capability.non_canonical_peer_segment` (`src/capability.ml`,
used by `validate_absolute_path` AND `Peer.path_flex_ok`) now fires only on decode ∧ declared ∧ `ht ≠ declared`, and no
longer calls `is_canonical_peer_id`; `Peer_id.canonical_hash_type` / `is_canonical` unchanged. Rows (15): fixture decodes as
`0x00/0x38` and is ≥ 46 chars; (a) passes; (b) fails; (c) `0x04/0x01` fails; (c′) `0x04/0x00` passes; (d) `0x0B` with
`0x00` and with `0x05` pass; (e) `0xFE/0x00` fails, `0xFE/0x01` passes; (f) passes; `path_flex_ok` agrees; `is_canonical_peer_id`
still false for the fixture, `0xFE/0x01`, `0x04/0x00`; wire pre-establishment: `/{fixture}/system/tree` → `400 invalid_request`,
`/{0xFE/0x00}/…` → `400 invalid_path`, `/{0x0B}/…` → `400 invalid_request`. BEFORE: (a), (c′), (d)×2, (e-pass), path_flex
and the 3 wire rows red. Plants: **Q3a** → 8 ((a), (c′), (d)×2, (e-pass), path_flex, 2 foreign wire rows); **Q3b** → 11
((b), (c), (e-refuse), path_flex, the `0xFE/0x00` wire row + 6 older SHA-256-form path rows); **Q3c** → 4 ((c), (e-refuse),
path_flex, the `0xFE/0x00` wire row).

**Q-1 re-confirmed, two readings ALIGNED.** `Capability.scope_readable` (new) is the proposal's predicate as written and now
backs `grant_well_formed` (dispatch, chain, PD-2) as well as mint. It moved two readings: `exclude: null` was UNREADABLE
here (fail-closed over-refusal) and is now absent; a scope with NO `include` was read as an empty include and is now
unreadable. `parse_peers_scope` reads a null side as empty. Null `constraints`/`allowances` as absent: already built
(`domain_map`), rows R-CA. Rows (12): absent `peers` → default (local ALLOW, foreign DENY); `peers: 7` with a local target
→ DENY (does not take the default); null exclude on `operations` and on `peers` → ALLOW; chain antecedent + parent link
with `exclude:[7]` / `exclude:"delete"` on handlers / operations / resources, child `{include:[*]}` → refused (6). BEFORE:
the two null-exclude rows red, all else green (P-1's fail-open was closed at `.23`). Plants: **WF** (unfiltered
`grants_of_token`) → 38 (the 6 chain rows + 32 R2); **P1null** (null exclude unreadable again) → 5.

**Q-2 built** — `Peer.mint_readability_refusal` (new, `src/peer.ml`) runs first in `mint_bounded` (request, delegate) and in
`configure`'s new `configure_entry`, before `mint_peers_refusal` (unsupported_key_type) and before the subset bound.
⚠ **The proposal's premise does not describe this peer's HEAD**: BEFORE, every dimension-shape defect **MINTED 200**
(an unreadable scope parses to an empty or narrower include, which passes the subset bound vacuously), including
`peers: 7`; only non-map `constraints`/`allowances` answered 403 and a non-decoding `peers` value 400. Nothing failed
open (the minted grant was dropped at every reader), but signed tokens carrying unreadable grants were issued. Rows (47):
per op (configure / request / delegate) the 9 recipe inputs + `operations` with no `include` + a non-map grant entry →
`400 invalid_request`; `constraints: null` → 200; `operations.exclude: null` → 200; SHA-256 `peers` → `400 unsupported_key_type`;
the antecedent → 200 (15 × 3); a well-typed grant exceeding the caller → `403 scope_exceeds_authority` at request and
delegate (configure has no subset bound in this peer: its authority is the cap on `system/capability:configure`). Amended
in place: `m1_sweep23.ml` `r_ca`'s mint refusal now expects `400 invalid_request` for a non-map CHILD constraints/allowances
(and a wrong code is now a red row, not a printed line). Plants: **M1** (readability after the bound) → 8 (the
constraints/allowances rows; the dimension rows cannot show the order here because they PASS the bound, so readability
is the only refusal they meet); **M2** (operations skipped) → 12; **M3** (null constraints ill-typed) → 5.

**Q-5 built.** `Peer.dispatch`: `if not conn.established && not path_valid → 400 invalid_path`, before the foreign-namespace
row and before `verify_request`; established unchanged (verify, then the post-verdict `invalid_path`). Amended in place:
`m1_sweep23.ml` `r_u_wire`'s three unauthenticated invalid-path rows (were `401`, R1's order) → `400 invalid_path`. Rows: those
3 + the existing antecedent (own namespace → 401) and foreign row (→ `400 invalid_request`), and in `q5` (8): the
connection established by a real handshake; established + BAD signature, `/foo/app/x` and SHA-256-form uri → 401; established
+ valid, same two → `400 invalid_path`; established + valid canonical → 404; pre-establishment + bad signature `/foo/app/x`
→ `400 invalid_path`, canonical local → 401. Plants: **P5a** → 5 (the 3 amended wire rows, the `0xFE/0x00` wire row, the
pre-est bad-signature row); **P5b** → 2 (both established bad-signature rows).

**Q-6 built.** The only line that moved: invalid UTF-8 in a text string — `Cbor.walk`'s `utf8` now notes a member instead
of raising `Decode_error`. Everything else was already on the proposal's line (`f7`, `e0`–`f3`, `f8 20`–`f8 ff`, dup keys →
non-canonical; truncation incl. after a tag head, AI 28–30, `f8 00`–`f8 1f`, stray break → `Decode_error`). `Wire.salvage_request_id`
no longer echoes a `request_id` that is not valid UTF-8 (it would make our own response non-ECF). Amended in place: `r_x_codec`'s
and `r_x_wire`'s invalid-UTF-8 rows (were `invalid_request`, "unsure, as go") → `non_canonical_ecf`, the wire row correlated.
Rows (25), all wire, each followed by a canonical hello on the same connection: control 200; 8 not-well-formed → `400
invalid_request` (truncated, truncated after a tag head, AI 28 / 29 / 30, `f8 00`, `f8 1f`, stray `ff`); 13 non-canonical →
`400 non_canonical_ecf` **correlated** (tag, indefinite, non-minimal head, non-shortest float, NaN, keys out of order,
duplicate key, invalid UTF-8, `f7`, `e0`, `f3`, `f8 20`, `f8 ff`); a `request_id` that is itself invalid UTF-8 → `400
non_canonical_ecf` uncorrelated; 2 codec. BEFORE: the 2 UTF-8 wire rows + the codec name pin red. Plants: **E1** → 5;
**E2** (drop the `f7` member note) → 1, the member-name pin only — the re-encode compare still refuses `f7` (null re-encodes
as `f6`), so `undefined` cannot be ADMITTED on this peer without also dropping the compare: **E2a** (E2 + no compare) → 4,
both `f7` wire rows included; **E3** → 4.
**REPORT (arch's question): yes — this decoder tells invalid UTF-8 from a malformed frame in ONE pass, at no extra cost.**
The walk takes each definite-length text string by its head's length (so the frame is already known well-formed at that
item), then runs `String.is_valid_utf_8` on the bytes it took — the same check it ran before P-6; only the outcome
(note a member vs raise) changed. Indefinite text chunks are checked per chunk (and indefinite is itself a member).

**Q-8 built.** `capability_handler` `"configure"`: `default` / 66-char lowercase hex / (`is_peer_id` ∧ `is_canonical_peer_id`)
→ admitted; `is_peer_id` ∧ decodes ∧ not canonical → `400 unsupported_key_type`; anything else → `400 invalid_request`.
`invalid_peer_pattern` is gone from the source. Rows (12, status AND whether the entry was stored): canonical Ed25519 →
200 stored; SHA-256 form, go's fixture, `0xFE` SHA-256 form, `"1"`×46 (decodes `0x00/0x00`) → `400 unsupported_key_type`,
not stored; `00abc*`, `a/b`, `""`, a ≥46-char Base58 that does not decode (34×`0xFF`: unterminated varint), a short Base58
that decodes → `400 invalid_request`; `default`, hex → 200 stored. BEFORE: every decoding non-canonical value **was stored
(200)** — including the non-decoding 34×`0xFF` one — and the non-forms answered `invalid_peer_pattern`. Plants: **P8a** → 4;
**P8b** → 5.

**Q-4 NOT BUILT — no initiator.** `grep -rnE 'Unix\.connect|open_connection|getaddrinfo|gethostbyname' protocol-generator/ocaml/src
protocol-generator/ocaml/bin` → 0 hits; the only socket code is `Transport.listen`/`accept_loop`; the outbound seam
(`Transport.outbound`, `dispatch-outbound`) re-enters the INBOUND connection and sends no `hello`. Plant I1 not applicable.

**Floor:** `selftest.ml` `floor` and `run-s2.sh` `SELFTEST_FLOOR` **536 → 677** (+141: Q-7 22, Q-3 15, Q-1 12, Q-2 47, Q-5 8,
Q-6 25, Q-8 12), dated comment in both. `./run-s2.sh` green: ECF corpus 71/71, selftest **677/677 (floor 677)**, type registry
53/53, agility 25/25. `./run-s3.sh` green: 677/677. Census not run (coordinator).

**Files:** `src/cbor.ml` (`max_nesting_depth`, `Too_deep`, `walk`), `src/wire.ml` (`pre_admission_refusal`, `salvage_request_id`),
`src/peer_id.ml` (`declared_hash_type`), `src/capability.ml` (`scope_readable`, `grant_well_formed`, `parse_peers_scope`,
`non_canonical_peer_segment`), `src/peer.ml` (`mint_readability_refusal`, `mint_bounded`, `capability_handler` configure,
`dispatch`), `test/m1_post23.ml` (new), `test/m1_sweep23.ml`, `test/m1_rx.ml`, `test/selftest.ml`, `run-s2.sh`.

**Findings (ocaml):**
1. **impl, not a bug by the recipe's test (Q-7 probe):** no crash or drop at `.23`, but a 16 MiB nest cost ~33 s CPU and
   ~1 GiB stack per walk, twice. Input `0x81`×16 777 215 `0x00`. Fixed by the bound.
2. **report (P-2's premise):** this peer MINTED (200) every dimension-shape defect at HEAD, not 403 (BEFORE column above).
   Inputs: request/delegate/configure with `operations: 7`, `operations.exclude: "delete"`, `peers: 7`, a non-map grant.
3. **P-1 alignment (changed, see Q-1):** `exclude: null` was unreadable, a scope with no `include` readable. Inputs:
   `{operations:{include:["*"], exclude:null}}` at dispatch (was DENY, now ALLOW); `{operations:{exclude:["put"]}}` at mint.
4. **unsure (P-1, chain verdict):** "an unreadable scope on either side fails the subset test" — this peer DROPS an unreadable
   grant at `grants_of_token`, so a chain whose CHILD carries only unreadable grants verifies, and the grant confers
   nothing at dispatch (403 either way). Dispatch-equivalent; not identical at the chain verdict. Not changed.
5. **extension beyond the text (P-2):** a grant ELEMENT that is not a map → `400 invalid_request` (the text names dimensions
   only). **Not built, by code read:** a requested grant with NO `operations`/`handlers`/`resources` key passes readability
   (absent = no default for a required dimension) and the subset bound vacuously → 200; a `grants` that is not an array
   mints an empty token. Same as go's 4 / haskell's 3.
6. **unsure (P-2 order):** a grant list with BOTH an unreadable dimension and a non-canonical `peers` value answers
   `invalid_request` (readability runs over every grant first); the text orders neither.
7. **unsure (null on a dimension):** a present `null` handlers/operations/resources/peers is read as non-map → unreadable
   (400 at mint, satisfies nothing at dispatch). go reads `peers: null` as absent. Input `peers: null`.
8. **reading (P-8):** the Base58 form is `is_peer_id` (Base58, ≥ 46) ∧ decodes; a SHORT Base58 that decodes (`Peer_id.format
   {0x01; 0x00; "ab"}`) is none of the forms → `400 invalid_request`, not `unsupported_key_type`/200.
9. **reading (P-6):** a `request_id` that is itself invalid UTF-8 is answered `400 non_canonical_ecf` UNCORRELATED — echoing
   it would emit a non-ECF response. Input: the hello with request_id `0x67 "q6-rid" 0xFF`.
10. **reading (Q-7 counting), same as haskell's 6 / go's 7:** heads only; `0x81`×64 `0x00` admitted, ×65 refused. A frame
    over the bound is uncorrelated here because the bounded salvage walk never reaches `request_id`.
11. **observed, not changed, same as go's 6:** a SIGNED non-connect EXECUTE on a never-handshaken connection is served —
    driven: `r_recon`'s "R1 authenticated ANTECEDENT" (fresh `conn`, signed, canonical local uri) → 404 from resolution.
    Q-5's arm reads `conn.established` only for the path test.
