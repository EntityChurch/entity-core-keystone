# SPEC-AMBIGUITY-LOG — entity-core-protocol-wasm-wat

Per-peer log of substrate decisions, profile choices, and any spec ambiguities surfaced
during the build (the asm peer's A-ASM-NNN convention, here A-WAT-NNN). Most entries are
**substrate/profile decisions**, not spec defects — this is a substrate probe on a saturated
wire surface, so a spec-discovery finding would be the exception. Genuine spec ambiguities (if
any) are additionally routed per AGENTS-STANDARD (log locally, escalate upstream via
`research/`); nothing here is a spec defect so far.

Legend: **[decision]** a build/profile choice · **[finding]** something the substrate taught
· **[open]** carried into a later phase.

---

- **A-WAT-001 [decision] — Runtime + sockets = WasmEdge flat `wasi_snapshot_preview1`.**
  WASI preview1 has no sockets; WASI 0.2 `wasi:sockets` is Component-Model-only (not
  hand-authorable in core WAT). WasmEdge (fedora-packaged) exposes flat Berkeley-socket
  imports raw WAT can call directly — the WASM analog of asm syscalls, no native host, no
  Component Model. Chosen over Wasmer WASIX because it's dnf-pinnable (S11-clean, no
  `curl | sh`). **Proven:** `echo.wat` verbatim loopback echo. See PROFILE-RATIONALE.

- **A-WAT-002 [decision] — Codec strategy = SEAM (Rust codec → wasm, `wasm-merge`'d).**
  A WASM module can't `dlopen` native code, so the codec must live in the wasm world. The
  Rust codec compiles to wasm32-wasip1 cleanly (pure-Rust crypto); the C codec's static
  libsodium does not. The interior imports the codec's exported memory + `ec_*`; binaryen
  `wasm-merge` fuses them over one shared memory (the `ld` analog) on a stock runtime.
  **Proven:** `ffi-smoke.wat` `ec_sha256("abc")` KAT byte-exact. See PROFILE-RATIONALE.

- **A-WAT-003 [decision] — Ed448 agility deferred.** `ec_ed448_*` is compiled into
  `codec.wasm` (the Rust codec carries it) but agility is not in the core floor; deferred like
  the cohort. Mirrors asm A-ASM-002.

- **A-WAT-004 [decision] — Envelope/data-map CBOR hand-rolled in WAT.** The seam's
  `ec_encode_ecf` decomposes *entities*, not the envelope `{root, included}` map nor the
  EXECUTE/RESPONSE `data` map. Those small fixed-shape maps are hand-rolled in WAT with keys
  emitted pre-sorted; the shortest-float ladder / tag-reject / general key-sort stay behind
  the seam. Direct analog of asm A-ASM-004. LEB128 head-form for the envelope integers is
  hand-rolled too.

- **A-WAT-005 [open] — `codec.wasm` committed-artifact home.** Currently the cargo `target/`
  output, built ad-hoc. Like `libentitycore_codec.so` it should be a reproducible,
  provenance-clean committed build output — an `ffi-generator` wasm shape (the README names a
  future `rust-wasm`/`wasm-abi` shape). Cross-arm: route through `research/` / a HANDOFF note;
  do NOT reach into `ffi-generator/` unilaterally. Formalize before S4/publish.

- **A-WAT-006 [decision + open] — Concurrency is substrate-forced: single-thread poll +
  `pending_tab`.** No fork, no threads (Level 1), so the asm peer's eventual fork-per-connection
  model is unavailable — the substrate forces the single-threaded event loop, which is exactly
  the A-ASM-014 template (request/response frame router + `pending_tab` demux for §7a.2a
  one-socket reentry). Multiple connections multiplex cooperatively via WASI `poll_oneoff` over
  non-blocking fds. **[open]** confirm the non-blocking-flag mechanism (`fd_fdstat_set_flags`
  `FDFLAGS_NONBLOCK`) under WasmEdge in increment 3.

- **A-WAT-007 [finding] — Trap-on-OOB has no blast-radius absorber.** On asm, an over-cap frame
  crashed one *fork* (A-ASM-010); the connection multiplex survived in other forks. A WASM peer
  is a *single process/module*, so a bounds trap kills everything. The A-ASM-010 discipline
  (size to the 16-MiB cap, drain + 413, bounds-check every buffer op *before* the access)
  is therefore sharper here — the trap is a last-resort backstop, never a handled path.
  Frame-cap (§1.6) is load-bearing on the single memory + single thread (the TurboWarp lesson).

- **A-WAT-008 [finding + decision] — the `peers` grant dimension was never checked at dispatch;
  fixed per `peers-grant-dimension-oracle-gap.md`.** `$grant_scope_ok`
  / `$op_scope_ok` walked `operations`→`handlers`→`resources` only; `"peers"` (`$t_035`) was
  parsed into the seed-grant type-registry entity but never read back — a §5.2 MUST-violation
  (handoff §0/§1). Fixed: `$derive_handler` now also derives `g_tpp`/`g_tplen`
  (`extract_peer` — the EXECUTE uri's first path segment when it is peer-id-shaped
  [`$is_peer_id_seg`, ≥46-char base58, byte-exact parity with `rust/src/peer/capability.rs`
  `is_peer_id`], else `local_peer_id`); a new `$peers_scope_ok(grant, target, tlen)` defaults an
  absent `peers` key to `{include:[local_peer_id]}` and otherwise checks include (reusing
  `$resource_matches` — the same literal bare-`*`/trailing-`/*`/exact matcher already used for
  `resources`, since wasm-wat applies no per-dimension frame canonicalization) AND NOT exclude;
  wired into both `$grant_scope_ok` and `$op_scope_ok`'s per-grant loop.
  **Scope decision:** implemented include+exclude for `peers` specifically (mirroring
  `rust`/`python`'s `check_permission` exactly, since the task named them as the reference
  shape), but did **not** retrofit `exclude` onto the pre-existing `operations`/`handlers`/
  `resources` checks — that is the separate, already-tracked F40 id-scope-typing gap
  (`F40-asymmetry-audit.md` lists wasm-wat among the 13 peers with
  `id-scope` "type-declared but not acted on"). Confirmed via a direct A/B run against the
  pinned oracle (fceb61f) with this fix stashed vs. applied: **identical** result both ways —
  `718 total (294 P / 322 W / 1 F / 101 S)`, the sole FAIL being the pre-existing
  `authz.f40_id_scope_exclude_literal` (operations-dimension canonicalization, unrelated to this
  fix) — so this change adds zero new FAILs. (The baseline `output/scratch/census/wasm-wat.json`
  reads `719` total / 0 FAIL from 2026-07-28; the `719`→`718` delta reproduces identically with
  and without this fix — `authz.f40_id_scope_include_control` not appearing in either run — so
  it is pre-existing oracle/harness run-to-run variance, not a regression from this change.)
  New offline regression guard (`src/dispatch-test.wat` / `make dispatch-test`): the go-oracle
  has zero vector coverage of the `peers` dimension (handoff §0), so this is the only guard —
  4 assertions, default-scope accept/reject + explicit include/exclude accept/reject, plus two
  `is_peer_id_seg` sanity checks.

- **A-WAT-009 [finding + decision] — the `0.8.2.25 → 0.8.2.31` sweep: §1.4's PD-2 gate on the
  outbound sub-dispatch seam.** Applied per
  `shared/lifecycle/SWEEP-RECIPE-0.8.2.25-to-31.md`, corrections C1–C9 included. Before this,
  `$serve_dispatch_outbound` resolved only the CALLER's capability (`$verify_cap`) and then
  authored the outbound EXECUTE unconditionally: the EXECUTING HANDLER'S OWN GRANT was never
  read, and §6.8's "a handler with no valid grant does not run" had nothing to enforce, because
  the two §7a scaffold handlers had **no grant entity bound at all** — `$publish_validate` wrote
  their interface entities and stopped. That is the §6.8 confused-deputy BYPASS in its plainest
  form, and §6.8 says why it survived every probe: *"the defect is wire-invisible, because both
  readings produce a well-formed response and differ only in which authority was consulted."*

  Landed: R1 `$ent_list_field` (plural carriers, singular as a list of one, TRANSITIONAL until
  the oracle re-pin) · R2 the all-or-none triple · R3 `$peer_relative_of` · R4
  `$grant_path_for` · R5+R14 `$mint_own_grant` (a NARROW grant for `dispatch-outbound`, empty
  for `echo`) + fail-closed resolution · R6 `$merge_bundle` · R7 `$verify_cap_rooted_at` ·
  R8 the quorum guard · R9 `$target_minted_relax` · R10 `$check_outbound_sub_dispatch` ·
  R11 `$extract_peer_of` + the connection-remote fallback · R12 the nullable `capability` ·
  R13 403 `capability_denied` · R16 `src/pd2-test.wat` wired through `run-s2.sh`.

  **Substrate finding — a startup-ordering bug the sweep exposed and did not create.**
  `host.wat`'s `_start` called `$set_validate` (→ `$publish_validate`) **before**
  `$seed_to_pubkey` / `$format_peer_id` / `$identity_hash`. That was harmless while the function
  only published interface entities, which name no identity. R14 makes it mint a
  `system/capability/token` whose `grantee`/`granter` are the identity hash at `0x440000` and
  which is signed with the seed at `0x420000` — so in the old order it would have minted a grant
  **granted by all zeroes, signed by an unkeyed seed**, and bound it at a real path: a grant that
  EXISTS, satisfies §6.8's "never absent" check, and authorizes nothing. The `--validate` block
  now sits below the identity derivation. **The general shape: a dormant ordering hazard is
  invisible until something downstream starts reading the value, and it then presents as an
  authorization bug rather than as a startup bug.**

  **Decision — R7 parameterizes by the expected root PEER-ID, and keeps the old identity-hash
  compare alongside it in the local frame.** `$verify_cap_rooted_at` compares the root granter's
  peer_id (already at `0x9A0100`, derived by `$peerid_of` as the §5.5a frame) against the
  expected root; when that root is the local peer it ALSO runs the original
  `streq($grp, 0x440000)`. The two are equivalent — `identity_hash` is a pure function of the
  ed25519 public key, so peer_id and identity hash are in bijection — but keeping both means the
  parameterization provably cannot widen the default path. **This peer is where the §5.5 chain
  walk was first built correctly and it was ported from here to the three assembly peers, so a
  refactor of it is not a local change.** The recorded reason to be careful is this peer's own:
  before it had a chain walk, ~10 `security` chain vectors passed **because it refused every
  chain** — green for the wrong reason. `src/pd2-test.wat` therefore drives the ACCEPTANCE arm
  (case 50) and the local-frame regression (case 52) beside every refusal.

  **Decision — R4's key is PEER-RELATIVE here.** `$canon_path` declares `/{local}/P` and `P` the
  same key and stores the peer-relative spelling, and `$serve_register` binds handler grants at
  `system/capability/grants/{pattern}`. `$grant_path_for` matches the peer's own store, not the
  recipe's literal `/{local}/…`; the tolerance requirement is unchanged and is tested (case 21).

  **Decision — R3 strips a schemed authority UNCONDITIONALLY; R11 keeps the peer-id test
  (2026-10-25).** *(This used to be one conditional for both spellings: `$peer_relative_of`
  normalized `entity://X` to `/X` and then stripped `X` only if peer-id-shaped, so
  `entity://host/system/tree` answered `host/system/tree` — a Dimension 1 pattern no grant names,
  i.e. silent over-denial, and the cohort divergence `asm-x86_64` logged as A-ASM-020. Found by the
  x86_64 and arm64 sweeps independently.)* `$peer_relative_of` now follows recipe C18(c): on
  `entity://X/p` the authority comes off by URI grammar whatever it looks like; on `/X/p` only a
  peer-id-shaped first segment does. **Case 15** pins it and was RED (exit 15) on the old source
  with case 13 — the peer-id-shaped antecedent — green; that run is also its plant. **`$extract_peer_of`
  is deliberately left as it was**, and **case 33** pins that: C18 corrects R3 only, and R11 is
  §1.4's `extract_peer`, whose normative pseudocode at v0.8.2.31 is `first = first_segment(uri);
  if is_peer_id(first): return first; return local_peer_id`, beside §1.x's "Normalization strips
  the scheme and produces an absolute path" — so a non-peer-id authority answers LOCAL, and R11's
  call-site fallback then tests Dimension 4 against the connection's remote. **This is a cohort
  divergence and is stated as one:** `asm-x86_64` and `asm-arm64` return the raw authority (`host`)
  from `extract_peer_of` (C18(c) applied to R11 as well) and so refuse where this peer falls back to
  the remote. Neither is wire-visible at the pinned oracle (no probe sends a non-peer-id authority);
  the spec text is the tiebreak here, and whether `first_segment` of a schemed uri takes the
  peer-id test is the coordinator's to route. `pd2-test` floor 31 → **33**. Census after the change
  @ `78db4a9` (executed set `7aa6f3de…`, check-set PASS, no `budget_exhausted`, default budget):
  **`778 · 335P/336W/0F/107S`, moved 0 of 778**; the three reentry checks PASS.

  **Decision — `params.operation` is now honoured** (defaulting to `echo`) and is forwarded to
  the downstream EXECUTE. It was hardcoded. **The gate must authorize what actually leaves**, and
  with the operation hardcoded Dimension 2's BYPASS row could never be driven from the wire. This
  is the one change in the sweep with wire-visible potential; `c` already behaves this way.

  **Verified 2026-10-25 — assembled, run, planted, censused.** *(This paragraph used to read
  "Owed: a census … verified by READING plus the offline `pd2-test` assertions". The assertions
  had in fact never run: nothing was assembled during the sweep.)*

  - **First assembly.** `dispatch.wat`, `host.wat` and the other modules assembled and validated
    clean on the first try. `pd2-test` did NOT: it exited **50** (case 50, the R7 acceptance arm)
    because of **two fixture-layout defects in the test, not in the peer** — every fixture length
    was stored at `ch+4`, INSIDE its own 33-byte content hash, and every chain entity sat `0x100`
    below its hash while a capability token is ~313 bytes. Both corrupted the leaf key, so
    `$included_find_by_key` missed at the first link. Traced by instrumenting a scratch copy
    (a miss was a key match whose §3.1 bind failed; the recomputed hash diverged at byte 4). Lengths
    now sit at `ch+0x40` and entities in their own 1 KiB slots. Static analysis cannot see either.
  - **R16 now carries both mechanisms (C10).** The sweep wired the exit code only. Every expect now
    counts itself, the module prints `pd2-test: CASES <n>`, and `run-s2.sh` holds it to a floor of
    **31** (read from a file, not a pipe — C33). `./run-s2.sh`: all five gates rc=0, `pd2-test`
    **31/31 at floor 31**.
  - **Two cases added because a plant found a hole.** Deleting the peer_id root compare in
    `$verify_cap_rooted_at` reddened NOTHING in 10–54: case 51 refuses a foreign root only in the
    LOCAL frame, where the redundant identity-hash compare also catches it. **Case 55** (a
    third-party C→L root walked in T's frame → refuse) and **case 65** (the same credential relaxes
    nothing toward T) close it. The identity-hash compare itself remains unplantable by
    construction — the same predicate through the bijection — and the site says so.
  - **Plants, each in a scratch copy, first red case named** (every earlier case — antecedents
    included — therefore green): drop D1 → **41** · drop D2 → **42** · drop D3 → **43** · D4 relaxes
    unconditionally → **44** · drop the peer_id root compare → **55** · drop both root compares →
    **51** · drop the R8 `$rootlocal` guard → **54** (53 green) · drop R9 clause 1 → **60** · drop
    the identity-hash compare alone → **nothing** (by construction, above).
  - **C32 planted on the wire, and it was INVISIBLE.** With the `--validate` block moved back above
    the identity derivation, the scaffold grant was minted granted-by-all-zeroes and the full core
    census was **byte-identical** to the clean one (`778 · 335P/336W/0F/107S`, all three reentry
    checks PASS). The prediction above — that the zero grant "authorizes nothing" — was wrong for
    this peer: R5 checked the grant's PRESENCE only, nothing read its `granter`, and the zero grant
    gated exactly like the real one. **Fixed:** R5 now also refuses a grant whose `granter` is not
    our identity hash (§6.8 "missing OR invalid"; the signature is still not verified — C7(a)).
    Re-planted: `dispatch_outbound_reentry` and `t1_2_concurrent_reentry` go **FAIL**
    (`778 · 333P/336W/2F/107S`); restored → clean.
  - **Census @ `78db4a9`** (retired 778-check pin, executed set `7aa6f3de0c67…`, check-set gate
    PASS, no `budget_exhausted`, default budget): **`778 · 335P/336W/0F/107S`, moved 0 of 778**
    against the 2026-09-16 baseline. `validate_echo_dispatch`, `dispatch_outbound_reentry` and
    `t1_2_concurrent_reentry` PASS. That set carries one check on this seam
    (`dispatch_outbound_reentry`, the positive) — the PD-2 gate's refusals are measured by
    `pd2-test` and by nothing in the pinned set. `spec_pin` moves in the batch, not here.
