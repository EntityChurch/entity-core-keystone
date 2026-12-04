# SPEC-AMBIGUITY-LOG — entity-core-protocol-riscv64

Decisions/findings surfaced building the riscv64 assembly peer — the **third ISA** (ported off
`asm-arm64`). `A-RISCV-*` entries are peer-local; the shared `A-ASM-*` protocol findings
(envelope-CBOR boundary, fork-per-conn head-of-line, per-fork `.bss` store, multisig M3, §7a
one-socket reentry, …) are **inherited unchanged** from
`../asm-x86_64/status/SPEC-AMBIGUITY-LOG.md`, and the arm64 generic-table findings
(`A-ARM64-001` fork→clone, `A-ARM64-003` per-function store-helper arg register) carry over from
`../asm-arm64/status/SPEC-AMBIGUITY-LOG.md` — the port changes the *machine*, not the *protocol*.
Only the riscv64-specific substrate/porting entries live here. Severity: `decision` / `info` /
`blocking`.

| ID | Sev | Phase | Title |
|---|---|---|---|
| A-RISCV-001 | decision | S1 | No base-ISA byte-swap on RV64GC (no Zbb `rev8`) → hand-rolled `bswap16/32/64` macros |
| A-RISCV-002 | decision | S1 | riscv64 is a Fedora *secondary* arch (no forcearch/sysroot) → glibc+libsodium sysroot from Debian trixie's first-class riscv64 port (retires the "BLOCKED" finding) |
| A-RISCV-003 | info | S1 | Debian libsodium 1.0.18 vs fedora 1.0.22 — same stable C-ABI; differential + conformance byte-identical |
| A-RISCV-004 | info | S3 | The A-ARM64-003 inter-function seam bug did NOT recur — arm64→riscv64 is a clean bijection, so per-function arg registers are preserved automatically |
| A-RISCV-005 | decision | S1 | The codec's stock `entitycore_codec` target no longer compiles against the Debian sysroot (session.c needs libsodium ML-KEM-768, ≥ 1.0.21) → the peer links the codec's own core + Ed448 objects, minus the DRAFT session layer it never calls |
| A-RISCV-006 | decision | S4 | The `0.8.2.25 → 0.8.2.31` sweep: §1.4's PD-2 gate on the outbound sub-dispatch seam, R1–R16, with a local suite as its only measurement |
| A-RISCV-007 | info | S4 | `dispatch-outbound` used to answer NOTHING for a missing credential, target or params; it now answers 400/403 (recipe C14) |
| A-RISCV-008 | info | S4 | The INBOUND `grants_permit` matches `handlers` with the literal-or-`*` id matcher; the new outbound gate uses the PATH matcher §3.6 requires (recipe C23) — logged, not fixed in the sweep |
| A-RISCV-009 | info | S4 | Only `system/validate/dispatch-outbound` mints its own §6.8 grant; `system/validate/echo` and the native handlers still bind none |
| A-RISCV-010 | info → **resolved 2026-10-25** | S4 | `dispatch-outbound` now runs the inbound §5.2 ladder (depth → 401 auth → 403 caller capability) before the gate, as asm-x86_64 and wasm-wat do; it used to run none of it |
| A-RISCV-011 | info | S4 | §1.4's "a relaxing credential must authorize the request on its own four dimensions `[MUST]`" is deliberately NOT implemented — cohort-wide, `F86` (recipe C5) |

---

## A-RISCV-001 — Hand-rolled byte-swap (decision, S1)

**Decision.** The CBOR head codec emits big-endian integer arguments; aarch64 does this with
`rev`/`rev16`. **Base RV64GC has no byte-reverse** — it lives in the `Zbb` bit-manipulation
extension (`rev8`). Rather than target `rv64gc_zbb` (an extension dependency on both the assembler
and qemu), the byteswap is **hand-rolled** in `src/macros.s` as `bswap16/32/64` (shifts + ands +
ors). The reader loads big-endian wire bytes with `ld`/`lwu` then `bswap`s to host; the writer
`bswap`s then stores little-endian — `bswap`+LE-store == BE-store, so the wire bytes are identical
to the sibling ISAs. Internal scratch is `t5`/`t6` only, verified never held live across a
byteswap call site. Base `rv64gc`, no extension, guaranteed qemu support. Non-blocking.

## A-RISCV-002 — Debian sysroot for the FFI×ISA cost (decision, S1) — retires "riscv BLOCKED"

**Decision/finding.** An earlier session logged riscv64·L1 as BLOCKED: Fedora ships no
`sysroot-riscv64-fc43-glibc`, and `dnf download --forcearch riscv64` 404s (riscv64 is a Fedora
*secondary* arch, not in the mirror metalink), so the arm64-style forcearch path (A-ARM64-002) does
not exist. That block was **Fedora-specific**, not a riscv64 property: **Debian trixie ships riscv64
as a first-class release architecture** — an official signed distro port, same trust class as
Fedora x86_64. The container assembles the glibc + libsodium sysroot from Debian trixie riscv64
`.debs`, fetched from the official deb.debian.org mirror, resolved via the signed Packages index,
extracted with `ar`+`tar`. **No foreign-arch code is executed at build time and no host
binfmt/qemu registration is needed** — the peer runs under `qemu-riscv64-static` invoked explicitly
inside the fedora:43 container (as arm64 does), and the Go oracle stays native x86-64. Two sysroot
mechanics (both baked into the Containerfile + `riscv64-cross-toolchain.cmake`): Debian trixie is
**merged-usr** (one `lib`→`usr/lib` symlink resolves the libc.so linker-script's absolute refs +
the DT_INTERP loader path), and **multiarch** (fedora's non-multiarch cross-gcc needs explicit
`-I…/usr/include/riscv64-linux-gnu` for `bits/` headers + `-B…/usr/lib/riscv64-linux-gnu` for
startfiles). Verified end-to-end: 71/71 wire vectors + `ec_sha256` KAT green under qemu.
Non-blocking.

## A-RISCV-003 — Debian libsodium version (info, S1)

**Finding.** Debian trixie ships libsodium **1.0.18**; fedora (x86-64/arm64) ships **1.0.22**. The
codec (`entity-core-codec-ffi-c`) uses only the long-stable libsodium C-ABI — Ed25519 sign/verify,
SHA-256/512, generichash — all present well before 1.0.18. The 71-vector differential and the full
`--profile core` conformance are byte-identical across all three ISAs regardless of the libsodium
minor. Recorded for provenance; no action. Non-blocking.

**Superseded in part by A-RISCV-005 (2026-10-25).** "Uses only the long-stable libsodium C-ABI"
stopped being true when the codec's DRAFT session layer (`src/session.c`, ML-KEM-768) landed: that
file needs libsodium ≥ 1.0.21 and does not compile against 1.0.18. The rest of the codec still
uses only the long-stable surface, which is what A-RISCV-005's build relies on.

## A-RISCV-004 — The seam that didn't bite (info, S3)

**Finding (porting discipline — the mirror image of A-ARM64-003).** arm64's port surfaced a
cross-function ABI drift: the store helpers take their path length in a **per-function** register
(x3 for `canon_path`/`store_get`/`path_valid`, x1 for `store_delete`, x2 for `cas_check`), and
three x86→arm64 call sites passed it in the wrong register → garbage canonicalization → a **revoked
capability accepted (200)** and an **unregister that didn't delete the signature entity**. Those
were symptoms of x86→arm64 **register pressure**: x86-64 has fewer GPRs, so the x86→arm64 map is
*not* a bijection — some values live in different register classes and a mechanical rename can
misplace them.

**arm64→riscv64 IS a clean bijection** (both ISAs have ample registers + the same arg-passing
model), so applying the fixed map (`x0-x5`→`a0-a5`, `x19-x28`→`s1-s10`, cursor `x24`→`s6`)
preserves **every callee's per-function arg register automatically** — the caller and callee each
rename the same source register to the same target register, so the seam is closed by
construction. Concretely: the riscv64 peer was ported by a **9-way parallel fan-out** where no
agent saw any other slice, yet it landed **0-FAIL on the first full conformance run** — no
seam-bug debugging pass, unlike arm64's 3 initial FAILs. **Lesson:** the fan-out/transliteration
risk is proportional to how far the register map is from a bijection. Same-register-class ISA ports
(arm64↔riscv64) are near-free; cross-class ports (x86↔arm64) need the oracle to catch the seam and
warrant an explicit per-call-site arg-register audit. Non-blocking.

## A-RISCV-005 — The codec no longer builds against the riscv64 sysroot as shipped (decision, S1)

**Finding.** The codec's CMake `entitycore_codec` target links `src/session.c` (the C-ABI's DRAFT
§4.7 session layer), which uses libsodium's ML-KEM-768 (`crypto_kem_mlkem768_*`, libsodium ≥
1.0.21). The Debian trixie sysroot carries **1.0.18** (A-RISCV-003), so in a fresh tree `make
codec` stopped at `#error "unexpected ML-KEM-768 sizes"` — the peer could be built only where a
`build-riscv64/` from before the session layer happened to survive, and every earlier measurement
of this peer ran on such a survivor. Nothing reported it: the failure is in a build step that runs
only when the `.so` is absent. (A second, smaller defect surfaced on the same fresh tree:
`ffi-smoke` listed `codec` AFTER the link target, so a serial make linked before the `.so` existed.
`codec` is now a prerequisite of the link.)

**Decision.** This peer calls no `ec_session_*` entry point. The `codec` rule builds the codec's
OWN `core_obj` and `ed448_obj` object libraries from the same CMake project — same sources, same
flags — and links the shared object from them plus the sysroot's static libsodium under the codec's
own `export.map`: the stock link line minus `$<TARGET_OBJECTS:session_obj>`. Nothing under
`ffi-generator/` is edited. Measured: on the UNSWEPT source this build gives `778 ·
335P/336W/0F/107S`, **0 of 778 severities moved** from the tracked report, so the codec change is
not confounded with the sweep below. **Exit condition:** a riscv64 sysroot with libsodium ≥ 1.0.21,
then back to `--target entitycore_codec`.

## A-RISCV-006 — The `0.8.2.25 → 0.8.2.31` sweep: §1.4's PD-2 gate (decision, S4)

Applied per `protocol-generator/shared/lifecycle/SWEEP-RECIPE-0.8.2.25-to-31.md` with its field
corrections C1–C36, ported in STRUCTURE from `wasm-wat` (the cohort's verified flat-memory
reference). Before the sweep `serve_dispatch_outbound` forwarded the presented credential
unconditionally — the EXECUTING handler's own grant was never read, and no bootstrap handler had a
grant entity at all (recipe C19: R14 is a CREATE here). That is §6.8's confused-deputy bypass in its
plainest form, and §6.8 says why it survived every probe: the defect is wire-invisible.

Landed, all in `src/dispatch.s`: **R1** `ent_list_field` (plural first, singular as a list of one;
TRANSITIONAL — the pinned oracle sends singular, `entity-core-go` HEAD sends plural) · **R2** the
all-or-none triple → `400 invalid_params` · **R3** `peer_relative_of` (C18: the `entity://`
authority is stripped unconditionally, an absolute first segment only if peer-id-shaped) · **R4**
`grant_path_for` (tolerant of the local absolute spelling; the result goes through `canon_path`,
the spelling `serve_register` binds at — C29) · **R5** the handler's own grant: absent, dataless, or
**granter ≠ our identity** → `403` · **R6** `merge_bundle` (bounded; C20 — our own `system/peer` is
a member) · **R7** `verify_cap_rooted_at`, the chain walk parameterized by the expected root
peer_id; `verify_get_cap` is now a wrapper that roots it at the local peer, so all seven callers are
unchanged · **R8** a multi-signature root is refused outright in a foreign frame · **R9**
`target_minted_relax` (clause 3 discharged inside the walk, C27; the §5.2 401 is contained because
the walk returns a code and sends nothing, C15) · **R10** `check_outbound_sub_dispatch`, a pure
predicate with `handlers`/`resources` on the PATH matcher and `operations`/`peers` on the id
matcher (C23) · **R11** `extract_peer_of` + the connection's greeted peer as the fallback · **R12**
the ambient EXECUTE carries no `capability` key · **R13** `403 capability_denied` (this peer has no
`no_outbound_seam` code; C30) · **R14** `mint_own_grant`, the narrow scaffold grant with `peers`
ABSENT (C28), minted per connection AFTER the identity is derived at startup (C32) · **R15 N/A**
(C22) — no local probe mints a reentry credential; the target-minted shape lives in the fixtures ·
**R16** `tools/pd2-test.c`, wired into `run-s2.sh` with its rc tested AND its case total held to a
floor of 88, read from a file (C10/C33). `params.operation` is honoured, defaulting to `echo`, so
Dimension 2 is drivable (C31).

**Measured.** `tools/pd2-test.c`: **88 / 88**. Twenty planted defects, each applied to a scratch
copy, run, and restored: drop D1, D2 or D3; D4 relaxes unconditionally; ignore the relaxation's own
`peers` scope; drop the root peer_id compare; drop the R8 guard; drop R9 clause 1; drop the
granter-is-self check; mint the grant with a foreign granter (C32); drop R2's 400; let an absent
grant skip the gate; drop the R11 fallback; strip an absolute first segment unconditionally; skip
the scheme normalization; leave our identity out of the bundle (C20); leave the signatures out of
the merge; drop the singular fallback; return a silently shorter list; match a path dimension
literally (C23). **All twenty redden at least one named case while their antecedents stay green**;
the last needed two cases added before it fired (the scaffold grant's patterns are exact strings,
on which the literal and path matchers agree). A deleted case is caught by the floor with the suite
still exiting 0. Census at the pinned check set (executed set `7aa6f3de…`): **`778 ·
335P/336W/0F/107S`, 0 of 778 severities moved**, no category starved; the one un-allowlisted skip is
`connect_ping_before_hello`, the cohort-wide disclosed gap. On the wire, the C32 plant reddens
exactly `dispatch_outbound_reentry` and `t1_2_concurrent_reentry` (403), so the granter check is
what makes that defect observable here.

**Not in this sweep (recipe §4).** The six `.29`/`.30`/`.31` behaviour items the recipe lists as
outstanding cohort-wide are not implemented here either, and none is gated by the pinned check set.

## A-RISCV-007 — `dispatch-outbound` now always answers (info, S4)

Before the sweep a `dispatch-outbound` with no `params`, no `target`, or no `reentry_capability`
returned **nothing** — the §4.9(c) silent drop. Missing `params`/`target`/`value`, or a malformed
`target`/`operation`, now answer `400 invalid_params`; a partial credential is `400
invalid_params` (R2); an ambient request to a foreign target is `403 capability_denied` (recipe
C14). No check in the pinned set drives any of these inputs, which is why no severity moved.

## A-RISCV-008 — The inbound `handlers` dimension is matched as an id (info, S4)

`grants_permit` — the inbound §5.2 grant loop — tests `handlers.include` with
`array_contains_star`, the literal-or-`*` id matcher. §3.6 types `handlers` as a PATH scope. The
new outbound gate uses the path matcher (`canon` + `pat_covers`), as recipe C23 instructs; the
inbound divergence is recorded and not fixed inside this sweep. The two readings agree on every
well-formed grant the oracle drives, which is why it is invisible at `0F`.

## A-RISCV-009 — Only the scaffold handler that dispatches onward has its own grant (info, S4)

R14 mints `system/validate/dispatch-outbound`'s grant. `system/validate/echo` and the native
handlers still bind none: nothing on this peer reads their grants, and an empty grant would be a
new store entry for no reader. §6.8 states the grant is never absent for every handler; this peer
meets that only for the handler whose dispatch consults it.

## A-RISCV-010 — `dispatch-outbound` authenticates its caller (info, S4 — resolved 2026-10-25)

*(This entry used to read: "The handler runs without `verify_get_auth` / `verify_get_cap`: the
`dispatch` operation is routed straight to it. The sibling flat-memory peer runs both before its
body. The §1.4 gate does not depend on the caller's capability — its ceiling is the handler's own
grant — so the sweep leaves this as it found it." The last clause was true and beside the point:
the gate bounds what LEAVES, and nothing bounded WHO could make it leave.)*

`serve_dispatch_outbound` now opens with the ladder `serve_register` runs — `chain_depth_check` →
`verify_get_auth` (401 `authentication_failed`) → `verify_get_cap` (403 `capability_denied`, rooted
at the local peer) — before any params are read, in asm-x86_64's order (A-ASM-019) and wasm-wat's.
No new authorization path: the three routines every other handler uses. `tools/pd2-test.c`'s
request builder now frames every request as the validator does (author T, root signed by T, a
session capability L→T in `included`) and adds four `h_inbound_*` refusals — no author, root signed
by another key, no `capability`, a capability rooted at a third peer — each on the COMPOSE request
the gate otherwise allows, plus an authorized antecedent through the same call: **93 / 93**, floor
88 → **93**. **Plants** (scratch copies, not committed — this peer has no plant tool): the
pre-fix shape (both calls removed) reddens exactly the four refusals; dropping `verify_get_auth`
alone reddens exactly the two 401 rows; dropping `verify_get_cap` alone exactly the two 403 rows;
the COMPOSE and inbound antecedents stay green in every one. Re-run of the C20 plant (our identity
left out of the bundle): still caught by the direct `merge_bundle` rows, but the e2e COMPOSE row no
longer reddens, because an authenticated caller's session capability needs our `system/peer` in the
envelope, which then also supplies C20's member. Census @ `78db4a9` (executed set `7aa6f3de…`,
check-set PASS, no `budget_exhausted`, default budget): **`778 · 335P/336W/0F/107S`, moved 0 of
778**; `validate_echo_dispatch`, `dispatch_outbound_reentry` and `t1_2_concurrent_reentry` PASS —
the oracle's reentry caller is authorized by the new check.

## A-RISCV-011 — The relaxing credential's own four dimensions are not checked (info, S4)

§1.4 also requires a relaxing credential to "authorize the request on its own four dimensions
`[MUST]`". No peer in the cohort implements it, and one peer refusing an input the others accept
partitions the cohort; it is registered upstream as `F86` and lands when the cohort moves.
