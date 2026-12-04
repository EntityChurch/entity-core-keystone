# SPEC-AMBIGUITY-LOG — entity-core-protocol-asm-arm64

Decisions/findings surfaced building the aarch64 assembly peer — the **first ISA port** off
`asm-x86_64`. `A-ARM64-*` entries are peer-local; the shared `A-ASM-*` protocol findings
(envelope-CBOR boundary, fork-per-conn head-of-line, per-fork `.bss` store, multisig M3,
§7a one-socket reentry, …) are **inherited unchanged** from
`../asm-x86_64/status/SPEC-AMBIGUITY-LOG.md` — the port changes the *machine*, not the
*protocol*, so none of them re-open. Only the aarch64-specific substrate/porting entries live
here. Severity: `decision` / `info` / `blocking`.

| ID | Sev | Phase | Title |
|---|---|---|---|
| A-ARM64-001 | info | S1 | No `fork` in the aarch64 generic syscall table → `clone(SIGCHLD,0,0,0,0)` |
| A-ARM64-002 | decision | S1 | Cross libsodium is unpackaged → `dnf download --forcearch` into the cross sysroot; sysroot is the `aarch64-redhat-linux` triple + needs `/lib /lib64` usrmerge symlinks for qemu |
| A-ARM64-003 | info | S3 | Store-helper length-argument register is **per-function** (x3 for canon_path/store_get/path_valid, x1 for store_delete, x2 for cas_check) — a uniform "len→x2" porting assumption silently mis-canonicalizes |
| A-ARM64-004 | decision | sweep | The `0.8.2.25 → 0.8.2.31` sweep: §1.4's PD-2 gate on the outbound sub-dispatch seam, ported from the verified wasm-wat walk |

---

## A-ARM64-001 — `fork` → `clone(SIGCHLD)` (finding, S1)

**Finding.** The x86-64 peer's `host.s` uses `fork(2)` per accepted connection (A-ASM-003's
shipped model). The **aarch64 generic syscall table has no `fork`** — `__NR_fork` is undefined
(header-verified); the fork-equivalent is `clone(2)` with flags `SIGCHLD` and null
stack/ptid/ctid/tls: `clone(SIGCHLD, 0, 0, 0, 0)`. `wait4`/`accept4` are present and
unchanged. Handled in `host.s`; `dispatch.s` itself issues no `fork`. qemu-user emulates the
clone/wait4/accept4 churn faithfully at ~4000 conn/s (8000/8000 fork-churn probe, 0 errors —
`status/PHASE-S1.md`). Non-blocking.

## A-ARM64-002 — Cross-toolchain libsodium + sysroot shape (decision, S1)

**Decision/finding.** Fedora ships libsodium for x86_64/i686 only — there is no packaged
aarch64 build for the codec `.so` to link. Resolved by `dnf download --forcearch aarch64` and
unpacking into the cross sysroot. Two sysroot gotchas, both baked into the Containerfile +
Makefile: (a) the cross sysroot ships under the **`aarch64-redhat-linux`** triple
(`/usr/aarch64-redhat-linux/sys-root/fc43`), **not** the driver's default `aarch64-linux-gnu`
sysroot — the link needs an explicit `--sysroot`; (b) it lacks the `/lib` `/lib64` usrmerge
symlinks the qemu-user guest loader needs, so those are added. Non-blocking.

## A-ARM64-003 — Store-helper length-argument register is per-function (finding, S3)

**Finding (porting discipline — the one bug this ISA port surfaced).** When the codec/crypto
is behind the FFI, transliterating the protocol interior is mechanical *within* a function,
but the **cross-function ABI** must be honored exactly — and the store helpers do **not** use
a uniform length register. Their x86-64 SysV signatures map to different aarch64 arg registers:

| helper | x86-64 args | aarch64 length reg |
|---|---|---|
| `canon_path` / `store_get` / `path_valid` | `rsi`=ptr, `rcx`=len | **x3** |
| `store_delete` | `rdi`=ptr, `rsi`=len | **x1** |
| `cas_check` | `rdi`=map, `rsi`=ptr, `rdx`=len | **x2** |
| `pcat` (returns) | → `rax`=ptr, `rdx`=len | returns len in **x2** |

A natural but wrong porting assumption — "a length always folds to x2" (true for `read_head`/
`get_text`/`pcat` *returns*, and for `memeq`'s standardized len arg) — put the length in x2 at
three `canon_path`/`store_get` **call** sites (in `is_revoked` and `store_delete`/
`serve_tree_listing`). Those calls then canonicalized with a garbage length → wrong store key
→ silent lookup miss. It assembled clean and passed 580/583 checks; the only symptoms were two
authority FAILs (a **revoked cap accepted 200**) and one handler FAIL (**unregister left the
signature entity**) — exactly the paths whose store key is computed via those helpers. Fix:
pass the length in the register each helper reads.

**Lesson (carried to the next ISA port / any parallel transliteration).** The intra-function
translation is safe to fan out; the **inter-function ABI is the seam that bites**. A helper's
arg-register map is part of its contract and is *not* uniform across helpers — verify each
call site against the callee's actual signature, not a global "len lives in xN" heuristic. A
per-fragment assemble catches syntax but **not** a wrong-but-valid register; only the
conformance oracle does, and only on the specific path that helper gates. Non-blocking.

## A-ARM64-004 — The `0.8.2.25 → 0.8.2.31` sweep: §1.4's PD-2 gate (decision + findings, 2026-10-25)

Applied per `shared/lifecycle/SWEEP-RECIPE-0.8.2.25-to-31.md` with its field corrections
C1–C36, porting the structure of the verified `wasm-wat` walk and gate. **This peer had never
been swept.** Before it, `serve_dispatch_outbound` authored the outbound EXECUTE
**unconditionally**: no handler grant was read (none was bound — `system/capability/grants/*`
was written only by `serve_register`, recipe C19), no credential was verified, and the singular
`reentry_capability`'s content hash was copied straight into the EXECUTE. §6.8's confused-deputy
BYPASS in its plainest form, invisible to every probe because the oracle's reentry check is the
positive one.

**Landed** (`src/dispatch.s`): R1 `ent_list_field` (plural first, singular as a list of one —
TRANSITIONAL: the pinned oracle `78db4a9` sends the singular carriers, entity-core-go HEAD the
plural, C24) · R2 all-or-none → `400 invalid_params` · R3 `peer_relative_of` · R4
`grant_path_for` · R5 fail-closed own-grant read **plus a granter == our identity check** · R6
`merge_bundle` (bounded, 1 MiB) · R7 `verify_cap_rooted_at` (the walk, parameterized;
`verify_get_cap` is now a wrapper) · R8 the quorum `rootlocal` guard · R9 `target_minted_relax` ·
R10 `check_outbound_sub_dispatch` · R11 `extract_peer_of` + the connection-remote fallback ·
R12 no `capability` field on the ambient arm · R13 `403 capability_denied` · R14
`mint_own_grant` (NARROW for dispatch-outbound, EMPTY for echo) · R16 `tools/pd2-test.c`
(77 cases) wired into `run-s2.sh` with a floor, and `tools/pd2-plants.py` (19 plants, each
reddening named cases while their antecedents stay green). **R15 is N/A** (C22): this peer has
no local reentry probe; the target-minted shape lives in the pd2-test fixtures instead.

**Decisions.**
- **R4's key is ABSOLUTE here — the opposite of wasm-wat (C29).** `reg_store` canonicalizes
  every write through `canon_path` to `/{local}/{relative}`, so the recipe's literal
  `/{local}/system/capability/grants/{pattern}` IS this peer's store spelling.
- **The walk never writes to the wire.** The old `verify_get_cap` emitted the 403/401 from inside
  the walk; the parameterized walk returns `0 | 403 | 401` and only the inbound wrapper turns that
  into a response. That is what contains §5.2's 401 carve-out inside the relaxation (C15/F89)
  rather than by a catch.
- **The local identity is a bundle member (C20).** This peer's resolver reads `included` only and
  never stores its own identity, so without it every legitimate reentry credential fails closed
  on the leaf-grantee check. Planted away, the presented e2e rows go red.
- **R3/R11's schemed authority is stripped UNCONDITIONALLY (C18c)**, and an extract_peer of an
  empty or over-long authority answers the EMPTY peer, never the local one — answering local
  would let Dimension 4 pass vacuously on the default `{include:[local]}`.
- **`params.operation` is honoured** (default `echo`) and forwarded, because the gate must
  authorize what actually leaves (C31).
- **Malformed params now answer `400 invalid_params`** where the peer used to return having sent
  nothing (a §4.9(c) silent drop): no `params`/`data`, a missing or non-text `target` (C13 — the
  spec assigns no code), a missing `value`. **Bounds added at the same time:** `target` ≤ 1000 B,
  `value` ≤ 1024 B, `operation` ≤ 64 B → 400. The value was previously copied unbounded into the
  2 KiB `b_eparams` (a `.bss` overrun reachable by any caller), and `b_do_env` was 8 KiB, which a
  presented arm with plural carriers could exceed; it is now sized against `BUNDLE_CAP`.
- **NOT added, deliberately:** §1.4's "a relaxing credential must authorize the request on its own
  four dimensions `[MUST]`" (C5 / F86 — no peer implements it; adding it alone partitions the
  cohort), and the grant-signature verification R5's "invalid" could mean (C7a — no peer does).

**Findings.**
- **C23 divergence, logged and not fixed in this sweep.** The INBOUND `grants_permit` matches
  `handlers.include` with the literal-or-`*` ID matcher (`array_contains_star`) while §3.6 types
  `handlers` as PATH-scope; the new outbound gate uses the path matcher (`patterns_cover_local`).
  The two agree on every well-formed grant the oracle drives.
- **This peer runs no authentication or caller-capability check on `dispatch-outbound` at all**
  (wasm-wat runs `verify_auth` + `verify_cap` first). That is not one of R1–R16 and is left
  as found; the handler is only reachable as a `--validate` scaffold.
- **The pinned check set reaches one row of this arc, and it does discriminate.** Planting the
  relaxation away (`target_minted_relax` always "relaxes nothing") moved the census to
  `778 · 333P/336W/2F/107S` — `dispatch_outbound_reentry` and `t1_2_concurrent_reentry` FAIL —
  so the oracle's probe targets a FOREIGN peer and the presented arm is load-bearing on the wire.
  Planting C32 (the scaffold grant granted by all zeroes) moved it identically, because R5 reads
  the granter. Everything else in the arc is measured only by `tools/pd2-test.c`.
