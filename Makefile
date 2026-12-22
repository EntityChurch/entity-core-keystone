# entity-core-keystone — toolchain images (make + podman).
#
# Keystone is the multi-language peer generator: there is no single build
# artifact. All build/test/conformance work for a given language profile runs
# inside that language's pinned toolchain image (see containers/README.md).
# This Makefile is the discoverable `make` wrapper over the per-toolchain
# `podman build` commands the README documents. Host needs only make + podman.
#
# Build context is the repo root (.) — Containerfiles reference paths into
# ../protocol-generator/, ../ffi-generator/, etc.
REG := entity-core-keystone

# Toolchain list is auto-derived from containers/*/Containerfile so it can never
# drift behind the on-disk container dirs (it had — 13 toolchains were missing
# from a hand-maintained list). `make <name>` works for every dir that has a
# Containerfile; `make images` builds them all.
TOOLCHAINS := $(sort $(notdir $(patsubst %/Containerfile,%,$(wildcard containers/*/Containerfile))))

# ============================================================================
# Podman resource caps — the ecosystem standard, restated for this repo in
# RESOURCE-CAPS.md. Per-container ceilings so a build can't
# take the host down. Tune the COMMITTED defaults for THIS project; override
# per-machine WITHOUT editing this file via env vars or an untracked
# caps.local.mk.
#
#   Precedence (highest first):  env var  >  caps.local.mk  >  defaults below
#   CAP_SWAP == CAP_MEM  =>  zero swap: container is OOM-killed cleanly at the
#   cap instead of thrashing the host into a freeze.
#
# Sizing: the release gate `make build` (the base image, a dnf transaction)
# measured a ~1.0 GB cgroup peak (513 MB process RSS + page cache) on
# 2026-06-19. The committed default is sized to ALSO cover the heavier
# per-language toolchain image builds that share this cap — the JVM/Gradle
# (kotlin/java) and large-SDK (swift/ghc/lean) builds run well above the base
# gate — so `make <any-toolchain>` doesn't false-OOM out of the box. A base-
# only cloner can lower CAP_MEM; a heavy multi-toolchain build can raise it.
# Both via caps.local.mk (§4a of RESOURCE-CAPS.md) — no edit to this file.
# ============================================================================
-include caps.local.mk          # untracked per-machine overrides (gitignored)

CAP_MEM           ?= 4g         # hard memory ceiling per container
CAP_SWAP          ?= $(CAP_MEM) # keep == CAP_MEM (no swap); raise only deliberately
CAP_PIDS          ?= 2048       # max procs/threads (RUN only) — stops fork bombs
CAP_CPUS          ?= 4          # CPU cores at runtime (RUN only; fractional ok)
CAP_CGROUP_PARENT ?=            # optional host slice to nest under, e.g. dev-heavy.slice

_cap_cgp := $(if $(strip $(CAP_CGROUP_PARENT)),--cgroup-parent=$(CAP_CGROUP_PARENT),)

# $(strip ...) defends against trailing whitespace from the aligned comments above.
_cap_mem  := $(strip $(CAP_MEM))
_cap_swap := $(strip $(CAP_SWAP))
_cap_pids := $(strip $(CAP_PIDS))
_cap_cpus := $(strip $(CAP_CPUS))

# podman BUILD accepts --memory/--memory-swap/--cgroup-parent (NOT --cpus/--pids-limit)
PODMAN_BUILD_CAPS := --memory=$(_cap_mem) --memory-swap=$(_cap_swap) $(_cap_cgp)
# podman RUN accepts the full set (for any future `make` run target; the per-
# language conformance run-scripts under protocol-generator/<lang>/ invoke
# `podman run` directly and can source these via the same env vars).
PODMAN_RUN_CAPS   := --memory=$(_cap_mem) --memory-swap=$(_cap_swap) \
                     --pids-limit=$(_cap_pids) --cpus=$(_cap_cpus) $(_cap_cgp)

.PHONY: build images images-cold images-audit watermarks oracle-delta push cost caps test lint fmt check clean help $(TOOLCHAINS)

.DEFAULT_GOAL := help

# ADR-0019 Tier-1 verbs. keystone is a multi-language *generator*: there is no
# single root artifact, and all real build/test/format work happens per-toolchain
# INSIDE each container (driven by /entity-rosetta + the wire-conformance /
# validate-peer oracles, see AGENTS.md). The root verbs below are therefore thin
# and honest: `build` is the base substrate image, `test` is the substrate smoke,
# `lint` is the one cheap read-only check the root genuinely owns (it verifies the
# SHA-256-pinned spec-data snapshot — every peer's normative source of truth), and
# `fmt` is a deliberate no-op (generated source is formatted by its own toolchain,
# and a blind root autoformat would corrupt that same byte-pinned spec-data).
help:
	@echo "entity-core-keystone — make + podman (host needs only make + podman)"
	@echo
	@echo "  build    build the shared base toolchain image (the release gate)"
	@echo "  images   build every per-toolchain image"
	@echo "  images-cold   rebuild EVERY image with --no-cache (what a clean pull does)"
	@echo "  images-audit  network audit: every pinned RPM still resolves, digests match,"
	@echo "                and each pin group carries its version-locked siblings"
	@echo "  watermarks    fetch every counterpart and list packets naming us since the tracker's tip"
	@echo "  oracle-delta  candidate oracle at go's tip (REF=), run PEERS= against it, print what a re-pin changes"
	@echo "  push          lint the committed tree, then push dev (refuses a dirty tree)"
	@echo "  cost     harvest session token use into docs/status/COST-LEDGER.csv and summarise"
	@echo "  <name>   build one toolchain image, e.g. 'make go' / 'make lean-toolchain'"
	@echo "  test     substrate smoke (base image builds); per-language conformance"
	@echo "           runs per-toolchain via /entity-rosetta + the oracles"
	@echo "  lint     read-only integrity gate: verify the SHA-256-pinned spec-data"
	@echo "           snapshot(s); generated peers are linted per-toolchain, in-container"
	@echo "  fmt      no-op at root — generated src is formatted by its own toolchain;"
	@echo "           spec-data is byte-pinned and MUST NOT be reformatted"
	@echo "  check    lint + test — STATIC ONLY; verifies no peer behaviour"
	@echo "  gate     THE gate: lint + S2 + S3 + the S4 census,"
	@echo "           one command, one verdict (~2-4 h, census-dominated)"
	@echo "  gate-sweeps   the fast three axes, no census — reports INCOMPLETE"
	@echo "  clean    remove every built keystone toolchain image"
	@echo "  caps     print the resolved resource caps + toolchain list"

# Default = the shared base image everything else layers on (the release gate).
build: base

# Build every toolchain image.
images: $(TOOLCHAINS)

# Build every image FROM SCRATCH. This is the only target that asks the question an
# adopter asks, because the layer cache and the already-present local images hide a
# broken recipe from the machine that authored it. Run before a release and whenever
# containers/ changes. Slow by design (~35 min; source-building images dominate).
images-cold:
	@tools/cold-build-gate.sh

# Network audit of the pins themselves, without building anything: every recorded RPM
# still resolves from Koji's permanent archive, still hashes to the recorded digest,
# and every pin group carries its version-locked siblings. That last one is not
# pedantry -- pinning `rust` without `rust-std-static` at the same NVR builds fine
# until the rolling repo moves past it, then fails in a way indistinguishable from rot.
images-audit:
	@python3 tools/koji-pin.py verify
	@python3 tools/koji-pin.py closure

# Every packet a counterpart committed since the tip our tracker recorded, and which of
# them name us with no row. Keyed on the TIP, never the date: a packet committed later the
# same day as the watermark is invisible to a date listing (missed twice, 2026-10-02 and
# 2026-10-26). Not in `lint` as a whole — a sibling's packet must not block an ordinary
# commit — but `--sending` is: it blocks only a commit that SENDS while a packet naming us
# is unrowed. Run this at every session start and before moving a watermark line.
# Push `dev` only when lint passes ON WHAT IS COMMITTED. A clean tree first, because lint reads the working
# tree: a gate over tracked files passed while its own new file was still untracked, and that commit went out red
# (2026-12-22, ef3ffc2d); a `make lint; git push` chained with `;` had pushed red the day before (6c7a2899).
push:
	@test -z "$$(git status --porcelain)" || { echo "push: the tree is not clean; commit or stash first, so lint reads what is pushed" >&2; git status --short >&2; exit 1; }
	@$(MAKE) --no-print-directory lint
	@git push origin dev

watermarks:
	@python3 tools/watermark-scan.py --fetch

# Before writing "the re-pin waits on X": measure what it would change (ORACLE-AND-PINS memory).
oracle-delta:
	@tools/oracle-delta.sh $(REF) $(PEERS)

# What keeping the cohort in step costs: harvest this repo's Claude Code transcripts into
# docs/status/COST-LEDGER.csv (one row per session x peer; `-` is cohort-wide work), then
# print totals. Tokens, ids and pins only, never transcript text. Not in `lint`: it reads
# ~/.claude, which a clean clone does not have. Run it at every session end and handoff.
cost:
	@python3 tools/cost/harvest.py --summary

# Per-toolchain image, e.g. `make go`, `make dotnet9`, `make zig-toolchain`.
$(TOOLCHAINS):
	podman build $(PODMAN_BUILD_CAPS) -t $(REG)/$@:latest -f containers/$@/Containerfile .

# Show the resolved caps + toolchain list (debug aid).
caps:
	@echo "TOOLCHAINS       = $(TOOLCHAINS)"
	@echo "CAP_MEM          = $(CAP_MEM)"
	@echo "CAP_SWAP         = $(CAP_SWAP)"
	@echo "CAP_PIDS         = $(CAP_PIDS)"
	@echo "CAP_CPUS         = $(CAP_CPUS)"
	@echo "PODMAN_BUILD_CAPS= $(PODMAN_BUILD_CAPS)"
	@echo "PODMAN_RUN_CAPS  = $(PODMAN_RUN_CAPS)"

# --- ADR-0019 Tier-1 verbs (thin/honest for a generator — see help) ---------
# test = the base substrate builds; real conformance is per-language (oracles).
test: build
	@echo "--- base substrate built (root 'test' smoke) ---"
	@echo "Per-language conformance is per-toolchain: build one with 'make <lang>',"
	@echo "then run its peer against wire-conformance + validate-peer via the"
	@echo "/entity-rosetta --phase verify pipeline (see protocol-generator/<lang>/)."

# lint = read-only static check. keystone has no host-lintable *sources* (every
# generated peer is linted inside its own toolchain image), but the one root-level
# invariant that IS cheaply checkable read-only is the SHA-256-pinned spec-data
# snapshot — the immutable normative inputs every peer derives from. We re-hash the
# files and check them against the per-snapshot MANIFEST.md pin table. This never
# writes (it *enforces* the spec-data immutability boundary rather than risking it)
# and uses only stock tools (awk + sha256sum). A drifted/edited spec file fails here.
lint:
	@echo "lint: verifying SHA-256-pinned spec-data snapshot(s) (read-only)…"
	@set -e; any=; \
	for m in protocol-generator/shared/spec-data/*/MANIFEST.md; do \
	  [ -e "$$m" ] || continue; any=1; d=$$(dirname "$$m"); \
	  sums=$$(awk '{ fn=""; sha=""; \
	    if (match($$0, /[A-Za-z0-9._\/-]+\.md/)) fn=substr($$0,RSTART,RLENGTH); \
	    if (match($$0, /[0-9a-f]{64}/))        sha=substr($$0,RSTART,RLENGTH); \
	    if (fn!="" && sha!="") print sha"  "fn }' "$$m"); \
	  [ -n "$$sums" ] || { echo "  ERROR: no SHA-256 pins parsed from $$m" >&2; exit 1; }; \
	  ( cd "$$d" && printf '%s\n' "$$sums" | sha256sum -c - ) || exit 1; \
	done; \
	[ -n "$$any" ] || { echo "  ERROR: no spec-data MANIFEST found" >&2; exit 1; }; \
	echo "lint: spec-data integrity OK (peers are linted per-toolchain, in-container)"
	@# Agent/worktree state stays out of the index. A linked worktree inside the tree is
	@# staged by `git add -A` as a gitlink (mode 160000) to a commit no clone can fetch —
	@# the parent meta repo shipped six that way on 2026-09-01. This repo has no submodules,
	@# so ANY tracked gitlink is that defect, whatever directory it sits in.
	@set -e; for p in .claude/x .worktrees/x .agents/x AGENTS.local.md; do \
	  git check-ignore -q --no-index "$$p" || { echo "  ERROR: $$p is not gitignored" >&2; exit 1; }; \
	done; \
	links=$$(git ls-files -s | awk '$$1 == "160000" { print $$4 }'); \
	[ -z "$$links" ] || { echo "  ERROR: tracked gitlink(s) — a worktree or nested repo was committed:" >&2; echo "$$links" >&2; exit 1; }; \
	echo "lint: agent/worktree dirs ignored, 0 tracked gitlinks OK"
	@echo "lint: gating COMMITTED per-peer conformance reports (read-only)…"
	@# The second root-level invariant that is cheaply checkable read-only: a peer we
	@# publish as 0-FAIL must have a COMMITTED status/CONFORMANCE-REPORT.json measured
	@# on the pinned check set. Until 2026-08-22 nothing looked at these files and all
	@# 45 had drifted a full oracle pin behind CONFORMANCE-MATRIX.md §1 — a clone showed
	@# each peer contradicting its own published row. Peers still owing the CAP fix are
	@# reported but do not fail the gate (disclosed debt, matrix §3); the gated set is
	@# the publishable one, so this can only ratchet tighter.
	@python3 tools/check-set-gate.py --tracked --quiet
	@# An M1 report may FAIL only the oracle rows tools/draft-rows.toml declares (drafts the pinned text has not
	@# folded; operator 2026-12-10). Errors on an undeclared FAIL, on a declared row that stops failing, and on a
	@# declared draft the pinned snapshot has folded. Regression suite: `python3 tools/draft-rows-gate.py --self-test`.
	@python3 tools/draft-rows-gate.py --quiet
	@# Every packet we send has a row in a counterpart tracker (2026-12-22: `-21-j` and `-21-k` had none).
	@# Older unrowed packets are disclosed backlog. Regression suite: `python3 tools/sent-rows-gate.py --self-test`.
	@python3 tools/sent-rows-gate.py --quiet
	@# CONFORMANCE-SUMMARY.json is the generated tier for a renderer to read (papers, PA-1221d-2): derived from the
	@# roster, the pin, the draft rows and the committed reports. A copy that is not what those give fails here.
	@python3 tools/conformance-summary.py --check --quiet
	@# Every peer README opens with a GENERATED conformance line (roster + committed report + pin).
	@# A hand-typed number there went stale at 35 of 36 READMEs (2026-12-21); this fails on drift.
	@python3 tools/readme-status.py --check
	@# Core -K's restart row cannot run in the oracle's census (a validator cannot restart a peer it
	@# did not launch), so tools/k-probe/ measures it across two harness runs under one peer key.
	@# Arch asked for it standing (A-17e-3): every M1 peer carries status/K-PROBE-REPORT.json taken
	@# at the pinned oracle commit, HOLDS in both phases — a re-pin that skips the probe fails here.
	@# Regression suite: `python3 tools/kprobe-gate.py --self-test`.
	@python3 tools/kprobe-gate.py
	@# Sending gate: a packet of ours new under docs/outbox/ while a packet naming us is unrowed
	@# fails (2026-12-07: -07-g sat unread while we reported K-07f-1 done). A no-op unless sending.
	@# Regression suite: `python3 tools/watermark-scan.py --self-test`.
	@python3 tools/watermark-scan.py --sending
	@# S3 is in the sign-off (arch -02-i §3). haskell's smoke was red 11/24 for five days after a CODE change
	@# with the pin standing still, so every M1 peer carries status/S3-REPORT.json, GREEN, at the pinned
	@# oracle AND at its current tree: change a peer and this fails until
	@# `tools/run-axis-sweep.sh s3 --to-status <peer>` is re-run. Regression suite: `python3 tools/s3-gate.py --self-test`.
	@python3 tools/s3-gate.py
	@# A who-moves split in a sent packet names all five M1 seats; a fifth left to be inferred was read as the
	@# other half (our -02-c K-02c-2: swift). Regression suite: `python3 tools/who-moves-gate.py --self-test`.
	@python3 tools/who-moves-gate.py
	@# The generator's phase files carry process, never protocol text (REVIEW-2026-12-06-a §3).
	@# Regression suite: `python3 tools/generator-spec-free-gate.py --self-test`.
	@python3 tools/generator-spec-free-gate.py
	@echo "lint: gating PUBLISHED conformance anchors (read-only)…"
	@# Third root-level invariant. A published number must be anchored by a digest of
	@# the oracle's content, not by a commit: [ADR-0027] authors published commits fresh
	@# at the release boundary, so a dev SHA resolves for no outside reader. We learned
	@# this on 2026-07-10 when go's mirror rewrote history and killed the pinned e8524ed,
	@# built core_gate_fingerprint in response, and then left the documents citing the
	@# commit for six more weeks. This gate watches the two ways the content anchor stops
	@# being trustworthy: the §1 pin column reverting to a commit, and a hand-copied
	@# 64-hex digest drifting from tools/oracle-pin.env (which no human proofreads).
	@python3 tools/pin-gate.py --quiet
	@echo "lint: gating relative link integrity (read-only)…"
	@# Fourth root-level invariant, and the first one about the tree rather than about a
	@# number. Nine gates run across this repo and the release pipeline; not one of them
	@# asked whether a published document points at something a reader can open. Measured
	@# 2026-08-23: protocol-generator/fortran/status/ had cited two findings at paths that
	@# had not existed since those findings were archived weeks earlier, dangling out of a
	@# published file past every gate. This is the cheap floor only — it sees markdown
	@# links, not backticked paths, wrapped fragments, or a path a tool prints at runtime.
	@# The hand-walk of the published tree stays mandatory (AGENTS.md).
	@python3 tools/link-gate.py --quiet
	@echo "lint: gating internal coherence of published numbers (read-only)…"
	@# Sixth root-level invariant, and the one the other five structurally cannot see.
	@# check-set-gate asks whether numbers are COMPARABLE, pin-gate whether anchors
	@# RESOLVE, link-gate whether links reach real FILES — all three pass a tree in which
	@# CONFORMANCE-MATRIX.md §1 publishes 595P/54W for a peer whose own committed report
	@# says 313P/336W. Every documentation defect found in the two weeks before this gate
	@# existed was found by walking the tree BY HAND with `make lint` green throughout.
	@# Gates the 46 §1 rows and the 46 per-peer prose banners against the committed
	@# reports; reports (does not gate) superseded figures quoted elsewhere in prose,
	@# because this repo keeps those deliberately as evidence. Regression suite:
	@# `python3 tools/coherence-gate.py --self-test`. The hand-walk stays mandatory.
	@python3 tools/coherence-gate.py --quiet
	@echo "lint: gating that a fix we propose names the token that authorizes the write it bounds…"
	@# Our 2026-10-08 review proposed two identity-keyed fixes (R-2 -> "chosen", R-3 -> the seam rule).
	@python3 tools/review-authority-gate.py --quiet
	@echo "lint: gating that a packet calling a design sound attacked its premise first…"
	@# Our 2026-11-12-a review said "the draft holds" and never asked why the mechanism existed.
	@python3 tools/verdict-gate.py --quiet
	@echo "lint: gating the doc + memory + routing standard (read-only, offline)…"
	@# The 2026-09 ecosystem doc standard, enforced HERE rather than only at a cut.
	@# A cut is the wrong moment to learn that AGENTS.md went undeclared or that a memory
	@# file was added and never indexed: the tree has moved on and the author is gone.
	@# Every invariant it checks is decidable from this tree alone, offline, in ~0.2 s.
	@# It is also this repo's own rule applied to a document standard — a discipline with
	@# no enforcement point is theater — and what was a paragraph in AGENTS.md for one day
	@# is a check from the next. The AGENTS.md 30 KiB budget is ADVISORY here and blocking
	@# from the next release; `--strict` turns it blocking now.
	@# Regression suite: `python3 tools/doc-standard-gate.py --self-test` (14 plants).
	@python3 tools/doc-standard-gate.py --quiet
	@echo "lint: gating container recipe reproducibility (read-only, offline)…"
	@# Fifth root-level invariant. Every image in containers/ is a recipe an adopter has
	@# to be able to run, and until 2026-08-27 nothing asked whether they still could:
	@# 36 of 46 images pinned RPMs against rolling dnf repos (which drop an NVR the moment
	@# it is superseded — eleven images died at once on 2026-07-27, `clang` twice in one
	@# day), 45 of 46 floated on an unpinned base tag that had already moved, and three
	@# fetched and ran remote artifacts with no digest check at all. The old policy was
	@# explicitly reactive — convert a package to Koji only after it breaks — which is a
	@# policy of waiting to be broken. These three properties are checkable offline, so
	@# they run every lint; whether the pins still RESOLVE and whether the images still
	@# BUILD need the network and live in `make images-audit` / `make images-cold`.
	@python3 tools/containers-gate.py --quiet
	@echo "lint: gating peer-harness structure (read-only)…"
	@# Seventh root-level invariant, and the first about the HARNESS rather than about a
	@# number or a document. Two properties of every run-s4.sh, both cohort-wide defects
	@# found 2026-09-02, both invisible to the six gates above, and both failing in the
	@# direction where the harness still reports success.
	@#   TEARDOWN WAITS. 45 of 46 tore the peer down with a fire-and-forget
	@#   `trap 'kill "$$HOST_PID" ...'`: kill(1) delivers the signal and returns, so the
	@#   script exited while the peer still owned the listening socket. Measured, port
	@#   still ACCEPTING after the harness had exited — rexx never released it, elixir
	@#   >400ms (and the next run in that container exited 1), julia ~88ms, smalltalk
	@#   ~4ms, zig and go 0ms. The two peers anyone reaches for first are the two that do
	@#   not show it, which is exactly why this is a gate and not a fix.
	@#   CALLER ARGS REACH THE ORACLE. python/ruby/prolog hardcoded their argument list,
	@#   so `run-s4.sh -category connectivity` ran the whole 756-check suite AND rewrote
	@#   the tracked, signed-off report it was meant to be diagnosed against.
	@# Regression suite: `python3 tools/harness-gate.py --self-test`.
	@python3 tools/harness-gate.py --quiet
	@# zlabel-gate: a `podman run` mounting `:Z` without `--security-opt label=disable` races every other
	@# container on the tree (bit us 2026-10-01 and 2026-10-07). A ratchet: the count only goes down.
	@python3 tools/zlabel-gate.py --quiet
	@echo "lint: gating the B-role reference peer in every harness (read-only)…"
	@# The ninth gate. `--profile core` WITH -reference-peer executes the pinned set
	@# (tools/oracle-pin.env `core_executed_check_set_digest` — name it, never restate
	@# the count here: this comment said "756 … 758" for three pins after it stopped
	@# being true, which is the same rot footnote 6 of CONFORMANCE-MATRIX.md records).
	@# Without the flag the run is THREE checks short and they are the WHOLE origination
	@# axis, landing instead as one `origination: skipped` placeholder. The census
	@# never passed the flag, which is the only reason a separate run-origination-core.sh
	@# existed on 31 peers and was ABSENT on 15 — an axis that was a workaround for an
	@# unpassed flag, and 15 peers with no coverage of it at all.
	@# This gates the property rather than the edit: each harness must source the shared
	@# helper, bring the reference up, pass $$REFPEER_FLAG to the oracle, and reap it from
	@# its existing teardown. A peer that regresses any of the four drops the origination
	@# axis and its number stops being comparable — silently, which is the failure mode
	@# this whole fold exists to end.
	@python3 tools/fold-reference-peer.py --check
	@echo "lint: gating skip provenance — every SKIP explained (read-only)…"
	@python3 tools/skip-provenance-gate.py
	@echo "lint: gating ASCII-only wire-visible strings (read-only)…"
	@# AGENTS.md ratified this discipline on TWO crashes — Oz's compiled string constant
	@# corrupted by a section sign, and Io's own UTF-8 validator rejecting byte-correct
	@# UTF-8, which on a single-threaded peer killed the process and cascaded 104 FAILs
	@# from ONE string — and then recorded that no enforcement point existed, writing out
	@# the grep it would take. It stayed unwritten for four weeks. The first run found 20
	@# live violations across 16 peers, INCLUDING io, one of the two peers whose crash
	@# established the rule. Regression suite: `python3 tools/ascii-wire-gate.py --self-test`.
	@python3 tools/ascii-wire-gate.py
	@echo "lint: running every gate's OWN regression suite (read-only)…"
	@# THE SUITES THAT PROVE THESE GATES WORK ARE NOW RUN, and until 2026-09-08 they were
	@# not: `make lint` invoked each gate and never its `--self-test`, so a plant that
	@# stopped matching failed silently. Measured that day — harness-gate's "hardcode the
	@# oracle args" plant had been dead since 2026-09-03, when folding -reference-peer put
	@# $$REFPEER_FLAG between the address and "$$@" and the plant's literal stopped
	@# matching; the self-test had been reporting `plant changed nothing` and FAILING for
	@# five days with nothing reading it. coherence-gate had a second, subtler one: its row
	@# plant substituted the first match in the WHOLE document, and prose above §1 quoting
	@# the same figures absorbed it.
	@#
	@# This is the repo's own "an axis's per-peer gates rot exactly where no cohort runner
	@# reaches" rule, one level in: a REGRESSION SUITE NOBODY RUNS IS NOT A REGRESSION
	@# SUITE, and the gates are exactly where that is least visible, because the gate
	@# itself keeps passing.
	@# Output is suppressed on BOTH streams: a self-test PLANTS the defects it is checking
	@# for, so each one prints the gate's own FAIL text on stderr as evidence that the
	@# plant worked. Left visible, `make lint` reads as broken while passing. The exit code
	@# is the verdict; on a failure re-run the one that failed without the redirection:
	@#   python3 tools/<name>-gate.py --self-test
	@# Each failure NAMES its gate (2026-10-06): until then a failing self-test ended `make lint`
	@# with a bare `Error 1` and nothing said which of the eight it was.
	@python3 tools/harness-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: harness-gate — re-run: python3 tools/harness-gate.py --self-test" >&2; exit 1; }
	@python3 tools/zlabel-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: zlabel-gate — re-run: python3 tools/zlabel-gate.py --self-test" >&2; exit 1; }
	@python3 tools/coherence-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: coherence-gate — re-run: python3 tools/coherence-gate.py --self-test" >&2; exit 1; }
	@python3 tools/review-authority-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: review-authority-gate — re-run: python3 tools/review-authority-gate.py --self-test" >&2; exit 1; }
	@python3 tools/verdict-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: verdict-gate — re-run: python3 tools/verdict-gate.py --self-test" >&2; exit 1; }
	@python3 tools/kind-c-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: kind-c-gate — re-run: python3 tools/kind-c-gate.py --self-test" >&2; exit 1; }
	@python3 tools/skip-provenance-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: skip-provenance-gate — re-run: python3 tools/skip-provenance-gate.py --self-test" >&2; exit 1; }
	@python3 tools/keystone-spec-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: keystone-spec-gate — re-run: python3 tools/keystone-spec-gate.py --self-test" >&2; exit 1; }
	@python3 tools/ascii-wire-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: ascii-wire-gate — re-run: python3 tools/ascii-wire-gate.py --self-test" >&2; exit 1; }
	@python3 tools/spec-pin-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: spec-pin-gate — re-run: python3 tools/spec-pin-gate.py --self-test" >&2; exit 1; }
	@python3 tools/doc-standard-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: doc-standard-gate — re-run: python3 tools/doc-standard-gate.py --self-test" >&2; exit 1; }
	@python3 tools/cost/harvest.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: cost-harvest — re-run: python3 tools/cost/harvest.py --self-test" >&2; exit 1; }
	@python3 tools/watermark-scan.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: watermark-scan — re-run: python3 tools/watermark-scan.py --self-test" >&2; exit 1; }
	@python3 tools/draft-rows-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: draft-rows-gate — re-run: python3 tools/draft-rows-gate.py --self-test" >&2; exit 1; }
	@python3 tools/sent-rows-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: sent-rows-gate — re-run: python3 tools/sent-rows-gate.py --self-test" >&2; exit 1; }
	@python3 tools/kprobe-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: kprobe-gate — re-run: python3 tools/kprobe-gate.py --self-test" >&2; exit 1; }
	@python3 tools/s3-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: s3-gate — re-run: python3 tools/s3-gate.py --self-test" >&2; exit 1; }
	@python3 tools/vendor-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: vendor-gate — re-run: python3 tools/vendor-gate.py --self-test" >&2; exit 1; }
	@python3 tools/type-floor-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: type-floor-gate — re-run: python3 tools/type-floor-gate.py --self-test" >&2; exit 1; }
	@python3 tools/who-moves-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: who-moves-gate — re-run: python3 tools/who-moves-gate.py --self-test" >&2; exit 1; }
	@python3 tools/generator-spec-free-gate.py --self-test >/dev/null 2>&1 || { echo "lint: SELF-TEST FAILED: generator-spec-free-gate — re-run: python3 tools/generator-spec-free-gate.py --self-test" >&2; exit 1; }
	@echo "lint: 15 gate self-tests OK (harness, zlabel, coherence, review-authority, verdict, kind-c, skip-provenance, keystone-spec, ascii-wire, spec-pin, doc-standard, watermark-scan, kprobe, s3, who-moves)"
	@echo "lint: gating the Kind C publication boundary (read-only)…"
	@# The tenth gate, and the newest kind of thing in the tree. Kind C is a check
	@# THIS repo authors, from the spec, at the same normative target as the oracle
	@# (docs/VERIFICATION-ARCHITECTURE.md). It was held until 2026-09-07 and unblocked
	@# on one condition: an official full-green pass requires the independent test
	@# suite, which is validate-peer and which we do not author.
	@# That condition has a silent failure mode and it is the ORDINARY invocation.
	@# Every run-s4.sh defaults -json-out to that peer's TRACKED conformance report, so
	@# a Kind C binary dropped in via ORACLE= and run with no arguments republishes a
	@# peer's number over the oracle's — with no error, and with check-set-gate,
	@# tier-status and coherence-gate all reading it as though the oracle produced it.
	@# The binary refuses that destination; this gates the same boundary over the tree,
	@# requires each artifact to declare its kind and its spec snapshot, and asserts
	@# that no committed report carries a Kind C marker. Counts are printed, and an
	@# empty tools/kind-c/ says "vacuous pass" rather than OK.
	@# Regression suite: `python3 tools/kind-c-gate.py --self-test`.
	@python3 tools/kind-c-gate.py --quiet
	@echo "lint: gating the keystone specification layer (read-only)…"
	@# The eleventh gate. docs/spec/SPEC-KEYSTONE-PEER.md is the host contract — the
	@# obligations that bind OUR peers and nobody else's, which a peer can fail while
	@# being fully core-protocol conformant. entity-system-generator builds probes
	@# against it and cites `H1…H9 @ <digest>`, so it has the same failure mode as the
	@# oracle pin and is not covered by pin-gate (which is scoped to §1's column and
	@# oracle-pin.env): a normative body that moves without its digest moving is a
	@# consumer measuring against text nobody published. H-numbers are append-only and
	@# a measured requirement is never edited in place, so drift is a re-pin, not an
	@# edit. Also asserts every declared requirement has a section, a normative
	@# statement and an enforcement row — a requirement with no enforcement point is
	@# theater, and that applies hardest to the document that makes the rules.
	@# Regression suite: `python3 tools/keystone-spec-gate.py --self-test`.
	@python3 tools/keystone-spec-gate.py --quiet
	@echo "lint: gating the H5 [extension_host] blocks (read-only)…"
	@# The thirteenth gate. H5 requires every peer profile to DECLARE its host bindings,
	@# and `declined` is a value while silence is not — a peer with no block reads
	@# `unknown` to the generator's loader, which is the state this closes. The block is
	@# regenerated from (a) the EXECUTED host-seam probe reports, never a source read,
	@# and (b) each peer's own [publishing] declaration; --check fails on a missing or
	@# stale block. It asserts `dispatch_read_site` specifically, because that is the
	@# field H5 exists for and because a check scoped to the H1 keys alone once passed a
	@# regeneration that had STRIPPED dispatch_read_site from 44 peers.
	@# It also asserts that no `h1_status` rests on the wire probe (K-10, 2026-09-12:
	@# the probe measures §6.13(a), which H1 excludes). Staleness needs the gitignored
	@# probe reports; the properties do not, so a clean clone still gates them — until
	@# 2026-09-12 this line exited 1 on any checkout without those reports.
	@# Regression: plant a removed field, a corrupted verdict, or a deleted block.
	@python3 tools/author-extension-host.py --check
	@echo "lint: gating the per-peer SPEC pin (read-only)…"
	@# The fifteenth gate. §1's `Spec` column published `v0.8.0` on all 46 rows while the
	@# cohort was at 0.8.2.25, and nothing objected: the column was hand-maintained and no
	@# gate watched it. Corrected 2026-09-16 under a footnote ending "a value that is
	@# correct today and ungated is a value that is correct today" — which was FALSE ON TWO
	@# ROWS the same day, because `fortran` and `unison` had never been swept at all.
	@# tools/peer-tiers.tsv now carries `spec_pin`, requested in exactly this shape by
	@# entity-system-conformance, whose census consumes it. This checks the column is
	@# complete and well-formed (`unknown` is spellable, blank is an ERROR — the two read
	@# as different claims) and that §1 agrees with it; peers behind the cohort are
	@# REPORTED with a count, never failed, so tracked backlog cannot hold it red.
	@# THE SWEEP RECONCILIATION IS NOT HERE: `--since <ref>` is the set difference that
	@# catches a peer no tranche touched, and it needs a range only the sweep can name.
	@# Run it when a sweep closes. Regression: `python3 tools/spec-pin-gate.py --self-test`.
	@python3 tools/spec-pin-gate.py --quiet
	@echo "lint: the vendored corpora are still copies, and the published corpus pins are true (read-only)…"
	@# ecf-conformance/ and crypto-agility/ are byte copies of entity-core-protocol specs/test-vectors/. On
	@# 2026-12-08 ours lacked two files upstream had added seven weeks earlier, and a negative we routed to arch
	@# (F353) was searched in the stale copy. The pins half runs offline; the copies half needs the sibling and
	@# prints COULD NOT LOOK without it (never "clean"). Before a release or after a re-vendor: --strict.
	@python3 tools/vendor-gate.py --quiet
	@echo "lint: the ed25519-strict corpus is what its generator produces (read-only)…"
	@# The corpus is keystone-authored and rule-derived: its verdicts come from core §7.3's exact set,
	@# and the generator self-checks each one against a reference verifier of that set. A hand edit to
	@# the JSON, or a generator change not re-run, fails here.
	@python3 tools/vectors/ed25519_strict_gen.py --check protocol-generator/shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json
	@echo "lint: the ed448-strict corpus is what its generator produces (read-only)…"
	@# Its twin for Ed448, under C DRAFT 9 item 7. The generator also asserts its signer reproduces RFC 8032 §7.4.
	@python3 tools/vectors/ed448_strict_gen.py --check protocol-generator/shared/test-vectors/ed448-strict/ed448-strict-vectors.json
	@echo "lint: the type-registry core floor is what the spec's blocks produce, and what every M1 peer pins (read-only)…"
	@# type-registry-core-vectors.* is the 0.8.4.11 type floor rendered from the specification's own blocks
	@# (core §9.5's rule), so a peer catching up from 0.8.2.31 reads it from one place instead of five peers'
	@# tests (catch-up pilot note 18). The generator's --check is source-produces-artifact against the text the
	@# artifact names (COULD NOT LOOK, never clean, once that text is no longer vendored); the gate holds the
	@# artifact equal to each M1 peer's own pins, F354's declared divergence pinned both ways. An M1 peer that
	@# moves a type moves the corpus in the same commit. Regression: `python3 tools/type-floor-gate.py --self-test`.
	@python3 protocol-generator/shared/tools/render-type-floor/render_type_floor.py --check
	@python3 tools/type-floor-gate.py --quiet
	@echo "lint: gating the keystone peer contract draft and its committed reports (read-only)…"
	@# The fourteenth gate. protocol-generator/shared/peer-contract/ is the provisional v2 contract
	@# (run · embed · extend · certify): requirements.toml is the machine truth and CONTRACT-DRAFT.md
	@# the prose, and the two must name the same requirements, each with a normative statement, an
	@# observation and — for a driver requirement — at least one CONTROL case, or its pass could be
	@# vacuous. Every committed status/KEYSTONE-PEER-REPORT.json must have been written by
	@# report.py and its verdict must recompute from its own rows. The run itself needs podman and is
	@# tools/peer-contract/run.sh <peer>; this only checks what is committed.
	@# Regression suite: `python3 tools/peer-contract/report.py --self-test`.
	@python3 tools/peer-contract/report.py --check --quiet
	@python3 tools/peer-contract/report.py --self-test >/dev/null 2>&1

# fmt = autoformat (writes). Intentionally a no-op: generated source is formatted
# by its own toolchain, and spec-data/<version>/ is a SHA-256-pinned immutable
# snapshot that MUST NOT be reformatted. Running a formatter here would be unsafe.
fmt:
	@echo "no root autoformat — generated src is formatted per-toolchain, and"
	@echo "spec-data is byte-pinned (reformatting it would break the SHA-256 pins)."

# check = the green gate (lint + test).
check: lint test

# gate = THE gate. Every verification axis, one command, one verdict.
#
# There is no "re-run S2" or "re-run S3" as a separate act. `check` above is a
# static gate only -- `test` prints a paragraph and verifies nothing -- and until
# 2026-09-03 there was no target at all that ran the verification. That is how a
# tree publishing 46 of 46 at `756 · 0F` was simultaneously carrying 21 failures
# on two axes nobody swept.
#
# Runs: lint, S2 (arch's vendored fixture corpora), S3 (our loopback smoke),
# and the S4 conformance census -- which since 2026-09-03 passes -reference-peer
# and therefore carries the three origination checks that used to need their own
# harness. Sequentially -- concurrent containers relabel each other's :Z mount
# and manufacture false REDs.
#
# ~2-4 h, dominated by the census. `make gate-sweeps` is the fast three and
# announces itself as INCOMPLETE, because it is not the gate.
gate:
	@tools/run-gate.sh

gate-sweeps:
	@tools/run-gate.sh --sweeps-only

# clean = remove every built keystone toolchain image (base + per-language).
clean:
	-@for t in $(TOOLCHAINS); do podman rmi $(REG)/$$t:latest 2>/dev/null || true; done
	@echo "--- removed keystone toolchain images (any that were built) ---"
