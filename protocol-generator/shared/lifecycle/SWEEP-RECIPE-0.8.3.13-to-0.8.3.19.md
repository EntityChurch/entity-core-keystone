# Sweep recipe — `0.8.3.13` → `0.8.3.19` (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), after `SWEEP-RECIPE-0.8.2.31-to-0.8.3.13.md` (R-a…R-l, R-W)
is landed on all five. The other 41 peers are parked by operator direction; this file does not reach them.

**Text:** `spec-data/v0.8.3.20/` (core `e6be9a2f…`); `.20` changes only what R-T implements, so every other row reads identically against `v0.8.3.19/` (core `f6831281…`). The `.13 → .19` diff of the core text is 27 `diff` hunks, header included (measured). All of it
was read for this file, not summarized from the fold packets. **Oracle:** candidate `output/s4-oracles-cand2/`,
built from go `0492b99` (`core_gate_fingerprint` `8261a033…`, `check_set_digest` `448ed03a…`, 796 checks), **superseded by
`output/s4-oracles-cand3/`, go `765b37a` (`check_set_digest` `7eeafd21…`, 797 checks: + `level2_unimplemented_op_no_existence_leak`)**.

**Written 2026-10-01 by the coordinator from the spec text.** Per-peer SITES are NOT mapped here. The go vanguard
records each site it finds in this file before the other four start. The previous recipe's site map was
drafted by a subagent and turned out to be a map, not a verified source.

## ⛔ READ FIRST

1. **R-f is RELEASED.** Both conditions in its banner in the previous recipe hold. (1) §4.7 is total at `.14`,
   vendored. All four objections from our review are answered in the text: PoP is excluded from step 1, there is
   one answer per post-establishment op, an absent `nonce` is structure, and the step reference reads "6 or 7".
   (2) The candidate oracle scores `connect_unknown_operation{,_established}` at `501`. `agility_unknown_1` now
   offers `entity-core/1.0`, so a protocols-first peer still reaches the key-type refusal. **Re-derive from §4.7
   as `.14` states it; do NOT apply the old draft verbatim** — its RULE paragraph predates `.14`.
2. **Every rule here is invisible to the PINNED oracle by construction**, and most are invisible to the candidate
   too. The pinned census answers *did anything regress*. A unit test with a plant answers *did the rule land*.
   Expected candidate movers are named per rule.
3. **Two items are NOT spec rules and are not keystone semantics.** They are defects found by stress tests on
   2026-10-01 (R-S1 and R-T below). R-S1 is landed. R-T's spec finding (N-2, register `F91`) was folded as
   `.20` the same day, so R-T is now a spec rule like the rest.

## The rules

### R-f′ — §4.7 total refusal order (`.10`, `.14`)

**RULE.** A connect input failing several rows is answered by the FIRST in this order: (1) pre-admission, every
§4.11 cause **except** the proof-of-possession row → (2) operation: an unimplemented connect op is
**`501 unsupported_operation`** in any state → (3) state: a second `hello` on an **established** connection is
`409 connection_already_established`; on a **not-established** one (half-open, or after a refused `authenticate`
consumed the nonce) it is `409 connection_sequence_error`; an `authenticate` with **no live nonce** (pre-hello
or consumed) is `401 invalid_nonce`. Parameters are NOT evaluated for a state refusal → (4) structure,
`400 invalid_request`: `protocols` absent/empty, an absent `peer_id` or `nonce` **field** in either op, an
undecodable `peer_id`, an absent/non-text op name, **a `hello` authored under a supported non-floor format** →
then for `hello`: (5) `protocols` `400 incompatible_protocol` → (6) `hash_formats`
`400 incompatible_hash_format` → (7) key types `400 unsupported_key_type`, including a strict peer's refusal of a
non-canonical `peer_id` form. For `authenticate`, after (4) run §4.6 steps 0–3 in §4.6's order.

**Plus, in the same commit:**
- **Every admitted `authenticate` holding a live nonce consumes it, accepted OR refused** (§4.6 Hardening, `.14`).
- An implemented keepalive op is **served in every state**. None of ours implements one, so (2) answers it `501`.
  That is conformant to core and is arch-tracker N-1.
- **Both legs of `hello` are authored at the floor `0x00`.** Our responses already are; check it, and refuse a
  supported non-floor `hello` at (4).

**EVIDENCE.** One single-failure input per step. One double failure per adjacent pair (5+6, 6+7, 3+4, and an
authenticate with an absent `nonce` AND a bad signature → 400). An `authenticate` refused at §4.6 step 2, then
a second `authenticate` with the right nonce → `401 invalid_nonce`, then a `hello` → `409
connection_sequence_error`. **PLANTS:** swap each adjacent pair; restore `400` for the unknown op; let a refused
`authenticate` leave the nonce live.

**SITES — go (vanguard, 2026-10-01):** `connectHandler.handleOp` (step 2: unknown op → `op501`; absent op name →
400), `hello` (3 → 4 → 5 → 6 → 7), `authenticate` (3, consume the live nonce, 4, then §4.6 steps 0–3) in
`src/peer/handlers.go`; `conn.helloDone` in `peer.go` (a hello was answered: a second one is out of order even after
the nonce is consumed). **Step 4 reads the TYPE DEFINITION's required fields**, not only §4.7's examples:
`authenticate` with `public_key` or `key_type` absent is now `400 invalid_request` (was 401 / ignored). Tests:
`src/peer/connect_order_test.go` (12); plants F1–F7 named in its header, all caught.

**CANDIDATE MOVERS:** `connect_unknown_operation`, `connect_unknown_operation_established` go FAIL → PASS. Those
are the only two FAILs every M1 peer shows at cand2 (`344P/336W/2F/114S`, measured 2026-10-01).

### R-m — a `peer_id`'s `hash_type` is an address code (`.16`)

**RULE.** A `peer_id` whose `hash_type` is unallocated, or allocated but not implemented here, is
**`400 unsupported_key_type`** wherever the protocol dispatches on it or dereferences it. *Address* is `.16`'s
definition: `content_hash`, every `included` key, a capability's `parent`, a signature's `target`/`signer`, a
grant's `grantee`/`granter`, a `key_type`, a `peer_id`. An opaque `system/hash` in application `data` is refused
only where something resolves it.

**EVIDENCE.** A hello whose `peer_id` carries `hash_type` `0x7F` → 400 `unsupported_key_type` (at step 7). The
same code in a grant's `grantee` → refused where verification resolves it. An opaque hash in `data` → **not**
refused. PLANT: accept any `hash_type` that parses.

### R-n — `check_path_permission` on a null or undecodable authority DENIES; the Level-2 property (`.17`)

**RULE.** (a) `if authority is null or not decodable as a capability: return DENY`. (b) **For a path the caller
has no Level-2 authority over, the answer depends only on the caller's capability and the handler's state. It
carries no fact about the path.** No answer may depend on the path's existence or content before
`check_caller_path` passes. (c) §6.8 item 2: a missing or invalid **own grant** → `403 permission_denied`; a
caller capability that does not cover → `403 capability_denied`, in §6.5's order.

**EVIDENCE.** Same caller, no authority over `/p` (existing) and `/q` (absent): byte-identical status and code.
Plant: check existence first. A null authority → DENY. Plant: treat null as peer-root.
**AUDIT, not a rewrite:** R-a already moved row 1 to `check_caller_path`. This is a test pin on the null arm and
an existence-oracle row.

### R-o — the envelope's own signature is not ingested (`.18`)

**RULE.** In §6.5 ingestion, skip a signature in `included` whose `target` is the envelope's **root**
`content_hash` (request or response), in the content store and the tree alike. Every other signature is
ingested as before.

**EVIDENCE.** Send one signed EXECUTE. Afterwards there is no `/{signer}/system/signature/{hex(root)}`, and a
capability signature carried in the same envelope IS bound. PLANT: ingest everything. Check the
response-ingestion path too: the outbound reentry leg receives an EXECUTE_RESPONSE.

### R-l′ — the discriminating row R-l never listed (stress test, 2026-10-01)

An independent plant survived on **ocaml and lean** (and on haskell and swift the early-501 plant was caught by
ONE R-d row only): return `501` for a bodiless dynamic handler with a **valid own grant** *before* `check_permission`. R-l's rows drive only `system/tree`, and R-d's no-body row uses a covered caller.
**Row:** a caller that `check_permission` refuses → a registered handler with a valid grant and no body →
**`403 capability_denied`**, never `501`. Add this row on every peer. Its absence is how the plant survived.

### R-T — the target peer is form-canonicalized before the `peers` match (`.20`; register `F91`)

**All of it is text now.** `.20` folds our N-2 as written (arch `ROUTING-2026-10-01-g-…`, protocol `68e206c`).
Implement §5.2's `canonical_peer_id(p, local_peer_id, scope_values)` exactly as defined:

1. `p` does not decode, or its `key_type` is unallocated → null.
2. `hash_type` is the canonical one for its `key_type` → `p`.
3. Identity form (`0x00`) → derived canonical id.
4. SHA-256 form → resolve from a **recorded** key, else from any identity-form value `q` in `scope_values`
   (skip `*`) whose SHA-256 form equals `p`; else null.

Then, in `check_permission` **and** the PD-2 gate (and `check_grant_covers`, which no M1 peer has):
`raw = grant.peers or {include:[local_peer_id]}`; `t = canonical_peer_id(target_peer, local_peer_id,
raw.include + raw.exclude)`; **`t` null → the grant does not satisfy (`continue`)**; else match `t`.
`resolve_peer_scope` passes the same `scope_values` to the same function. **One function, every call site** —
a peer with two canonicalizers has the haskell column below.

**Do NOT treat the local peer's own key as on hand unless the peer actually records it.** The text says
*recorded*, and go stores no `system/peer` for itself, so a SHA-256-form target naming THIS peer under a grant
with no identity-form entry for it is unresolvable, and the grant does not satisfy. That is the literal and
fail-closed reading. Widening it would be an allow-direction choice the text does not make (noted to arch as a
review point, not routed).

**The five cases (`PROPOSAL-THE-PEERS-MATCH-CANONICALIZES-ONE-OPERAND-AND-THE-COMMENT-ABOVE-IT-SAYS-BOTH` §3)**,
grant `{include:["*"], exclude:[Y identity]}`, each at `check_permission` and at the PD-2 gate:
(1) target Y SHA-256, Y not recorded → DENY · (2) the same, Y recorded → DENY · (3) target Y identity → DENY ·
(4) **positive control**, target Z ≠ Y canonical → ALLOW · (5) grant `{include:["*"]}`, target a SHA-256 handle for
an unrecorded key → DENY. **Plus case 6 (ours, found by plant on go):** grant `{include:[X identity]}`, target X
in SHA-256 form, X **not** recorded → **ALLOW**. It is the ONLY row that sees the scope-embedded arm: with the
fail-closed arm in place, cases 1–5 answer the same whether that arm exists or not.
**PLANTS:** T1 match the target raw (1, 2, 5 go ALLOW); T2 drop the scope-embedded arm (**6** goes DENY; 1 does
NOT see it); T3 match the raw target when unresolvable (5 goes ALLOW); T4 deny everything (4 and 6 go DENY).
No oracle vector exists for any case at either oracle.

**SITES — go (vanguard, landed 2026-10-01):** `canonicalPeerID(p, store, scopeValues)` and the one matcher
`peersMatch` in `src/peer/peer_scope.go`; `resolvePeerScope` passes the raw scope's values. `peersMatch` is called
from `checkPermission` and twice in `checkOutboundSubDispatch` (the grant's `peers` and the credential's
relaxation). Tests: `src/peer/target_canonical_test.go` (7). Pinned 0 of 778 moved; cand3 `797 · 2F`, both
R-f′.

**SITES — the other four (ported 2026-10-01; plants T1–T4 run by the porter and every suite re-run by the
coordinator):** haskell `canonicalPeerId`/`scopeValuesOf`/`peersCover` in `src/EntityCore/Capability.hs`, and
`canonicalTarget` (its second, store-only canonicalizer) DELETED; lean `canonicalPeerId` in `Identity.lean`,
`peersMatch` in `Capability.lean`, `peerResolver` in `Peer.lean`; ocaml `canonical_peer_id`/`scope_values`/
`peers_match` in `src/capability.ml`; swift `canonicalPeerID(_:peers:scopeValues:)`/`peersMatch` in
`PeerScope.swift`. **T1 also reddens case 6 on every peer** (a raw SHA-256 target cannot meet an identity-form
include) — expected, not listed above.

⚠ **The cohort is NOT uniform on one input, and the text does not decide it:** a SHA-256-form target naming
THIS peer under a grant with no identity-form entry for it. haskell, lean, ocaml and swift store their own
`system/peer` at start-up, so arm (a) resolves it; go stores none and denies. haskell's "recorded" is also wider
than rule 1's *"at handshake"*: its known set includes `system/peer` entities from the envelope's `included` and a
credential's granters. Neither can forge a resolution (the digest is SHA-256 of the key), and both are routed
to arch as questions, not decided here.

**DRIVEN 2026-10-01**, grant `{include:["*"], exclude:[Y identity]}`, target Y in SHA-256 form:

| | Y stored | Y not stored |
|---|---|---|
| go `checkPermission` / PD-2 gate (committed) | ALLOW / ALLOW | ALLOW / ALLOW |
| ocaml `check_permission` / PD-2 gate (port) | ALLOW / ALLOW | ALLOW / ALLOW |
| lean `checkPermission` (port; PD-2 not driven) | ALLOW | ALLOW |
| swift `checkPermission` / PD-2 gate (port) | ALLOW / ALLOW | ALLOW / ALLOW |
| haskell `checkPermission` / PD-2 gate (port, canonicalizes the target from the STORE only) | DENY / DENY | ALLOW / ALLOW |

Identity-form target → DENY everywhere (case 3, which is why nothing saw it). **EVIDENCE:** the five cases above, with their plants.

### R-S1 — a peer survives a client that hangs up (not a spec rule; a crash)

✅ **LANDED on ocaml and swift, 2026-10-01**, each with a unit test that runs under `SIG_DFL` and whose plant
kills the run; both ALIVE after 300 rounds and `778 · 0F` at the pin, 0 of 778 moved. Owed by no other M1 peer.

**FOUND 2026-10-01.** The client sends two complete garbage frames and closes with `SO_LINGER 0`. Each frame owes
a coded refusal, so the peer writes twice. **ocaml and swift die after 3 rounds, at committed `HEAD` as well**,
so this predates the `.13` sweep. go and haskell survive 300 rounds because their runtimes ignore SIGPIPE.
lean's port adds `MSG_NOSIGNAL`; **the Lean runtime already ignores SIGPIPE** (`SigIgn` bit 13 set in the
process; plant-verified 2026-10-01), so lean was never exposed and the flag is defence in depth, not a fix. **Fix:** swift `send(…, MSG_NOSIGNAL)` in `Socket.writeFrame`; ocaml ignores SIGPIPE in the transport,
because `Unix.write` has no flag. **EVIDENCE:** the probe, `output/scratch/m1-verify/hangup/` (run through
`run-s4.sh` with `ORACLE=` pointed at its wrapper), plus a unit test that does NOT inherit a test-support
`SIG_IGN`. swift's `LoopbackSupport.socketPair()` ignores SIGPIPE, and that is why its suite never saw this.

### R-h′ — the swift deadline race has no discriminating row

swift's design (register the call on the actor before it can suspend) is sound by reasoning, **but the suite does not
discriminate it**: a plant that moves registration into an async hop SURVIVES, because the smallest deadline in
the suite is 50 ms. Add a row with a deadline of ~1 ms (and 0-delay timer) that must still expire with no pending
entry left. Same row on every peer whose registration is not obviously synchronous. Also swift's
`ms &* 1_000_000` wraps silently above ~1.8e13 ms — unreachable from the wire (600 000 ms ceiling at the parse),
latent for any in-process caller: use a trapping multiply or a guard.

## Apply order

R-S1 (own commit, first; it is a crash) → R-f′ → R-m → R-n → R-o → R-l′ → R-h′ → R-T. The go vanguard goes first and
records SITES here.

## Done means

Pinned: 0 moved of 778 **for every rule except R-f′**. Candidate (cand3, go `765b37a`, `check_set_digest`
`7eeafd21…`): **797 · 0F** on all five. ⚠ **R-f′ MOVES THREE PINNED CHECKS, BY DESIGN** (measured on go
2026-10-01): `connect_unknown_operation{,_established}` (the pinned oracle still asserts the pre-`.10` `400`) and
`agility_unknown_1` (its pinned probe offers `entity-core/v7`, which `.14`'s order refuses at step 5 before the
key-type step). All three PASS at cand3. So a peer with R-f′ reads `778 · 3F` at the old pin, and that is the
re-pin's cost, not a regression. **Until the re-pin lands, no M1 row may be published as `0F` at the old pin.** Every rule's
plants run and caught. Then `tools/oracle-pin.env` re-pins to the candidate. That is the existing tier policy:
M1 gates the re-pin, and lower tiers lag at the old pin and say so.
