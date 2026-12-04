# Sweep recipe — `0.8.4` → `-42-A` DRAFT 3 (tier M1)

**Scope:** tier M1 (`go haskell lean ocaml swift`), built to `0.8.4`. The other 41 peers are at `0.8.2.31` and
reach this rule only after their catch-up.

**Text:** `0.8.4` (`spec-data/v0.8.3.42/`, re-labelled from `v0.8.4/` 2026-12-03) **plus** core
`PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED` DRAFT 3
(`entity-core-protocol` `dev` @ `de21f4c`, `docs/proposals/active/`). It is a DRAFT, not vendored: build against it,
report on it by draft number, and vendor nothing until it folds. **Read the proposal's own §2 and §4, not this
summary.** It moves no obligation on an established session.

**Oracle:** go `8f2aefec` (1015 checks) has **no check for any row below** (arch `-02-d` §0). Until go's checks land,
the instrument is `tools/a42-probe/run.sh <peers>`, keystone's own reading of §4, built into go's validator at the
pinned ref. It is a probe: it never enters a conformance number.

## What the probe found at `0.8.4`, before any build (2026-12-02)

Every control held at all six (five M1 peers and go's reference). **P1-a, P1-b, P2-a, P3-a, P3-b, P5-a and P6-a
already answered as DRAFT 3 expects at all six. P4-a and P4-b failed at all six** when the `authenticate` and the
frame behind it share one transport message; sent in separate messages, all six passed. So the build is P4, and
only P4.

## Build — P4: (g) counts to the end of the first `authenticate`, and nothing past it is acted on until it is decided

**RULE.** §4.2 and §4.10(g) as DRAFT 3 amends them: the responder decides the first `authenticate` before it acts
on, or counts toward (g), any byte past it. Accepted → what follows is a frame on the established session. Refused →
coded refusal, then drain and close; nothing answers what was pipelined.

**THE DEFECT EVERY PEER HAD, AND WHY.** (g) was charged per transport message or per raw read, at the binding.
A message carrying the `authenticate`'s tail and the start of the next frame crossed 64 KiB, so the read was cut
(or refused before it was read) and the session ended before the `authenticate` was ever looked at. **A byte bound
defined in frame terms has to be judged where frames are**, not where reads are.

**THE SHAPE THAT WORKED, ×5.** Keep charging the binding's exchange exactly as before. After it, let reads run at most
one transport message past the bound (an encrypted binding cannot open, and so cannot place a frame end inside, a
message it has not read whole). When the first frame is complete, compute the input through that frame's last byte
and judge (g) on that: over → end with no byte; within → return the frame and read nothing more until it is decided.

| peer | where (g) was charged | where it is judged now |
|---|---|---|
| go | `internal/session` readers, `countingReader` cut at the bound | `Channel.InputThrough()`, checked in `peer/transport.go` `preEstablishment` after the first frame |
| haskell | `limitStream` / `Tls.tlsServerCounted`, a hard cut per read | `readFirstFrame` in `Transport.hs`; `Stream` gains `stHeld` for what sits past the frame end |
| lean | `preEstablish`'s `bytesIn`, the whole message (tls13: the whole recv chunk) | `SessionIO.bytesInToHere` less what sits past the frame end and what the TLS stack holds (`ec_lean_tls_unconsumed`); `readFrame` takes a `bound` |
| ocaml | `Session.recv_message` (whole message) and `tls_stubs.c` `count_cb` (socket) | `Session.first_frame_within_bound` in `transport.ml`; tls13 tracks record boundaries |
| swift | `SessionChannel.readMessage` (whole message), `TLSStream.readExact` (raw 16 KiB) | `judgeFirstFrame`; `TLSStream` keeps a record ledger, `inputCount(throughPlain:)` |

**tls13 is the hard binding at every peer.** Its plaintext offset does not map to a raw offset without walking the
record headers, and the inner transport message can span records. Three of the five needed a record walker or
ledger; one needed a grace window so a message the session had begun was finished across records.

**EVIDENCE (each peer's own suite, on ecs, tls13 and plain):**
- P4-a: `authenticate` + an ~80 KiB non-canonical frame in **one** transport message, past (g) → `200`, then
  `400 non_canonical_ecf`.
- P4-b: the same with a refused `authenticate` → `401`, then the close; nothing answers the pipelined frame.
- Control: an `authenticate` whose **own** end lies past (g) → no byte (no frame, no CLOSE).

**PLANTS.** (1) Cut reads at the bound again → P4-a/P4-b red. (2) Drop the frame-end check → the control red.

## What DRAFT 3 does not say, and how each peer read it

Five implementations met the same gaps; each is routed to arch rather than aligned here.

1. **Overhead after the frame end.** Whether the AEAD tag, the TLS record overhead and the rest of the carrying
   message count. go and haskell count to the frame's last byte (go: exact on ecs and plain); ocaml and swift count
   the carrying message's framing whole and give back only the plaintext past the end. Observable only for an
   `authenticate` ending within a few dozen bytes of the bound.
2. **Reading past the bound.** "Acts on" does not say whether buffering is acting. Every peer reads at most one
   transport message past the bound before it ends the session; an encrypted binding cannot do less.
3. **The drain after a refusal.** Whether what is discarded still counts toward (g). go and ocaml keep the drain
   bounded by (g) (plus one message); swift reads "nothing past it counts" literally and bounds the drain only by its
   drain deadline. Both end with the refusal and then the close; they differ in how long they read.
4. **"The first `authenticate`" vs the first frame.** Every peer counts to the end of the first frame, whatever it
   is. A first frame that is not an `authenticate` ends with no byte either way.
5. **tls13: what is the binding's exchange.** Whether application data arriving in the same read as the client's
   `Finished` is part of the exchange (counted whole) or follows it. lean found its handshake check counted it as
   exchange and changed it; the others count at record granularity and never asked.

## Not built, and why

- **X-1** (keystone's row, not `-42-A` §4's): a frame past the depth bound pipelined behind an accepted
  `authenticate`. DRAFT 3's §4.2 makes it a coded `400 invalid_request` on the session; §4.2's size-and-depth sentence,
  §4.10(a), (d) and §9's resource-bounds row, which DRAFT 3 does not edit, read it as no byte. go's reference answers
  the coded `400`. Routed to arch, and built to whichever text folds.
- **P2-b** is declared not applicable: no initiator can make a frame arrive before the responder's first frame on
  purpose over a registered binding.
