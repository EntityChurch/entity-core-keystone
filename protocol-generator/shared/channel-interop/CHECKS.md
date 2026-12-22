# Channel interop — the check list and the host contract

**What this is.** The rows a peer's host runs as a *client* (`-check`) against another peer's host
running as a *server*, over one channel binding at a time, so that every ordered pair of peers ×
every binding is measured with one list. The driver is `tools/channel-interop/`; it matches rows
**by name**, so a row's name is stable across peers and languages. Each peer's host carries its own
port of this list; **this document is the list**, and a host whose rows disagree with it is the
thing to fix.

**What it is derived from.** Rows 7, 8, 14–17 are `0.8.3.40`'s (`once` leaves the core) and row 3's adoption rule is `0.8.3.41` §4.2, both read in `v0.8.3.41/`; the rest is `ENTITY-CORE-PROTOCOL` `0.8.3.28` as vendored in
`protocol-generator/shared/spec-data/v0.8.3.28/` (the `0.8.3.27` fold plus a restatement fix that
changes no rule) and the three binding documents beside it, `channels/ENTITY-CHANNEL-{ECS,TLS13,PLAIN}.md`.
Every expectation below cites the section it is read from. Nothing here is read from any
implementation's source.

**What it is not.** It is not a conformance suite and it is not a census: it asks two hosts the
questions whose answer depends on *both* ends (the binding, the session proof, responses verifying
under the other end's key) plus the rows the `0.8.3.27` fold changed, which a peer can be wrong about
while agreeing with itself. A pair passing it is *interoperating at these rows*. Peers generated
from one lineage that pass it are cohort-consistent, not independently convergent.

---

## 1. The host contract

A peer that takes part provides **one executable, its host**, with two modes.

### 1.1 Server

```
<host> --port P --debug-open-grants -channel {ecs|tls13|plain}
```

- Listens on TCP port `P` (`0` = choose one) on `127.0.0.1`, serving **exactly** the binding named.
  `plain` is served only because it is named (`ENTITY-CHANNEL-PLAIN` §4 rule 3); `ecs` is the
  default when `-channel` is absent.
- `--debug-open-grants`: the degenerate seed policy `default → *`, so `check_permission` never masks
  the step a row asks about (several rows need an operation the default floor does not grant).
- Prints exactly one line **`LISTENING <port>`** on stdout once it accepts connections, then serves
  until killed. Anything else goes to stderr.
- The flag spellings are the harness's: a host may also accept `-port` / `--channel`, but it must
  accept these. A host whose language makes a spelling impossible states the one it uses in its
  `peers.tsv` row (`tools/channel-interop/peers.tsv` carries the full argv per peer).

### 1.2 Client

```
<host> -check ADDR
```

- `ADDR` names the binding: `tls13://h:p`, `plain://h:p`, or `ecs://h:p` / bare `h:p` for `ecs`
  (core §4.0a: *a textual form a tool accepts … is that tool's convention*; this is ours).
- Dials under a **fresh identity per run** (and a second fresh identity, *B*, where a row says so),
  handshakes, and runs every row of §2 **in the order listed**.
- Prints one line per row, then one summary line, and nothing else on stdout:

```
check: PASS <row> <detail…>
check: FAIL <row> <detail…>
check: done N pass, M fail
```

- A row that cannot be run (its setup failed) is printed `FAIL`, never skipped. A failed handshake
  is `check: FAIL setup <why>` followed by `check: done 0 pass, 1 fail`.
- **Exit 0 only when every row passed**, non-zero otherwise. A host that has not ported a row prints
  nothing for it; the driver reports that row as `FAIL (not run)`.

### 1.3 Conventions every row shares

- **Signed and named.** Unless a row says otherwise, a row passes only if the response is signed by
  the responder over its root and carries `request` naming the envelope the client sent (§3.3). A
  response that fails this is discarded by the client (§3.3) and the row fails as *no verified
  response*.
- **The target.** Rows marked *get* send `system/tree:get` at `/<responder>/system/tree` with
  `resource.targets = ["system/type/system/peer"]`, authored by the client, `audience` the
  responder, under the session grant.
- **Times.** `later` = now + 60 s; `past` = now − 360 s (beyond any skew a responder declares).
- **Secure / not secure.** `ecs` and `tls13` are secure; `plain` is not (§4.0a's table).

---

## 2. The rows

Expected answers are `status code`. **Where the column for a binding is blank it is the same as
`ecs`.**

| # | row | the request | `ecs` | `tls13` | `plain` | section |
|---|---|---|---|---|---|---|
| 1 | `k1k2_responder_proof` | the responder's first frame: its session proof | `channel` = the dialed binding's name, `declarations` = the content hash of the `hello` it arrived with | | | §4.7; §4.6; §3.8 |
| 2 | `authenticate_response_signed` | the `authenticate` exchange | the response is signed over its root and names the `authenticate` envelope | | | §3.3; §4.6 |
| 3 | `renew_response_signed` | `connect:renew` (no author) | `200`, signed and named; **the client then presents the token renew delivered, in every later row** | | | §3.3; §4.4; §4.2 (what renew delivers is the current grant; core `-F`: the earlier token stays live, so adopting is the client's choice, kept so every later row presents one token) |
| 4 | `own_no_expiry` | *get*, no `expires_at` | `200` | `200` | `400 invalid_request` | §4.2a (an own request on a secure binding needs none; every authored request on `plain` is unprotected) |
| 5 | `own_with_expiry` | *get*, `expires_at` = later | `200` | | | §4.2a; §3.2 |
| 6 | `expired` | *get*, `expires_at` = past | `403 request_expired` | | | §3.2; §5.2 (the author's deadline) |
| 7 | `once_ignored_no_expiry` | *get*, `once: true`, no `expires_at` | `200` | `200` | `400 invalid_request` | §2.10 (`once` is an unknown member, ignored, since `0.8.3.40`); §4.2a (as row 4) |
| 8 | `once_ignored` | *get*, `once: true`, `expires_at` = later | `200` | | | §2.10 (`0.8.3.40`: an unknown member; never `501 once_unsupported`, a withdrawn code) |
| 9 | `carried_runs` | *get* authored by *B* under *B*'s own grant, carried on the client's session, `expires_at` = later | `200` | | | §4.2a |
| 10 | `carried_no_expiry` | as 9, no `expires_at` | `400 invalid_request` | | | §4.2a (a carried request is unprotected); §5.2 (structure) |
| 11 | `carried_carrier_grant` | as 9, under the **client's** grant | `403 capability_denied` | | | §4.2a (a carried request runs under its own capability only); §5.2 (the leaf grantee is not the author) |
| 12 | `two_authors_one_request_id` | the client's *get* and *B*'s carried *get*, concurrently, one `request_id` | both `200`, each named for its own envelope | | | §3.3 (*Correlation*); §6.11 (b) |
| 13 | `expired_before_chain` | as 11, `expires_at` = past | `403 request_expired` | | | §5.2's order: the deadline before every chain refusal (row 11 is its control) |
| 14 | `once_unimplemented_operation` | `system/tree:frobnicate`, `once: true`, `expires_at` = later, `request_id` = R | `501 unsupported_operation` | | | §6.5 (operation-existence); §2.10 (`once` changes nothing) |
| 15 | `once_ignored_same_request_id` | *get*, `once: true`, `expires_at` = later, the same author and `request_id` R as 14 | `200`, and never `409 duplicate_request_id` | | | §2.10; §3.3 (`409 duplicate_request_id` is not a core code since `0.8.3.40`) |
| 16 | `once_false_is_absent` | *get*, `expires_at` = later, `once: false` | `200` | | | §2.10 |
| 17 | `renew_once_ignored` | `connect:renew` with `once: true` (no author) | `200`, signed and named; **the client then presents the token this renew delivered, in every later row** | | | §4.7 step 4 (`0.8.3.40`: no longer refuses `once`); §2.10; §4.2 (the current grant, as row 3) |
| 18 | `member_types_before_address` | unsigned EXECUTE, `uri` = `/foo/system/tree` (fails `validate_absolute_path`), `operation` `get`, `audience` = the integer `1` | `400 invalid_request` | | | §5.2's order (member types before the address); §4.7's address table |
| 19 | `address_gate_invalid_path` | as 18 with `audience` = the responder's peer id (well-typed) | `400 invalid_path` | | | §4.7's address table; §6.5 (row 18's control) |
| 20 | `response_not_answered` | an `EXECUTE_RESPONSE`, signed by the client over its root, answering a `request_id` the responder never sent; then `renew`, whose token the client then presents (row 3) | no frame back within 1.5 s; `renew` `200` | | | §3.3 (*A response is never answered*); §4.11; §6.5 |
| 21 | `bad_response_not_answered` | as 20, its envelope map carrying an extra key (the wrapper not closed); then `renew` | no frame back within 1.5 s; `renew` `200` | | | §3.3; §3.1; §4.11 |
| 22 | `unreferenced_miskeyed_entry` | *get*, `expires_at` = later, plus one `included` entry nothing references, under a key that is not its content hash | `400 hash_mismatch`, signed, **no `request`** | | | §1.8 item 1; §5.2a (the receive-boundary row); §4.11 |
| 23 | `included_unsupported_format` | as 22, the extra entry keyed under format code `0x7f` (32 zero bytes after it) | `400 unsupported_content_hash_format`, signed, no `request` | | | §4.11's table; §1.2 |
| 24 | `included_empty` | *get*, `expires_at` = later, written with `included: {}` | `400 invalid_request`, signed, no `request` | | | §3.1 (an `included` with no entries is not the closed wrapper); §4.11 |

### 2.1 Retired: the once arm

Until `0.8.3.40` rows 8 and 15 read their answer off the responder's `hello` (`once_max_ms` present
meant `once` was offered). `once` has left the core, so there is no arm: every responder serves a
request carrying it as if the member were absent.

### 2.2 How rows 20–24 are read

Rows 22–24 are refused **at the receive boundary**: the refusal carries no `request`, so a client
discards it (§3.3) and a host must read it before routing — off a tap on its read loop, or
equivalent. It is matched by `request_id` where the responder put one in (it MAY, §4.11), or as
the next uncorrelated response. Each of 22–24 runs **on a session of its own**: with nothing admitted
in flight the responder MAY close after such a refusal (§4.11), and no later row may depend on the
session surviving it. Rows 20–21 count every response that arrives in the window, whatever its
`request_id`: nothing else is in flight on the session while they run. **A tap that records nothing passes
"nothing came back"**, so rows 20–21 also require the follow-up `renew`'s own answer to appear in the tap (*tap live*);
without that control the row asks nothing (found by the haskell port, 2026-10-16).

---

## 3. Changes from the spike's list (DRAFT 7 → the fold)

The spike's host carried rows 1–12. At the fold:

- **Tightened, same name:** `own_no_expiry` on `ecs`/`tls13` is now `200` (was *anything but
  `400`*): the responder runs `--debug-open-grants`, so the own request is served (§4.2a).
  `carried_carrier_grant` now requires the code `capability_denied` (was any `403`): §5.2 fixes it.
- **Re-derived, unchanged:** `once_unsupported` — the `once` step now comes after
  operation-existence (§5.2's order), and `get` is implemented, so the answer is the same; its
  arms are §2.1's.
- **New:** rows 13–24, one per rule the fold placed or changed: the deadline before the chain
  (F123), `once` after operation-existence with no record (§1 of the fold's rulings), `once: false`
  ≡ absent and `once` on `connect` (F124), member types before the address (F126), a response is
  never answered (F125), one mechanism for `included` keys (SA-PY-95), the closed wrapper's empty
  `included` (F122).
- **Not a row, and why:** *a sender writes `{root}`* is about what the host under test **sends**; a
  host acting as a server here sends no request, so the client cannot observe it. *The response's
  signature is the one over its root* (F127) is a caller-side rule — the client's own acceptance
  test — and is checked by each peer's unit tests, not by a server's answer.

## 4. Changes at `0.8.3.40` and `0.8.3.41`

- **`once` leaves the core (`0.8.3.40`).** Rows 7, 8, 14–17 are re-derived from §2.10: `once` is an
  unknown member and is ignored. **Renamed, because the expectation flipped:** `once_no_expiry` →
  `once_ignored_no_expiry` (was `400`; now row 4's answer), `once_unsupported` → `once_ignored`
  (was the once arm; now `200`), `once_unimplemented_no_record` → `once_ignored_same_request_id`
  (now `200`, never `409`), `renew_once_no_author` → `renew_once_ignored` (was `400`; §4.7 step 4
  no longer refuses it, so `200`). **Same name, same answer:** `once_unimplemented_operation`
  (`501`, §6.5) and `once_false_is_absent` (`200`). §2.1's once arm is retired.
- **Row 17 now mints.** A served `renew` delivers a fresh token, and recording it revokes the one it
  replaces (§4.2, `0.8.3.41`), so a client adopts row 17's token exactly as it adopts row 3's.

## 5. Changes at core `-F` (`PROPOSAL-POST-0.8.4-F` DRAFT 1, 2026-12-07)

- **No row moves.** `0.8.3.38`'s replace-revoke, which rows 3 and 17 cited as the reason a client
  adopts the token `renew` delivered, is withdrawn: a mint revokes nothing (§4.2, F1), so the earlier
  token stays live until it expires or is revoked. The client still adopts the delivered token, because
  it is the current grant and every later row then presents one token, and a responder that still
  revoked at the mint would pass every row: **this list does not detect the withdrawn rule.** The
  conformance oracle's `-F` rows do.
