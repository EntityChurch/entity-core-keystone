# amend-probe — the amendment's inputs, driven against a peer over `plain`

**What it is.** A one-sided probe for the amendment
`PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF` (DRAFT 1, extended through DRAFT 3). It sends
each wire-observable input of Parts B, C and D to ONE responder and records what came back:
status, code, whether the response named the envelope sent, whether it was signed, and whether
the session ended. **It judges nothing.** The table below says what each possible answer means.
A row whose answer is not listed there is a finding in its own right.

**What it is not.** It is not a census and not a conformance check. Every input is
deliberately non-conformant on the initiator side. The probe is written in Go on top of the
generated go peer's initiator. So every peer it measures is measured by one lineage's client,
and an answer it records is *what that responder said to these bytes*.

## Run

```
tools/amend-probe/build.sh                      # go image, --network=none, capped; builds output/amend-probe/bin/amendprobe
tools/amend-probe/run.py                        # go haskell lean ocaml swift, one at a time
PEERS="go haskell lean ocaml swift ref" REPEAT=16 tools/amend-probe/run.py   # + go's reference peer
PEERS="ocaml" REPEAT=16 ONLY='^d[45]_' tools/amend-probe/run.py
```

- **`build.sh`** copies `protocol-generator/go/src` into a scratch tree under
  `output/amend-probe/build/`, at the same depth, because the cgo flags reach the C-ABI
  headers by a relative path. It then drops in `probe/probe_hooks.go` (as a file of package
  `peer`) and `probe/main.go` (as `cmd/amendprobe`), and runs `go vet` and `go build`. The
  go peer itself is never modified.
- **`run.py`** handles one peer at a time:
  - It creates a podman pod with `--network none`.
  - It starts the peer's host in its own image, using the `peers.tsv` server argv
    (`--debug-open-grants -channel plain`).
  - It waits for `LISTENING`.
  - It then runs the probe from the go image on the pod's loopback.
  - Each peer gets a fresh server, because Part B overwrites a grant.
- **Hosts.** They are built from the CURRENT tree with the peer's `peers.tsv` build line into
  `output/amend-probe/hosts/` (`NOBUILD=1` reuses those). `REUSE_INTEROP=1` reuses
  `output/channel-interop/bin/<peer>/host` instead — only when you know it is current: the
  first draft reused them by default and they predated the `authenticate.grant` fix.
- **`ref`** is entity-core-go's reference peer, `output/s4-oracles/entity-peer` (the pinned
  oracle build; `PROVENANCE.txt` says which commit; `REF_DIR=output/s4-oracles-cand-<sha>` selects a
  candidate instead — read the column against the cut you mean), started as `refpeer.sh` starts it
  (`-open-access`) plus `-accept-plain`, which is off by default there.
- **Output.** Everything goes under `output/amend-probe/runs/<stamp>/`: `matrix.tsv`,
  `splits.tsv` (every row where the seats disagree — a report accounts for each one, not only the
  rows it set out to read), `<peer>.probe.log` (the per-row detail) and `<peer>.srv.log`.
- **One run at a time, and never alongside a census.** Ports, the host budget and podman are
  shared.

The probe on its own: `amendprobe [-repeat N] [-only REGEX] [-skip-destructive] [-wait 5s] plain://H:P`.

## Output

`probe: <row>\t<outcome>\t<detail>`. The outcome is one of:

| outcome | meaning |
|---|---|
| `<status> <code>` | the responder's answer; `200` on success |
| `no-frame/ended` | the session ended with nothing written back |
| `no-frame/timeout` | nothing came back within `-wait`, and the session is still up |
| `established` | a pre-establishment `authenticate` row that succeeded |
| `NONDETERMINISTIC` | a repeated row (D-4, D-5) drew more than one answer; the detail line gives the counts |

The detail line for a row reports `named=` / `signed=` / `ended-after=`:

- `named=false` on a boundary refusal is expected (§3.3: it names no request).
- `ended-after=true` means the session closed within 500 ms of the answer.

**Every row runs on a session of its own**, except the `setup` line. A refusal may end its
session, and no row depends on another.

## The rows

Every row is sent under a fresh identity's session grant, which is wide (`--debug-open-grants`)
unless the row says otherwise. Every authored row carries `expires_at` = now + 60 s, taken when
the row is built (the first draft fixed it once at start-up, and every row more than 60 s into a
run answered `403 request_expired`), because `plain` is not secure (§4.2a). The *get* is `system/tree:get` at `/<responder>/system/tree`,
with `targets: ["system/type/system/peer"]`.

**The control rows come first.** A row whose control answered something unexpected asks
nothing.

**Delegated children (every `f128_*_cap*`, `f135_*`, `s_*` row)** copy the session grant with
every RELATIVE resource pattern rewritten absolute under the responder, so the child means the
same thing in whichever frame a peer canonicalizes a delegated link (go's reference uses the
link's own granter, which is the probe). The operations-narrowed child keeps only the catch-all
entry. The `setup_session_grant` line prints the session grant the run delegated from.

### S — a malformed `resource` under a RESOURCE-NARROWED child

The child's `resources` is `{include: ["/<responder>/amend-probe/only-here"]}`, which holds
nothing. A `200` detail line says what was served (`result=` type; a listing's path, count and
entries).

| row | sends | must be |
|---|---|---|
| `s_narrow_control_uncovered` | the *get* (`system/type/system/peer`) | `403`: the narrowing narrows |
| `s_narrow_control_covered` | target = the covered path | `404 not_found`: the child is otherwise good |
| `s_narrow_control_root_listing` | target `/<responder>/` | `403` |
| `s_narrow_targets_int` / `_text` / `_text_listing` / `_mixed` / `_empty_array` | `targets` = `5`, a text, a text naming the root, `[5, path]`, `[]` | not `200` with data. `400` from the handler (`path_required`) means the dispatch scope test was SKIPPED and the handler caught it |
| `s_narrow_targets_key_absent` | `resource: {exclude: []}` | §3.2 makes it malformed; a `200` root listing reads it as absent |
| `s_narrow_resource_int` / `_absent` | `resource: 5` / no `resource` | `_absent` is the operation's absent case; a `200` listing must hold nothing the child does not cover |
| `s_narrow_exclude_int` | a good target plus `exclude: 5` | `403` or `400` |

### Part C — F128 (resource admission and handler resolution before scope)

The amended order (§5.2 tail) is: resource admission (400 `invalid_path`) → handler
resolution (404) → scope (403 `capability_denied`) → validity → revocation → handler grant
(403 `permission_denied`) → 501.

The bad target in these rows is `../system/tree`. A LEADING `../` canonicalizes to `NEVER_MATCH` (§5.4); an interior one (`system/../tree`, the first draft) does not, and passes `validate_absolute_path`.

| row | sends | the amended answer | the other answers and what they mean |
|---|---|---|---|
| `f128_bad_target_control` | a *get* with the bad target | `400 invalid_path` | 200 or 404: the target was never judged |
| `f128_scope_control` | a *get* under a child cap whose `operations` include only an operation that does not exist | `403 capability_denied` | 200: the narrowing did not narrow, and rows 3–4 ask nothing |
| `f128_bad_target_outside_scope` | as `f128_scope_control`, with the bad target | `400 invalid_path` | `403 capability_denied`: scope ran before resource admission (the folded §5.2 tail) |
| `f128_bad_uri_outside_scope` | as `f128_scope_control`, with `uri` = `/foo/system/tree` | `400 invalid_path` | 403: the address ran after scope (contradicts §6.5's address gate in every reading) |
| `f128_no_handler_control` | a *get* at `/<responder>/amend-probe/no-handler` | `404 handler_not_found` | — |
| `f128_bad_target_no_handler` | as `f128_no_handler_control`, with the bad target | `400 invalid_path` | `404`: resolution ran before admission |
| `f128_expired_cap_control` | a *get* under a child cap that expired 2 h ago | `403 capability_expired` | `403 capability_denied`: the child was refused for something other than expiry, so the next row asks nothing |
| `f128_expired_cap_no_handler` | as `f128_expired_cap_control`, at the no-handler path | `404 handler_not_found` | `403 capability_expired`: validity was answered before resolution |

### Part C→D — F135 (the all-zero grantee)


| row | sends | `401 unresolvable_grantee` means | `403 capability_denied` means |
|---|---|---|---|
| `f135_delegated_control` | a *get* under a child cap whose grantee is the author | — (the control must be `200`) | — |
| `f135_zero_leaf_grantee` | a child cap whose `grantee` is 33 zero bytes | §5.5's comment wins (go's built reading) | Part C's leaf rule wins |
| `f135_absent_leaf_grantee` | a child cap whose `grantee` is a well-formed hash that nothing holds | resolution before the leaf rule | the leaf rule first, as Part C states |
| `f135_zero_capability_member` | `capability` = 33 zero bytes | — | the presented cap was not found; `400` would mean a decode-level refusal of the zero hash |
| `f135_zero_authenticate_grant_token` | a pre-establishment `authenticate` whose `grant` is `{token: <33 zero bytes>}`, with no token included | — | `established`: the zero token was accepted as a well-formed grant; `400 invalid_request`: refused |

### Part C — F130

| row | sends | expected | |
|---|---|---|---|
| `f130_once_no_author` | an unauthored *get* with `once: true` | `400 invalid_request` | anything else contradicts §4.2b item 1 |

### D-1 — member types on a connect operation

| row | sends | (a) | (b) |
|---|---|---|---|
| `d1_second_auth_control` | a second, well-typed `authenticate` | `409` | `409` |
| `d1_second_auth_mistyped_audience` | as the control, with `audience: 1` | `400 invalid_request` | `409` |
| `d1_preest_auth_control` | a well-typed `authenticate` | `established` | `established` |
| `d1_preest_auth_mistyped_audience` | as the control, with `audience: 1` | `400 invalid_request`, under go's sentence | `established`: the member was never judged. `no-frame/ended`: read as *anything else* (go before its fix) |

### D-2 — how deep member types go

| row | sends | (a) a map | (b) an entity, with go's binding sentence |
|---|---|---|---|
| `d2_control` | a *get* | `200` | `200` |
| `d2_params_bare_map` | `params = {}` | `200` (reached the handler) | `400 invalid_request` |
| `d2_params_false_hash` | `params` = `{type: primitive/any, data: {}, content_hash: 00‖ab×32}` | `200`, or the handler's own refusal; a `500` is the wrong class for a caller's input | `400 invalid_request` |
| `d2_resource_targets_int` | `resource: {targets: 5}` | shallow: `400 malformed_resource`; a `403` means the scope test read the malformed value as no targets | deep: `400 invalid_request`. **A `200` means the resource scope was not applied to the malformed value.** |

### D-4 — precedence among receive-boundary causes

Repeated `-repeat` times; each row's answer is the count of each outcome. Two entries are
added to an honest *get*'s `included`:

- **N** has exactly `{type, data, content_hash}` with `type: 5`. It passes every key-set test
  and fails the entity test.
- **K** is a well-formed entity filed under a key that is not its hash.

Their keys are chosen so that N sorts before K (`_first`) or after K (`_last`) in ECF order.

| row | cause-major (a) | entry-major, in wire order | entry-major, last entry first | unordered map |
|---|---|---|---|---|
| `d4_not_entity_only` | `400 invalid_request` | same | same | same |
| `d4_miskeyed_only` | `400 hash_mismatch` | same | same | same |
| `d4_both_not_entity_first` | `400 invalid_request` | `400 invalid_request` | `400 hash_mismatch` | `NONDETERMINISTIC` |
| `d4_both_not_entity_last` | `400 invalid_request` | `400 hash_mismatch` | `400 invalid_request` | `NONDETERMINISTIC` |

### D-5 — a second signature over the root

Repeated. An honest *get* with one extra `system/signature` whose `target` is the root, of
one of three kinds:

- `forged_by_author`: the author as signer, with random bytes;
- `forged_by_other`: another key as signer, with random bytes, and that key's `system/peer`
  included;
- `valid_by_other`: a valid signature by that other key.

The probe grinds request ids until the extra signature's content hash sorts first or last
relative to the author's own.

| answer | means |
|---|---|
| `200` on every `_first` and `_last` row | (a): any verifying author signature suffices |
| `401` on `_first`, `200` on `_last` | first-match in key order: deterministic, but an injector on the path can deny |
| `NONDETERMINISTIC` | first-match over an unordered map (go's measured defect) |
| `400` on every row | (b) |

### D-6 — a connect EXECUTE carrying `author` / `capability`

| row | sends | (a) ignore | (c) refuse |
|---|---|---|---|
| `d6_renew_control` / `d6_ping_control` | bare | `200` (ping: `200` or `501`) | the same — go's reference implements EXTENSION-NETWORK `ping` and answers this bare `ping` `400 invalid_params`, so `d6_ping_*` is not driven there |
| `d6_renew_with_author` | `author` = the probe's identity hash, unsigned | `200` | `400 invalid_request` |
| `d6_renew_with_author_signed` | the same with `audience` and `expires_at`, plus a signature over the root and the system/peer | `200` | `400 invalid_request` |
| `d6_renew_with_capability` | `capability` = the session grant, with its chain | `200` | `400 invalid_request` |
| `d6_ping_with_author` | `author` on `ping` | as its control | `400 invalid_request` |

(b), verifying the author, would show as `401` on the unsigned row and `200` on the signed one.

### D-7 — `once: true` on a connect operation

| row | sends | `once` judged first (§6.5's reading) | D-7 (b), at §4.7 step 4 (go's build) |
|---|---|---|---|
| `d7_unimpl_connect_control` | `connect:frobnicate` | `501` | `501` |
| `d7_once_unimpl_connect` | the same with `once: true` | `400 invalid_request` | `501 unsupported_operation` |
| `d7_once_second_auth` | a second `authenticate` with `once: true` | `400 invalid_request` | `409` |
| `d7_once_renew` | `renew` with `once: true` | `400 invalid_request` | `400 invalid_request` |
| `d7_once_preest_auth` | a pre-establishment `authenticate` with `once: true` | `400 invalid_request` | `400`, or `established` |
| `d7_once_*_authored` | the three above with `author` and `expires_at` added | tells whether the peer's `once` refusal on a connect operation keys on the missing author or on `once` itself | — |

### DRAFT 3 — D-10 … D-14

Every row's answer is ruled, so the column is what DRAFT 3 requires; anything else is a defect at
that seat (or at the probe — check the row's control first).

| row | sends | DRAFT 3 answer |
|---|---|---|
| `d10_own_targets_root` | a *get* with `targets: [""]` under the session grant | `200`, a root listing (the `count=` in the detail line is the comparison) |
| `d10_own_resource_absent` | the same with no `resource` | `200` with **the same `count`** as `d10_own_targets_root` (D-10's equivalence under a catch-all) |
| `d10_narrow_targets_root` | `targets: [""]` under the narrowed child | `403 capability_denied`; with `s_narrow_resource_absent` (no `resource`, same child) it is D-10's equivalence under narrowing — both `403` |
| `d11_own_targets_empty` | `resource: {targets: []}` | `400 invalid_request` (a stated minimum is member types) |
| `d11_request_id_empty` | the *get* with `request_id: ""` | `400 invalid_request` |
| `d11_two_empties_control` | `targets: [P], exclude: [P]` | `400 path_required` — the two empties are untouched |
| `d14_own_exclude_control` | a good target with an admissible `exclude` | `200` |
| `d14_own_exclude_{dotdot,dot,star_seg}` | `exclude` = `../system/tree`, `./x`, `*/x` | `400 invalid_path` (each canonicalizes to `NEVER_MATCH`, §5.4) |
| `d14_own_exclude_double_slash` | `exclude: ["a//b"]` | `400 invalid_path` — **ruled in `0.8.3.29` (F157)**: admission applies §1.4's path rules to every entry as written. Until then it was not ruled by D-14 |
| `d14_narrow_exclude_dotdot` | `exclude: ["../system/tree"]` under the narrowed child | `400 invalid_path`, not `403` — admission precedes scope |
| `d12_unsupported_only` | (repeated) an included key of format `0x7e`, 6 bytes | `400 unsupported_content_hash_format` |
| `d12_both_unsupported_sorts_first` | (repeated) that key beside a SHA-256 key at 8 bytes | `400 invalid_request`, every run |
| `d12_both_malformed_sorts_first` | (repeated) that key beside a SHA-256 key at 2 bytes | `400 invalid_request`, every run |
| `d13_renew_with_audience` / `_expires_at` | `renew` carrying `audience` alone / `expires_at` alone | `400 invalid_request` |
| `d13_unimpl_connect_with_audience` / `_expires_at` | `connect:frobnicate` carrying one of them | `501` — step 4 follows step 2 |

### `0.8.3.29` and post-`0.8.3.29` DRAFT 2 — F157, F164, D-15, D-16

Each refused input sits beside an admitted one (`GUIDE-CONFORMANCE` §2.4a, F165).

| row | sends | means |
|---|---|---|
| `k34_f164_exclude_star_secret` | `exclude: ["/*/secret"]` | `200` — admission does not test the first segment (F164) |
| `k34_f157_exclude_abs_double_slash` | `exclude: ["/a//secret"]` | `400 invalid_path` (F157) |
| `k34_f164_targets_not_peer_id` | `targets: ["/not-a-peer-id/x"]` | answered by scope, never `400` (F164) |
| `k34_f157_targets_leading_double_slash` | `targets: ["//x"]` | `400 invalid_path` |
| `k34_d15_abs_local_control` / `_uri_local` | `/{p}/system/type/system/peer` / `entity://{p}/…` | the same answer for both (D-15) |
| `k34_d15_abs_foreign_control` / `_uri_foreign` | `/{f}/x` / `entity://{f}/x` for a foreign id | the same answer for both |
| `k34_d15_uri_{local,foreign}_double_slash` | `entity://{p}//x`, `entity://{f}//x` | `400 invalid_path` |
| `k34_d15_uri_no_peer` | `entity:///x` | `400 invalid_path` |
| `k34_d15_uri_bare` | `entity://` | normalizes to `/`: answered by scope, never `400` |
| `k34_d16_{own,narrow}_{c0,del}` | `system/a\x01b`, `system/a\x7fb`, own grant and narrowed child | `400 invalid_path` in both — at admission, so before the narrowed child's `403` (D-16) |
| `k34_d16_{own,narrow}_{c1,space}` | `system/a\u0085b`, `system/a b` | admitted: whatever the plain path answers under that grant |

D-17 and F159/F160 are not here: they need a signature planted by a second identity, which this probe's initiator does
not mint. go's `signature_path_conflict_refuses_and_binds_nowhere` and `session_amend_f159_any_link_signature_suffices`
drive them in the census.

### go's extra

| row | sends | means |
|---|---|---|
| `x_deliver_token_mistyped` | a *get* with `deliver_token: 5` | `200`: an extension's member is open content. `400 invalid_request`: the core's member types judge it (go's build) |

### Part B — a compiled handler with a non-empty grant scope (destructive: it runs last)

| row | sends | means |
|---|---|---|
| `pb_capability_noop_before` | `system/capability:amend-probe-no-such-operation` | the control; must be `501 unsupported_operation` |
| `pb_overwrite_grant` | a `system/tree:put` of a non-token at `system/capability/grants/system/capability` | must be `200`; otherwise the next row asks nothing |
| `pb_capability_noop_after` | the control again | `403 permission_denied` is the **narrow** reading. `501` is the **wide** one: a failing grant was "treated identically to a missing grant", and a missing grant dispatched the compiled handler |

This drives a grant that is present and invalid, not a grant that is absent. No peer offers a
wire path that removes a compiled handler's grant and leaves its handler in place. Under the
wide reading the two are the same input (§6.8's unchanged sentence), so the row still
discriminates.

## What it cannot drive

- **D-3, early data.** The probe's TLS stack (Go `crypto/tls`) never offers 0-RTT, and the
  probe runs only `plain`. An early-data client needs a stack that offers a PSK. Answer D-3
  from source, or with a separate OpenSSL-based client.
- **The drain.** Placing the responder in *closing* needs the responder to begin its own close.
  A client that sends CLOSE may write nothing after it (every binding), so the drain row (503
  `session_closing` versus a dropped frame) is not drivable from the wire.
- **D-6 client side.** This is whether a peer's general execute path authors a connect
  operation when it sends one. The probe is only ever the initiator. One way to drive it: a
  plain relay between a peer's `-check` and a server, logging authored connect EXECUTEs (cf.
  `tools/spike/k29/relay.py`). That observes only what `-check` sends, not every path.
- **Part B with the grant truly absent** — see above.
- **Secure bindings.** Everything runs over `plain`. Rows whose answer could depend on the
  binding (`expires_at` on an own request) are fixed by giving every authored row an
  `expires_at`.
