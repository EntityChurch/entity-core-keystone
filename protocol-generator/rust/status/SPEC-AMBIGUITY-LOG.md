# entity-core-protocol-rust — Spec Ambiguity Log

Every guess made while authoring the Rust peer goes here (S3 / PROMPT-CONSTANTS
"no silent guesses"). Items escalate to architecture as proposal candidates via
`research/stewardship/`. Format per `shared/lifecycle/PROMPT-CONSTANTS.md`.

These S1 entries are **profile/library decisions**, not spec-semantic guesses — the
spec-data v7.75 surface is tight and well-trodden by 9 prior peers, so S1 surfaced no
*protocol-semantic* ambiguity (consistent with the dry-discovery-well finding; the Rust
peer is a same-language-as-the-sibling cross-check, not a discovery peer). Entries are
recorded for the audit trail per S6 ("profile decides; if a decision isn't authorized,
log it") and S11 (library pins). Genuine spec-semantic ambiguities (if any) get logged
at S2–S4 as `A-RUST-00N` continuing this sequence.

---

## A-RUST-001: CBOR library — hand-roll vs `ciborium`/`minicbor`/`cbor4ii`

**V7 section:** ENTITY-CBOR-ENCODING Rules 2/3/4/4a/5 + §6.3 (ECF canonical layer)
**Profile field:** `[codec].cbor_library`
**Your guess:** Hand-roll a canonical CBOR encoder/decoder (private `cbor` module); do
NOT use `ciborium` (or `minicbor`/`cbor4ii`) for the core codec. `serde_cbor` is excluded
outright (deprecated/unmaintained — supply-chain non-starter).
**Rationale:** No surveyed Rust CBOR lib gives ECF's guarantees for free — `ciborium`'s
"canonical" mode targets RFC-8949 §4.2 bytewise map ordering, NOT ECF Rule-2
length-then-lex; none enforce decode-side shortest-float minimality (Rule 4), recursive
§6.3 major-type-6 tag rejection returning the specific `400 non_canonical_ecf`, or
raw-byte `data` fidelity. All would have to be hand-written on top, at which point the lib
buys little while adding a registry pin. Same A-005 pattern all 9 prior native peers hit
(A-GO-001 is the go-peer twin). Byte-exactness for a content-addressing substrate is
owned + proven vector-by-vector, not delegated.
**Escalation:** operator — local profile decision (not a spec issue). Re-evaluable bar
for a future maintainer: a lib that reproduces `map_keys.*`/`float.*`/`tag_reject.*`
byte-for-byte AND enforces decode-side rejection.

---

## A-RUST-002: Ed448 native support — DEFERRED (native-full-agility NOT cleanly reachable)

**V7 section:** §1.5 / §7.3 (key_type 0x02 = Ed448) + §9.1 floor (Ed25519+SHA-256 only) + crypto-agility seam
**Profile field:** `[codec].ed448_library`
**Your guess:** DEFER native Ed448. Ship Ed25519 + SHA-256 (+ native SHA-384 via `sha2`)
as the conformance floor; when crypto-agility is in scope, source Ed448 via HYBRID FFI
(consume `libentitycore_codec`'s `ec_ed448_*` over the C-ABI v1.1, the OCaml route), NOT
a native Rust crate.
**Rationale (the headline crypto finding):** Native-full-agility incl. Ed448 is NOT
cleanly reachable for Rust the way it was for Haskell (crypton). RustCrypto
`ed448-goldilocks` has Ed448 *signing* ONLY in its `0.14.0-pre` PRERELEASE series
(`0.14.0-pre.13`, etc.), which fails S11 two ways — pre-release (no
pinned-stable) AND RustCrypto's own "NOT been audited — USE AT YOUR OWN RISK" caveat; the
latest *stable* `ed448-goldilocks` is `0.9.0` (2023), no signing API. The third-party
`ed448-goldilocks-plus` `0.16.0` IS stable with signing but is a
single-maintainer unaudited fork (same risk class as an unaudited hand-roll). So Rust is
in the cohort's **gap → hybrid-FFI** band with Go (A-GO-002) / Zig (A-ZIG-002) / OCaml
(A-OC-002) / Swift — Haskell's native-full-agility was the exception, not the rule. Does
NOT affect the §9.1 floor (Ed25519+SHA-256; Ed448 is validated, not required). SHA-384
agility hashing IS native (`sha2::Sha384`) — only the Ed448 *signature* family is the FFI
gap.
**Escalation:** operator — local profile decision (matches the cohort gap; no spec issue).
Revisit trigger: `ed448-goldilocks` graduating `0.14.0` out of `-pre` WITH an audit would
flip this to native-full-agility (like Haskell).

---

## A-RUST-003: Async runtime — std::thread (NOT tokio) for the core peer

**V7 section:** §6.11 (inbound-concurrent-with-outbound) + §4.8/§4.9 + §7b concurrency gate
**Profile field:** `[concurrency].style`, `[idiom].async_runtime`
**Your guess:** Use `std::thread` + `std::sync` (blocking `std::net`, thread-per-conn) for
the core peer; do NOT pull `tokio`/`async-std`. Async is a future opt-in.
**Rationale:** Rust offers both threaded and async concurrency; the §6.11/§7b surface (one
reader thread demuxing EXECUTE_RESPONSE by request_id, data-race-safe store, no-crash
under load) is fully met by threads + `mpsc` channels. `tokio` is a large transitive
closure (dozens of crates) against the repo's supply-chain stance — not worth pulling for
a surface threads cover. Store-safety (§4.8) is enforced by the type system regardless
(an unsynchronized shared-mutable store is a compile error), so the Zig/CL store-race is
structurally unrepresentable. NOT a spec ambiguity — the spec is async-agnostic; this is a
profile idiom choice with a dep-minimization rationale.
**Escalation:** operator — local profile decision (dep-minimization). Re-evaluable if a
phase genuinely needs async (then pin the runtime >=30 days old per S11).

---

## A-RUST-004: sha2 0.10.x stable line vs the new 0.11.0 major

**V7 section:** ENTITY-CBOR-ENCODING (content_hash floor) + agility hashing (SHA-384)
**Profile field:** `[codec].sha256_source`, `[deps].sha2`
**Your guess:** Pin `sha2 = "0.10.9"`, NOT the newer `0.11.0`.
**Rationale:** Both clear the S11 ≥30-day floor (0.11.0 is ~3 months old). But 0.11.0 is a
fresh major-version API break on a fresh release; the 0.10.x line is the settled,
widely-depended-on series and is exactly compatible with the `digest 0.10.x` traits the
RustCrypto stack expects. Conservative choice for a content-addressing floor. NOT a spec
issue.
**Escalation:** operator — local pin decision; re-pin to 0.11 deliberately if a future
phase wants the new API (re-applying the S11 rule).

---

## A-RUST-005: map-key canonical ordering — Rule-2 (length-then-lex) vs bytewise-on-encoded-key (S2)

**V7 section:** ENTITY-CBOR-ENCODING Rule 2 / §4.2.1 (deterministic map-key ordering)
**Profile field:** `[codec].cbor_library` (the hand-rolled canonical layer)
**Your guess:** Sort map keys by **bytewise comparison of the full canonical
encoded-key bytes** (head byte + payload), which is what the go oracle's
`encodeMapCanonical` does, rather than implementing "length-then-lex" as a separate
two-stage comparator. For the ECF key space (text strings, byte strings, small
integers, bools) these are **provably equivalent**: the CBOR head byte already encodes
the major type + length class in its high bits, so a shorter key always has a
numerically smaller leading byte than a longer key of the same major type, and
same-length keys fall through to bytewise on the payload — i.e. bytewise-on-encoded =
length-then-lex for this surface. Verified byte-for-byte against `map_keys.1`–`.6`
(incl. the mixed bstr/text `map_keys.5` and the len-23-vs-24 boundary `map_keys.4`).
**Rationale:** The profile's `[codec]` comment frames Rule 2 as "length-then-lex" and
explicitly flags the RFC-8949 §4.2 plain-bytewise variant as "a real trap." The
resolution here is that the trap is about bytewise on the *decoded* key value (where a
2-char string could sort before a 1-char one); bytewise on the *encoded* key form
(which is what both the go oracle and this impl do) is identical to length-then-lex.
The decoder enforces the same predicate strictly-ascending on encoded key bytes, so it
also rejects unsorted maps (Rule 2) and duplicate keys (Rule 5) in one pass. No
divergence from the corpus; the oracle emission matched byte-for-byte (64/64 encode).
**Escalation:** operator — implementation note, not a spec ambiguity (the spec rule and
the oracle agree; this records *why* the simpler comparator is correct so a future
maintainer doesn't "fix" it into a decoded-value comparator and break `map_keys.2`).

---

## A-RUST-006: peer-layer signature target = the 33-byte content_hash (S3)

**V7 section:** §3.5 (system/signature) + §4.6 / §5.5 (proof-of-possession + chain sig)
**Profile field:** absent (peer-machinery decision, not a `[codec]` field)
**Your guess:** At the **peer layer** a `system/signature` entity signs the target
entity's **33-byte content_hash** (`0x00 ‖ SHA-256(ECF({type,data}))`), via a dedicated
`Identity::sign_entity` that signs the raw hash bytes. This is DISTINCT from the S2 codec
primitive `signature::sign_entity`, which signs the entity's **canonical-ECF encoding**
(what the `signature.*` corpus vectors pin). The peer's `system/signature {target =
content_hash, signer, algorithm, signature}` shape carries the content_hash as `target`
and verification re-signs/re-verifies over that hash.
**Rationale:** The cohort blueprint (Zig `identity.signEntity` / OCaml `sign.ml`) signs the
33-byte content_hash for `system/signature`, and the handshake/chain proof-of-possession is
over the entity hash, not a re-encoding — this is what an oracle verifying a `system/peer`
signature or a capability-chain link expects. The S2 codec's ECF-bytes signing remains the
right primitive for the `signature.*` *codec* vectors (a different surface). Recording the
split so the two are never conflated (the codec primitive is NOT the peer's chain signer).
**Escalation:** operator — peer-machinery convention grounded in §3.5 + the cohort; the
live `validate-peer` at S4 is the byte/behaviour confirmation. Not a spec ambiguity.

---

## A-RUST-007: handshake nonce + host keypair decode without a new crate (S3)

**V7 section:** §4.6 (authenticate nonce — SHOULD ≥32-byte CSPRNG)
**Profile field:** `[deps]` (dep-minimization stance), `[idiom].async_runtime` rationale
**Your guess:** Generate the §4.6 handshake nonce by reading 32 bytes from `/dev/urandom`
directly (with a non-crypto SHA-256(time ‖ counter ‖ stack-addr) fallback on the unexpected
read failure), and hand-roll the host's `--name` PEM **base64 decode**, rather than pulling
a `rand` / `getrandom` / `base64` registry crate.
**Rationale:** The S1/S2 closure is exactly `ed25519-dalek + sha2 + transitive` (2 direct
deps). `ed25519-dalek` with `default-features = false` does NOT re-export an OS RNG, so a
nonce needs OS entropy from somewhere; `/dev/urandom` is the live path on every supported
host (fedora:43 container + Linux dev boxes) and adds zero deps — consistent with the
hand-rolled base58/varint/CBOR stance (A-RUST-001 et al.). The fallback is uniqueness-only
(a single handshake), never production crypto, and is unreachable in practice. The nonce is
NOT a signing seed (signing keys still come from the 32-byte identity seed via dalek).
**Escalation:** operator — dep-minimization local decision; re-evaluable if a phase wants
a portable `getrandom` (then pin ≥30 days per S11). Not a spec issue.

---

## A-RUST-008: S4 offline crate material via gitignored `cargo vendor` mirror (S4)

**V7 section:** absent (build-mechanism, not protocol semantics)
**Profile field:** `[deps]` (dep-minimization / sealed-offline stance), S4 `--network=none` rule
**Your guess:** Satisfy the sealed-offline (`--network=none`) S4 build by checking out a
plain `cargo vendor --locked` mirror of the **unchanged** S2/S3 crate closure
(`ed25519-dalek + sha2 + transitive`) into the **gitignored** `output/vendor/`, and inject a
`[source.crates-io] replace-with = "vendored-sources"` config at run time from `run-s4.sh`
(via a throwaway `$CARGO_HOME`), rather than committing a `.cargo/config.toml` or a vendor
tree into the repo. The Go `validate-peer` + `entity-peer` oracles are likewise built from
the pinned `e8524ed` snapshot into the gitignored `output/s4-oracles/` and never committed.
**Rationale:** The crate closure is identical to S2/S3 (no new dep — `cargo vendor` just
materializes the already-pinned `Cargo.lock` so the netns-isolated container resolves without
a network round-trip). Keeping the mirror and the oracle binaries under `output/` (already
`**/output/` in `.gitignore`) holds the "local tools, never committed" rule for both the
oracle and its offline build material, and keeps the committed tree to source + scripts +
status only. A committed `.cargo/config.toml` would have leaked a host-specific path and
pinned a vendor tree into git review.
**Escalation:** operator — S4 build-mechanism local decision; re-derivable from `Cargo.lock`
on any box (`cargo vendor --locked output/vendor`). Not a spec issue.

---

# Catch-up `0.8.2.31 → 0.8.4.11` (2026-12-09) — derivability gaps

Read against `spec-data/v0.8.4.11/`. Each entry: what this peer needed, what the text gave, and where
the rest came from. **Kind** is one of *spec finding* (the text should say it), *guidance* (belongs
beside the text, not in it), *corpus* (a test artifact, not text).

## A-RUST-009: ECS transport nonce — how "the count of messages" becomes a 96-bit nonce

**Section:** ENTITY-CHANNEL-ECS §3 (*"The nonce is the count of messages in that direction from zero"*).
**Needed:** the byte encoding of the transport nonce for ChaCha20-Poly1305 (12 bytes).
**Text gives:** the counter, not its encoding. §2 names *Noise revision 34* for the handshake, and the
reader has to assume the transport messages reuse Noise's ChaChaPoly nonce (4 zero bytes ‖ 64-bit
little-endian counter) although §3 is not a Noise transport (it adds a type byte and its own `len16`).
**Found in:** the Noise specification (rev 34 §12.3), outside the snapshot; confirmed only by the
`session` corpus's transport rows. A big-endian or high-placed counter is an equally natural reading.
**Kind:** spec finding (one sentence in §3).

## A-RUST-010: which `Split()` key carries which direction

**Section:** ECS §2 *Keys* (*"each side holds two cipher states"*), §3.
**Needed:** whether the first `Split()` output encrypts initiator→responder.
**Text gives:** nothing; the corpus labels them `k1`/`k2` with no direction.
**Found in:** Noise rev 34 §5.2 (`Split` returns `(c1, c2)`, c1 for initiator→responder), outside the
snapshot; the corpus's transport rows (`dir: i2r` sealed under `k1`) confirm it.
**Kind:** spec finding (or a field in the corpus).

## A-RUST-011: the Noise machinery the binding rests on is not in the snapshot

**Section:** ECS §2 (*"Noise (revision 34) NN with KEM tokens e1 and ekem1"*).
**Needed:** `InitializeSymmetric` (`h = HASH(name)` because the 44-byte name exceeds HASHLEN),
`MixHash`, `MixKey` over HKDF(HMAC-SHA-256) with two outputs, `EncryptAndHash` with `ad = h`, and that
an `EncryptAndHash` with no key yet is the identity (so `e1`'s `ek` travels in the clear).
**Text gives:** the token definitions for `e1`/`ekem1` (precise — this is the part ECS claims
authority for) and the empty-payload rule; everything below them is by reference to an external,
unvendored document.
**Found in:** Noise rev 34 §5. The `session` corpus caught nothing because nothing was wrong on the
first replay — but a peer without Noise to hand cannot derive the binding from the snapshot.
**Kind:** guidance (a pinned reference, or a short pseudocode appendix).

## A-RUST-012: the known-answer seeds are FIPS 203's *internal* inputs

**Section:** ECS §7; corpus `test-vectors/session/` (`initiator_mlkem768_seed_d_z`, `responder_encaps_m`).
**Needed:** which ML-KEM entry points the corpus seeds feed — a 64-byte `(d, z)` into
`ML-KEM.KeyGen_internal` and a 32-byte `m` into `ML-KEM.Encaps_internal` — so a replay can be
byte-exact without injecting `(ct, ss)`.
**Text gives:** §7 says the set is replayed "from both ends"; it names no FIPS 203 interface.
**Found in:** the corpus field names. `ml-kem`'s `deterministic` feature exposes exactly these two
internals, so this peer replays with no injection (python had to inject).
**Kind:** corpus (its README should name the two FIPS 203 functions).
**Correction (lead review, 2026-12-09):** the corpus already names both. Its `CHANGELOG.md` *Fields* table
(`inputs`) reads *"the initiator's ML-KEM-768 seed `d ‖ z` (FIPS 203 `KeyGen_internal`) and the responder's
encapsulation randomness `m` (`Encaps_internal`)"*. The gap is where a porter looks: this one read the field names and
not the corpus's own documentation. It is not a gap in the corpus.

## A-RUST-013: the corpus path ECS §7 names is not the one this repo carries

**Section:** ECS §7 (`test-vectors/channel-bindings/ecs-session-vectors.json`).
**Needed:** the known-answer set.
**Found in:** `protocol-generator/shared/test-vectors/session/session-vectors.json` (same values, per
its CHANGELOG). Recipe note 10; logged again because a text-first reader hits it.
**Kind:** corpus/citation.

## A-RUST-014: how far the step-1 port is a text derivation (read this before the entries below)

**Scope statement, not a gap.** Recipe note 11 says *port whole modules*. `src/peer/capability.rs`
(§5) and `src/peer/builtins.rs` (§6.2, §6.3, §7a) were translated whole from the keystone `python`
peer (itself ported from go), with the text read section by section for the places listed below and
NOT re-derived rule by rule. So the absence of an entry here for a §5.2 rule means *translated and not
checked against the text*, not *derivable from the text*. The entries that follow are the places
where I did go to the text and found it silent or found the reference carrying a non-text artifact.
Two non-text artifacts were refused rather than carried (both pilot findings): `DISCARD_RECORD_MS` /
`max(F, R)` (`capability::validity_verdict` is §5.5's predicate exactly), and `forbidden_pattern`
(§6.1 *"The protocol places no additional constraint on the `system/*` prefix"* — a `register` at
`system/*` is authorized by the caller's capability like any other).

## A-RUST-015: a `register`/`unregister` target that is not `system/handler/{pattern}`

**Section:** §6.2 *Resource carries the install path*, §3.3's 400 row.
**Needed:** the code for a single concrete effective target outside `system/handler/`.
**Text gives:** the three arity/shape codes (`ambiguous_resource`, `path_required`,
`malformed_resource` for a pattern) and nothing for a concrete path in the wrong namespace.
**Found in:** the reference answered `400 invalid_resource`, a code in no spec code set (verify
2026-12-08: reclassified as ours). This peer answers **`400 malformed_resource`** — §3.3 defines it
as *"a resource target is present and is not a usable path for this operation"*, which is this case.
**Kind:** spec finding (one sentence in §6.2), decided here so arch can disagree.

## A-RUST-016: the built-ins' own-grant scopes, and `system/tree`'s `max_scope`

**Section:** §6.2 *No default grant*, *Handlers handler — write authorization*; §6.8; §6.9.
**Needed:** what scope each built-in declares.
**Text gives:** the rule (*"receives exactly the scope it declares"*; `system/tree` declares
`max_scope` alone and has no grant) and, at §6.2, that *"a compiled built-in's direct writes are
bounded by its operation, not by its grant"* — so a built-in needs no own grant for its own writes.
**Decided here (from the reference's values):** `system/handler` declares tree `put` on `*`;
`system/capability` declares tree `put` on `policy/*` and `revocations/*`; `dispatch-outbound`
declares the §7a.1 narrow echo grant; `system/tree`'s `max_scope` is `get`/`put` on `*` and `/*/*`;
`system/protocol/connect` and `system/validate/echo` declare nothing and run with no grant. Each
write is additionally checked against the declaring handler's own grant (`own_put`) — stricter than
§6.2 requires, never wider.
**Kind:** guidance (an implementer's choice the text deliberately leaves; recorded so it is visible).

## A-RUST-017: the type floor came from a keystone render of the text, not from the text directly

**Section:** §9.5 (*"A core block determines its published entity"*).
**Needed:** 54 published entities, byte-exact.
**Found in:** `shared/tools/render-type-floor` run with `--spec spec-data/v0.8.4.11` (its output
sha256 equals the 2026-12-09 core-set entry), turned into Rust declarations by the new
`tools/gen-typedefs.py`; the peer renders them natively. The tool reads only the vendored text, so
the floor is text-derived — but by a parser this peer did not write. The committed core corpus is
now rendered from `0.8.4.13`, where `system/handler` gains `expression`. **Updated 2026-12-10:** the
floor was regenerated from that corpus at the `0.8.4.15` catch-up (one line moved: `expression`), and
the unit test now pins that NO type differs (it used to pin exactly that one).
**Kind:** none against the spec; a corpus note (the committed corpus no longer describes `0.8.4.11`).

## A-RUST-018: `effective_targets` returns survivors normalized, and a `resource` without `targets` reads as absent

**Section:** core §5.2 `effective_targets` (*"the RAW survivor, not ct"*), §3.3.
**Found:** on review of the step-1 test restoration (2026-12-09), not by the oracle. (1) `capability.rs` returns
`normalize_uri(t)` (`entity://P/a` → `/P/a`), where §5.2 returns each survivor as the caller wrote it. Step 1's test
`effective_targets_keep_the_two_empties_apart` asserts the normalized form. This was translated from python, which does
the same (pilot convergence, *"Text vs implementations"*); the cohort review judged it not observable, since every
consumer normalizes. (2) A `resource` map with no `targets` key gets the absent-resource answer. Over the wire the
member-type check refuses it with `400` first; in-process sub-dispatch is not established either way.
**Kind:** a divergence from the text in this peer, not observable on the wire today. It is kept as found and not
changed ahead of a check (keystone rule).

## A-RUST-019: `verifies_key_type` is read as the text writes it, where `python` exempts a non-`system/peer` entity

**Section:** core `-L` (0.8.4.14): §5.2 step 2 `verifies_key_type(author.data.key_type)`, §5.5 pass 4
(`granter.data.key_type`), §1.5 *Where this binds*.
**Text gives:** the test on the entity's `data.key_type`, with no condition on the entity's type.
**python's port** (`capability.verifies_key_type`) answers true for any entity whose type is not
`system/peer`, so such an author falls through to its signature and answers `401`. **This peer
follows the text:** a `key_type` that is not a text string naming a key type it verifies (`ed25519`),
or none, is `400 unsupported_key_type` at that step, whatever the entity's type. The two answer
differently only for an author or single-sig granter that is not a `system/peer` (or carries no
`key_type`); no oracle row at `e76822a4` sends one.
**Kind:** a disagreement between python's port and the `0.8.4.15` text, reported; not observable today.

## A-RUST-020: the third-peer dial is the M1 peers' contract, and its profile rules come from a text not vendored here

**Section:** §4.7 *A dial names a peer*, §4.4 (*a serving peer that dials sends `grant`*), §3.13's
`system/peer/transport/{peer_id_hex}/{profile-id}` row; `EXTENSION-NETWORK` §6.5.1a (not in the snapshot).
**Decided here, as python and the M1 peers do:** `dispatch-outbound` whose target names a peer that is
neither this peer nor the caller DIALS it (never the caller's session), after the §1.4 gate. Profiles are
read under `system/peer/transport/{h}/` ({h} = lowercase hex of the identity entity's 33-byte content
hash); a profile is used only when its type is `system/peer/transport/tcp`, it carries `peer_id
transport_type endpoint supported_ops freshness nonce_required cap_flow`, `transport_type` is its type's
suffix, `channel` is absent or `ecs`, and `endpoint.url` is `tcp://host:port`; ordered by `priority`
(absent: `primary` 0, others 100) then profile-id. Each is dialed expecting the named peer (§4.7's
initiator checks; an impostor gets no byte). None usable or none established: `503 service_unavailable`.
The dialer's `authenticate` carries `grant: {token}` (floor ∪ its policy entry, recorded first, token
and signature in `included`). The dialed session is served and kept open after the answer, never pooled.
The profile's own `peer_id` member is not compared with the target (python does not either).
**Kind:** keystone peer convention filling a gap; the profile shape is a second-hand reading of an
extension text this snapshot does not carry.

## A-RUST-021: the outbound EXECUTE carries no `resource`

**Section:** §3.2 (`resource` optional), §1.4 PD-2, GUIDE-CONFORMANCE §7a.1.
**Decided here (as the M1 peers and python, 2026-12-10):** the `resource` the §1.4 gate reads
(`system/handler/{target}`) is this peer's gate input, not a claim sent to the target; the target's
credential is scoped to the handler it names and would not cover `system/handler/...`. Until 2026-12-10
this peer sent it.
**Kind:** guidance.

## A-RUST-022: an oversize prefix on an established session is discarded, and the session continues

**Section:** §4.11 (0.8.4.11): *"Continuing is therefore the only disposition that is conformant on every
connection."*
**Built:** `413 payload_too_large` (no `request`), then exactly the declared body is read and discarded in
64 KiB chunks (`wire::discard_exact`), then the next frame is read at its boundary. A stream that ends
inside the body ends the session. A truncated frame still ends it after its coded frame. **Before
establishment unchanged:** a frame refused for its size ends the session with no byte (§4.2).
**Kind:** none against the spec.
