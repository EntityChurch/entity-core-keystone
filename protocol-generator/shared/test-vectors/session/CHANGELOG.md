# Session Known-Answer Corpus — Changelog

**This file is the corpus's version.** The directory is named for what the corpus tests, and the artifact carries no
version stamp; what changed, when and why lives here. A citation names
`(spec-version, corpus-name, artifact sha256)`.

---

## What this corpus is

Seeded known-answer values for the session layer of `ENTITY-CORE-PROTOCOL` §4.0: the key exchange under the one
registered suite, `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`, and the transport messages that follow it. Every
ephemeral is fixed (`inputs`), so an implementation can replay the handshake from both ends and compare every
intermediate value byte for byte.

**It is an agreed corpus, and since `ENTITY-CORE-PROTOCOL` `0.8.4.11` it has a canonical twin.** The specification's
repository publishes the known-answer set for the session as `test-vectors/channel-bindings/ecs-session-vectors.json`
(`ENTITY-CHANNEL-ECS` §7; sha256 `9039a18e24a9e549966259c2d77cefcb524b0782b0427bb8c3f8a20d028bf3a6`). **Every data value
here equals that set's**; the files differ only in metadata keys (this one carries `corpus` and `spec`, that one a
note). Where the two are cited, cite the canonical set. This corpus stays at its path because peers read it there.
*This paragraph used to say the specification publishes no session vectors, which was true when the corpus was first
pinned and stopped being true at `0.8.4.11`.* These values were produced by three implementations written
independently — the C and Rust session implementations behind this repository's codec C-ABI (`libsodium`; RustCrypto
`ml-kem`) and the Go reference peer (the Go standard library's `crypto/mlkem` and `crypto/ecdh`) — and they agree on
every field. The transport rows also equal a raw ChaCha20-Poly1305 computation from `k1`/`k2`. Agreement among three
implementations is evidence that the text was read the same way three times; it is not a proof that the reading is
right.

## Fields

| field | what it is |
|---|---|
| `inputs` | the suite, the offer as sent (`"ECS" 0x01 ‖ n ‖ len ‖ name`), the two X25519 private keys (used as given; clamping is the function's), the initiator's ML-KEM-768 seed `d ‖ z` (FIPS 203 `KeyGen_internal`) and the responder's encapsulation randomness `m` (`Encaps_internal`) |
| `handshake` | the prologue `P = "entity-core-session/1" ‖ offer`; `M1` (1,216 bytes) and `M2` (1,152 bytes); `h` after `M1` and at the end (the session binding); the two `Split()` keys, `k1` initiator→responder |
| `retry_k1` | the same seeds under `P ‖ 0x01`. This checks the retry prologue's derivation only: at a one-suite offer `offer[1]` does not exist, so a real `0x01` byte aborts the initiator. `M1` and both keys are unchanged; `h` and `M2` differ |
| `transport` | seven messages in order, each the full `len16 ‖ ciphertext`: plaintext is `type ‖ body`, `0x01 DATA` / `0x02 CLOSE`, nonce = the per-direction message count, empty associated data. Includes a `DATA` with an empty body (17-byte ciphertext), and a `CLOSE` in each direction |

What this corpus does not carry: refusal behaviour. §4.0 says what a malformed flight or message does (the session
ends with no byte), and how an implementation surfaces that is its own. The codec C-ABI's session test set pins its own
error codes for 18 crafted refusals; those are a property of that interface, not of the wire.

---

## 2026-12-09 — the citation moves to the current text; no value changed

`session-vectors.json`, sha256 `f1e144462ce69a75a719180fb3fe8ed9b5761ce8d1da368afd1f143ec081ad32` (was `623f62a8…`).

**Only the `spec` key changed**, from `ENTITY-CORE-PROTOCOL 0.8.3.26 §4.0` to `ENTITY-CHANNEL-ECS 1.3 §2–§3
(ENTITY-CORE-PROTOCOL 0.8.4.11 §4.0); first pinned against 0.8.3.26`. The exchange and the transport messages these values
pin are now specified in the `ecs` channel binding's own document (§2 and §3), which `ENTITY-CORE-PROTOCOL` §4.0's
registry of channel bindings names; §4.0 alone no longer states them. Every value under `inputs`, `handshake`, `retry_k1` and `transport` is
byte-for-byte what it was, and equals the specification's own set (above).

---

## 2026-10-13 — first pin, against `ENTITY-CORE-PROTOCOL` 0.8.3.26

`session-vectors.json`, sha256 `623f62a8de3bc60fed92a9a0f44c457b15cc18d54efc15eb6cbed9e0b8345127`.

The session layer is landed text as of 0.8.3.26, and these values were agreed against its final draft before the
fold. The handshake values have not moved since the draft introduced the hybrid suite; the transport values reflect
the final message format (no in-session rekey, no padding, plaintext `type ‖ body`).
