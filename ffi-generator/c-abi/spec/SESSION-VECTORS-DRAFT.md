# Session known-answer vectors — the input set (DRAFT)

The seeded inputs every implementation of `ENTITY-CODEC-C-ABI-V1.md` §4.7 runs, so that two independent
implementations (and the Go reference, in the exchange) can be compared byte for byte. **DRAFT** with §4.7.

## Inputs

| name | value |
|---|---|
| suite | `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256` (44 bytes; Noise hashes a name longer than 32 bytes) |
| offer | `"ECS" 0x01 ‖ 0x01 ‖ 0x2C ‖ suite` |
| prologue | `"entity-core-session/1" ‖ offer` |
| initiator X25519 ephemeral private | 32 × `0x11` |
| responder X25519 ephemeral private | 32 × `0x22` |
| initiator ML-KEM-768 seed `d ‖ z` | 32 × `0x33` ‖ 32 × `0x34` (FIPS 203 `ML-KEM.KeyGen_internal(d, z)`) |
| responder encapsulation randomness `m` | 32 × `0x44` (FIPS 203 `ML-KEM.Encaps_internal(ek, m)`) |

X25519 private keys are used as given (clamping is the function's own).

## Outputs (one JSON object, lowercase hex)

```
{ "impl": "<ec_impl_info()>",
  "prologue": "...", "m1": "...", "m2": "...",
  "h_after_m1": "...", "h": "...",            // initiator's and responder's must agree; emit one, assert both
  "k1": "...", "k2": "...",                   // Split(): k1 initiator->responder
  "retry_k1": {                                // the same seeds under P' = prologue ‖ 0x01: the derivation only
    "prologue": "...", "m1": "...", "m2": "...", "h_after_m1": "...", "h": "...", "k1": "...", "k2": "..."
  },
  "transport": [                               // in order; t is the full len16be ‖ ciphertext
    {"dir": "i2r", "type": 1, "body": "61",     "t": "..."},
    {"dir": "i2r", "type": 1, "body": "6262",   "t": "..."},
    {"dir": "r2i", "type": 1, "body": "",       "t": "..."},   // DATA with an empty body: 17 bytes
    {"dir": "r2i", "type": 1, "body": "64",     "t": "..."},
    {"dir": "i2r", "type": 1, "body": "636363", "t": "..."},
    {"dir": "r2i", "type": 2, "body": "",       "t": "..."},   // CLOSE r2i
    {"dir": "i2r", "type": 2, "body": "",       "t": "..."}    // CLOSE i2r: r2i's CLOSE ended only r2i
  ],
  "negative": {
    "ek_not_reduced":    "<EC code from the responder reading M1 whose first ek coefficient is set to 3329>",
    "m1_short":          "<EC code for M1 truncated by one byte>",
    "m2_bad_tag":        "<EC code at the initiator when M2's last byte is flipped>",
    "m2_ekem1_flip":     "<EC code at the initiator when the first byte of the encrypted ekem1 is flipped>",
    "prologue_differs":  "<EC code at the initiator when the responder used prologue ‖ 0x00>",
    "ciphertext_short":  "<EC code opening a 16-byte ciphertext (a tag and no type byte)>",
    "ciphertext_long":   "<EC code opening a 65,536-byte ciphertext>",
    "transport_bad_tag": "<EC code opening DATA \"a\" with its last byte flipped>",
    "replayed":          "<EC code opening the same DATA a second time>",
    "type_zero":         "<EC code opening plaintext 00>",
    "unknown_type":      "<EC code opening plaintext 03 — revision 4's REKEY>",
    "rev4_layout":       "<EC code opening plaintext 61 01 — revision 4's DATA \"a\", body before type>",
    "close_with_body":   "<EC code opening plaintext 02 61>",
    "open_after_close":  "<EC code opening any message after opening a CLOSE>",
    "seal_unknown_type": "<EC code sealing type 3>",
    "seal_close_with_body": "<EC code sealing a CLOSE whose body is \"a\">",
    "seal_too_long":     "<EC code sealing a DATA whose ciphertext would be 65,536 bytes (body 65,519)>",
    "seal_after_close":  "<EC code sealing DATA after sealing CLOSE>"
  }
}
```

`ek_not_reduced`: the first 12-bit coefficient of `ek` (bytes 0–1, little-endian low 12 bits) set to `0xD01`
(= 3329 = q), the rest unchanged — FIPS 203 §7.2's modulus check must refuse it.

`retry_k1` exercises only the derivation `P′ = P ‖ k` with `k = 1`. At this one-suite offer `offer[1]` does not
exist, so an initiator MUST abort on a real `0x01` byte; the row is not a reachable handshake. `M1` and both Split
keys are the same as the first handshake's — the prologue enters `h` and nothing else — while `h` and `M2` (whose
tags are over `h`) differ.

**Revision 14 (2026-10-12).** The transport moved to core proposal post-`0.8.3.25` revision 14, S-1: **plaintext is
`type ‖ body`** (revision 4 put the type after the body and allowed zero padding after it), types are `DATA` (`0x01`)
and `CLOSE` (`0x02`) only, and there is **no `REKEY`, no padding and no 2¹⁶ key limit** — revision 14 removes in-session
rekeying (ChaCha20-Poly1305's 64-bit nonce does not need it, and a one-way `Rekey()` recovers nothing after a key
is exposed) and padding (§1.12 disclaims hiding sizes). So every row's `pad` and the whole `key_limit` block are
gone; the `transport` list is the one `entity-core-go` publishes, row for row; `retry_k1` is added so all three
implementations check the retry prologue; the negatives lose `zero_plaintext` (now just `type_zero`),
`seal_data_at_key_limit`, `open_data_at_key_limit` and `rekey_with_body`, and gain `ciphertext_short`,
`ciphertext_long`, `transport_bad_tag`, `replayed`, `type_zero`, `rev4_layout`, `close_with_body` and the three
seal-side caller errors. Every field above `retry_k1` (`prologue` … `k2`) is unchanged from revisions 3 and 4,
because the handshake did not move. The C and Rust sets agree on all 60 fields; the handshake, `retry_k1` and
transport fields equal Go's; the transport rows equal a raw ChaCha20-Poly1305 recomputation from `k1`/`k2`.

**Revision 4 (2026-10-07), superseded.** The forced bare `Rekey()` and the `auto_rekey` block of the revision-3 set were
removed, the `transport` list crossed a signalled `REKEY` in each direction, and `key_limit` pinned the 2¹⁶ boundary.

**How the crafted negatives are built** (both implementations, independently, built them this way; the codes do not
depend on it): each is a fresh seeded, established pair, and the crafted plaintext is encrypted under the test Split
key `k1` at nonce 0 with empty associated data and opened at the responder. `ciphertext_short` is the first 16 bytes
of a crafted `01`; `ciphertext_long` is 65,536 zero bytes; `transport_bad_tag` is a crafted `01 61` with its last
byte flipped; `replayed` opens a crafted `01 61` twice; `open_after_close` opens a crafted `02` at nonce 0 and then
`01 61` at nonce 1. Each crafted refusal has a control in both test suites: crafted `01 61`, `01` and `02` open.
