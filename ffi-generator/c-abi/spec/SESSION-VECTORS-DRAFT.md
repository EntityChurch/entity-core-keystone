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
  "transport": [                               // in order; each is the full len16be || ciphertext
    {"dir": "i2r", "type": 1, "body": "61", "pad": 0, "t": "..."},
    {"dir": "i2r", "type": 1, "body": "6262", "pad": 3, "t": "..."},
    {"dir": "r2i", "type": 1, "body": "", "pad": 0, "t": "..."},
    {"dir": "i2r", "type": 3, "body": "", "pad": 0, "t": "..."},   // REKEY i2r: Rekey() after it, both ends
    {"dir": "i2r", "type": 1, "body": "636363", "pad": 0, "t": "..."},
    {"dir": "r2i", "type": 3, "body": "", "pad": 2, "t": "..."},   // REKEY r2i, padded
    {"dir": "r2i", "type": 1, "body": "6464", "pad": 0, "t": "..."},
    {"dir": "r2i", "type": 2, "body": "", "pad": 0, "t": "..."}    // CLOSE r2i
  ],
  "key_limit": {                               // fresh session from the same seeds; i2r only; DATA rows body "7a", pad 0
    "t_65534": "...",                          // the key's 65,535th message (nonce 65534), DATA
    "t_65535": "...",                          // the key's 65,536th and last (nonce 65535): must be REKEY (type 3, body "")
    "t_65536": "..."                           // first message under the new key (nonce 65536), DATA
  },
  "negative": {
    "ek_not_reduced": "<EC code from the responder reading M1 whose first ek coefficient is set to 3329>",
    "m1_short":       "<EC code for M1 truncated by one byte>",
    "m2_bad_tag":     "<EC code at the initiator when M2's last byte is flipped>",
    "m2_ekem1_flip":  "<EC code at the initiator when the first byte of the encrypted ekem1 is flipped>",
    "prologue_differs": "<EC code at the initiator when the responder used prologue ‖ 0x00>",
    "zero_plaintext": "<EC code opening a sealed all-zero plaintext — built with the test split keys>",
    "seal_data_at_key_limit": "<EC code sealing DATA when the send key has protected 65,535 messages>",
    "open_data_at_key_limit": "<EC code opening a DATA that is a key's 65,536th message — built with the test split keys>",
    "rekey_with_body":   "<EC code opening a REKEY whose body is non-empty — built with the test split keys>",
    "unknown_type":      "<EC code opening a type-4 message>",
    "seal_after_close":  "<EC code sealing DATA after sealing CLOSE>",
    "open_after_close":  "<EC code opening any message after opening a CLOSE>"
  }
}
```

`ek_not_reduced`: the first 12-bit coefficient of `ek` (bytes 0–1, little-endian low 12 bits) set to `0xD01`
(= 3329 = q), the rest unchanged — FIPS 203 §7.2's modulus check must refuse it.

**Revision 4 (2026-10-07).** The forced bare `Rekey()` and the `auto_rekey` block of the revision-3 set are gone:
revision 4 signals every rekey with a `REKEY` (`0x03`) message, and a bare `Rekey()` desynchronises the ends. The
`transport` list now crosses a `REKEY` in each direction, and `key_limit` pins the 2¹⁶ boundary. Every field above
`transport` (`m1` … `k2`) is unchanged from revision 3, since the handshake did not move.

**How the crafted negatives are built** (both implementations, independently, built them this way; the codes do not
depend on it): under the test Split key `k1`, `rekey_with_body` is plaintext `61 03` at nonce 0, `unknown_type` is
`04` at nonce 0, `open_after_close` opens a real `CLOSE` and then `61 01` at nonce 1, and `open_data_at_key_limit` is
`7a 01` at nonce 65535 after 65,535 real messages.
