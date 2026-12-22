# Entity Channel Binding — `ecs`

**Version**: 1.3
**Status**: Active
**Kind**: normative-spec
**Authority**: binding
**Depends**: ENTITY-CORE-PROTOCOL.md §4.0, §4.0a

**A channel binding for `ENTITY-CORE-PROTOCOL.md` §4.0**, registered there as `ecs` (§4.0a).

This specification defines `ecs`, the channel binding every Entity peer implements: a Noise-based hybrid post-quantum key exchange, with X25519 and ML-KEM-768, followed by ChaCha20-Poly1305 transport messages. It provides the channel contract of `ENTITY-CORE-PROTOCOL.md` §4.0 and nothing above it: peer authentication, the session, and everything they carry are the core's, and run over this binding exactly as over any other.

---

## 1. What this binding provides

| | |
|---|---|
| **Name** | `ecs` (`ENTITY-CORE-PROTOCOL.md` §4.0a) |
| **Secure** | **Yes.** It provides C-0 to C-5 (§4) |
| **Transport** | An ordered, reliable byte stream (`ENTITY-CORE-PROTOCOL.md` §4.0) |
| **Floor** | **Every peer implements it** (`ENTITY-CORE-PROTOCOL.md` §4.0a), and every peer that publishes an address publishes at least one naming it |
| **Protection of a transport message** | `len16 ‖ ciphertext`, ChaCha20-Poly1305 under the session's keys (§3) |
| **Read whole** | Each transport message: no byte of it is delivered until its tag verifies. Its `len16` and its tag are its protection (`ENTITY-CORE-PROTOCOL.md` §4.0, §4.10 (g)) |
| **Largest `DATA` body** | **65,518 bytes** — 65,535, less the 16-byte tag and the type byte. Fixed: a receiver cannot lower it |
| **Cost before establishment** | One round trip; the offer and `M1` (1,216 bytes) from the initiator, `M2` (1,152 bytes) from the responder, about 2.4 KB in all, within the 64 KiB `ENTITY-CORE-PROTOCOL.md` §4.10 (g) recommends |
| **Agility** | By suite name, inside its own offer (§2) |

## 2. The exchange

**The flights.**

```
initiator flight 1:  offer ‖ len16(M1) ‖ M1
    offer = "ECS" 0x01 ‖ n (1 byte, 1–16) ‖ n × (len (1 byte, 1–64) ‖ suite name, bytes 0x21–0x7E)
responder flight 2:  0x00 ‖ len16(M2) ‖ M2 ‖ T…   continue under offer[0]
                 or  k (0x01–0x0F)                retry under offer[k]
                 or  0xFF, then close             no offered suite is supported
after a retry:       initiator len16(M1′) ‖ M1′ (fresh ephemerals, offer[k]); responder 0x00 ‖ len16(M2′) ‖ M2′ ‖ T…
M1, M2 = the Noise handshake messages; len16 = 2 bytes big-endian; T = transport messages (§3)
```

`"ECS" 0x01` names this protocol and session-layer version; a stream that is not this protocol is refused at the first byte that differs from `"ECS" 0x01`. **A malformed flight 1** — wrong prefix, `n` outside 1–16, a name of length 0 or over 64 or with a byte outside `0x21`–`0x7E`, a duplicate name, a truncated offer, or an `M1` of the wrong length under a supported `offer[0]` — **is closed with no byte.** Under an unsupported `offer[0]` the responder skips `M1` by its `len16` and answers a retry or `0xFF`.

The handshake's **prologue** is `P = "entity-core-session/1" ‖ offer` (as sent); after a retry, `P ‖ k`. The prologue enters `h`, so an altered offer or a forged retry that a tamperer forwards makes an AEAD tag in `M2` fail at the initiator. `NN` authenticates neither end: an active party that completes each half itself verifies every tag, and is defeated by the session proofs over `h` (ENTITY-CORE-PROTOCOL.md §4.6), not by the prologue. **The initiator processes all of `M2` and aborts on any failure**, aborts on a second retry, a `k` it did not offer, or any other byte, and **never narrows or reorders its offer** because of a refusal, a retry or a failure. The responder selects the first offered suite it supports.

**The suite.** One suite, which every peer MUST offer and support: **`Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`** — Noise (revision 34) `NN` with KEM tokens `e1` and `ekem1`, KEM **ML-KEM-768** (FIPS 203):

```
-> e, e1
<- e, ee, ekem1
```

**This document is the authority for the KEM tokens** (the Noise hybrid document is unofficial and names no KEM): **`e1`** — the initiator generates a fresh ML-KEM-768 key pair and sends its 1,184-byte encapsulation key `ek` with `EncryptAndHash` (no key yet, so in the clear, into `h`). **`ekem1`** — the responder applies FIPS 203 Section 7.2's encapsulation-key check (`ek` is 1,184 bytes and `ByteEncode₁₂(ByteDecode₁₂(ek[0:1152])) = ek[0:1152]`), closing with no byte on failure; runs `ML-KEM.Encaps(ek)` → `(ss, ct)`; sends `EncryptAndHash(ct)`; then `MixKey(ss)`. The initiator runs `DecryptAndHash`, `ML-KEM.Decaps`, then `MixKey(ss)`. Every message ends with an empty payload processed by `EncryptAndHash`. The protocol name is the 44 ASCII bytes above.

**Lengths.** `M1` is exactly **1,216 bytes** (32 + 1,184); `M2` exactly **1,152** (32 + 1,088 + 16 + 16). A peer aborts on any other length and on an all-zero X25519 output. **Ephemerals are single-use:** every handshake generates fresh X25519 and ML-KEM key pairs, never cached or reused.

There is no classical-only suite: one that existed would be every downgrade's target. **Agility is by suite name only**: a change of KEM, cipher, hash or pattern is a new name in the offer; the version byte is never negotiated, and no peer redials with an older one. A suite judged breakable is removed from offers, never kept as a fallback.

**Keys.** After the handshake each side holds two cipher states and the channel's **binding value**, the final handshake hash `h` — the only channel-binding value (ENTITY-CORE-PROTOCOL.md §4.0, C-0 and C-3).

## 3. Transport messages

Each transport message (`ENTITY-CORE-PROTOCOL.md` §4.0 — `type ‖ body`) is protected and delimited as:

```
T = len16 ‖ ciphertext          ; 17 ≤ ciphertext length ≤ 65,535, tag included
    ciphertext = ChaCha20-Poly1305 seal of the transport message
```

Associated data is empty. The nonce is the count of messages in that direction from zero, so every message is encrypted exactly once; a transport that retransmits retransmits stream bytes beneath the channel. Encrypt-and-write is one step under one lock, in nonce order — this binding's form of `ENTITY-CORE-PROTOCOL.md` §6.11 (a′)'s *each write to the channel is atomic and in the channel's order*. **A message that fails to decrypt** fails this binding's protection, and ends the session with no byte sent (`ENTITY-CORE-PROTOCOL.md` §4.0). Sealing or opening at nonce 2⁶⁴ − 1 fails, so a peer closes a session before a nonce reaches it. The end of a direction is the core's `CLOSE` message (`ENTITY-CORE-PROTOCOL.md` §4.0 *Close*).

## 4. The contract, property by property

- **C-0 and C-3** — the binding value is `h`, the final handshake hash. Every handshake contributes fresh ephemerals from both ends, and `h` is derived from the key exchange, so a party that completes each half separately holds two different values.
- **C-1** — the transport keys come from a fresh hybrid exchange whose ephemerals are single-use (§2), so learning one session's keys exposes no other.
- **C-2** — the nonce rule (§3): a message replayed, reordered or dropped fails to decrypt.
- **C-4** — the offer, and after a retry `k`, are in the prologue and therefore in `h` (§2).
- **C-5** — each message is delimited by its `len16` (§3), and truncation is decided by the core's `CLOSE`.

**Assumptions.** Confidentiality (`ENTITY-CORE-PROTOCOL.md` §1.12 P-2) holds if either X25519 or ML-KEM-768 holds; P-3 and the protection of the offer (C-4) hold under the session's keys.

## 5. The binding value in the session proof

Each peer's session proof signs `h` as its `binding`, names this binding as `channel: "ecs"`, and covers its declarations (`ENTITY-CORE-PROTOCOL.md` §3.8, §4.6). Those sections are the proof's only home; this binding supplies the value and changes nothing else in the proof. `h` is computable from the wire bytes, so it is not a secret: a proof is valid only on the connection whose `h` it signs.

## 6. Over a WebSocket

A sender SHOULD put each flight element and each transport message in one WebSocket binary message; a receiver reassembles by `len16` and never relies on the message boundaries (`ENTITY-CORE-PROTOCOL.md` §4.0). Text-mode WebSocket messages MUST NOT be used. Before establishment, an element larger than the pre-establishment bound (`ENTITY-CORE-PROTOCOL.md` §4.10 (g)) closes with no byte. This binding over a `wss://` URL is the browser's floor: the URL's TLS is transport beneath the binding, and nothing in the session reads it.

## 7. Conformance

A peer conforms to this binding when it emits and accepts exactly the bytes of §2 and §3, closes with no byte where they say so, and computes `h` as §2 defines it. Peer authentication, the session and everything above them are checked over this binding exactly as over every other (`ENTITY-CORE-PROTOCOL.md` §4.0a, §9).

A known-answer set for §2 and §3 is `test-vectors/channel-bindings/`'s `ecs` set (`ecs-session-vectors.json`): an implementation replays it from both ends and compares every value. It is a known-answer vector, satisfied by replay; it carries no refusal behaviour, which §2 and §3 state.
