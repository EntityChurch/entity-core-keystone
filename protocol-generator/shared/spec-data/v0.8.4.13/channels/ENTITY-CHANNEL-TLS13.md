# Entity Channel Binding — `tls13`

**Version**: 1.3
**Status**: Active
**Kind**: normative-spec
**Authority**: binding
**Depends**: ENTITY-CORE-PROTOCOL.md §4.0, §4.0a

**A channel binding for `ENTITY-CORE-PROTOCOL.md` §4.0**, registered there as `tls13` (§4.0a).

This specification defines `tls13`: TLS 1.3 (RFC 8446) over an ordered byte stream, constrained so that it provides the channel contract of `ENTITY-CORE-PROTOCOL.md` §4.0. It is optional; `ecs` is the binding every peer implements. Peer authentication, the session, and everything they carry are the core's, and run over this binding exactly as over any other. Each constraint below exists because the contract needs it.

---

## 1. What this binding provides

| | |
|---|---|
| **Name** | `tls13` (`ENTITY-CORE-PROTOCOL.md` §4.0a) |
| **Secure** | **Yes.** It provides C-0 to C-5 (§5) |
| **Transport** | An ordered, reliable byte stream, carrying TLS 1.3's record layer |
| **Protection of a transport message** | `len16 ‖ message` in the TLS application data stream (§3) |
| **Read whole** | Each TLS record: no byte of it is delivered until it verifies. Its header, inner content type, padding and tag are its protection. A transport message may span records, and a record may carry more than one (`ENTITY-CORE-PROTOCOL.md` §4.0, §4.10 (g)) |
| **Largest `DATA` body** | **65,534 bytes**. A receiver MAY lower the TLS record size, which does not lower this body (§3) |
| **Cost before establishment** | One full TLS 1.3 handshake, counted from its first byte against `ENTITY-CORE-PROTOCOL.md` §4.10 (g), within the 64 KiB that section recommends |
| **Agility** | By revision of this binding (§2) |

**QUIC is not this binding.** QUIC uses TLS 1.3's handshake but not its record layer, so a mapping onto QUIC is a binding of its own (`ENTITY-CORE-PROTOCOL.md` §4.0a).

## 2. The handshake `[MUST]`

- **The key exchange group is `X25519MLKEM768`, and no other group is offered or accepted.** It is a hybrid post-quantum group, and a second hybrid group is a revision of this binding, not a peer's choice. After the handshake each end reads the negotiated group and **ends the connection if it is not `X25519MLKEM768`**: a configured preference is not a verified outcome, and a stack with a looser default policy would otherwise land a classical group silently.
- **Early data (0-RTT) is refused.** TLS 1.3 early data is replayable by design (RFC 8446, Section 8). A server that receives a ClientHello offering early data MAY reject the early data and continue the handshake, or MAY abort it; both are conformant, and a check accepts either. No conformant initiator can observe the difference, because it never offers a PSK (below), and early data needs one.
- **A peer never completes a resumed handshake.** A client offers no PSK and keeps no ticket; a server accepts no PSK offered, so every connection is a full handshake. A server whose stack issues a ticket anyway is conformant: a ticket nobody can redeem is not resumption. Resumption would cost a ticket store, a second handshake mode, and, as `psk_ke`, forward secrecy (C-1); peer authentication re-proves identity on every connection regardless.
- **ALPN `entity-core/1` is required at both ends**; an absent or different protocol ends the connection, so a TLS endpoint serving other protocols cannot be confused with this one.
- **The certificate is never read for identity.** A raw public key (RFC 7250) or a self-signed certificate is sufficient, and client certificates are not requested. A certificate naming a host proves nothing about a `peer_id`; identity is proven only by the session proofs (`ENTITY-CORE-PROTOCOL.md` §4.6).

## 3. Transport messages

Each transport message (`ENTITY-CORE-PROTOCOL.md` §4.0 — `type ‖ body`) is carried in the TLS application data stream as:

```
T = len16 ‖ message          ; 1 ≤ message length ≤ 65,535
```

TLS protects it; `len16` delimits it. Each write of a `T` to the TLS connection is atomic and in stream order (`ENTITY-CORE-PROTOCOL.md` §6.11 (a′)). After sending and receiving `CLOSE`, a peer sends `close_notify`. **Truncation is decided by `CLOSE` alone** (`ENTITY-CORE-PROTOCOL.md` §4.0, C-5): `close_notify` is TLS's own housekeeping, and nothing in the session reads it.

A receiver MAY lower the record size (RFC 8449, `record_size_limit`). That lowers the record buffer only: a receiver can decrypt and authenticate in small pieces. It does not lower the frame bound — a frame up to the receiver's `ENTITY-CORE-PROTOCOL.md` §4.10 (a) maximum is still assembled whole before it is decoded — and a constrained receiver lowers that bound separately, by declaring a smaller §4.10 (a) maximum.

## 4. The binding value `[MUST]`

**The binding value is the TLS exporter for channel binding** (RFC 9266): label `EXPORTER-Channel-Binding`, empty context, 32 bytes, computed exactly as RFC 8446 Section 7.5 defines it, **including the `Hash("")` context of its Derive-Secret step.** It is computed from the full handshake, so it covers the negotiation (C-4), and it is derived from the key exchange, so a party that completes a TLS connection with each peer separately holds two different values (C-3).

**The binding value is the exporter, and only the exporter.** A stack that cannot produce it does not implement this binding; a different way to derive the binding value is a different binding (`ENTITY-CORE-PROTOCOL.md` §4.0a), never a second method under this name. **A stack implements the exporter only if its output matches an independent stack's:** two ends whose stacks compute it differently fail every handshake between them while two peers on the same stack still agree with each other, so a stack whose exporter output disagrees with the output two independent stacks agree on, for the same exporter secret (§6), is not a `tls13` stack for this binding until it is corrected.

Each peer's session proof signs this value as its `binding`, names this binding as `channel: "tls13"`, and covers its declarations (`ENTITY-CORE-PROTOCOL.md` §3.8, §4.6). Those sections are the proof's only home.

## 5. The contract, property by property

- **C-0 and C-3** — the exporter (§4).
- **C-1** — TLS 1.3 record protection under keys from a fresh full handshake with the hybrid group (§2); no resumption, so no session's keys derive from another's.
- **C-2** — TLS 1.3's record sequence; early data, the one replayable form, is refused (§2).
- **C-4** — the exporter covers the full handshake transcript, and the negotiated group is verified after it (§2).
- **C-5** — each message is delimited by its `len16` (§3), and truncation is decided by the core's `CLOSE`.

**Assumptions.** Confidentiality (`ENTITY-CORE-PROTOCOL.md` §1.12 P-2) holds if either X25519 or ML-KEM-768 holds; P-3 and C-4 rest on TLS 1.3's own record and handshake protection.

## 6. Conformance

A peer that implements this binding implements every constraint above. Beyond the checks that run over every binding (`ENTITY-CORE-PROTOCOL.md` §9), a check set drives: early data offered → refused, by rejecting it and continuing or by aborting; a PSK offered → a full handshake, never a resumed one; a responder that completes with a classical-only group → the initiator ends the connection; ALPN absent or different → no channel; a certificate naming a different identity from the session proof → the proof decides; and the binding value, against a vector two independent TLS stacks agree on. **The requirement is exporter correctness; replaying the vector's handshake is one way to show it.** The vector's fixed inputs are what each random draw produced, never a seed. A stack whose draws can be fixed reproduces the vector byte-exact. A stack whose draws cannot be fixed shows four things: the vector's binding value, computed from the vector's exporter secret (RFC 8446 Section 7.5); its live exporter output, equal to that computation from its own exporter secret; its signed session proof for the vector's binding value, byte-exact; and a completed session in each direction against a stack that reproduces the vector.
