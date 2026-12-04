# Entity Channel Binding — `plain`

**Version**: 1.5
**Status**: Active
**Kind**: normative-spec
**Authority**: binding
**Depends**: ENTITY-CORE-PROTOCOL.md §4.0, §4.0a

**A channel binding for `ENTITY-CORE-PROTOCOL.md` §4.0**, registered there as `plain` (§4.0a).

This specification defines `plain`: the session carried with no channel protection. It provides only what `ENTITY-CORE-PROTOCOL.md` §4.0 requires of **every** binding — a fresh binding value (C-0) and whole transport messages (C-5) — and **no confidentiality and no integrity of its own.** It is sound because no guarantee of the core rests on the binding: each end's identity, the declarations, authority and responses verify by their own signatures. Choosing it costs confidentiality and replay protection within a request's signed lifetime, and nothing else (§5). It is optional, never a default, and never a fallback.

---

## 1. What this binding provides

| | |
|---|---|
| **Name** | `plain` (`ENTITY-CORE-PROTOCOL.md` §4.0a) |
| **Secure** | **No.** It provides C-0 and C-5 only |
| **Transport** | An ordered, reliable byte stream |
| **Protection of a transport message** | None: `len16 ‖ message` (§2) |
| **Read whole** | Each transport message, `len16 ‖ message`. It has no protection (`ENTITY-CORE-PROTOCOL.md` §4.0, §4.10 (g)) |
| **Largest `DATA` body** | **65,534 bytes**. Fixed: a receiver cannot lower it |
| **Cost before establishment** | One round trip and 69 bytes |

## 2. The bytes

```
initiator:  "ECP" 0x01 ‖ r_i          r_i = 32 random bytes
responder:  0x00 ‖ r_r                r_r = 32 random bytes
            (a responder that does not accept plain closes with no byte)
binding value = SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r)
then:       T = len16 ‖ type ‖ body   ; 1 ≤ len ≤ 65,535; type and body as
                                      ; ENTITY-CORE-PROTOCOL.md §4.0 Transport messages
```

The channel is established when the responder's opening is sent and received. Responder-first, `authenticate`, `renew`, the drain and every `ENTITY-CORE-PROTOCOL.md` §4.10 bound run unchanged. Each write of a `T` is atomic and in stream order (`ENTITY-CORE-PROTOCOL.md` §6.11 (a′)), and a malformed message ends the session with no byte sent (`ENTITY-CORE-PROTOCOL.md` §4.0).

**The opening differs from every other registered binding's** (`"ECS"` for `ecs`, a TLS `ClientHello`, `"ECP"`), so a listener that serves several bindings tells them apart within the first three bytes: `0x16` is TLS, and `"ECS"` and `"ECP"` differ at the third. A responder checks each byte as it arrives and **closes at the first that fits no binding it serves**, without waiting for a whole opening. An `ecs` responder refuses `"ECP"` as a stream that is not its protocol.

**Known-answer vector.** SHA-256(`"entity-core-plain/1"` ‖ `00`×32 ‖ `01`×32) = `917fd699dcdbc1a6859d60c57d76af31237ff191ecf8a9603929992367b323b5`.

## 3. The binding value

**The binding value is C-0 and not C-3.** Each end's random value makes the other's proof fresh, so no recorded proof is ever valid on a later connection. It is not exclusive: a party on the path who relays both halves unchanged leaves both proofs valid. **That party gains a seat on the connection and no identity** — either end is still the peer it proved to be.

Each peer's session proof signs this value as its `binding`, names this binding as `channel: "plain"`, and covers its declarations (`ENTITY-CORE-PROTOCOL.md` §3.8, §4.6). Those sections are the proof's only home.

## 4. The rules that make it a choice and never an accident `[MUST]`

1. **Named, never negotiated.** A dialer speaks `plain` only to an address whose `channel` is `"plain"` (`ENTITY-CORE-PROTOCOL.md` §3.13, §4.0a).
2. **Never a fallback.** A dialer whose `ecs` or `tls13` connection fails never redials with `plain`.
3. **Accepted only by configuration.** A responder accepts `"ECP"` only if its operator enabled `plain`; otherwise it closes with no byte. Publishing a `plain` address is that responder's consent; dialing it is the dialer's.
4. **Recorded.** Both ends' proofs carry `channel: "plain"`, and a peer that keeps `system/connection` records (`ENTITY-CORE-PROTOCOL.md` §3.13, a SHOULD) records it in `parameters.channel`.
5. **The core's object-level protections are what protect the session.** A peer that offers or dials `plain` signs every response and verifies every response it receives (`ENTITY-CORE-PROTOCOL.md` §3.3), requires `expires_at` on every authored request it serves over it (`ENTITY-CORE-PROTOCOL.md` §4.2a), and refuses a session proof without `channel` and `declarations` (`ENTITY-CORE-PROTOCOL.md` §4.6).
6. **A trustworthy clock at both ends.** Every authored request on `plain` carries `expires_at`, and a peer that cannot judge one serves none of them. A constrained device uses `plain` only if it keeps time. `plain` itself stores nothing.

## 5. What `plain` keeps, loses, and how each is bounded

| | over `plain` | why |
|---|---|---|
| identity of each end (`ENTITY-CORE-PROTOCOL.md` §1.12 P-1) | **kept** | the proofs are signed and fresh (C-0) |
| declarations (P-4) | **kept** | the proof covers them (`ENTITY-CORE-PROTOCOL.md` §4.6) |
| authority, capabilities, `audience` (P-6, P-7) | **kept** | inside the signed request |
| responses (P-8) | **kept** | signed, naming the request they answer (`ENTITY-CORE-PROTOCOL.md` §3.3) |
| confidentiality (P-2, P-5) | **lost** | content sealed with `EXTENSION-ENCRYPTION` stays confidential; paths, operations and identities are visible |
| replay | **bounded** | every authored request carries `expires_at` and can be presented again only at its audience until then (`ENTITY-CORE-PROTOCOL.md` §4.2a) |
| `CLOSE` | proves only the end of the direction | requests outstanding at it are outcome-unknown (`ENTITY-CORE-PROTOCOL.md` §4.0 *Close*) |
| availability | as on any binding | a party on the path can always drop, delay or cut a connection; a secure channel does not prevent that either |
| injected `connect` operations | **availability only** | they carry no authority, and an injected `renew`'s grant names its grantee and is usable only with that grantee's key. **At a granter that mints fresh, an injected `renew` revokes the victim's current token** (`ENTITY-CORE-PROTOCOL.md` §4.2), and the victim renews; a granter that reuses an unexpired token is not affected |

## 6. `plain` inside an outer TLS

The ordinary deployment of `plain` is inside a TLS connection something else provides: `wss://`, or a TLS-terminating proxy. That TLS is transport beneath the binding, not a binding, and nothing in the session reads it.

- **The outer TLS gives confidentiality on its hop, as far as whoever terminates it.** A CDN or a reverse proxy reads the plaintext. No property of the protocol rests on the outer TLS.
- **The protocol gives everything else, end to end:** each end's identity, the declarations, authority, responses, and replay bounded by `expires_at`.
- **The session proof is bound to the `plain` opening (`r_i`, `r_r`), not to the TLS connection.** The terminator therefore stands exactly where a party on the path stands for bare `plain`: it can present a request again within its `expires_at`, drop and delay, and read what is not sealed, and nothing §5 does not list.

## 7. Conformance

A peer that implements this binding implements §2 to §4. Beyond the checks that run over every binding (`ENTITY-CORE-PROTOCOL.md` §9), a check set drives: `"ECP"` at a responder that has not enabled `plain` → close with no byte; an `ecs` dialer whose connection fails never redials `plain`; a responder proof replayed from an earlier `plain` connection → the initiator's check fails (C-0); an authored request with no `expires_at` → refused; a response altered in transit → discarded; a forged `CLOSE` → outstanding requests end outcome-unknown, never *not admitted*; the known-answer vector of §2; and an HTTP request line or any other foreign opening at a responder that serves `plain` → closed at the first byte that fits no binding it serves, with no byte sent.

**How the dial and in-transit drives are reached.** No core operation makes a peer dial or close, so the two dial drives above — an `ecs` dialer that never redials `plain`, and a responder proof replayed at the initiator — are **host-seam** checks (`GUIDE-CONFORMANCE` §7, *host-seam check*). *A response altered in transit* and *a forged `CLOSE`* are driven over the wire, through the outbound seam every peer provides (`ENTITY-CORE-PROTOCOL.md` §6.13(b); `GUIDE-CONFORMANCE` §7a `dispatch-outbound`).
