/-
  The session layer's channels (core 0.8.3.28 §4.0, §4.0a): every connection runs over one
  registered binding, named by the address — `ecs` (`channels/ENTITY-CHANNEL-ECS.md`, the
  floor), `tls13` (`ENTITY-CHANNEL-TLS13.md`) or `plain` (`ENTITY-CHANNEL-PLAIN.md`). Each
  gives the session a fresh binding value (C-0) and whole transport messages (C-5); the
  secure two add C-1 to C-4.

  `ecs`: `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`, provided by the codec C-ABI's
  session surface (`libentitycore_codec`, `entitycore_session_draft.h`) through
  `ffi/ec_session_shim.c`. This module owns what the C-ABI leaves to the peer: the offer
  and the flights around `M1`/`M2`, and `len16 ‖ ciphertext` framing.
  `tls13`: TLS 1.3 by the system OpenSSL through `ffi/ec_tls_shim.c`; the binding's rules
  are judged here (`tlsVerdict`) from the facts the stack reports.
  `plain`: two 32-byte random openings and `len16 ‖ type ‖ body`, unprotected.

  Above the channel everything is one code path: the transport messages (`type ‖ body`),
  the frame stream carried in `DATA`, and the rule that every malformed input ends the
  session with no byte sent.

  Pure parts (the offer codec, the flight-2 classification, the nonce guard, the `tls13`
  verdict) are total functions the selftest drives directly; the IO parts are the socket
  shell.
-/
import EntityCore.Wire
import EntityCore.Net
import EntityCore.Channel
import Std.Sync.Mutex

namespace EntityCore.Session

-- ── the C-ABI session, as a Lean external object ──────────────────────────────

opaque SessionPointed : NonemptyType
/-- One Noise handshake/transport state (`ec_session_t *`), freed and zeroized by its
finalizer. -/
def Session : Type := SessionPointed.type
instance : Nonempty Session := SessionPointed.property

def roleInitiator : UInt32 := 1
def roleResponder : UInt32 := 2

@[extern "ec_lean_session_new"]
opaque sessionNew (role : UInt32) (prologue : @& ByteArray) : IO (Option Session)
@[extern "ec_lean_session_write_handshake"]
opaque writeHandshake (s : @& Session) : IO ByteArray
@[extern "ec_lean_session_read_handshake"]
opaque readHandshake (s : @& Session) (msg : @& ByteArray) : IO UInt32
@[extern "ec_lean_session_hash"]
opaque handshakeHash (s : @& Session) : IO ByteArray
@[extern "ec_lean_session_established"]
opaque isEstablished (s : @& Session) : IO Bool
/-- `len16 ‖ ciphertext` of plaintext `type ‖ body`; empty on any failure. -/
@[extern "ec_lean_session_seal"]
opaque sealMsg (s : @& Session) (ty : UInt8) (body : @& ByteArray) : IO ByteArray
/-- `type ‖ body` of one ciphertext (no length prefix); EMPTY on any failure — a
well-formed plaintext always carries its type byte, so empty is unambiguous. -/
@[extern "ec_lean_session_open"]
opaque openMsg (s : @& Session) (ct : @& ByteArray) : IO ByteArray
/-- Messages carried in a direction (1 send, 2 receive) — the next nonce. -/
@[extern "ec_lean_session_counter"]
opaque counter (s : @& Session) (dir : UInt32) : IO UInt64

-- ── `ecs` constants (ENTITY-CHANNEL-ECS.md §1–§3) ─────────────────────────────

/-- The one registered suite, which every peer MUST offer and support (ENTITY-CHANNEL-ECS.md §2). -/
def suiteName : String := "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
def m1Len : Nat := 1216
def m2Len : Nat := 1152
def minCt : Nat := 17
def maxCt : Nat := 65535
/-- The largest `DATA` body: the ciphertext bound less the type byte and the tag. -/
def maxDataBody : Nat := maxCt - 17
def typeData : UInt8 := 0x01
def typeClose : UInt8 := 0x02

/-- `"ECS" 0x01` — this protocol and session-layer version (ENTITY-CHANNEL-ECS.md §2). -/
def offerMagic : ByteArray := ByteArray.mk #[0x45, 0x43, 0x53, 0x01]
/-- `"entity-core-session/1"`, the prologue's fixed prefix (ENTITY-CHANNEL-ECS.md §2). -/
def prologuePrefix : ByteArray := "entity-core-session/1".toUTF8

def be16 (n : Nat) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat (n >>> 8 &&& 0xff), UInt8.ofNat (n &&& 0xff)]
def readBe16 (b : ByteArray) : Nat := (b[0]!.toNat <<< 8) ||| b[1]!.toNat

-- ── the offer (ENTITY-CHANNEL-ECS.md §2, flight 1) — pure ─────────────────────

/-- A suite-name byte is `0x21`–`0x7E` (ENTITY-CHANNEL-ECS.md §2). -/
def nameByteOk (c : UInt8) : Bool := c ≥ 0x21 && c ≤ 0x7E

def nameOk (n : ByteArray) : Bool :=
  n.size ≥ 1 && n.size ≤ 64 && n.data.all nameByteOk

/-- `"ECS" 0x01 ‖ n ‖ n × (len ‖ name)`; `none` when the names break a rule (n 1–16,
names 1–64 bytes of `0x21`–`0x7E`, no duplicate). -/
def offerEncode (names : List String) : Option ByteArray := Id.run do
  let bs := names.map (·.toUTF8)
  if bs.length < 1 || bs.length > 16 then return none
  if !bs.all nameOk then return none
  let rec dup : List ByteArray → Bool
    | [] => false
    | x :: rest => rest.any (fun y => x.data == y.data) || dup rest
  if dup bs then return none
  let mut out := offerMagic.push (UInt8.ofNat bs.length)
  for b in bs do
    out := (out.push (UInt8.ofNat b.size)) ++ b
  return some out

/-- What a prefix of flight 1 says about its offer. -/
inductive OfferParse where
  /-- A well-formed offer: its names, and the bytes it occupied. -/
  | ok (names : List ByteArray) (consumed : Nat)
  /-- A rule is broken: the flight is closed with no byte (ENTITY-CHANNEL-ECS.md §2). -/
  | malformed
  /-- Well-formed so far and cut short: a truncated offer, also closed with no byte. -/
  | truncated
  deriving Inhabited

/-- ENTITY-CHANNEL-ECS.md §2's malformed-flight-1 rules over the offer: wrong prefix, `n` outside 1–16, a
name of length 0 or over 64 or with a byte outside `0x21`–`0x7E`, a duplicate name,
a truncated offer. -/
def offerParse (b : ByteArray) : OfferParse := Id.run do
  for i in [0:4] do
    if h : i < b.size then
      if b[i] != offerMagic[i]! then return .malformed
    else return .truncated
  if b.size < 5 then return .truncated
  let n := b[4]!.toNat
  if n < 1 || n > 16 then return .malformed
  let mut pos := 5
  let mut names : List ByteArray := []
  for _ in [0:n] do
    if pos ≥ b.size then return .truncated
    let len := b[pos]!.toNat
    if len < 1 || len > 64 then return .malformed
    if pos + 1 + len > b.size then
      -- a byte outside the alphabet in what did arrive is already malformed
      if !(b.extract (pos + 1) b.size).data.all nameByteOk then return .malformed
      return .truncated
    let name := b.extract (pos + 1) (pos + 1 + len)
    if !name.data.all nameByteOk then return .malformed
    if names.any (fun x => x.data == name.data) then return .malformed
    names := names ++ [name]
    pos := pos + 1 + len
  return .ok names pos

/-- The handshake prologue `P = "entity-core-session/1" ‖ offer` (as sent), and after a
retry `P ‖ k` (ENTITY-CHANNEL-ECS.md §2). -/
def prologue (offer : ByteArray) (retry : Option UInt8 := none) : ByteArray :=
  match retry with
  | none => prologuePrefix ++ offer
  | some k => (prologuePrefix ++ offer).push k

/-- The responder's choice of suite: "the first offered suite it supports" (ENTITY-CHANNEL-ECS.md §2).
`some 0` continues; `some k` (1–15) is a retry; `none` is `0xFF`. -/
def responderChoice (names : List ByteArray) : Option Nat :=
  let ours := suiteName.toUTF8
  (names.zipIdx.find? (fun (n, _) => n.data == ours.data)).map (·.2)

/-- What the initiator does with flight 2's first byte (ENTITY-CHANNEL-ECS.md §2). It aborts on a second
retry, a `k` it did not offer (or offered and does not support), `0xFF`, and any other
byte; it never narrows or reorders its offer. -/
inductive Flight2 where
  | continue_
  | retry (k : UInt8)
  | abort
  deriving BEq, Repr

def initiatorOnFirstByte (offer : List String) (retried : Bool) (b : UInt8) : Flight2 :=
  if b == 0x00 then .continue_
  else if b ≥ 0x01 && b ≤ 0x0F then
    if retried then .abort
    else match offer[b.toNat]? with
      | some name => if name == suiteName then .retry b else .abort
      | none => .abort
  else .abort

/-- Sealing at nonce 2⁶⁴ − 1 fails (ENTITY-CHANNEL-ECS.md §3), so a peer closes before a nonce reaches it:
a `DATA` is sealed only below 2⁶⁴ − 2, which leaves the last usable nonce for `CLOSE`. -/
def nonceAllows (next : UInt64) (isClose : Bool) : Bool :=
  if isClose then next < 0xFFFFFFFFFFFFFFFF else next < 0xFFFFFFFFFFFFFFFE

-- ── the flights over a socket ─────────────────────────────────────────────────

/-- Reads `n` bytes, adding what arrived to `count` (§4.10(g)'s pre-establishment byte
count). A short result means the stream ended. -/
def recvCounted (fd : UInt32) (n : Nat) (count : IO.Ref Nat) : IO ByteArray := do
  let b ← EntityCore.Net.tcpRecvExact fd (UInt32.ofNat n)
  count.modify (· + b.size)
  pure b

/-- The responder's half of the key exchange (ENTITY-CHANNEL-ECS.md §2), up to and including flight 2's
`0x00 ‖ len16(M2) ‖ M2`. `none` means the session is over and nothing more may be
sent: a malformed flight 1 (closed with no byte), a failed `M1`, or a `0xFF` already
sent. The caller closes the socket. -/
def responderHandshake (fd : UInt32) (count : IO.Ref Nat) : IO (Option Session) := do
  -- flight 1's offer, read field by field so a malformed one is refused at its byte;
  -- a stream that is not this protocol is refused at its first byte (ENTITY-CHANNEL-ECS.md §2)
  let mut offer := ByteArray.empty
  for i in [0:4] do
    let c ← recvCounted fd 1 count
    if c.size != 1 || c[0]! != offerMagic[i]! then return none
    offer := offer ++ c
  let nB ← recvCounted fd 1 count
  if nB.size != 1 then return none
  let n := nB[0]!.toNat
  if n < 1 || n > 16 then return none
  offer := offer ++ nB
  for _ in [0:n] do
    let lB ← recvCounted fd 1 count
    if lB.size != 1 then return none
    let len := lB[0]!.toNat
    if len < 1 || len > 64 then return none
    let nm ← recvCounted fd len count
    if nm.size != len || !nm.data.all nameByteOk then return none
    offer := (offer ++ lB) ++ nm
  -- the whole offer, checked by the one parser (duplicates included)
  let names ← match offerParse offer with
    | .ok ns _ => pure ns
    | _ => return none
  let lenB ← recvCounted fd 2 count
  if lenB.size != 2 then return none
  let len := readBe16 lenB
  match responderChoice names with
  | some 0 =>
    if len != m1Len then return none     -- an M1 of the wrong length under offer[0]
    let m1 ← recvCounted fd m1Len count
    if m1.size != m1Len then return none
    let some s ← sessionNew roleResponder (prologue offer) | return none
    if (← readHandshake s m1) != 0 then return none
    let m2 ← writeHandshake s
    if m2.size != m2Len then return none
    EntityCore.Net.tcpSendRaw fd ((ByteArray.mk #[0x00] ++ be16 m2Len) ++ m2)
    pure (some s)
  | choice =>
    -- An unsupported offer[0]: M1 is skipped by its len16, then a retry or 0xFF.
    let skipped ← recvCounted fd len count
    if skipped.size != len then return none
    match choice with
    | none =>
      EntityCore.Net.tcpSendRaw fd (ByteArray.mk #[0xFF])
      return none
    | some k =>
      if k > 0x0F then
        EntityCore.Net.tcpSendRaw fd (ByteArray.mk #[0xFF]); return none
      EntityCore.Net.tcpSendRaw fd (ByteArray.mk #[UInt8.ofNat k])
      let lenB' ← recvCounted fd 2 count
      if lenB'.size != 2 || readBe16 lenB' != m1Len then return none
      let m1 ← recvCounted fd m1Len count
      if m1.size != m1Len then return none
      let some s ← sessionNew roleResponder (prologue offer (some (UInt8.ofNat k))) | return none
      if (← readHandshake s m1) != 0 then return none
      let m2 ← writeHandshake s
      if m2.size != m2Len then return none
      EntityCore.Net.tcpSendRaw fd ((ByteArray.mk #[0x00] ++ be16 m2Len) ++ m2)
      pure (some s)

/-- The initiator's half (ENTITY-CHANNEL-ECS.md §2): sends `offer ‖ len16(M1) ‖ M1` with fresh ephemerals,
processes all of `M2`, and aborts on any failure, a second retry, a `k` it did not offer,
`0xFF` or any other byte. `none` = aborted; the caller closes the socket. -/
def initiatorHandshake (fd : UInt32) (offerNames : List String := [suiteName]) :
    IO (Option Session) := do
  let some offer := offerEncode offerNames | return none
  let some s0 ← sessionNew roleInitiator (prologue offer) | return none
  let m1 ← writeHandshake s0
  if m1.size != m1Len then return none
  EntityCore.Net.tcpSendRaw fd ((offer ++ be16 m1Len) ++ m1)
  let mut s := s0
  let mut retried := false
  repeat
    let b ← EntityCore.Net.tcpRecvExact fd 1
    if b.size != 1 then return none
    match initiatorOnFirstByte offerNames retried b[0]! with
    | .abort => return none
    | .retry k =>
      retried := true
      -- fresh ephemerals under offer[k]; the offer itself is unchanged
      let some s' ← sessionNew roleInitiator (prologue offer (some k)) | return none
      let m1' ← writeHandshake s'
      if m1'.size != m1Len then return none
      EntityCore.Net.tcpSendRaw fd (be16 m1Len ++ m1')
      s := s'
    | .continue_ =>
      let lenB ← EntityCore.Net.tcpRecvExact fd 2
      if lenB.size != 2 || readBe16 lenB != m2Len then return none
      let m2 ← EntityCore.Net.tcpRecvExact fd (UInt32.ofNat m2Len)
      if m2.size != m2Len then return none
      if (← readHandshake s m2) != 0 then return none
      return some s
  return none

-- ── `tls13` (ENTITY-CHANNEL-TLS13.md): the system OpenSSL through ffi/ec_tls_shim.c ──────

opaque TlsPointed : NonemptyType
/-- One TLS 1.3 connection (`SSL *` over memory BIOs), freed by its finalizer. -/
def Tls : Type := TlsPointed.type
instance : Nonempty Tls := TlsPointed.property

def tlsRoleClient : UInt32 := 1
def tlsRoleServer : UInt32 := 2

/-- The handshake, with every knob explicit (the C file says what each is). The peer only
ever passes `tlsProfile`; the selftest passes others to play a non-conformant other end. -/
@[extern "ec_lean_tls_handshake"]
opaque tlsHandshakeRaw (fd role : UInt32) (groups alpn : @& String) (tickets : UInt8)
  (earlyMax : UInt32) (session early : @& ByteArray) (limit : UInt64) (certName : @& String)
  (keylog : UInt8) : IO (Option Tls)
@[extern "ec_lean_tls_version"] opaque tlsVersion (t : @& Tls) : IO String
@[extern "ec_lean_tls_group"] opaque tlsGroupName (t : @& Tls) : IO String
@[extern "ec_lean_tls_alpn"] opaque tlsAlpnSelected (t : @& Tls) : IO String
@[extern "ec_lean_tls_cipher"] opaque tlsCipher (t : @& Tls) : IO String
@[extern "ec_lean_tls_resumed"] opaque tlsResumed (t : @& Tls) : IO Bool
@[extern "ec_lean_tls_early_accepted"] opaque tlsEarlyAccepted (t : @& Tls) : IO Bool
/-- RFC 8446 §7.5 through the stack (`SSL_export_keying_material`). -/
@[extern "ec_lean_tls_exporter"]
opaque tlsExporterRaw (t : @& Tls) (label : @& String) (context : @& ByteArray) (useContext : UInt8)
  (len : UInt32) : IO ByteArray
@[extern "ec_lean_tls_raw_in"] opaque tlsRawIn (t : @& Tls) : IO UInt64
/-- Of `tlsRawIn`, what has not reached the reader: raw bytes the stack has not pulled, and
deciphered bytes not yet read (reader thread only). -/
@[extern "ec_lean_tls_unconsumed"] opaque tlsUnconsumed (t : @& Tls) : IO UInt64
/-- TEST-ONLY: ciphertext received and not yet opened (the stack's read buffer). -/
@[extern "ec_lean_tls_held_raw"] opaque tlsHeldRaw (t : @& Tls) : IO UInt64
/-- Seal, drain and send `b` as one step; `false` when the connection is gone. -/
@[extern "ec_lean_tls_write"] opaque tlsWrite (t : @& Tls) (b : @& ByteArray) : IO Bool
/-- Exactly `n` decrypted bytes, or a short read when the stream ended (reader only). -/
@[extern "ec_lean_tls_recv_exact"] opaque tlsRecvExact (t : @& Tls) (n : UInt32) : IO ByteArray
/-- `close_notify` (sent only after `CLOSE` has been sent and received, §3). -/
@[extern "ec_lean_tls_shutdown"] opaque tlsShutdown (t : @& Tls) : IO Unit
/-- TEST-ONLY: the session this end holds, DER, if a resumable ticket arrived; else empty. -/
@[extern "ec_lean_tls_session_der"] opaque tlsSessionDer (t : @& Tls) : IO ByteArray
/-- TEST-ONLY: the NSS key-log lines captured on a `keylog` handshake. -/
@[extern "ec_lean_tls_keylog"] opaque tlsKeylog (t : @& Tls) : IO String
/-- TEST-ONLY: RFC 8446 §7.5 from scratch (HKDF over the exporter secret), independent of
the stack's TLS code; `hashEmpty := 0` reproduces F104's defect. -/
@[extern "ec_lean_tls_exporter_from_secret"]
opaque tlsExporterFromSecret (secret : @& ByteArray) (digest label : @& String)
  (context : @& ByteArray) (hashEmpty : UInt8) (len : UInt32) : ByteArray

/-- A handshake's knobs. -/
structure TlsProfile where
  groups : String
  alpn : String
  tickets : Bool := false
  earlyMax : UInt32 := 0
  session : ByteArray := ByteArray.empty
  early : ByteArray := ByteArray.empty
  certName : String := "entity-core"
  keylog : Bool := false

/-- The one profile the peer runs (§2): the hybrid group and nothing else, ALPN
`entity-core/1`, no ticket issued, no early data accepted, no session offered. -/
def tlsProfile : TlsProfile :=
  { groups := EntityCore.Channel.tlsGroup, alpn := EntityCore.Channel.tlsAlpn }

/-- What one end reads after the handshake, whatever its stack let through. -/
structure TlsFacts where
  version : String
  group : String
  alpn : String
  resumed : Bool
  earlyAccepted : Bool
  deriving Repr

def tlsFacts (t : Tls) : IO TlsFacts := do
  pure { version := ← tlsVersion t, group := ← tlsGroupName t, alpn := ← tlsAlpnSelected t,
         resumed := ← tlsResumed t, earlyAccepted := ← tlsEarlyAccepted t }

/-- ENTITY-CHANNEL-TLS13.md §2, judged on the OUTCOME (a configured preference is not a
verified outcome): TLS 1.3; the negotiated group is `X25519MLKEM768`; ALPN `entity-core/1`
was agreed (absent or different ends the connection); the handshake was not resumed; no
early data was accepted. `none` = the channel may carry the session. -/
def tlsVerdict (f : TlsFacts) : Option String :=
  if f.version != "TLSv1.3" then some s!"not TLS 1.3 ({f.version})"
  else if f.group != EntityCore.Channel.tlsGroup then some s!"negotiated group is not X25519MLKEM768 ({f.group})"
  else if f.alpn != EntityCore.Channel.tlsAlpn then some s!"ALPN is not entity-core/1 ({f.alpn})"
  else if f.resumed then some "a resumed handshake"
  else if f.earlyAccepted then some "early data was accepted"
  else none

/-- The binding value (§4): the RFC 9266 exporter — label `EXPORTER-Channel-Binding`, empty
context, 32 bytes — and nothing else. -/
def tlsBindingValue (t : Tls) : IO ByteArray :=
  tlsExporterRaw t EntityCore.Channel.tlsExporterLabel ByteArray.empty 0 32

/-- One end of a `tls13` handshake under `p`, then §2's checks and §4's value. `none` =
the connection ends (the caller closes the socket: no `close_notify`, nothing more).
`limit` is §4.10 (g)'s bound on raw bytes received before establishment. -/
def tlsEstablishWith (fd : UInt32) (role : UInt32) (p : TlsProfile) (limit : Nat) :
    IO (Option (Tls × ByteArray)) := do
  let some t ← tlsHandshakeRaw fd role p.groups p.alpn (if p.tickets then 1 else 0) p.earlyMax
      p.session p.early (UInt64.ofNat limit) p.certName (if p.keylog then 1 else 0)
    | return none
  if (tlsVerdict (← tlsFacts t)).isSome then return none
  let h ← tlsBindingValue t
  if h.size != 32 then return none
  return some (t, h)

def tlsEstablish (fd : UInt32) (role : UInt32) (limit : Nat) : IO (Option (Tls × ByteArray)) :=
  tlsEstablishWith fd role tlsProfile limit

-- ── `plain` (ENTITY-CHANNEL-PLAIN.md §2) ────────────────────────────────────────────────

/-- The responder's opening: the initiator's `"ECP" 0x01 ‖ r_i`, each byte checked as it
arrives (a byte that fits no binding this listener serves closes with no byte), then
`0x00 ‖ r_r`. `some h` = established with binding value `h`. A listener that has not
enabled `plain` never calls this: its own binding's parser refuses `"ECP"` at byte 3. -/
def plainResponder (fd : UInt32) (count : IO.Ref Nat) : IO (Option ByteArray) := do
  for i in [0:4] do
    let c ← recvCounted fd 1 count
    if c.size != 1 || c[0]! != EntityCore.Channel.plainMagic[i]! then return none
  let ri ← recvCounted fd 32 count
  if ri.size != 32 then return none
  let rr ← IO.getRandomBytes 32
  EntityCore.Net.tcpSendRaw fd (ByteArray.mk #[0x00] ++ rr)
  return some (EntityCore.Channel.plainBinding ri rr)

/-- The initiator's opening: `"ECP" 0x01 ‖ r_i`, then the responder's `0x00 ‖ r_r`; any
other first byte, or a short read, aborts. -/
def plainInitiator (fd : UInt32) : IO (Option ByteArray) := do
  let ri ← IO.getRandomBytes 32
  EntityCore.Net.tcpSendRaw fd (EntityCore.Channel.plainMagic ++ ri)
  let b ← EntityCore.Net.tcpRecvExact fd 1
  if b.size != 1 || b[0]! != 0x00 then return none
  let rr ← EntityCore.Net.tcpRecvExact fd 32
  if rr.size != 32 then return none
  return some (EntityCore.Channel.plainBinding ri rr)

-- ── transport messages and the frame stream (§4.0, §1.6) ──────────────────────

/-- The channel under a session: what protects and delimits each transport message. -/
inductive Chan where
  /-- `ecs`: `len16 ‖ ChaCha20-Poly1305(type ‖ body)` under the Noise session. -/
  | ecs (s : Session)
  /-- `tls13`: `len16 ‖ type ‖ body` in the TLS application data stream. -/
  | tls (t : Tls)
  /-- `plain`: `len16 ‖ type ‖ body` on the byte stream, unprotected. -/
  | plain

/-- One session's transport state. Writes are serialized by `writeLock` — protect and
write are one step under one lock, in stream order (§6.11 (a′)); `cryptoLock` serializes
the two directions' calls into the shared `ecs` C handle and is held only for one seal or
one open (`tls13` serializes inside its own shim). `buf` is the frame stream received and
not yet consumed (reader only). -/
structure SessionIO where
  fd : UInt32
  chan : Chan
  /-- The binding value (C-0): `h` on `ecs`, the exporter on `tls13`, SHA-256 of the two
  openings on `plain`. -/
  binding : ByteArray
  writeLock : Std.Mutex Unit
  cryptoLock : Std.Mutex Unit
  sendClosed : IO.Ref Bool
  recvClosed : IO.Ref Bool
  /-- The session failed (a message that did not open, a malformed one, a failed seal):
  nothing more is sent on it. -/
  dead : IO.Ref Bool
  buf : IO.Ref ByteArray
  /-- Bytes received so far, for §4.10(g) before establishment. -/
  bytesIn : IO.Ref Nat
  /-- `tls13` only: body bytes of the `DATA` message being read that have not reached `buf`
  yet — a message begun under `pullMessage`'s hold (K-02b-3), read only as far as needed. -/
  msgLeft : IO.Ref Nat

/-- Which registered binding the session runs on. -/
def SessionIO.channel (sio : SessionIO) : EntityCore.Channel.Binding :=
  match sio.chan with
  | .ecs _ => .ecs
  | .tls _ => .tls13
  | .plain => .plain

def SessionIO.ofChan (fd : UInt32) (chan : Chan) (binding : ByteArray) (bytesIn : IO.Ref Nat) :
    IO SessionIO := do
  pure { fd, chan, binding, writeLock := ← Std.Mutex.new (), cryptoLock := ← Std.Mutex.new (),
         sendClosed := ← IO.mkRef false, recvClosed := ← IO.mkRef false,
         dead := ← IO.mkRef false, buf := ← IO.mkRef ByteArray.empty, bytesIn,
         msgLeft := ← IO.mkRef 0 }

/-- An `ecs` session over an established Noise handshake. -/
def SessionIO.new (fd : UInt32) (sess : Session) (bytesIn : IO.Ref Nat) : IO SessionIO := do
  SessionIO.ofChan fd (.ecs sess) (← handshakeHash sess) bytesIn

/-- The Noise session of an `ecs` channel (tests). -/
def SessionIO.noise? (sio : SessionIO) : Option Session :=
  match sio.chan with | .ecs s => some s | _ => none

/-- Protect one message (no lock taken here but the crypto one): `none` when the nonce
guard refuses or the library does (`ecs`). On `tls13` and `plain` the message is
`len16 ‖ type ‖ body`, and TLS (or nothing) protects it on the write. -/
def sealOne (sio : SessionIO) (ty : UInt8) (body : ByteArray) : IO (Option ByteArray) := do
  match sio.chan with
  | .ecs s =>
    let next ← sio.cryptoLock.atomically (do counter s 1)
    if !nonceAllows next (ty == typeClose) then return none
    let t ← sio.cryptoLock.atomically (do sealMsg s ty body)
    if t.size == 0 then return none
    pure (some t)
  | _ => pure (some ((be16 (1 + body.size) ++ ByteArray.mk #[ty]) ++ body))

/-- Put protected messages on the wire (under `writeLock`). `false` when it could not. -/
def wireOut (sio : SessionIO) (bytes : ByteArray) : IO Bool := do
  match sio.chan with
  | .tls t => tlsWrite t bytes
  | _ => EntityCore.Net.tcpSendRaw sio.fd bytes; pure true

/-- Send frame-stream bytes as `DATA` messages (each body at most the binding's largest),
as ONE locked step so two frames never interleave (§6.11 (a′)). `false` when nothing may
be sent: our `CLOSE` is out, the session is dead, or a seal failed (which kills it). -/
def sendStream (sio : SessionIO) (bytes : ByteArray) : IO Bool :=
  sio.writeLock.atomically do
    if (← sio.sendClosed.get) || (← sio.dead.get) then return false
    let maxBody := sio.channel.maxDataBody
    let mut out := ByteArray.empty
    let mut off := 0
    let mut first := true
    while first || off < bytes.size do
      first := false
      let n := min maxBody (bytes.size - off)
      match ← sealOne sio typeData (bytes.extract off (off + n)) with
      | none => sio.dead.set true; return false
      | some t => out := out ++ t
      off := off + n
    if !(← wireOut sio out) then sio.dead.set true; return false
    return true

/-- Send one §1.6 frame (`4-byte length ‖ CBOR`) carrying `env`. -/
def sendFrame (sio : SessionIO) (env : EntityCore.Model.Envelope) : IO Bool := do
  let payload := EntityCore.Wire.payloadOfEnvelope env
  sendStream sio (EntityCore.Net.be32 payload.size ++ payload)

/-- Send our `CLOSE`, which closes our direction only (§4.0). Idempotent. -/
def sendClose (sio : SessionIO) : IO Unit :=
  sio.writeLock.atomically do
    if (← sio.sendClosed.get) || (← sio.dead.get) then return
    match ← sealOne sio typeClose ByteArray.empty with
    | none => sio.dead.set true
    | some t =>
      if ← wireOut sio t then sio.sendClosed.set true else sio.dead.set true

/-- Before the transport is released: on `tls13`, `close_notify` once `CLOSE` has been
sent AND received (ENTITY-CHANNEL-TLS13.md §3) — TLS's own housekeeping, which nothing in
the session reads. Otherwise nothing. -/
def closeNotify (sio : SessionIO) : IO Unit := do
  match sio.chan with
  | .tls t => if (← sio.sendClosed.get) && (← sio.recvClosed.get) then tlsShutdown t
  | _ => pure ()

/-- What one transport message was. -/
inductive Msg where
  | data
  /-- The other end's `CLOSE`. -/
  | close
  /-- The transport ended at a message boundary without a `CLOSE`: truncated. -/
  | eof
  /-- It did not open, or was malformed (a bad length, an unknown type, a `CLOSE` with a
  body, anything after `CLOSE`): the session ends with no byte sent. -/
  | failed
  deriving BEq, Repr

/-- Read the next `n` bytes of the channel's own stream (beneath the messages). -/
def chanRecv (sio : SessionIO) (n : Nat) : IO ByteArray := do
  match sio.chan with
  | .tls t =>
    let b ← tlsRecvExact t (UInt32.ofNat n)
    sio.bytesIn.set (← tlsRawIn t).toNat
    pure b
  | _ => recvCounted sio.fd n sio.bytesIn

/-- §4.10(g)'s count at the point the frame stream has been read to: every byte of the
session's input from its first, less what was received past that point — the frame-stream
bytes buffered beyond it (`buf`) and, on `tls13`, what the stack holds unread. The
transport message carrying that point is counted whole but for its frame-stream bytes past
it (its header and tag are input before the point is reached). Read before establishment,
at the end of the first `authenticate`: what is pipelined behind it is not counted. -/
def SessionIO.bytesInToHere (sio : SessionIO) : IO Nat := do
  let past := (← sio.buf.get).size
  match sio.chan with
  | .tls t => pure ((← tlsRawIn t).toNat - (← tlsUnconsumed t).toNat - past)
  | _ => pure ((← sio.bytesIn.get) - past)

/-- Read and open one transport message, appending a `DATA` body to `buf`.

`want > 0` is the HOLD (PROPOSAL-POST-0.8.3.42-A DRAFT 5, §4.2, K-02b-3): the frame stream
needs only `want` more bytes. "Until [the `authenticate` is decided the responder] holds no
input past the transport message that carries the `authenticate`'s last byte, which it reads
whole, as its binding requires" — and on `tls13` that message is the TLS RECORD, while the
binding's inner `len16 ‖ type ‖ body` message can span four of them. So under the hold a
`tls13` `DATA` body is read only as far as `want` (`msgLeft` keeps the rest for later reads),
and `tlsRecvExact` reads the record carrying the last wanted byte whole and nothing after it.
`ecs` and `plain` already read one whole message and not a byte past it (exact-size socket
reads); their message IS the transport message. BEFORE (until 2026-12-02): `tls13` read the
inner message whole, up to 64 KiB past the `authenticate`'s end, and §4.10(g)'s count
subtracted what was buffered — reading past the record is holding, whatever is subtracted. -/
partial def pullMessage (sio : SessionIO) (want : Nat := 0) : IO Msg := do
  let left ← sio.msgLeft.get
  if left > 0 then
    -- the rest of a `tls13` `DATA` message begun under the hold
    let k := if want == 0 then left else min left want
    let m ← chanRecv sio k
    if m.size != k then return .failed
    sio.msgLeft.set (left - k)
    sio.buf.modify (· ++ m)
    return .data
  if ← sio.recvClosed.get then return .failed   -- anything after CLOSE
  let lenB ← chanRecv sio 2
  if lenB.size == 0 then return .eof
  if lenB.size != 2 then return .failed
  let len := readBe16 lenB
  let pt ← match sio.chan with
    | .ecs s =>
      if len < minCt then return .failed
      let ct ← chanRecv sio len
      if ct.size != len then return .failed
      sio.cryptoLock.atomically (do openMsg s ct)
    | .tls _ =>
      if len < 1 then return .failed
      if want > 0 then
        -- the hold: the type now, the body only as far as the frame stream needs
        let ty ← chanRecv sio 1
        if ty.size != 1 then return .failed
        if ty[0]! == typeData then
          sio.msgLeft.set (len - 1)
          return ← (if len > 1 then pullMessage sio want else pure .data)
        else if ty[0]! == typeClose && len == 1 then
          sio.recvClosed.set true
          return .close
        else return .failed
      let m ← chanRecv sio len
      if m.size != len then return .failed
      pure m
    | _ =>
      -- `1 ≤ len ≤ 65,535`: a zero length is malformed (TLS13 §3, PLAIN §2)
      if len < 1 then return .failed
      let m ← chanRecv sio len
      if m.size != len then return .failed
      pure m
  if pt.size == 0 then return .failed
  if pt[0]! == typeData then
    sio.buf.modify (· ++ pt.extract 1 pt.size)
    return .data
  else if pt[0]! == typeClose && pt.size == 1 then
    sio.recvClosed.set true
    return .close
  else return .failed

/-- The outcome of reading frame-stream bytes. -/
inductive Recv where
  | bytes (b : ByteArray)
  /-- The other end's `CLOSE`, on a frame boundary. -/
  | closed
  /-- The transport ended on a frame boundary without a `CLOSE` (truncated, §4.0 (4)). -/
  | eof
  /-- The transport ended inside a frame. -/
  | eofMidFrame
  /-- The session failed or a `CLOSE` arrived inside a frame: end it, no byte. -/
  | failed
  deriving Inhabited

/-- Exactly `n` bytes of the frame stream. `atBoundary` says the read starts a frame,
so a `CLOSE` with nothing buffered is on a frame boundary. `hold`: read no further than
these `n` bytes need (`pullMessage`'s `want`; K-02b-3). -/
partial def recvExact (sio : SessionIO) (n : Nat) (atBoundary : Bool) (hold : Bool := false) :
    IO Recv := do
  let b ← sio.buf.get
  if b.size ≥ n then
    sio.buf.set (b.extract n b.size)
    return .bytes (b.extract 0 n)
  match ← pullMessage sio (if hold then n - b.size else 0) with
  | .data => recvExact sio n atBoundary hold
  | .close => if atBoundary && (← sio.buf.get).size == 0 then return .closed else return .failed
  | .eof => if atBoundary && (← sio.buf.get).size == 0 then return .eof else return .eofMidFrame
  | .failed => return .failed

/-- What one read of the frame stream produced (§1.6 inside §4.0). -/
inductive FrameRead where
  | payload (p : ByteArray)
  /-- The other end's `CLOSE` at a frame boundary. -/
  | closed
  /-- The transport ended at a frame boundary without a `CLOSE`. -/
  | eof
  /-- §4.11's framing arm: the transport ended inside a frame (a length prefix that
  never completes, or a body cut short). The coded frame is owed, best effort. -/
  | truncated
  /-- §4.10(a) (or (g), under `readFrame`'s `bound`): refused on the declared length, body unread. -/
  | tooLarge (declared : Nat)
  /-- The session failed: end it with no byte. -/
  | failed

/-- One frame. `bound` is §4.10(g) before establishment: a frame whose declared end would
carry the session's input past it is `.tooLarge`, its body unread. Under a `bound` the read
also HOLDS (K-02b-3, `pullMessage`): nothing past the transport message carrying the frame's
last byte is read until the caller has decided the frame. -/
def readFrame (sio : SessionIO) (bound : Option Nat := none) : IO FrameRead := do
  let hold := bound.isSome
  match ← recvExact sio 4 true hold with
  | .closed => pure .closed
  | .eof => pure .eof
  | .eofMidFrame => pure .truncated
  | .failed => pure .failed
  | .bytes hdr =>
    let len := (hdr[0]!.toNat <<< 24) ||| (hdr[1]!.toNat <<< 16)
             ||| (hdr[2]!.toNat <<< 8) ||| hdr[3]!.toNat
    if len > EntityCore.Wire.maxFrame then return .tooLarge len
    if let some b := bound then
      if (← sio.bytesInToHere) + len > b then return .tooLarge len
    match ← recvExact sio len false hold with
    | .bytes p => pure (.payload p)
    | .failed | .closed => pure .failed
    | _ => pure .truncated

/-- Discard exactly `n` frame-stream bytes in bounded chunks (§4.10(a): never buffered
whole). `false` when the stream ended or failed first. -/
partial def discardExact (sio : SessionIO) (n : Nat) : IO Bool := do
  if n == 0 then return true
  let chunk := min n 65536
  match ← recvExact sio chunk false with
  | .bytes _ => discardExact sio (n - chunk)
  | _ => return false

end EntityCore.Session
