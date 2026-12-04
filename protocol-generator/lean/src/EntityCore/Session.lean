/-
  The session layer (core 0.8.3.26 §4.0): every connection begins with a key exchange
  and nothing crosses it in the clear. There is no plaintext mode.

  Suite: `Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256`, provided by the codec C-ABI's
  session surface (`libentitycore_codec`, `entitycore_session_draft.h`) through
  `ffi/ec_session_shim.c`. This module owns what the C-ABI leaves to the peer: the
  offer and the flights around `M1`/`M2`, the transport-message framing
  (`len16 ‖ ciphertext`, plaintext `type ‖ body`), the frame stream carried in `DATA`,
  and the rule that every malformed input ends the session with no byte sent.

  Pure parts (the offer codec, the flight-2 classification, the nonce guard) are total
  functions the selftest drives directly; the IO parts are the socket shell.
-/
import EntityCore.Wire
import EntityCore.Net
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

-- ── constants (§4.0) ──────────────────────────────────────────────────────────

/-- The one registered suite, which every peer MUST offer and support (§4.0). -/
def suiteName : String := "Noise_NNhfs_25519+MLKEM768_ChaChaPoly_SHA256"
def m1Len : Nat := 1216
def m2Len : Nat := 1152
def minCt : Nat := 17
def maxCt : Nat := 65535
/-- The largest `DATA` body: the ciphertext bound less the type byte and the tag. -/
def maxDataBody : Nat := maxCt - 17
def typeData : UInt8 := 0x01
def typeClose : UInt8 := 0x02

/-- `"ECS" 0x01` — this protocol and session-layer version (§4.0). -/
def offerMagic : ByteArray := ByteArray.mk #[0x45, 0x43, 0x53, 0x01]
/-- `"entity-core-session/1"`, the prologue's fixed prefix (§4.0). -/
def prologuePrefix : ByteArray := "entity-core-session/1".toUTF8

def be16 (n : Nat) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat (n >>> 8 &&& 0xff), UInt8.ofNat (n &&& 0xff)]
def readBe16 (b : ByteArray) : Nat := (b[0]!.toNat <<< 8) ||| b[1]!.toNat

-- ── the offer (§4.0 flight 1) — pure ─────────────────────────────────────────

/-- A suite-name byte is `0x21`–`0x7E` (§4.0). -/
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
  /-- A rule is broken: the flight is closed with no byte (§4.0). -/
  | malformed
  /-- Well-formed so far and cut short: a truncated offer, also closed with no byte. -/
  | truncated
  deriving Inhabited

/-- §4.0's malformed-flight-1 rules over the offer: wrong prefix, `n` outside 1–16, a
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
retry `P ‖ k` (§4.0). -/
def prologue (offer : ByteArray) (retry : Option UInt8 := none) : ByteArray :=
  match retry with
  | none => prologuePrefix ++ offer
  | some k => (prologuePrefix ++ offer).push k

/-- The responder's choice of suite: "the first offered suite it supports" (§4.0).
`some 0` continues; `some k` (1–15) is a retry; `none` is `0xFF`. -/
def responderChoice (names : List ByteArray) : Option Nat :=
  let ours := suiteName.toUTF8
  (names.zipIdx.find? (fun (n, _) => n.data == ours.data)).map (·.2)

/-- What the initiator does with flight 2's first byte (§4.0). It aborts on a second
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

/-- Sealing at nonce 2⁶⁴ − 1 fails (§4.0), so a peer closes before a nonce reaches it:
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

/-- The responder's half of the key exchange (§4.0), up to and including flight 2's
`0x00 ‖ len16(M2) ‖ M2`. `none` means the session is over and nothing more may be
sent: a malformed flight 1 (closed with no byte), a failed `M1`, or a `0xFF` already
sent. The caller closes the socket. -/
def responderHandshake (fd : UInt32) (count : IO.Ref Nat) : IO (Option Session) := do
  -- flight 1's offer, read field by field so a malformed one is refused at its byte;
  -- a stream that is not this protocol is refused at its first byte (§4.0)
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

/-- The initiator's half (§4.0): sends `offer ‖ len16(M1) ‖ M1` with fresh ephemerals,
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

-- ── transport messages and the frame stream (§4.0, §1.6) ──────────────────────

/-- One session's transport state. Writes are serialized by `writeLock` — encrypt and
write are one step under one lock, in nonce order (§6.11 (a′)); `cryptoLock` serializes
the two directions' calls into the shared C handle and is held only for one seal or
one open. `buf` is the decrypted frame stream not yet consumed (reader only). -/
structure SessionIO where
  fd : UInt32
  sess : Session
  binding : ByteArray
  writeLock : Std.Mutex Unit
  cryptoLock : Std.Mutex Unit
  sendClosed : IO.Ref Bool
  recvClosed : IO.Ref Bool
  /-- The session failed (a message that did not open, a malformed one, a failed seal):
  nothing more is sent on it. -/
  dead : IO.Ref Bool
  buf : IO.Ref ByteArray
  /-- Ciphertext bytes received so far, for §4.10(g) before establishment. -/
  bytesIn : IO.Ref Nat

def SessionIO.new (fd : UInt32) (sess : Session) (bytesIn : IO.Ref Nat) : IO SessionIO := do
  pure { fd, sess, binding := ← handshakeHash sess,
         writeLock := ← Std.Mutex.new (), cryptoLock := ← Std.Mutex.new (),
         sendClosed := ← IO.mkRef false, recvClosed := ← IO.mkRef false,
         dead := ← IO.mkRef false, buf := ← IO.mkRef ByteArray.empty, bytesIn }

/-- Seal one message (no lock taken here but the crypto one): `none` when the nonce
guard refuses or the library does. -/
def sealOne (sio : SessionIO) (ty : UInt8) (body : ByteArray) : IO (Option ByteArray) := do
  let next ← sio.cryptoLock.atomically (do counter sio.sess 1)
  if !nonceAllows next (ty == typeClose) then return none
  let t ← sio.cryptoLock.atomically (do sealMsg sio.sess ty body)
  if t.size == 0 then return none
  pure (some t)

/-- Send frame-stream bytes as `DATA` messages (each body ≤ 65,518 bytes), as ONE
locked step so two frames never interleave (§6.11 (a′)). `false` when nothing may be
sent: our `CLOSE` is out, the session is dead, or a seal failed (which kills it). -/
def sendStream (sio : SessionIO) (bytes : ByteArray) : IO Bool :=
  sio.writeLock.atomically do
    if (← sio.sendClosed.get) || (← sio.dead.get) then return false
    let mut out := ByteArray.empty
    let mut off := 0
    let mut first := true
    while first || off < bytes.size do
      first := false
      let n := min maxDataBody (bytes.size - off)
      match ← sealOne sio typeData (bytes.extract off (off + n)) with
      | none => sio.dead.set true; return false
      | some t => out := out ++ t
      off := off + n
    EntityCore.Net.tcpSendRaw sio.fd out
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
      EntityCore.Net.tcpSendRaw sio.fd t
      sio.sendClosed.set true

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

/-- Read and open one transport message, appending a `DATA` body to `buf`. -/
def pullMessage (sio : SessionIO) : IO Msg := do
  if ← sio.recvClosed.get then return .failed   -- anything after CLOSE
  let lenB ← recvCounted sio.fd 2 sio.bytesIn
  if lenB.size == 0 then return .eof
  if lenB.size != 2 then return .failed
  let len := readBe16 lenB
  if len < minCt then return .failed
  let ct ← recvCounted sio.fd len sio.bytesIn
  if ct.size != len then return .failed
  let pt ← sio.cryptoLock.atomically (do openMsg sio.sess ct)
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
so a `CLOSE` with nothing buffered is on a frame boundary. -/
partial def recvExact (sio : SessionIO) (n : Nat) (atBoundary : Bool) : IO Recv := do
  let b ← sio.buf.get
  if b.size ≥ n then
    sio.buf.set (b.extract n b.size)
    return .bytes (b.extract 0 n)
  match ← pullMessage sio with
  | .data => recvExact sio n atBoundary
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
  /-- §4.10(a): refused on the declared length, body unread. -/
  | tooLarge (declared : Nat)
  /-- The session failed: end it with no byte. -/
  | failed

def readFrame (sio : SessionIO) : IO FrameRead := do
  match ← recvExact sio 4 true with
  | .closed => pure .closed
  | .eof => pure .eof
  | .eofMidFrame => pure .truncated
  | .failed => pure .failed
  | .bytes hdr =>
    let len := (hdr[0]!.toNat <<< 24) ||| (hdr[1]!.toNat <<< 16)
             ||| (hdr[2]!.toNat <<< 8) ||| hdr[3]!.toNat
    if len > EntityCore.Wire.maxFrame then return .tooLarge len
    match ← recvExact sio len false with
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
