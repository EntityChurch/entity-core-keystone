// SessionChannel.swift — the channel on the wire (§4.0, §4.0a 0.8.3.27): each registered
// binding's exchange (ENTITY-CHANNEL-ECS.md §2, -TLS13.md §2, -PLAIN.md §2), the transport
// messages that carry the §1.6 frame stream, and `CLOSE`. Every connection begins with the
// exchange of the binding its address names; this is the only way a frame reaches or leaves the
// peer. Each binding protects and delimits a transport message its own way:
//
//   ecs    len16 ‖ ChaCha20-Poly1305(message)   on the socket          (ECS §3)
//   tls13  len16 ‖ message                      in TLS application data (TLS13 §3)
//   plain  len16 ‖ message                      on the socket          (PLAIN §2)
//
// Every method here BLOCKS (raw socket I/O); callers run them on a dedicated thread
// (`onBlockingThread`). The read side is single-reader; the write side is serialized by one lock
// under which each message is protected and written, in order (§6.11 (a′)).

#if canImport(Glibc)
import Glibc
#endif

/// The bounds §4.10 (e)–(h) and §4.0's drain deadline require to be finite and DECLARED. These
/// are this peer's declarations (values are the text's recommended ones where it gives one).
public enum SessionBounds {
    /// (e) Concurrent sessions whose initiator is not yet authenticated. As the bound is reached
    /// the OLDEST such session is dropped (closed with no byte).
    public static let maxUnauthenticatedSessions = 256
    /// (f) Time from accept to a verified `authenticate`: 10 s (RECOMMENDED).
    public static let authenticateDeadlineMs: UInt64 = 10_000
    /// (g) Bytes received before establishment: 64 KiB (RECOMMENDED).
    public static let maxPreEstablishmentBytes = 64 * 1024
    /// (h) Handshakes begun per second, all sources together (`connect:renew` counts too).
    public static let maxHandshakesPerSecond = 1000
    /// §4.0 *Close*: a drain is cut off after this deadline: 30 s (RECOMMENDED).
    public static let drainDeadlineMs: UInt64 = 30_000
    /// `ecs`'s largest `DATA` body (ECS §1): 65,535 − the type byte − the tag. Each binding
    /// declares its own (`ChannelBinding.maxDataBody`).
    static let maxDataBody = ChannelBinding.ecs.maxDataBody
}

/// A byte budget for everything read before establishment (§4.10 (g)). Exceeding it ends the
/// session with no byte. Disarmed once the session is established.
final class ByteBudget: @unchecked Sendable {
    private let lock = NSLockBox()
    private var armed: Bool
    private var used = 0
    let limit: Int

    init(limit: Int = SessionBounds.maxPreEstablishmentBytes, armed: Bool = true) {
        self.limit = limit
        self.armed = armed
    }

    /// Charge `n` bytes; `false` when the charge exceeds the limit while armed.
    func charge(_ n: Int) -> Bool {
        lock.withLock {
            guard armed else { return true }
            used += n
            return used <= limit
        }
    }

    /// Set the count to `total` — the `tls13` channel's, which counts the TLS records' bytes up to
    /// a position in their plaintext rather than by charges; `false` past the limit while armed.
    func settle(to total: Int) -> Bool {
        lock.withLock {
            guard armed else { return true }
            used = total
            return used <= limit
        }
    }

    func disarm() { lock.withLock { armed = false } }

    var isArmed: Bool { lock.withLock { armed } }

    /// Bytes charged while armed (read by tests).
    var usedBytes: Int { lock.withLock { used } }
}

/// What one frame read observed (the session's analogue of a socket read, §1.6 inside §4.0).
enum ChannelRead: Sendable {
    /// A complete §1.6 frame payload.
    case frame([UInt8])
    /// The other end sent `CLOSE` at a frame boundary: its direction is closed (§4.0 *Close*).
    case closeReceived
    /// The transport ended without `CLOSE` — truncated (§4.0 (4)).
    case ended
    /// The transport ended without `CLOSE` with a PARTIAL frame buffered: it ended mid-frame
    /// at a transport-message boundary (0.8.3.26 CORE-PREADMISSION-REFUSAL-1 (a2)). Our write
    /// side may still be open, so (a2)'s best-effort `400 invalid_request` is reachable.
    case endedMidFrame
    /// A message failed to decrypt or was malformed, or a bound was exceeded: the session ends
    /// with no byte sent (§4.0).
    case failed(SessionError)
    /// A frame refused at its length prefix (§4.10(a)): the prefix completed, the stream is
    /// still synchronized, and `declared` bytes follow.
    case refused(CodecError, declared: Int)
}

/// One established channel over one byte stream: the binding it runs, its binding value, its
/// protection (the `ecs` ciphers, or none where the stream itself is TLS or nothing protects),
/// and the frame stream reassembled from `DATA` bodies.
public final class SessionChannel: @unchecked Sendable {
    /// The TCP socket beneath the binding.
    let socket: Socket
    /// What transport messages are read from and written to: the socket for `ecs` and
    /// `plain`, the TLS application-data stream for `tls13`.
    let stream: ByteStream
    /// The registered binding this channel runs (§4.0a).
    public let channel: ChannelBinding
    /// The binding value (§4.0 C-0): `h` for `ecs`, the RFC 9266 exporter for `tls13`,
    /// SHA-256 over both openings for `plain`. Each session proof signs it.
    public let binding: [UInt8]
    /// `system/connection.parameters.suite` (§3.13): the binding's own suite or cipher suite.
    /// `nil` for `plain`, which has none.
    public let suite: String?
    /// §4.10 (g)'s pre-establishment budget, disarmed at establishment.
    let budget: ByteBudget
    /// What `readMessage` charges. §4.10 (g) counts "every byte of the session's input from its
    /// first": for `ecs` and `plain` the transport messages ARE the input, so they are charged
    /// here; for `tls13` the input is TLS records, which `TLSStream` counts as it reads them off
    /// the socket (`judgeFirstFrame` settles the budget from its count) — so the plaintext is NOT
    /// charged a second time. BEFORE (K-30 reconciliation):
    /// `tls13` charged its handshake from the first byte but, after it, only the plaintext,
    /// so every record's header and tag (and any record carrying no application data) went
    /// uncounted until establishment.
    private let readBudget: ByteBudget
    /// What a transport message's BODY is read under: nothing. Past its length prefix a message
    /// is read whole (it is bounded at 65,535) and judged against §4.10 (g) after it is opened —
    /// only then is it known how much of it lies before the first frame's end (P4).
    private let uncounted = ByteBudget(armed: false)

    // §4.10 (g) after the exchange (PROPOSAL-POST-0.8.3.42-A P4, §4.2): the input is counted "up
    // to the end of the session's first `authenticate` frame, what follows it being judged after
    // that `authenticate` is decided". So the count stops at that frame's end, inside the
    // transport message (or TLS record) that carries it: the content bytes behind it — the
    // pipelined frames — are not counted, and they are not read as frames until `readFrame` is
    // called again, which the connection does only once the `authenticate` is decided. BEFORE
    // (until 2026-12-02): every transport message was charged whole (`tls13`: every raw socket
    // read), so an `authenticate` whose tail shared a message with the start of a large frame
    // ended the session unanswered.
    /// Still counting: the first frame's end not yet read (and the budget still armed — it is
    /// disarmed at establishment).
    private var counting: Bool
    /// The first frame's 4-byte length prefix, as it arrives.
    private var firstHead: [UInt8] = []
    /// Frame-stream bytes received (`DATA` bodies), and bytes read off `stream` (transport
    /// messages, length prefixes included) — both only while counting.
    private var frameIn = 0
    private var streamIn = 0
    /// `tls13` only: the rest of a `DATA` message whose first part was handed out at the first
    /// frame's end (K-02b-3 below), read — uncounted — on the next `readMessage`.
    private var dataRemaining = 0

    // Write side: one lock, under which each transport message is protected and written.
    private let writeLock = NSLockBox()
    private var sendCipher: NoiseCipher?
    private var closeSent = false

    // Read side: touched only by the single reader.
    private var recvCipher: NoiseCipher?
    private var frameBuf: [UInt8] = []
    private var streamStart = 0
    private var closeSeen = false

    init(socket: Socket, stream: ByteStream? = nil, channel: ChannelBinding = .ecs,
         send: NoiseCipher?, recv: NoiseCipher?, binding: [UInt8], suite: String? = SessionSuite.name,
         budget: ByteBudget) {
        self.socket = socket
        self.stream = stream ?? socket
        self.channel = channel
        self.sendCipher = send
        self.recvCipher = recv
        self.binding = binding
        self.suite = suite
        self.budget = budget
        self.readBudget = stream is TLSStream ? ByteBudget(armed: false) : budget
        self.counting = budget.isArmed
    }

    /// The `tls13` stream ended because its socket input passed §4.10 (g)'s budget.
    private var streamOverBudget: Bool { (stream as? TLSStream)?.overBudget ?? false }

    // MARK: - raw reads, charged against the pre-establishment budget

    /// Exactly `n` raw bytes. `.ended` on EOF before any byte, `.truncated` on EOF after some.
    enum Raw { case bytes([UInt8]); case ended; case truncated; case overBudget }

    static func readRaw(_ socket: ByteStream, _ n: Int, _ budget: ByteBudget) -> Raw {
        if n == 0 { return .bytes([]) }
        guard budget.charge(n) else { return .overBudget }
        let (b, got) = socket.readExact(n)
        guard let b else { return got == 0 ? .ended : .truncated }
        return .bytes(b)
    }

    static func len16(_ n: Int) -> [UInt8] { [UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)] }

    // MARK: - ecs: the key exchange (ENTITY-CHANNEL-ECS.md §2)

    /// The INITIATOR's side. Offers the one suite (never narrowed, never reordered), sends
    /// `offer ‖ len16(M1) ‖ M1`, and aborts on anything but `0x00 ‖ len16(M2) ‖ M2` with an `M2`
    /// that processes completely — a retry byte (a one-suite offer has no `offer[k]` to retry
    /// under), `0xFF`, or any other byte.
    static func initiate(_ socket: Socket, entropy: SessionEntropy = .system) throws -> SessionChannel {
        let offer = SessionSuite.encodeOffer([SessionSuite.name])
        let hs = NoiseHandshake(role: .initiator, prologue: SessionSuite.prologue(offer: offer), entropy: entropy)
        let m1 = try hs.writeM1()
        guard socket.writeAll(offer + len16(m1.count) + m1) else { throw SessionError.transportClosed }
        let budget = ByteBudget(armed: false)
        guard case let .bytes(first) = readRaw(socket, 1, budget) else { throw SessionError.transportClosed }
        guard first[0] == SessionSuite.continueByte else { throw SessionError.refusedByResponder }
        guard case let .bytes(lp) = readRaw(socket, 2, budget) else { throw SessionError.transportClosed }
        let mlen = (Int(lp[0]) << 8) | Int(lp[1])
        guard mlen == SessionSuite.m2Length else { throw SessionError.handshakeFailed("M2 length") }
        guard case let .bytes(m2) = readRaw(socket, mlen, budget) else { throw SessionError.transportClosed }
        try hs.readM2(m2)
        let (send, recv, h) = hs.split()
        return SessionChannel(socket: socket, channel: .ecs, send: send, recv: recv, binding: h, budget: budget)
    }

    /// The initiator's side of the binding `binding` names (§4.0a: the address names it; nothing
    /// is negotiated, and a failure is never redialed over another binding — PLAIN §4 rule 2).
    static func initiate(_ socket: Socket, binding: ChannelBinding) throws -> SessionChannel {
        switch binding {
        case .ecs: return try initiate(socket)
        case .plain: return try initiatePlain(socket)
        case .tls13: return try initiateTLS(socket)
        }
    }

    /// The RESPONDER's side, for a listener that serves `serving` (§4.0a: a listener MAY serve
    /// several bindings on one port). It tells them apart by their first bytes — `0x16` is TLS,
    /// and `"ECS"` / `"ECP"` differ at the third — checking each byte as it arrives and closing
    /// at the FIRST that fits no binding it serves, without waiting for a whole opening (§4.0a,
    /// PLAIN §2). `plain` is served only if the operator enabled it (PLAIN §4 rule 3).
    ///
    /// `nil` = the session ended with no byte owed (a malformed opening, a stream that is not a
    /// served protocol, a failed exchange, an exhausted budget) or with `0xFF` already written
    /// (`ecs`: no offered suite is supported). On success the binding's own reply has been
    /// written; the caller sends the first frame next.
    static func respond(_ socket: Socket, budget: ByteBudget, serving: Set<ChannelBinding> = [.ecs],
                        tls: TLSContext? = nil, entropy: SessionEntropy = .system) -> SessionChannel? {
        func byte() -> UInt8? {
            guard case let .bytes(b) = readRaw(socket, 1, budget) else { return nil }
            return b[0]
        }
        guard let b0 = byte() else { return nil }
        if b0 == 0x16 {
            guard serving.contains(.tls13), let ctx = tls else { return nil }
            return respondTLS(socket, context: ctx, prefix: [b0], budget: budget)
        }
        guard b0 == 0x45, serving.contains(.ecs) || serving.contains(.plain) else { return nil }
        guard let b1 = byte(), b1 == 0x43 else { return nil }
        guard let b2 = byte() else { return nil }
        if b2 == 0x53, serving.contains(.ecs) { return respondECS(socket, budget: budget, entropy: entropy) }
        if b2 == 0x50, serving.contains(.plain) { return respondPlain(socket, budget: budget) }
        return nil
    }

    /// `ecs`'s responder after `"ECS"`: the version byte, the offer, `M1`, and flight 2.
    static func respondECS(_ socket: Socket, budget: ByteBudget, entropy: SessionEntropy) -> SessionChannel? {
        func byte() -> UInt8? {
            guard case let .bytes(b) = readRaw(socket, 1, budget) else { return nil }
            return b[0]
        }
        // "ECS" 0x01: the version byte is never negotiated.
        guard let v = byte(), v == SessionSuite.offerMagic[3] else { return nil }
        var offer: [UInt8] = SessionSuite.offerMagic
        guard let n = byte(), n >= 1, n <= 16 else { return nil }
        offer.append(n)
        var names: [[UInt8]] = []
        for _ in 0..<Int(n) {
            guard let len = byte(), len >= 1, len <= 64 else { return nil }
            guard case let .bytes(name) = readRaw(socket, Int(len), budget) else { return nil }
            guard SessionSuite.nameIsWellFormed(name), !names.contains(name) else { return nil }
            offer.append(len)
            offer += name
            names.append(name)
        }
        let suite = Array(SessionSuite.name.utf8)
        // The responder selects the first offered suite it supports.
        let chosen = names.firstIndex(of: suite)

        func readM1(exact: Bool) -> [UInt8]? {
            guard case let .bytes(lp) = readRaw(socket, 2, budget) else { return nil }
            let mlen = (Int(lp[0]) << 8) | Int(lp[1])
            if exact && mlen != SessionSuite.m1Length { return nil }
            guard case let .bytes(m1) = readRaw(socket, mlen, budget) else { return nil }
            return m1
        }
        func complete(prologue: [UInt8], m1: [UInt8]) -> SessionChannel? {
            let hs = NoiseHandshake(role: .responder, prologue: prologue, entropy: entropy)
            do {
                try hs.readM1(m1)
                let m2 = try hs.writeM2()
                guard socket.writeAll([SessionSuite.continueByte] + len16(m2.count) + m2) else { return nil }
            } catch {
                return nil
            }
            let (send, recv, h) = hs.split()
            return SessionChannel(socket: socket, channel: .ecs, send: send, recv: recv, binding: h, budget: budget)
        }

        if chosen == 0 {
            // An `M1` of the wrong length under a supported offer[0] is a malformed flight 1.
            guard let m1 = readM1(exact: true) else { return nil }
            return complete(prologue: SessionSuite.prologue(offer: offer), m1: m1)
        }
        // Under an unsupported offer[0], skip `M1` by its len16 and answer a retry or 0xFF.
        guard readM1(exact: false) != nil else { return nil }
        guard let k = chosen else {
            _ = socket.writeAll([SessionSuite.refuseByte])
            return nil
        }
        let kb = UInt8(k)
        guard socket.writeAll([kb]) else { return nil }
        // After a retry: `len16(M1′) ‖ M1′`, fresh ephemerals, prologue `P ‖ k`.
        guard let m1 = readM1(exact: true) else { return nil }
        return complete(prologue: SessionSuite.prologue(offer: offer, retry: kb), m1: m1)
    }

    // MARK: - plain (ENTITY-CHANNEL-PLAIN.md §2)

    /// The INITIATOR's side of `plain`: `"ECP" 0x01 ‖ r_i`, then `0x00 ‖ r_r`; anything else
    /// (a responder that does not accept `plain` closes with no byte) ends the dial. The
    /// binding value is SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r).
    static func initiatePlain(_ socket: Socket, ri: [UInt8] = PlainChannel.random32()) throws -> SessionChannel {
        guard socket.writeAll(PlainChannel.magic + ri) else { throw SessionError.transportClosed }
        let budget = ByteBudget(armed: false)
        guard case let .bytes(first) = readRaw(socket, 1, budget) else { throw SessionError.refusedByResponder }
        guard first[0] == 0x00 else { throw SessionError.refusedByResponder }
        guard case let .bytes(rr) = readRaw(socket, 32, budget) else { throw SessionError.transportClosed }
        return SessionChannel(socket: socket, channel: .plain, send: nil, recv: nil,
                              binding: PlainChannel.bindingValue(ri: ri, rr: rr), suite: nil, budget: budget)
    }

    /// `plain`'s responder after `"ECP"`: the version byte and `r_i`, then `0x00 ‖ r_r`. The
    /// channel is established when the opening is sent.
    static func respondPlain(_ socket: Socket, budget: ByteBudget,
                             rr: [UInt8] = PlainChannel.random32()) -> SessionChannel? {
        guard case let .bytes(v) = readRaw(socket, 1, budget), v[0] == PlainChannel.magic[3] else { return nil }
        guard case let .bytes(ri) = readRaw(socket, 32, budget) else { return nil }
        guard socket.writeAll([0x00] + rr) else { return nil }
        return SessionChannel(socket: socket, channel: .plain, send: nil, recv: nil,
                              binding: PlainChannel.bindingValue(ri: ri, rr: rr), suite: nil, budget: budget)
    }

    // MARK: - tls13 (ENTITY-CHANNEL-TLS13.md §2–§4)

    /// The INITIATOR's side of `tls13`: a full TLS 1.3 handshake under the binding's client
    /// configuration, TLS13 §2's checks on what was negotiated, and the exporter as the binding
    /// value. Any failure ends the connection.
    static func initiateTLS(_ socket: Socket, context: TLSContext? = nil) throws -> SessionChannel {
        guard let ctx = context ?? TLSContext.client else { throw TLSChannelError.setup }
        let budget = ByteBudget(armed: false)
        let t = try TLSStream.handshake(socket, context: ctx, budget: budget)
        return SessionChannel(socket: socket, stream: t, channel: .tls13, send: nil, recv: nil,
                              binding: t.exporter, suite: t.cipherName, budget: budget)
    }

    /// `tls13`'s responder, `prefix` being the bytes the listener read to choose it.
    static func respondTLS(_ socket: Socket, context: TLSContext, prefix: [UInt8], budget: ByteBudget) -> SessionChannel? {
        guard let t = try? TLSStream.handshake(socket, context: context, prefix: prefix, budget: budget) else { return nil }
        return SessionChannel(socket: socket, stream: t, channel: .tls13, send: nil, recv: nil,
                              binding: t.exporter, suite: t.cipherName, budget: budget)
    }

    // MARK: - transport: write side (§4.0, §6.11 (a′))

    /// Protect and write one transport message. Caller holds `writeLock`. `ecs` seals it;
    /// `tls13` and `plain` carry it as it is (TLS protects it, or nothing does).
    private func writeMessageLocked(_ type: UInt8, _ body: ArraySlice<UInt8>) -> Bool {
        let message = [type] + body
        let wire: [UInt8]
        if sendCipher != nil {
            guard let ct = try? sendCipher!.encrypt(ad: [], message) else { return false }
            wire = ct
        } else {
            wire = message
        }
        return stream.writeAll(SessionChannel.len16(wire.count) + wire)
    }

    /// Write one §1.6 frame as `DATA` messages, atomically with respect to every other frame:
    /// the whole frame is protected and written under the one lock, in order. Split to the
    /// binding's largest `DATA` body (§4.0 C-5). `false` once `CLOSE` was sent in this
    /// direction, or on a dead transport.
    func writeFrame(_ envelopeBytes: [UInt8]) -> Bool {
        let framed = Wire.frame(envelopeBytes)
        let maxBody = channel.maxDataBody
        return writeLock.withLock {
            guard !closeSent else { return false }
            var i = 0
            while i < framed.count {
                let end = min(i + maxBody, framed.count)
                guard writeMessageLocked(SessionSuite.typeData, framed[i..<end]) else { return false }
                i = end
            }
            return true
        }
    }

    /// Send `CLOSE` (§4.0 *Close* (2)): this direction is closed; nothing follows it.
    @discardableResult
    func writeClose() -> Bool {
        writeLock.withLock {
            guard !closeSent else { return false }
            closeSent = true
            return writeMessageLocked(SessionSuite.typeClose, [])
        }
    }

    var hasSentClose: Bool { writeLock.withLock { closeSent } }

    // MARK: - transport: read side

    private enum Message { case data([UInt8]); case close; case ended; case failed(SessionError) }

    /// One transport message: `len16 ‖ X`, `X` at least the binding's minimum (17 for `ecs`'s
    /// ciphertext, 1 otherwise) and at most 65,535, opened under the per-direction nonce for
    /// `ecs`. Anything malformed — a short length, a failed tag, an unknown type, a `CLOSE`
    /// with a body — fails the session.
    private func readMessage() -> Message {
        if dataRemaining > 0 {
            let n = dataRemaining
            dataRemaining = 0
            switch SessionChannel.readRaw(stream, n, uncounted) {
            case .bytes(let b): return .data(b)
            default: return .failed(.malformedMessage("truncated message"))
            }
        }
        if closeSeen { return .failed(.malformedMessage("data after CLOSE")) }
        // While counting, the length prefix is charged before it is read: the first frame's end
        // lies past it (a `DATA` type byte and a body byte at least), so a prefix over the bound
        // puts that end over it too.
        let start = streamIn
        let lp: [UInt8]
        switch SessionChannel.readRaw(stream, 2, readBudget) {
        case .bytes(let b): lp = b
        case .ended where streamOverBudget, .truncated where streamOverBudget:
            return .failed(.boundExceeded("pre-establishment bytes"))
        case .ended: return .ended
        case .truncated: return .failed(.malformedMessage("truncated length"))
        case .overBudget: return .failed(.boundExceeded("pre-establishment bytes"))
        }
        let len = (Int(lp[0]) << 8) | Int(lp[1])
        guard len >= channel.minMessage else { return .failed(.malformedMessage("transport message too short")) }
        if counting && budget.isArmed, let tls = stream as? TLSStream {
            return readCountedTLSMessage(tls, start: start, length: len)
        }
        let ct: [UInt8]
        switch SessionChannel.readRaw(stream, len, uncounted) {
        case .bytes(let b): ct = b
        case .ended where streamOverBudget, .truncated where streamOverBudget:
            return .failed(.boundExceeded("pre-establishment bytes"))
        case .ended, .truncated: return .failed(.malformedMessage("truncated message"))
        case .overBudget: return .failed(.boundExceeded("pre-establishment bytes"))
        }
        let pt: [UInt8]
        if recvCipher != nil {
            do { pt = try recvCipher!.decrypt(ad: [], ct) } catch let e as SessionError { return .failed(e) } catch {
                return .failed(.decryptFailed)
            }
        } else {
            pt = ct
        }
        if counting && budget.isArmed && !judgeFirstFrame(messageStart: start, length: len, plaintext: pt) {
            return .failed(.boundExceeded("pre-establishment bytes"))
        }
        guard let type = pt.first else { return .failed(.malformedMessage("empty plaintext")) }
        switch type {
        case SessionSuite.typeData:
            return .data(Array(pt.dropFirst()))
        case SessionSuite.typeClose:
            guard pt.count == 1 else { return .failed(.malformedMessage("CLOSE with a body")) }
            closeSeen = true
            return .close
        default:
            return .failed(.malformedMessage("unknown message type"))
        }
    }

    // §4.2 (PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-3): "until then [the `authenticate` is
    // decided] holds no input past the transport message that carries the `authenticate`'s last
    // byte, which it reads whole, as its binding requires". `ecs` and `plain` read each `len16`
    // message exactly (`Socket.readExact`, unbuffered) and `readFrame` stops at the message that
    // completes the frame, so nothing past it is read. `tls13`'s `len16 ‖ message` is NOT what the
    // binding reads whole: a 65,537-byte message spans five TLS records, and the record is the
    // unit TLS opens. So while counting, a `tls13` message is read record by record, and once the
    // first frame's end is in, the rest of the message is left on the socket (`dataRemaining`)
    // until `readFrame` is called again — after the decision. BEFORE (until 2026-12-02): the
    // whole `len16` message was read, up to four records past the one carrying the frame's end.

    /// A `tls13` transport message read while counting: its body a record's plaintext at a time
    /// (`TLSStream.readSome`), stopping at the first frame's end if that falls inside it.
    private func readCountedTLSMessage(_ tls: TLSStream, start: Int, length len: Int) -> Message {
        var pt: [UInt8] = []
        while pt.count < len {
            guard let chunk = tls.readSome(len - pt.count) else {
                return .failed(tls.overBudget ? .boundExceeded("pre-establishment bytes") : .malformedMessage("truncated message"))
            }
            pt += chunk
            if pt.first == SessionSuite.typeData && firstFrameEnds(within: pt.dropFirst()) { break }
        }
        if !judgeFirstFrame(messageStart: start, length: pt.count, plaintext: pt) {
            return .failed(.boundExceeded("pre-establishment bytes"))
        }
        guard let type = pt.first else { return .failed(.malformedMessage("empty plaintext")) }
        switch type {
        case SessionSuite.typeData:
            dataRemaining = len - pt.count
            return .data(Array(pt.dropFirst()))
        case SessionSuite.typeClose:
            guard pt.count == 1 else { return .failed(.malformedMessage("CLOSE with a body")) }
            closeSeen = true
            return .close
        default:
            return .failed(.malformedMessage("unknown message type"))
        }
    }

    /// Whether the first frame's end lies within `body`, the `DATA` body read so far of a message
    /// not yet judged (`judgeFirstFrame` has seen every message before it).
    private func firstFrameEnds(within body: ArraySlice<UInt8>) -> Bool {
        let head = firstHead + body.prefix(4 - firstHead.count)
        guard head.count == 4 else { return false }
        let declared = (Int(head[0]) << 24) | (Int(head[1]) << 16) | (Int(head[2]) << 8) | Int(head[3])
        return 4 + declared <= frameIn + body.count
    }

    /// DRAFT 6 (K-02c-2): "counting through the last byte of the session's first `authenticate`
    /// and the protection that follows it in the unit its binding reads whole, and none of the
    /// bytes that unit carries after it" — tls13: `inputCount(throughPlain:)` takes the carrying
    /// record whole less its plaintext after the frame's end, so a later message's `len16 ‖ type`
    /// or a whole `CLOSE` in that record is given back (held since DRAFT 3; `Draft6Tests.testK1…`).
    /// §4.10 (g) for one transport message read while counting (P4): `false` when the input up
    /// to the first frame's end — or, while that end is not yet in, all of it — is past the
    /// bound. The message is counted whole (its length prefix, its type byte, its tag) except
    /// the content behind the first frame's end, which is what is pipelined behind it. When the
    /// end is in this message, counting stops: nothing after it is counted, before establishment
    /// or after (establishment disarms the budget in any case).
    private func judgeFirstFrame(messageStart: Int, length: Int, plaintext pt: [UInt8]) -> Bool {
        streamIn = messageStart + 2 + length
        var past = 0   // content bytes in this message behind the first frame's end
        var reached = false
        if pt.first == SessionSuite.typeData {
            let body = pt.count - 1
            if firstHead.count < 4 { firstHead += pt.dropFirst().prefix(4 - firstHead.count) }
            frameIn += body
            if firstHead.count == 4 {
                let declared = (Int(firstHead[0]) << 24) | (Int(firstHead[1]) << 16) | (Int(firstHead[2]) << 8) | Int(firstHead[3])
                let end = 4 + declared
                if end <= frameIn { past = frameIn - end; reached = true }
            }
        }
        let ok: Bool
        if let tls = stream as? TLSStream {
            // The input is TLS records: what they carry up to this position in their plaintext.
            ok = budget.settle(to: tls.inputCount(throughPlain: streamIn - past))
            if reached { tls.stopCounting() }
        } else {
            // The input is these transport messages; the length prefix is already charged.
            ok = readBudget.charge(length - past)
        }
        if reached {
            counting = false
            budget.disarm()
        }
        return ok
    }

    private var buffered: Int { frameBuf.count - streamStart }

    private func compact() {
        if streamStart > 0 && streamStart * 2 >= frameBuf.count {
            frameBuf.removeFirst(streamStart)
            streamStart = 0
        }
    }

    /// Fill the frame-stream buffer to `n` bytes. `nil` when it was (`.closeReceived` is
    /// returned only at a frame boundary: a `CLOSE` with a partial frame buffered is malformed).
    private func fill(_ n: Int) -> ChannelRead? {
        while buffered < n {
            switch readMessage() {
            case .data(let body):
                frameBuf += body
            case .close:
                return buffered == 0 ? .closeReceived : .failed(.malformedMessage("CLOSE not on a frame boundary"))
            case .ended:
                return buffered == 0 ? .ended : .endedMidFrame
            case .failed(let e):
                return .failed(e)
            }
        }
        return nil
    }

    private func take(_ n: Int) -> [UInt8] {
        let out = Array(frameBuf[streamStart..<(streamStart + n)])
        streamStart += n
        compact()
        return out
    }

    /// Read one §1.6 frame from the session's frame stream. A frame whose length prefix names
    /// §4.10(a)'s maximum or more is refused at the prefix, before its body is buffered.
    func readFrame() -> ChannelRead {
        if let r = fill(4) { return r }
        let prefix = take(4)
        let len = (Int(prefix[0]) << 24) | (Int(prefix[1]) << 16) | (Int(prefix[2]) << 8) | Int(prefix[3])
        guard len <= Wire.maxFrame else { return .refused(.frameTooLarge, declared: len) }
        if let r = fill(len) {
            if case .closeReceived = r { return .failed(.malformedMessage("CLOSE not on a frame boundary")) }
            // The prefix is consumed, so an end here is mid-frame even with nothing buffered.
            if case .ended = r { return .endedMidFrame }
            return r
        }
        return .frame(take(len))
    }

    /// Read and DISCARD `n` frame-stream bytes, never holding more than one message's worth —
    /// §4.10(a)'s allocation bound still binds a body already refused. `false` if the session
    /// did not deliver them.
    func discard(_ n: Int) -> Bool {
        var left = n
        while left > 0 {
            if buffered == 0 {
                switch readMessage() {
                case .data(let body): frameBuf += body
                default: return false
                }
            }
            let k = min(left, buffered)
            streamStart += k
            left -= k
            compact()
        }
        return true
    }

    /// A refused `authenticate`'s drain (§4.2, PROPOSAL-POST-0.8.3.42-A DRAFT 5, K-02b-4): read
    /// transport messages and DISCARD them — no frame is assembled, so no frame's declared size
    /// (§4.10(a)) and no undecodable frame can end it, and nothing is held past the one message
    /// being opened. §4.10(g) has stopped counting (the first frame's end is in). Returns at the
    /// other end's `CLOSE` (`.closeReceived`, wherever it falls), the transport's end, or a
    /// message that fails; the drain deadline is the caller's, and ends the transport under it.
    /// DRAFT 6 (K-02c-3) names those three, the deadline and §4.10(e)'s eviction (which shuts the
    /// socket under this read) as the whole list; `Draft6Tests.testD3…` pins the end AT the CLOSE.
    func drain() -> ChannelRead {
        frameBuf = []
        streamStart = 0
        while true {
            switch readMessage() {
            case .data: continue
            case .close: return .closeReceived
            case .ended: return .ended
            case .failed(let e): return .failed(e)
            }
        }
    }

    /// End the transport. After sending and receiving `CLOSE`, a `tls13` channel sends
    /// `close_notify` first (TLS13 §3); otherwise no byte follows.
    func close() {
        if hasSentClose && closeSeen { stream.finishGracefully() }
        stream.close()
    }

    #if DEBUG
    /// Test-only: the nonce each direction will use next (`ecs` only; 0 elsewhere).
    var sendNonceForTesting: UInt64 { writeLock.withLock { sendCipher?.n ?? 0 } }
    func setSendNonceForTesting(_ v: UInt64) { writeLock.withLock { sendCipher?.setNonceForTesting(v) } }
    /// Test-only: write raw bytes beneath the session (a tamper, a malformed message).
    func writeRawForTesting(_ b: [UInt8]) -> Bool { writeLock.withLock { socket.writeAll(b) } }
    /// Test-only: write raw bytes on the message stream (inside TLS for `tls13`).
    func writeStreamForTesting(_ b: [UInt8]) -> Bool { writeLock.withLock { stream.writeAll(b) } }
    /// Test-only: the other end's CLOSE has been read.
    var sawCloseForTesting: Bool { closeSeen }
    /// Test-only: protect an arbitrary transport message (an unknown type, a CLOSE with a body).
    func writeMessageForTesting(type: UInt8, body: [UInt8]) -> Bool {
        writeLock.withLock { writeMessageLocked(type, body[...]) }
    }
    #endif
}
