// SessionChannel.swift — the session layer on the wire (§4.0 0.8.3.26): the two flights of the
// key exchange, the transport messages `len16 ‖ ciphertext` that carry the §1.6 frame stream, and
// `CLOSE`. Every connection begins with the key exchange and nothing crosses it in the clear: this
// is the only way a frame reaches or leaves the peer. There is no plaintext mode.
//
// Every method here BLOCKS (raw socket I/O); callers run them on a dedicated thread
// (`onBlockingThread`). The read side is single-reader; the write side is serialized by one lock
// under which each message is encrypted and written, in nonce order (§6.11 (a′)).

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
    /// The largest `DATA` body one transport message carries: 65,535 − type byte − tag.
    static let maxDataBody = SessionSuite.maxCiphertext - 1 - 16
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

    func disarm() { lock.withLock { armed = false } }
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

/// One established session over one byte stream: the transport ciphers, the binding `h`, and
/// the frame stream reassembled from `DATA` bodies.
public final class SessionChannel: @unchecked Sendable {
    let socket: Socket
    /// The session's binding — the final handshake hash `h` (§4.0 *Keys*).
    public let binding: [UInt8]
    let budget: ByteBudget

    // Write side: one lock, under which each transport message is sealed and written.
    private let writeLock = NSLockBox()
    private var sendCipher: NoiseCipher
    private var closeSent = false

    // Read side: touched only by the single reader.
    private var recvCipher: NoiseCipher
    private var stream: [UInt8] = []
    private var streamStart = 0
    private var closeSeen = false

    init(socket: Socket, send: NoiseCipher, recv: NoiseCipher, binding: [UInt8], budget: ByteBudget) {
        self.socket = socket
        self.sendCipher = send
        self.recvCipher = recv
        self.binding = binding
        self.budget = budget
    }

    // MARK: - raw reads, charged against the pre-establishment budget

    /// Exactly `n` raw bytes. `.ended` on EOF before any byte, `.truncated` on EOF after some.
    enum Raw { case bytes([UInt8]); case ended; case truncated; case overBudget }

    static func readRaw(_ socket: Socket, _ n: Int, _ budget: ByteBudget) -> Raw {
        if n == 0 { return .bytes([]) }
        guard budget.charge(n) else { return .overBudget }
        let (b, got) = socket.readExact(n)
        guard let b else { return got == 0 ? .ended : .truncated }
        return .bytes(b)
    }

    static func len16(_ n: Int) -> [UInt8] { [UInt8((n >> 8) & 0xFF), UInt8(n & 0xFF)] }

    // MARK: - the key exchange (§4.0 *The flights*)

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
        return SessionChannel(socket: socket, send: send, recv: recv, binding: h, budget: budget)
    }

    /// The RESPONDER's side. `nil` = the session ended with no byte owed (a malformed flight 1,
    /// a stream that is not this protocol — refused at its first byte —, a wrong-length `M1`
    /// under a supported suite, a failed encapsulation-key check, an exhausted budget) or with
    /// `0xFF` already written (no offered suite is supported). On success flight 2's
    /// `0x00 ‖ len16(M2) ‖ M2` has been written; the caller sends the first frame next.
    static func respond(_ socket: Socket, budget: ByteBudget, entropy: SessionEntropy = .system) -> SessionChannel? {
        func byte() -> UInt8? {
            guard case let .bytes(b) = readRaw(socket, 1, budget) else { return nil }
            return b[0]
        }
        // "ECS" 0x01, byte by byte: a stream that is not this protocol is refused at its first byte.
        var offer: [UInt8] = []
        for want in SessionSuite.offerMagic {
            guard let b = byte(), b == want else { return nil }
            offer.append(b)
        }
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
            return SessionChannel(socket: socket, send: send, recv: recv, binding: h, budget: budget)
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

    // MARK: - transport: write side (§4.0, §6.11 (a′))

    /// Seal and write one transport message. Caller holds `writeLock`.
    private func writeMessageLocked(_ type: UInt8, _ body: ArraySlice<UInt8>) -> Bool {
        guard let ct = try? sendCipher.encrypt(ad: [], [type] + body) else { return false }
        return socket.writeAll(SessionChannel.len16(ct.count) + ct)
    }

    /// Write one §1.6 frame as `DATA` messages, atomically with respect to every other frame:
    /// the whole frame is encrypted and written under the one lock, in nonce order.
    /// `false` once `CLOSE` was sent in this direction, or on a dead transport.
    func writeFrame(_ envelopeBytes: [UInt8]) -> Bool {
        let framed = Wire.frame(envelopeBytes)
        return writeLock.withLock {
            guard !closeSent else { return false }
            var i = 0
            while i < framed.count {
                let end = min(i + SessionBounds.maxDataBody, framed.count)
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

    /// One transport message: `len16 ‖ ciphertext`, 17 ≤ length ≤ 65,535, empty AD, the
    /// per-direction nonce. Anything malformed — a short length, a failed tag, an unknown type,
    /// a `CLOSE` with a body — fails the session.
    private func readMessage() -> Message {
        if closeSeen { return .failed(.malformedMessage("data after CLOSE")) }
        let lp: [UInt8]
        switch SessionChannel.readRaw(socket, 2, budget) {
        case .bytes(let b): lp = b
        case .ended: return .ended
        case .truncated: return .failed(.malformedMessage("truncated length"))
        case .overBudget: return .failed(.boundExceeded("pre-establishment bytes"))
        }
        let len = (Int(lp[0]) << 8) | Int(lp[1])
        guard len >= SessionSuite.minCiphertext else { return .failed(.malformedMessage("ciphertext shorter than 17")) }
        let ct: [UInt8]
        switch SessionChannel.readRaw(socket, len, budget) {
        case .bytes(let b): ct = b
        case .ended, .truncated: return .failed(.malformedMessage("truncated message"))
        case .overBudget: return .failed(.boundExceeded("pre-establishment bytes"))
        }
        let pt: [UInt8]
        do { pt = try recvCipher.decrypt(ad: [], ct) } catch let e as SessionError { return .failed(e) } catch {
            return .failed(.decryptFailed)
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

    private var buffered: Int { stream.count - streamStart }

    private func compact() {
        if streamStart > 0 && streamStart * 2 >= stream.count {
            stream.removeFirst(streamStart)
            streamStart = 0
        }
    }

    /// Fill the frame-stream buffer to `n` bytes. `nil` when it was (`.closeReceived` is
    /// returned only at a frame boundary: a `CLOSE` with a partial frame buffered is malformed).
    private func fill(_ n: Int) -> ChannelRead? {
        while buffered < n {
            switch readMessage() {
            case .data(let body):
                stream += body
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
        let out = Array(stream[streamStart..<(streamStart + n)])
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
        guard len < Wire.maxFrame else { return .refused(.frameTooLarge, declared: len) }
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
                case .data(let body): stream += body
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

    /// End the transport (no byte).
    func close() { socket.close() }

    #if DEBUG
    /// Test-only: the nonce each direction will use next.
    var sendNonceForTesting: UInt64 { writeLock.withLock { sendCipher.n } }
    func setSendNonceForTesting(_ v: UInt64) { writeLock.withLock { sendCipher.setNonceForTesting(v) } }
    /// Test-only: write raw bytes beneath the session (a tamper, a malformed message).
    func writeRawForTesting(_ b: [UInt8]) -> Bool { writeLock.withLock { socket.writeAll(b) } }
    /// Test-only: the other end's CLOSE has been read.
    var sawCloseForTesting: Bool { closeSeen }
    /// Test-only: seal an arbitrary transport message (an unknown type, a CLOSE with a body).
    func writeMessageForTesting(type: UInt8, body: [UInt8]) -> Bool {
        writeLock.withLock { writeMessageLocked(type, body[...]) }
    }
    #endif
}
