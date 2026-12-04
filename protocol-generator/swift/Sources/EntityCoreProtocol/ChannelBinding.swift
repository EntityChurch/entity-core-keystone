// ChannelBinding.swift — the three registered channel bindings (core §4.0a, 0.8.3.27) this
// peer implements, each from its own document:
//
//   ecs    ENTITY-CHANNEL-ECS.md    the floor: Noise NN + ML-KEM-768, ChaCha20-Poly1305
//   tls13  ENTITY-CHANNEL-TLS13.md  TLS 1.3, X25519MLKEM768 only, RFC 9266 exporter
//   plain  ENTITY-CHANNEL-PLAIN.md  no protection: two random openings and len16 messages
//
// A binding is NAMED BY THE ADDRESS (§4.0a), never negotiated: a dialer speaks only the binding
// its address names, a listener serves the set its operator enabled, and nothing redials one
// binding over another. Above the channel every rule is the core's and runs unchanged; the core
// reads whether a binding is SECURE in exactly three places (§4.0): which request is
// unprotected (§4.2a), what a received CLOSE proves (§4.0 *Close* (3)), and §1.12's P-2/P-3/P-5.
//
// Every method that touches a stream BLOCKS; callers run it on a dedicated thread.

import Crypto
import CTLS13
#if canImport(Glibc)
import Glibc
#endif

/// A registered channel binding (§4.0a).
public enum ChannelBinding: String, Sendable, CaseIterable {
    case ecs, tls13, plain

    /// §4.0: a secure binding provides C-0..C-5; `plain` provides C-0 and C-5 only.
    public var secure: Bool { self != .plain }

    /// The largest `DATA` body one transport message carries (each document's §1).
    /// `ecs`: 65,535 − the 16-byte tag − the type byte. `tls13`/`plain`: 65,535 − the type byte.
    var maxDataBody: Int {
        switch self {
        case .ecs: return SessionSuite.maxCiphertext - 16 - 1
        case .tls13, .plain: return 0xFFFF - 1
        }
    }

    /// The smallest `len16` a transport message may carry: a sealed `ecs` message is at least
    /// the type byte plus the tag; a clear one at least the type byte (`1 ≤ len ≤ 65,535`).
    var minMessage: Int { self == .ecs ? SessionSuite.minCiphertext : 1 }

    /// The binding an address names, and the host:port it names it on. A textual form such as
    /// `tls13://h:p` is this tool's convention, not the protocol's (§4.0a); a bare `h:p` or
    /// `ecs://h:p` is `ecs`, as an address with no `channel` is.
    public static func parse(address: String) -> (binding: ChannelBinding, host: String, port: UInt16)? {
        var rest = Substring(address)
        var binding = ChannelBinding.ecs
        if let r = rest.range(of: "://") {
            guard let b = ChannelBinding(rawValue: String(rest[..<r.lowerBound])) else { return nil }
            binding = b
            rest = rest[r.upperBound...]
        }
        guard let colon = rest.lastIndex(of: ":"), let port = UInt16(rest[rest.index(after: colon)...]) else { return nil }
        let host = String(rest[..<colon])
        return (binding, host.isEmpty ? "127.0.0.1" : host, port)
    }
}

/// The ordered byte stream a channel's transport messages travel on: the TCP socket itself for
/// `ecs` and `plain`, the TLS application-data stream for `tls13`.
protocol ByteStream: AnyObject, Sendable {
    /// Exactly `n` bytes; `nil` on the end of the stream, with how many were read before it.
    func readExact(_ n: Int) -> (bytes: [UInt8]?, bytesRead: Int)
    func writeAll(_ bytes: [UInt8]) -> Bool
    /// Graceful end where the binding has one (TLS `close_notify`), then the transport's end.
    func finishGracefully()
    func close()
}

extension Socket: ByteStream {
    func finishGracefully() {}
}

// MARK: - plain (ENTITY-CHANNEL-PLAIN.md §2)

public enum PlainChannel {
    /// `"ECP" 0x01` — the initiator's opening prefix.
    static let magic: [UInt8] = [0x45, 0x43, 0x50, 0x01]
    static let label: [UInt8] = Array("entity-core-plain/1".utf8)

    /// The binding value: SHA-256("entity-core-plain/1" ‖ r_i ‖ r_r) (PLAIN §2).
    public static func bindingValue(ri: [UInt8], rr: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: label + ri + rr))
    }

    static func random32() -> [UInt8] {
        var g = SystemRandomNumberGenerator()
        return (0..<32).map { _ in UInt8.random(in: 0...255, using: &g) }
    }
}

// MARK: - tls13 (ENTITY-CHANNEL-TLS13.md)

/// The TLS errors that end a `tls13` connection before it is a channel.
public enum TLSChannelError: Error, Equatable, Sendable {
    case setup
    case handshake(String)
    /// TLS13 §2's post-handshake checks: `ec_tls_check`'s code (2 = not the hybrid group,
    /// 3 = ALPN, 4 = resumed, 5 = early data accepted, 1 = not TLS 1.3).
    case check(Int32)
    case exporter
    case transportClosed
    case boundExceeded
}

/// One OpenSSL context (`SSL_CTX`), shared by every connection of a listener or a dialer.
public final class TLSContext: @unchecked Sendable {
    let raw: OpaquePointer

    init(raw: OpaquePointer) { self.raw = raw }
    deinit { ec_tls_ctx_free(raw) }

    /// The binding's configuration (TLS13 §2), server or client.
    static func make(server: Bool) throws -> TLSContext {
        guard let c = ec_tls_ctx_new(server ? 1 : 0) else { throw TLSChannelError.setup }
        return TLSContext(raw: c)
    }

    /// The process's client context (one is enough: it keeps no session).
    static let client: TLSContext? = try? TLSContext.make(server: false)

    /// TEST HOOK: a context that departs from the binding (`ec_tls_ctx_new_custom`).
    static func custom(server: Bool, groups: String, alpn: [String]?, tickets: Bool = false,
                       earlyData: Bool = false, keylog: Bool = false) throws -> TLSContext {
        let wire: [UInt8] = (alpn ?? []).flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) }
        let c: OpaquePointer? = wire.withUnsafeBufferPointer { p in
            ec_tls_ctx_new_custom(server ? 1 : 0, groups, alpn == nil ? nil : p.baseAddress, wire.count,
                                  tickets ? 1 : 0, earlyData ? 1 : 0, keylog ? 1 : 0)
        }
        guard let c else { throw TLSChannelError.setup }
        return TLSContext(raw: c)
    }
}

/// A TLS 1.3 connection over a TCP socket, as an ordered byte stream of application data.
///
/// THE LOCKING (why memory BIOs, `ctls13.h`): `engineLock` guards every call into OpenSSL and
/// the queue of TLS bytes waiting to be sent; `sendLock` serializes writes to the socket. No
/// socket I/O happens under `engineLock`, so a writer blocked on a full socket never blocks the
/// reader from feeding what it received — the two-sided full-buffer deadlock a lock held
/// across `send()` would allow. TLS records reach the socket in the order OpenSSL produced
/// them: they are queued under `engineLock` and written, in queue order, under `sendLock`.
final class TLSStream: ByteStream, @unchecked Sendable {
    let socket: Socket
    let tls: OpaquePointer
    private let engineLock = NSLockBox()
    private let sendLock = NSLockBox()
    private var outQueue: [[UInt8]] = []
    private var freed = false
    // Reader-only state.
    private var plain: [UInt8] = []
    private var plainStart = 0
    private var ended = false
    /// §4.10 (g)'s budget, charged with every TLS byte read off the socket — the handshake's and,
    /// after it, every record's until establishment disarms it (TLS13 §1: counted from the
    /// first byte). `overBudget` is set when a charge failed, and the stream then ends.
    private var budget: ByteBudget?
    private(set) var overBudget = false

    /// The binding value and what was negotiated, read once after the checks pass.
    private(set) var exporter: [UInt8] = []
    private(set) var cipherName = ""
    private(set) var groupName = ""
    private(set) var hashName = ""

    private init(socket: Socket, tls: OpaquePointer) {
        self.socket = socket
        self.tls = tls
    }

    deinit { ec_tls_free(tls) }

    /// Move every TLS byte OpenSSL produced into the send queue. Caller holds `engineLock`.
    private func drainLocked() {
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        while ec_tls_out_pending(tls) > 0 {
            let n = buf.withUnsafeMutableBufferPointer { ec_tls_take_out(tls, $0.baseAddress, $0.count) }
            if n == 0 { break }
            outQueue.append(Array(buf[0..<n]))
        }
    }

    /// Write every queued TLS byte to the socket, in order.
    private func flush() -> Bool {
        sendLock.withLock {
            while true {
                let batch: [[UInt8]] = engineLock.withLock { let q = outQueue; outQueue = []; return q }
                if batch.isEmpty { return true }
                for b in batch where !socket.writeAll(b) { return false }
            }
        }
    }

    /// Run the handshake to completion, then TLS13 §2's checks, then the exporter. `prefix` is
    /// what a multi-binding listener already read off the socket to choose this binding.
    /// `budget` charges every received TLS byte against §4.10 (g) (TLS13 §1: the handshake
    /// counts from its first byte).
    /// `prepare` is a TEST HOOK, run on the connection before its first byte (a test offering a
    /// kept session, as a resuming client would).
    static func handshake(_ socket: Socket, context: TLSContext, prefix: [UInt8] = [],
                          budget: ByteBudget, prepare: ((OpaquePointer) -> Void)? = nil) throws -> TLSStream {
        guard let t = ec_tls_new(context.raw) else { throw TLSChannelError.setup }
        let s = TLSStream(socket: socket, tls: t)
        s.budget = budget
        prepare?(t)
        if !prefix.isEmpty {
            _ = prefix.withUnsafeBufferPointer { ec_tls_feed(t, $0.baseAddress, $0.count) }
        }
        while true {
            let r: Int32 = s.engineLock.withLock { let r = ec_tls_handshake(t); s.drainLocked(); return r }
            guard s.flush() else { throw TLSChannelError.transportClosed }
            if r == 1 { break }
            if r < 0 { throw TLSChannelError.handshake(String(cString: ec_tls_last_error(t))) }
            guard let got = socket.readSome(16 * 1024) else { throw TLSChannelError.transportClosed }
            guard budget.charge(got.count) else { throw TLSChannelError.boundExceeded }
            let ok: Int32 = s.engineLock.withLock { got.withUnsafeBufferPointer { ec_tls_feed(t, $0.baseAddress, $0.count) } }
            guard ok == 1 else { throw TLSChannelError.setup }
        }
        // A configured preference is not a verified outcome (TLS13 §2): read what was
        // negotiated and end the connection if it is not what the binding requires.
        let check: Int32 = s.engineLock.withLock { ec_tls_check(t) }
        guard check == 0 else { throw TLSChannelError.check(check) }
        var out = [UInt8](repeating: 0, count: 32)
        let ok: Int32 = s.engineLock.withLock { out.withUnsafeMutableBufferPointer { ec_tls_exporter(t, $0.baseAddress) } }
        guard ok == 1 else { throw TLSChannelError.exporter }
        s.exporter = out
        s.engineLock.withLock {
            s.cipherName = String(cString: ec_tls_cipher_name(t))
            s.groupName = String(cString: ec_tls_group_name(t))
            s.hashName = String(cString: ec_tls_hash_name(t))
        }
        return s
    }

    /// TEST HOOK: this connection's session (`SSL_get1_session`), for a test that offers it again.
    func engineSessionForTesting() -> UnsafeMutableRawPointer? { engineLock.withLock { ec_tls_get1_session(tls) } }

    /// TEST HOOK: the EXPORTER_SECRET a keylog context recorded.
    var exporterSecretHexForTesting: String { engineLock.withLock { String(cString: ec_tls_exporter_secret_hex(tls)) } }

    func readExact(_ n: Int) -> (bytes: [UInt8]?, bytesRead: Int) {
        var buf = [UInt8](repeating: 0, count: 16 * 1024)
        while plain.count - plainStart < n {
            if ended { return (nil, plain.count - plainStart) }
            let r: Int = engineLock.withLock {
                let r = buf.withUnsafeMutableBufferPointer { ec_tls_read(tls, $0.baseAddress, $0.count) }
                drainLocked()
                return r
            }
            // Post-handshake records OpenSSL answers (a KeyUpdate) are sent before reading on.
            _ = flush()
            if r > 0 {
                if plainStart > 0 && plainStart * 2 >= plain.count { plain.removeFirst(plainStart); plainStart = 0 }
                plain += buf[0..<r]
                continue
            }
            if r < 0 {
                // close_notify (-1) or a TLS failure (-2). `close_notify` is TLS's housekeeping;
                // whether the direction ended or was truncated is decided by CLOSE alone (§3).
                ended = true
                continue
            }
            guard let got = socket.readSome(16 * 1024) else { ended = true; continue }
            if let b = budget, !b.charge(got.count) { overBudget = true; ended = true; continue }
            let ok: Int32 = engineLock.withLock { got.withUnsafeBufferPointer { ec_tls_feed(tls, $0.baseAddress, $0.count) } }
            if ok != 1 { ended = true }
        }
        let out = Array(plain[plainStart..<(plainStart + n)])
        plainStart += n
        return (out, n)
    }

    func writeAll(_ bytes: [UInt8]) -> Bool {
        let ok: Int32 = engineLock.withLock {
            let r = bytes.withUnsafeBufferPointer { ec_tls_write(tls, $0.baseAddress, $0.count) }
            drainLocked()
            return r
        }
        guard ok == 1 else { return false }
        return flush()
    }

    /// TLS13 §3: after sending and receiving `CLOSE`, a peer sends `close_notify`.
    func finishGracefully() {
        engineLock.withLock { ec_tls_shutdown(tls); drainLocked() }
        _ = flush()
    }

    func close() { socket.close() }
}
