// Socket.swift — minimal blocking POSIX TCP socket wrapper (loopback).
//
// Zero-dependency raw sockets via Glibc (no SwiftNIO — the profile minimizes
// deps; SwiftNIO is a heavy transitive tree and the core peer needs only
// loopback request/response). Blocking read/write; the async transport layer
// (Transport.swift) drives these from dedicated Tasks so blocking I/O does not
// stall the cooperative pool. TCP_NODELAY is set on every connected socket
// (§7b — a small-frame request/response protocol MUST disable Nagle to avoid the
// delayed-ACK churn that bit Zig's raw sockets; managed runtimes dodged it,
// raw-socket peers must set it explicitly).

#if canImport(Glibc)
import Glibc
#endif
import class Foundation.Thread

/// Run a blocking closure on a DEDICATED OS thread and await its result, without
/// occupying a Swift cooperative-pool thread (§7b robustness). `Task.detached`
/// blocking I/O pins one of the small fixed pool of cooperative threads for the
/// whole duration of a blocking `read()`/`accept()`; under connection churn every
/// pool thread ends up parked in a blocking syscall and new accepts/reads starve
/// (the t2_2 `i/o timeout` signature). A fresh `Thread` per blocking call keeps the
/// cooperative pool free — the raw-socket analogue of the cohort's thread-per-conn.
func onBlockingThread<T: Sendable>(_ work: @escaping @Sendable () -> T) async -> T {
    await withCheckedContinuation { (cont: CheckedContinuation<T, Never>) in
        let t = Thread { cont.resume(returning: work()) }
        t.stackSize = 512 * 1024
        t.start()
    }
}

/// A connected TCP socket: raw blocking byte I/O and nothing else. Frames never touch it
/// directly — every frame crosses inside a channel (`SessionChannel`, core §4.0/§4.0a 0.8.3.27).
public final class Socket: @unchecked Sendable {
    let fd: Int32
    private var closed = false
    /// `shutdownBoth` ran (the descriptor is kept).
    private var shut = false
    private let lock = NSLockBox()

    init(fd: Int32) {
        self.fd = fd
        Socket.setNoDelay(fd)
    }

    /// Disable Nagle (§7b TCP_NODELAY).
    static func setNoDelay(_ fd: Int32) {
        var one: Int32 = 1
        _ = withUnsafePointer(to: &one) {
            setsockopt(fd, Int32(IPPROTO_TCP), TCP_NODELAY, $0, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    /// Read exactly `n` bytes (blocking). Returns nil on EOF/error (connection broken).
    /// `bytesRead` is reported alongside the failure because it is the ONLY thing that
    /// separates a clean close at a frame boundary from a mid-frame truncation, and the
    /// caller cannot recover it afterwards.
    func readExact(_ n: Int) -> (bytes: [UInt8]?, bytesRead: Int) {
        var buf = [UInt8](repeating: 0, count: n)
        var got = 0
        while got < n {
            let r = buf.withUnsafeMutableBytes { ptr -> Int in
                read(fd, ptr.baseAddress!.advanced(by: got), n - got)
            }
            if r <= 0 { return (nil, got) }
            got += r
        }
        return (buf, got)
    }

    /// Read whatever is available, up to `max` bytes (blocking until at least one). `nil` on
    /// EOF/error. The `tls13` stream feeds its TLS engine with this.
    func readSome(_ max: Int) -> [UInt8]? {
        var buf = [UInt8](repeating: 0, count: max)
        let r = buf.withUnsafeMutableBytes { ptr -> Int in read(fd, ptr.baseAddress!, max) }
        guard r > 0 else { return nil }
        return Array(buf[0..<r])
    }

    /// Write every byte (blocking). Callers serialize: the session's write lock (§6.11 (a′))
    /// is held around each sealed message.
    ///
    /// `send(…, MSG_NOSIGNAL)`, never `write`: a write to a connection the remote has
    /// already reset raises SIGPIPE, whose default action kills the whole HOST — every
    /// connection, not this one. With the flag the write fails with EPIPE and only this
    /// connection ends (R-S1).
    func writeAll(_ bytes: [UInt8]) -> Bool {
        var sent = 0
        while sent < bytes.count {
            let w = bytes.withUnsafeBytes { ptr -> Int in
                send(fd, ptr.baseAddress!.advanced(by: sent), bytes.count - sent, Int32(MSG_NOSIGNAL))
            }
            if w <= 0 { return false }
            sent += w
        }
        return true
    }

    /// The remote's `host:port` (IPv4), or "" where the transport has none (a socket pair).
    func peerAddress() -> String {
        var addr = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let r = withUnsafeMutablePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getpeername(fd, $0, &len) }
        }
        guard r == 0, addr.sin_family == sa_family_t(AF_INET) else { return "" }
        var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
        var a = addr.sin_addr
        guard inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { return "" }
        return String(cString: buf) + ":" + String(UInt16(bigEndian: addr.sin_port))
    }

    func close() {
        lock.withLock {
            if !closed { closed = true; shutdown(fd, Int32(SHUT_RDWR)); Glibc.close(fd) }
        }
    }

    /// End the stream in both directions WITHOUT releasing the descriptor (so no other socket
    /// can reuse the number under a blocked reader): every blocked read and write on it returns.
    /// The dial bound (§4.10(i)) uses it to end an establishment that ran out of time.
    func shutdownBoth() {
        lock.withLock { if !closed { shut = true; _ = shutdown(fd, Int32(SHUT_RDWR)) } }
    }

    #if DEBUG
    /// Test-only: the stream was shut down or closed (a stalled-write hook waits on it, as a
    /// write blocked on a peer that never reads returns only then).
    var isShutForTesting: Bool { lock.withLock { shut || closed } }
    #endif
}

/// A TCP listener.
public final class Listener: @unchecked Sendable {
    let fd: Int32
    public let port: UInt16

    public init(port requestedPort: UInt16) throws {
        let s = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        guard s >= 0 else { throw SocketError.cannotCreate }
        var yes: Int32 = 1
        _ = withUnsafePointer(to: &yes) {
            setsockopt(s, SOL_SOCKET, SO_REUSEADDR, $0, socklen_t(MemoryLayout<Int32>.size))
        }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")   // loopback only
        addr.sin_port = requestedPort.bigEndian
        let bindResult = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bindResult == 0 else { Glibc.close(s); throw SocketError.cannotBind }
        guard listen(s, 128) == 0 else { Glibc.close(s); throw SocketError.cannotBind }
        // Read back the bound port (for port 0 auto-assign).
        var bound = sockaddr_in()
        var blen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(s, $0, &blen) }
        }
        self.fd = s
        self.port = UInt16(bigEndian: bound.sin_port)
    }

    /// Accept one connection (blocking). Returns nil on listener close/error.
    public func accept() -> Socket? {
        let c = Glibc.accept(fd, nil, nil)
        guard c >= 0 else { return nil }
        return Socket(fd: c)
    }

    public func close() { shutdown(fd, Int32(SHUT_RDWR)); Glibc.close(fd) }

    /// Open a TCP stream (blocking connect) to an IPv4 literal (`localhost` reads as
    /// 127.0.0.1). The stream carries nothing until the binding's exchange runs over it.
    ///
    /// -41-B G14 (§4.10(i)): `timeoutMs` bounds the connect itself — a non-blocking connect
    /// awaited with `poll`, then the socket returned to blocking mode. `nil` blocks as before.
    static func tcpConnect(host: String = "127.0.0.1", port: UInt16, timeoutMs: Int32? = nil) throws -> Socket {
        let h = host == "localhost" ? "127.0.0.1" : host
        var a = in_addr()
        guard inet_pton(AF_INET, h, &a) == 1 else { throw SocketError.cannotConnect }
        let s = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        guard s >= 0 else { throw SocketError.cannotCreate }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_addr = a
        addr.sin_port = port.bigEndian
        let flags = fcntl(s, F_GETFL, 0)
        if timeoutMs != nil { _ = fcntl(s, F_SETFL, flags | O_NONBLOCK) }
        let r = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if r != 0 {
            guard let t = timeoutMs, errno == EINPROGRESS else { Glibc.close(s); throw SocketError.cannotConnect }
            var pfd = pollfd(fd: s, events: Int16(POLLOUT), revents: 0)
            guard poll(&pfd, 1, t) == 1 else { Glibc.close(s); throw SocketError.cannotConnect }
            var err: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &len) == 0, err == 0 else {
                Glibc.close(s); throw SocketError.cannotConnect
            }
        }
        if timeoutMs != nil { _ = fcntl(s, F_SETFL, flags) }
        return Socket(fd: s)
    }
}

public enum SocketError: Error { case cannotCreate, cannotBind, cannotConnect }

/// A tiny lock wrapper (write serialization). `NSLock` would pull Foundation; a
/// pthread mutex stays in Glibc. `@unchecked Sendable` — the mutex is the proof.
final class NSLockBox: @unchecked Sendable {
    private var mtx = pthread_mutex_t()
    init() { pthread_mutex_init(&mtx, nil) }
    deinit { pthread_mutex_destroy(&mtx) }
    func withLock<T>(_ body: () -> T) -> T {
        pthread_mutex_lock(&mtx); defer { pthread_mutex_unlock(&mtx) }
        return body()
    }
}
