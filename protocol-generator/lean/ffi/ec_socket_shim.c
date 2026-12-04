/* entity-core-protocol-lean — TCP socket shim (S3 transport).
 *
 * Lean has no stdlib networking (S1 1a): TCP needs FFI, blocking-only. This is
 * the seam Transport.lean builds on (the 1c transport spike, extended with a
 * frame-oriented recv_exact). §7b posture: blocking recv is safe on Lean's
 * OS-thread-pool model IFF run on a DEDICATED thread (Transport spawns the reader
 * with .dedicated), so a blocking syscall never starves the compute pool — the
 * OCaml-threads posture, not the Swift cooperative-pool trap. Loopback only.
 */
#include <lean/lean.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0   /* not on every platform; SIGPIPE is then the platform default */
#endif

#define BADFD ((uint32_t)0xFFFFFFFFu)

/* tcpListen : UInt16 -> IO UInt32 */
LEAN_EXPORT lean_obj_res ec_tcp_listen(uint16_t port, lean_obj_arg w) {
    (void)w;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return lean_io_result_mk_ok(lean_box_uint32(BADFD));
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(fd, 64) != 0) {
        close(fd);
        return lean_io_result_mk_ok(lean_box_uint32(BADFD));
    }
    return lean_io_result_mk_ok(lean_box_uint32((uint32_t)fd));
}

/* tcpBoundPort : UInt32 -> IO UInt16  (the actual bound port; 0 = auto-assign) */
LEAN_EXPORT lean_obj_res ec_tcp_bound_port(uint32_t lfd, lean_obj_arg w) {
    (void)w;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    uint16_t port = 0;
    if (getsockname((int)lfd, (struct sockaddr *)&addr, &len) == 0)
        port = ntohs(addr.sin_port);
    return lean_io_result_mk_ok(lean_box(port));
}

/* tcpAccept : UInt32 -> IO UInt32  (blocks) */
LEAN_EXPORT lean_obj_res ec_tcp_accept(uint32_t lfd, lean_obj_arg w) {
    (void)w;
    int fd = accept((int)lfd, NULL, NULL);
    return lean_io_result_mk_ok(lean_box_uint32(fd < 0 ? BADFD : (uint32_t)fd));
}

/* tcpConnect : UInt16 -> IO UInt32 */
LEAN_EXPORT lean_obj_res ec_tcp_connect(uint16_t port, lean_obj_arg w) {
    (void)w;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return lean_io_result_mk_ok(lean_box_uint32(BADFD));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return lean_io_result_mk_ok(lean_box_uint32(BADFD));
    }
    return lean_io_result_mk_ok(lean_box_uint32((uint32_t)fd));
}

/* tcpConnectHost : @& String -> UInt16 -> IO UInt32 — a dial to a named host (the -check
 * client's `h:p`), first address that connects. */
LEAN_EXPORT lean_obj_res ec_tcp_connect_host(b_lean_obj_arg host, uint16_t port, lean_obj_arg w) {
    (void)w;
    char ps[8];
    snprintf(ps, sizeof ps, "%u", (unsigned)port);
    struct addrinfo hints, *res = NULL, *ai;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(lean_string_cstr(host), ps, &hints, &res) != 0)
        return lean_io_result_mk_ok(lean_box_uint32(BADFD));
    int fd = -1;
    for (ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return lean_io_result_mk_ok(lean_box_uint32(fd < 0 ? BADFD : (uint32_t)fd));
}

/* tcpSend : UInt32 -> @& ByteArray -> IO Unit  (sends all bytes) */
LEAN_EXPORT lean_obj_res ec_tcp_send(uint32_t fd, b_lean_obj_arg data, lean_obj_arg w) {
    (void)w;
    size_t len = lean_sarray_size(data);
    const uint8_t *ptr = lean_sarray_cptr(data);
    size_t off = 0;
    while (off < len) {
        /* MSG_NOSIGNAL: a send to a connection the other side has closed is an
           ordinary error (EPIPE), never a process-killing SIGPIPE. Since R-j a peer
           keeps answering in-flight requests across a refusal, and a client that
           hung up must not take the host down with it. */
        ssize_t n = send((int)fd, ptr + off, len - off, MSG_NOSIGNAL);
        if (n <= 0) break;
        off += (size_t)n;
    }
    return lean_io_result_mk_ok(lean_box(0));
}

/* tcpRecvExact : UInt32 -> UInt32 -> IO ByteArray
 * Blocks until exactly n bytes are read; on close/error returns the short read
 * (size < n), which the framer treats as a closed connection. */
LEAN_EXPORT lean_obj_res ec_tcp_recv_exact(uint32_t fd, uint32_t n, lean_obj_arg w) {
    (void)w;
    size_t need = (size_t)n;
    lean_object *arr = lean_alloc_sarray(1, need, need);
    uint8_t *out = lean_sarray_cptr(arr);
    size_t off = 0;
    while (off < need) {
        ssize_t r = recv((int)fd, out + off, need - off, 0);
        if (r <= 0) break;
        off += (size_t)r;
    }
    lean_sarray_set_size(arr, off);
    return lean_io_result_mk_ok(arr);
}

/* tcpShutdown : UInt32 -> UInt32 (0 read, 1 write, 2 both) -> IO Unit
 * Ends one or both directions of the stream without releasing the fd: the session
 * layer's pre-authentication deadline (§4.10(f)) uses it to wake a reader blocked in
 * recv, and a sender uses the write half to end its stream after its CLOSE. */
LEAN_EXPORT lean_obj_res ec_tcp_shutdown(uint32_t fd, uint32_t how, lean_obj_arg w) {
    (void)w;
    shutdown((int)fd, how == 0 ? SHUT_RD : how == 1 ? SHUT_WR : SHUT_RDWR);
    return lean_io_result_mk_ok(lean_box(0));
}

/* tcpPeerAddr : UInt32 -> IO String  ("ip:port" of the remote end, "" when unknown) —
 * the `address` of a `system/connection` entity (§3.13). */
LEAN_EXPORT lean_obj_res ec_tcp_peer_addr(uint32_t fd, lean_obj_arg w) {
    (void)w;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    char buf[64];
    buf[0] = 0;
    if (getpeername((int)fd, (struct sockaddr *)&addr, &len) == 0 && addr.sin_family == AF_INET) {
        char ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &addr.sin_addr, ip, sizeof ip) != NULL)
            snprintf(buf, sizeof buf, "%s:%u", ip, (unsigned)ntohs(addr.sin_port));
    }
    return lean_io_result_mk_ok(lean_mk_string(buf));
}

/* tcpClose : UInt32 -> IO Unit */
LEAN_EXPORT lean_obj_res ec_tcp_close(uint32_t fd, lean_obj_arg w) {
    (void)w;
    close((int)fd);
    return lean_io_result_mk_ok(lean_box(0));
}

/* nowMs : Unit -> IO UInt64  (wall-clock epoch milliseconds; the verdict `now`
 * and cap created_at/expires_at — must be real epoch to compare with the
 * validator's cap timestamps). */
LEAN_EXPORT lean_obj_res ec_now_ms(lean_obj_arg unit, lean_obj_arg w) {
    (void)unit; (void)w;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    uint64_t ms = (uint64_t)tv.tv_sec * 1000 + (uint64_t)(tv.tv_usec / 1000);
    return lean_io_result_mk_ok(lean_box_uint64(ms));
}

