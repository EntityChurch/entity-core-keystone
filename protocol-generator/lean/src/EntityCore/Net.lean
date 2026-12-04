/-
  Network FFI bindings over the C socket shim — the unproven IO shell. Blocking
  sockets; the transport runs the reader on a `.dedicated` thread (§7b).
  `tcpRecvExact` returns exactly `n` bytes, or a short read (`size < n`) when the
  connection closes. Nothing here frames or sends a protocol frame: every frame
  crosses inside a session (§4.0, `Session`).
-/
import EntityCore.Wire

namespace EntityCore.Net

@[extern "ec_tcp_listen"]      opaque tcpListen (port : UInt16) : IO UInt32
@[extern "ec_tcp_bound_port"]  opaque tcpBoundPort (lfd : UInt32) : IO UInt16
@[extern "ec_tcp_accept"]      opaque tcpAccept (lfd : UInt32) : IO UInt32
@[extern "ec_tcp_connect"]     opaque tcpConnect (port : UInt16) : IO UInt32
/-- Dial `host:port` (any address family `getaddrinfo` returns). -/
@[extern "ec_tcp_connect_host"] opaque tcpConnectHost (host : @& String) (port : UInt16) : IO UInt32
@[extern "ec_tcp_send"]       opaque tcpSendRaw (fd : UInt32) (data : @& ByteArray) : IO Unit
@[extern "ec_tcp_recv_exact"]  opaque tcpRecvExact (fd : UInt32) (n : UInt32) : IO ByteArray
@[extern "ec_tcp_close"]       opaque tcpClose (fd : UInt32) : IO Unit
/-- End one or both directions (0 read, 1 write, 2 both) without releasing the fd. -/
@[extern "ec_tcp_shutdown"]    opaque tcpShutdown (fd : UInt32) (how : UInt32) : IO Unit
/-- "ip:port" of the remote end ("" when unknown). -/
@[extern "ec_tcp_peer_addr"]   opaque tcpPeerAddr (fd : UInt32) : IO String

/-- Wall-clock epoch milliseconds (§4.6 timestamps / the verdict `now`). -/
@[extern "ec_now_ms"]          opaque nowMs (u : Unit) : IO UInt64

def badfd : UInt32 := 0xFFFFFFFF

/-- 4-byte big-endian length header. -/
def be32 (n : Nat) : ByteArray :=
  ByteArray.mk #[UInt8.ofNat (n >>> 24 &&& 0xff), UInt8.ofNat (n >>> 16 &&& 0xff),
                 UInt8.ofNat (n >>> 8 &&& 0xff), UInt8.ofNat (n &&& 0xff)]

end EntityCore.Net
