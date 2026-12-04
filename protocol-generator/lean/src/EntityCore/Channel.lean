/-
  The channel bindings (core 0.8.3.28 §4.0, §4.0a; `channels/ENTITY-CHANNEL-{ECS,TLS13,PLAIN}.md`).

  A connection runs over a channel provided by one registered binding, named by the address
  and never negotiated. This module holds what the rest of the peer reads about a binding:
  its registered name (which each session proof signs, §4.6), whether it is SECURE (read by
  the core in exactly three places, §4.0: §4.2a's unprotected request, what a received
  `CLOSE` proves, and §1.12 P-2/P-3/P-5), its largest `DATA` body, and the address forms a
  dialer accepts. The bytes of each binding live in `Session`.
-/
import EntityCore.Crypto

namespace EntityCore.Channel

/-- The three registered bindings (§4.0a's table). -/
inductive Binding where
  /-- `ENTITY-CHANNEL-ECS.md`: the floor every peer implements. Secure. -/
  | ecs
  /-- `ENTITY-CHANNEL-TLS13.md`: TLS 1.3, X25519MLKEM768 only, the RFC 9266 exporter. Secure. -/
  | tls13
  /-- `ENTITY-CHANNEL-PLAIN.md`: C-0 and C-5 only. NOT secure; chosen only by name. -/
  | plain
  deriving BEq, Repr, Inhabited

/-- The registered name, as a session proof's `channel` carries it (§4.6) and
`system/connection.parameters.channel` records it (§3.13). -/
def Binding.name : Binding → String
  | .ecs => "ecs"
  | .tls13 => "tls13"
  | .plain => "plain"

/-- A registered name, back to its binding. Anything else names no binding. -/
def Binding.ofName? : String → Option Binding
  | "ecs" => some .ecs
  | "tls13" => some .tls13
  | "plain" => some .plain
  | _ => none

/-- Secure = C-1 to C-4 on top of C-0 and C-5 (§4.0). `ecs` and `tls13` are; `plain` is
not (`ENTITY-CHANNEL-PLAIN.md` §1). -/
def Binding.secure : Binding → Bool
  | .ecs => true
  | .tls13 => true
  | .plain => false

/-- The largest `DATA` body that leaves (each binding's §1 table): `ecs` 65,535 less the
16-byte tag and the type byte; `tls13` and `plain` 65,535 less the type byte. -/
def Binding.maxDataBody : Binding → Nat
  | .ecs => 65518
  | .tls13 => 65534
  | .plain => 65534

/-- `"entity-core-plain/1"`, the prefix of `plain`'s binding-value preimage. -/
def plainLabel : ByteArray := "entity-core-plain/1".toUTF8

/-- `plain`'s opening prefix, `"ECP" 0x01` (`ENTITY-CHANNEL-PLAIN.md` §2). -/
def plainMagic : ByteArray := ByteArray.mk #[0x45, 0x43, 0x50, 0x01]

/-- `plain`'s binding value: SHA-256(`"entity-core-plain/1"` ‖ r_i ‖ r_r) (§2). -/
def plainBinding (ri rr : ByteArray) : ByteArray :=
  EntityCore.Crypto.sha256 ((plainLabel ++ ri) ++ rr)

/-- `tls13`'s ALPN protocol, required at both ends (`ENTITY-CHANNEL-TLS13.md` §2). -/
def tlsAlpn : String := "entity-core/1"
/-- The one key-exchange group `tls13` offers and accepts (§2). -/
def tlsGroup : String := "X25519MLKEM768"
/-- RFC 9266's exporter label; the context is empty (§4). -/
def tlsExporterLabel : String := "EXPORTER-Channel-Binding"

/-- A dial address as this host's tools write it: `tls13://h:p`, `plain://h:p`, `ecs://h:p`
or a bare `h:p` (which is `ecs`, as an absent `channel` is, §4.0a). This textual form is the
tool's convention, not the protocol's (§4.0a). `none` = not an address. -/
def parseAddress (a : String) : Option (Binding × String × Nat) := do
  let (b, rest) ←
    if a.startsWith "tls13://" then some (Binding.tls13, (a.drop 8).toString)
    else if a.startsWith "plain://" then some (Binding.plain, (a.drop 8).toString)
    else if a.startsWith "ecs://" then some (Binding.ecs, (a.drop 6).toString)
    else if (a.splitOn "://").length > 1 then none
    else some (Binding.ecs, a)
  match rest.splitOn ":" with
  | [h, p] =>
    let port ← p.toNat?
    if h.isEmpty || port == 0 || port > 65535 then none else some (b, h, port)
  | _ => none

end EntityCore.Channel
