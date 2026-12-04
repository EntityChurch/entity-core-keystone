/-
  Standalone peer host — the runnable target for S4 conformance. Boots one peer
  listener on a TCP port and blocks, so the entity-core-go `validate-peer` oracle
  can drive the live wire surface. Twin of the cohort hosts.

    --port N               listen port (default 7777; 0 = auto-assign)
    --debug-open-grants    select the degenerate `default → *` seed policy
                           (DEPRECATED v7.74 §6.9a; reachable grant-gated paths)
    --validate             register the §7a system/validate/* conformance handlers
                           (echo + dispatch-outbound), OFF by default
    --name NAME            load a persistent Ed25519 identity from the standard
                           on-disk location ~/.entity/peers/NAME/keypair (the
                           entity-core PEM keypair: base64 of a 32-byte seed
                           between BEGIN/END ENTITY PRIVATE KEY lines — the same
                           convention the Go entity-peer --name + peer-manager use).
                           Without --name a fresh per-boot keypair is minted.

    -channel B             the channel binding the listener serves (core 0.8.3.28 §4.0a):
                           `ecs` (default — the floor), `tls13`, or `plain`. A listener
                           serves ONE binding. `plain` is the operator's opt-in
                           (ENTITY-CHANNEL-PLAIN.md §4 rule 3) and is never a default.
    -check ADDR            one-shot CLIENT: the interop check list against ADDR, over the
                           binding the address names — `tls13://h:p`, `plain://h:p`,
                           `ecs://h:p` or a bare `h:p` (= ecs). One `check: PASS|FAIL <row>`
                           line per row, then `check: done N pass, M fail`; exit 0 only if
                           every row passes (EntityCore.Check).

  Flags take one dash or two (`-port`, `--port`). Every accepted connection runs the
  binding's exchange, then the responder's first frame, then `authenticate`.

  A single `LISTENING <port>` line on stdout signals readiness (run-s4 greps it); the
  peer's id and settings go to stderr.
-/
import EntityCore.Check

/-- Decode standard-alphabet base64, ignoring whitespace, padding, and any other
non-alphabet characters (mirrors the cohort's `b64_decode`). Accumulates sextets
and emits a byte whenever ≥8 bits are buffered. -/
def b64Decode (s : String) : ByteArray := Id.run do
  let tbl (c : Char) : Int :=
    if c ≥ 'A' && c ≤ 'Z' then (c.toNat - 65 : Int)
    else if c ≥ 'a' && c ≤ 'z' then (c.toNat - 71 : Int)
    else if c ≥ '0' && c ≤ '9' then (c.toNat + 4 : Int)
    else if c = '+' then 62
    else if c = '/' then 63
    else -1
  let mut out := ByteArray.empty
  let mut acc : Nat := 0
  let mut bits : Nat := 0
  for c in s.toList do
    let v := tbl c
    if v ≥ 0 then
      acc := (acc <<< 6) ||| v.toNat
      bits := bits + 6
      if bits ≥ 8 then
        bits := bits - 8
        out := out.push (UInt8.ofNat ((acc >>> bits) &&& 0xff))
  pure out

/-- Load the 32-byte Ed25519 seed from the standard on-disk keypair
(`~/.entity/peers/NAME/keypair`): a PEM whose body is base64(seed) between
BEGIN/END lines. HOME via `IO.getEnv`, default `/root`. Missing/malformed →
eprintln + exit 2 (matches the cohort `--name` contract). -/
def loadSeedFromName (name : String) : IO ByteArray := do
  let home := (← IO.getEnv "HOME").getD "/root"
  let path := s!"{home}/.entity/peers/{name}/keypair"
  let contents ← (IO.FS.readFile path).toBaseIO
  match contents with
  | .error e =>
      IO.eprintln s!"error: --name {name}: {e}"
      IO.Process.exit 2
  | .ok text =>
      -- strip PEM armor lines (those beginning with '-')
      -- `startsWith` rather than `l.get 0`, which v4.29 deprecates in favour of
      -- `String.Pos.Raw.get`. It also subsumes the length guard: `"".startsWith`
      -- is already false, so the empty line falls out with no special case.
      let body := String.join (text.splitOn "\n" |>.filter (fun l =>
        !(l.startsWith "-")))
      let seed := b64Decode body
      if seed.size ≠ 32 then
        IO.eprintln s!"error: --name {name}: expected a 32-byte seed, got {seed.size} bytes"
        IO.Process.exit 2
      pure seed

structure Opts where
  port : Nat := 7777
  openGrants : Bool := false
  validate : Bool := false
  seed : Option ByteArray := none
  channel : EntityCore.Channel.Binding := .ecs
  check : Option String := none

def usage : String :=
  "usage: host [--port N] [--name NAME] [--debug-open-grants] [--validate] [-channel ecs|tls13|plain]\n" ++
  "       host -check ADDR    (ADDR: tls13://h:p | plain://h:p | ecs://h:p | h:p)"

/-- `-x` and `--x` are one flag. -/
def flagName (a : String) : String :=
  if a.startsWith "--" then (a.drop 2).toString else if a.startsWith "-" then (a.drop 1).toString else a

partial def parseArgs (args : List String) (o : Opts) : IO Opts := do
  match args with
  | [] => pure o
  | a :: rest =>
    match flagName a, rest with
    | "port", n :: r => parseArgs r { o with port := n.toNat?.getD 7777 }
    | "name", n :: r => do
        let s ← loadSeedFromName n
        parseArgs r { o with seed := some s }
    | "debug-open-grants", r => do
        IO.eprintln "warning: --debug-open-grants is DEPRECATED (v7.74 §6.9a) — selects the degenerate `default -> *` seed policy."
        parseArgs r { o with openGrants := true }
    | "validate", r => parseArgs r { o with validate := true }
    | "channel", c :: r =>
      match EntityCore.Channel.Binding.ofName? c with
      | some b => parseArgs r { o with channel := b }
      | none => do
        IO.eprintln "host: -channel must be ecs, tls13 or plain"
        IO.Process.exit 2
    | "check", addr :: r => parseArgs r { o with check := some addr }
    | "h", _ | "help", _ => do IO.println usage; IO.Process.exit 0
    | _, r => do
      IO.eprintln s!"warning: ignoring unknown argument '{a}'"; parseArgs r o

def main (args : List String) : IO UInt32 := do
  let o ← parseArgs args {}
  if let some addr := o.check then
    return ← EntityCore.Check.runCheck addr
  let peer ← EntityCore.Peer.create o.openGrants o.validate o.seed
  let lfd ← EntityCore.Net.tcpListen (UInt16.ofNat o.port)
  if lfd == EntityCore.Net.badfd then
    IO.eprintln "error: listen failed"; return 1
  let bound ← EntityCore.Net.tcpBoundPort lfd
  IO.println s!"LISTENING {bound}"
  (← IO.getStdout).flush
  IO.eprintln s!"host: peer {peer.localPeer} on 127.0.0.1:{bound} ({o.channel.name}) open_grants={o.openGrants} validate={o.validate}"
  EntityCore.Transport.acceptLoop peer lfd o.channel
  return 0
