// Host — the S4-ready standalone peer host. Boots a single Peer listener on a TCP
// port and blocks, so an external oracle (entity-core-go validate-peer) can drive
// the live wire surface. Twin of the C# Host / TS host.ts / Zig host.zig / OCaml host.
//
//   --port N               listen port (default 7777; 0 = auto-assign)
//   --name NAME            load a persistent Ed25519 identity from the standard
//                          on-disk location ~/.entity/peers/NAME/keypair (the
//                          entity-core PEM keypair: base64 of a 32-byte seed
//                          between BEGIN/END ENTITY PRIVATE KEY lines — the same
//                          convention the Go entity-peer --name + peer-manager use).
//                          Without --name a fresh random seed is used.
//   --seed-policy <file>   seed-policy JSON (§6.9a; not yet parsed — S4 land)
//   --owner-identity <id>  owner identity for the `self` entry (default: self)
//   --debug-open-grants    degenerate `default → *` seed policy (DEPRECATED v7.74,
//                          removed v7.75; routed through the real §6.9a mechanism)
//   --validate             register the §7a system/validate/* conformance handlers
//                          (off by default — dispatch-outbound is a standing dialer)
//   -channel B / --channel B
//                          the channel binding(s) the listener serves (core §4.0a):
//                          ecs (default) | tls13 | plain, or a comma list (one listener
//                          tells them apart by their first bytes). `plain` is served only
//                          when named here — the operator's opt-in, never a default.
//   -check ADDR / --check ADDR
//                          one-shot CLIENT (the interop harness's contract): dial ADDR under
//                          the binding it names (tls13://h:p, plain://h:p, ecs://h:p or a bare
//                          h:p), run the twelve check rows (InteropCheck.swift), print
//                          `check: PASS|FAIL <row> …` per row and `check: done N pass, M fail`;
//                          exit 0 only if every row passed.
//
// Loopback (127.0.0.1) only; one `LISTENING <port>` line on stdout once bound (the peer id and
// the bindings go to stderr).

import EntityCoreProtocol
import Foundation
#if canImport(Glibc)
import Glibc
#endif

func randomSeed() -> [UInt8] {
    var s = [UInt8](repeating: 0, count: 32)
    for i in 0..<32 { s[i] = UInt8.random(in: 0...255) }
    return s
}

// Load the 32-byte Ed25519 seed from the standard on-disk keypair (Go entity-peer
// --name / peer-manager convention): ~/.entity/peers/NAME/keypair, a PEM whose body
// is base64(seed) between BEGIN/END ENTITY PRIVATE KEY lines. Missing/malformed → exit(2).
func loadSeedFromName(_ name: String) -> [UInt8] {
    let home = ProcessInfo.processInfo.environment["HOME"] ?? "/root"
    let path = "\(home)/.entity/peers/\(name)/keypair"
    guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
        FileHandle.standardError.write(Data("error: --name \(name): cannot read \(path)\n".utf8))
        exit(2)
    }
    // Keep only the base64 body lines (those not starting with '-').
    let body = text
        .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
        .filter { !$0.hasPrefix("-") }
        .joined()
    guard let data = Data(base64Encoded: body), data.count == 32 else {
        FileHandle.standardError.write(Data("error: --name \(name): expected a base64 32-byte seed in \(path)\n".utf8))
        exit(2)
    }
    return [UInt8](data)
}

@main
struct HostMain {
    static func main() async {
        var port: UInt16 = 7777
        var openGrants = false
        var validate = false
        var seed = randomSeed()
        var bindings: Set<ChannelBinding> = [.ecs]

        var args = Array(CommandLine.arguments.dropFirst())
        var i = 0
        while i < args.count {
            switch args[i] {
            case "--port":
                i += 1
                if i < args.count, let p = UInt16(args[i]) { port = p }
            case "--name":
                i += 1
                if i < args.count { seed = loadSeedFromName(args[i]) }
            case "--debug-open-grants":
                openGrants = true
                FileHandle.standardError.write(Data("warning: --debug-open-grants is DEPRECATED (v7.74), removed v7.75; prefer --seed-policy with a wide-open default entry\n".utf8))
            case "--validate":
                validate = true
            case "-channel", "--channel":
                i += 1
                guard i < args.count else { exit(2) }
                var set: Set<ChannelBinding> = []
                for name in args[i].split(separator: ",") {
                    guard let b = ChannelBinding(rawValue: String(name)) else {
                        FileHandle.standardError.write(Data("error: -channel must be ecs, tls13 or plain\n".utf8))
                        exit(2)
                    }
                    set.insert(b)
                }
                bindings = set
            case "-check", "--check":
                i += 1
                guard i < args.count else { exit(2) }
                exit(await InteropCheck.run(address: args[i]))
            case "--seed-policy", "--owner-identity":
                i += 1  // consume the value (S4: parse the file)
            case "-h", "--help":
                print("usage: entity-peer-swift [--port N] [--name NAME] [--seed-policy F] [--owner-identity ID] [--debug-open-grants] [--validate] [-channel ecs|tls13|plain[,…]]\n       entity-peer-swift -check ADDR")
                return
            default:
                FileHandle.standardError.write(Data("error: unknown argument '\(args[i])'\n".utf8))
                exit(2)
            }
            i += 1
        }

        let policy: SeedPolicy = openGrants ? .debugOpen() : .standard()
        do {
            let peer = try await Peer(seed: seed, seedPolicy: policy, conformanceHandlers: validate)
            let server = try await Server(peer: peer, port: port, bindings: bindings)
            await server.start()
            let bound = await server.port
            let pid = await peer.localPeerID
            // Write the readiness line via FileHandle so it is unbuffered (a run
            // script waits on it); Swift 6 forbids touching the global `stdout`.
            FileHandle.standardOutput.write(Data("LISTENING \(bound)\n".utf8))
            let names = bindings.map(\.rawValue).sorted().joined(separator: ",")
            FileHandle.standardError.write(Data("host: peer \(pid) on 127.0.0.1:\(bound) (\(names)) open_grants=\(openGrants) validate=\(validate)\n".utf8))
            // Block forever (the oracle drives the wire; killed externally).
            try await Task.sleep(nanoseconds: .max)
            _ = server
        } catch {
            FileHandle.standardError.write(Data("host error: \(error)\n".utf8))
            exit(1)
        }
    }
}
