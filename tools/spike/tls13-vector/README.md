# tls13 exporter vector — SPIKE (keystone K-27-3)

Internal, branch `spike/tls13-vector` only. Channel DRAFT 4 §9 (entity-core-protocol `dev` @
`22bdf3b`) asks for the `tls13` exporter vector *"given fixed handshake secrets, the binding value
and the signed session proof, byte-exact … produced by two independent TLS stacks that agree on
it"*. This directory produces one. It is not a published corpus; whether and where it publishes
(`protocol-generator/shared/test-vectors/`) is a later decision.

## The pair

| end | stack | how its randomness is fixed |
|---|---|---|
| initiator | **Go 1.25.12 `crypto/tls`** (the go spike peer's `session.InitiateTLS13With`) | `tls.Config.Rand`: block *i* = SHA-256(seed ‖ uint64be(*i*)), with **one-byte reads answered `0x00` without advancing** (below) |
| responder | **Haskell `tls` 2.4.3** (the haskell spike peer's `tlsServerWith`) **+ the F104 fix** | `DebugParams.debugSeed`: the context ChaCha DRG every random byte comes from, the ML-KEM-768 encapsulation included (`encapsulateGroup` → `withRNG`) |

The certificate is a fixed self-signed Ed25519 one (Ed25519 signing is deterministic, so the
`CertificateVerify` is too). The responder's identity seed and its `hello` timestamp are fixed, so
the first frame — `hello`, `system/peer`, the session proof over the exporter with `channel:
"tls13"`, and its signature — is a function of the inputs, built by each spike's OWN constructor.

## What agreed (`verify.py`, stdlib only, exit 0)

- Handshake and application traffic secrets: Go's key log = Haskell's key log = a from-scratch
  RFC 8446 §7.1 key schedule from the shared secret and the plaintext ClientHello/ServerHello.
- The exporter, `f0add952476adce55a21f10798a927fafe80e44be7f14f6f1be3b0ed1d02b3c6`: Go = patched
  Haskell = from scratch.
- **Stock `tls` 2.4.3 gives `a407ee27…c6baf`** for the same transcript (F104: the empty string
  where §7.5 requires `Hash("")`), and Go's §4.7 checks refuse its first frame (`proof role or
  binding`). The vector pins the defect as well as the right value.
- The first frame built by the Haskell responder is byte-identical to the one the Go initiator
  builds from the same inputs, and passes Go's §4.7 checks.
- Six runs per variant, wire bytes identical across all twelve; both outcomes of Go's coin seen.

## Two things an implementer of the vector needs to know

1. **Go's `Config.Rand` does not by itself make an initiator deterministic.** `crypto/ecdh`'s
   X25519 `GenerateKey` calls `randutil.MaybeReadByte(rand)` first, which reads one byte with
   probability ½ decided by `math/rand` — deliberately. With a plain stream, the X25519 scalar and
   the ML-KEM seed shift by a byte on half the runs (measured: 160 vs 161 bytes drawn). The reader
   here answers one-byte reads with `0x00` and does not advance; no other client draw is one byte.
2. **A seed is not portable; the draws are.** The responder's seed means something only to
   crypton's ChaCha DRG. So the vector records what each draw PRODUCED — the initiator's client
   random, session id, X25519 scalar and ML-KEM-768 seed; the responder's key share and ML-KEM
   ciphertext as they crossed the wire — plus the hybrid shared secret, both key logs, the
   transcript hash at server `Finished`, and every record. *That* is what "fixed handshake
   secrets" can mean for a stack that can only be seeded. Note also that Go's ClientHello
   cipher-suite ORDER depends on whether the host has AES hardware
   (`hasAESGCMHardwareSupport`), so a Go initiator reproduces these ClientHello bytes only on such a
   host.

## Files

- `tls-patches/01-f104-exporter-hash-empty.patch` — the one-argument fix (patched build only).
- `tls-patches/02-vector-keylog-instrumentation.patch` — **log-only**: three extra key-log lines
  (`ENTITY_VECTOR_MASTER_SECRET`, `ENTITY_VECTOR_TRANSCRIPT_HASH_CH_SF`, `EXPORTER_SECRET`); it
  changes no computed value. Both builds carry it.
- `build-hs.sh` (in the ghc image, offline, from the image's own Hackage tarball) → the two
  responder binaries; the initiator is `protocol-generator/go/src/cmd/tls13vector`.
- `run.sh` → `run-{patched,stock}-N.txt`; `assemble.py` → `tls13-exporter-vector.json` (refuses if
  runs disagree beyond the coin); `verify.py` checks that file from scratch.

```sh
CAPS="--memory=4g --memory-swap=4g --pids-limit=2048 --cpus=4"
podman run --rm $CAPS --network=none --security-opt label=disable -v $PWD:/work:Z -v /tmp/vec-out:/out:Z \
  -w /work/protocol-generator/go/src entity-core-keystone/go:latest \
  bash -lc 'CGO_ENABLED=1 GOWORK=off go build -o /out/tls13vector ./cmd/tls13vector'
podman run --rm $CAPS --network=none --security-opt label=disable -v $PWD:/work:Z -v /tmp/vec-out:/out:Z \
  localhost/entity-core-keystone/ghc-toolchain:spike-tls13 sh /work/tools/spike/tls13-vector/build-hs.sh
podman run --rm $CAPS --network=none --security-opt label=disable -v $PWD:/work:Z -v /tmp/vec-out:/out:Z \
  localhost/entity-core-keystone/ghc-toolchain:spike-tls13 sh /work/tools/spike/tls13-vector/run.sh
python3 tools/spike/tls13-vector/assemble.py /tmp/vec-out > tools/spike/tls13-vector/tls13-exporter-vector.json
python3 tools/spike/tls13-vector/verify.py tools/spike/tls13-vector/tls13-exporter-vector.json
```

The peer hooks this needed are small and default-off: `responderFirstFrameAt` /
`ResponderFirstFrameAt` (the first frame with its timestamp given; the peer passes the clock),
`tlsServerWith` (the peer passes `def`), `serverCredOfSeed`, and `VerifyResponderFirstFrame` (an
exported wrapper over §4.7's checks). The vector programs are separate executables, never the
peer.
