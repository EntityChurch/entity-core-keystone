# K-29 (spike/plain only): carried-request DRAFT 7 on the two spike peers

Staging dir `/k` holds `entity-peer` + `validate-peer` (go's oracle, built by `tools/oracle-bootstrap.sh`
into a candidate dir), `go-host` and `haskell-host-patched` (`tools/spike/build-hosts.sh`), plus these scripts and
`tools/spike/f117-probe.py` (relay.py imports its CBOR decoder). Run each inside the spike ghc image with
`--network=none` and `$PODMAN_RUN_CAPS`.

| script | what |
|---|---|
| `name_vector.py` | the DRAFT 6/7 name's known-answer vector, rebuilt from the definitions with hand-written CBOR heads |
| `attack-cell.sh <go\|gospike\|haskell> <ecs\|plain\|tls13>` | K-29-3: `go-host -attack` writes 22 mutations of an honest request and reports what each was named |
| `f122-cell.sh` | a transparent plain relay between go's validator and the Go spike peer, logging every unauthored EXECUTE's envelope keys |
| `gf4-cell.sh` | G-F-4: `-category session_layer` against go's own peer (the stream's keepalive row) |
| `go-plants.py` | executes the Go spike peer's nine plants (each must turn its named test red) |
| `DESIGN.md` | the shared build note both peers were built to |
