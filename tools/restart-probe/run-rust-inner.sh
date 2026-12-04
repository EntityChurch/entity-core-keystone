set -e
KP=/root/.entity/peers/f271; mkdir -p $KP
printf '%s\n%s\n%s\n' '-----BEGIN ENTITY PRIVATE KEY-----' 'ERERERERERERERERERERERERERERERERERERERERERE=' '-----END ENTITY PRIVATE KEY-----' > $KP/keypair
H=/work/protocol-generator/rust/target/release/entity-peer-host
C="$H --port 7790 --name f271 --debug-open-grants"
echo "== A: restart under the same --name (the key persists, the tree does not)"
/work/output/restart-probe/probe 127.0.0.1:7790 "$C" "$C"
echo "== B (control): restart with no --name (a fresh key)"
/work/output/restart-probe/probe 127.0.0.1:7790 "$C" "$H --port 7790 --debug-open-grants"
