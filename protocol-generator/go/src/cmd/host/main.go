// Command host runs a standalone entity-core-protocol-go peer on a TCP port.
// It is the S4-ready conformance host: validate-peer dials it. Flags:
//
//	-port               TCP port to listen on (0 = auto-assign)
//	-name               load a persistent Ed25519 identity from the standard
//	                    on-disk location ~/.entity/peers/NAME/keypair (the
//	                    entity-core PEM keypair: base64 of a 32-byte seed — the
//	                    convention the Go entity-peer --name and peer-manager use)
//	-seed               hex 32-byte Ed25519 seed (additive override; default is
//	                    0x11 x 32, the cohort responder seed — peer_id byte-stable)
//	-debug-open-grants  mint the degenerate [default -> *] seed (reach write ops)
//	-validate           bootstrap the §7a system/validate/* conformance handlers
//	-channel            the channel binding the listener serves: ecs (default) or
//	                    tls13 (SPIKE; a listener serves one binding)
//	-dial-probe ADDR    one-shot client (SPIKE): dial ADDR under the binding it names
//	                    (tls13://host:port, or ecs://host:port / host:port), handshake
//	                    and authenticate under a fresh identity, one connect:renew,
//	                    close by CLOSE/CLOSE (then close_notify on tls13), print ONE line
//	                    and exit 0 on ok, 1 otherwise
//
// On startup it prints a single line "LISTENING <port>" so a harness can learn
// the bound port, then serves until killed.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/entity-core/entity-core-protocol-go/peer"
)

// dialProbe is the spike's interop probe (§5): exactly one output line, and the exit
// code. ok needs the handshake, `authenticate`, a correlated response to the one
// request, and a clean close (CLOSE sent and the responder's CLOSE received).
func dialProbe(address string) int {
	fail := func(why string) int {
		fmt.Printf("dial-probe: FAIL %s\n", why)
		return 1
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return fail("identity: " + err.Error())
	}
	me, err := peer.MakeIdentity(seed)
	if err != nil {
		return fail("identity: " + err.Error())
	}
	cc, err := peer.DialProbe(address)
	if err != nil {
		return fail("dial: " + err.Error())
	}
	if err := cc.Handshake(me); err != nil {
		cc.Abort()
		return fail("handshake: " + err.Error())
	}
	// SPIKE plain: the handshake already checked K-1 and K-2 on the responder's proof
	// (a mismatch fails it); the renew response must verify under §3a.
	renew := cc.ConnectEnvelope("renew")
	r, ok, _ := cc.SendWithin(renew, 10*time.Second)
	if !ok {
		cc.Abort()
		return fail("renew: no verified response (connection_broken or recv_timeout)")
	}
	if !cc.ResponseVerifies(r, renew.Name()) {
		cc.Abort()
		return fail("renew: the response does not verify (section 3a)")
	}
	status := peer.ResponseStatus(r)
	if !cc.CloseAndWait(peer.DrainDeadline + 5*time.Second) {
		return fail("close: truncated (no CLOSE received)")
	}
	fmt.Printf("dial-probe: ok channel=%s responder=%s status=%d signed=yes\n", cc.Channel(), cc.RemotePeerID(), status)
	return 0
}

// loadSeedFromName loads the 32-byte Ed25519 seed from the standard on-disk
// keypair (Go entity-peer --name / peer-manager convention):
// ~/.entity/peers/NAME/keypair, a PEM whose body is base64(seed) between
// BEGIN/END ENTITY PRIVATE KEY lines.
func loadSeedFromName(name string) []byte {
	home := os.Getenv("HOME")
	if home == "" {
		home = "/root"
	}
	path := filepath.Join(home, ".entity", "peers", name, "keypair")
	pem, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "host: --name %s: %v\n", name, err)
		os.Exit(2)
	}
	var body strings.Builder
	for _, line := range strings.Split(string(pem), "\n") {
		if strings.HasPrefix(line, "-----") {
			continue
		}
		body.WriteString(strings.TrimSpace(line))
	}
	seed, err := base64.StdEncoding.DecodeString(body.String())
	if err != nil {
		fmt.Fprintf(os.Stderr, "host: --name %s: base64: %v\n", name, err)
		os.Exit(2)
	}
	if len(seed) != 32 {
		fmt.Fprintf(os.Stderr, "host: --name %s: expected a 32-byte seed, got %d bytes\n", name, len(seed))
		os.Exit(2)
	}
	return seed
}

func main() {
	port := flag.Int("port", 0, "TCP port to listen on (0 = auto)")
	name := flag.String("name", "", "load persistent identity from ~/.entity/peers/NAME/keypair")
	seedHex := flag.String("seed", "", "hex 32-byte Ed25519 seed (additive override)")
	openGrants := flag.Bool("debug-open-grants", false, "mint the degenerate [default -> *] seed")
	validate := flag.Bool("validate", false, "bootstrap the §7a system/validate/* handlers")
	channel := flag.String("channel", "ecs", "channel binding the listener serves: ecs | tls13 | plain (plain is the operator's opt-in; never a default)")
	probe := flag.String("dial-probe", "", "one-shot client: dial ADDRESS, renew once, close, print one line")
	check := flag.String("check", "", "SPIKE plain: one-shot client: run the layer A/S and draft rows against ADDRESS")
	signResponses := flag.Bool("sign-responses", true, "BENCH ONLY: false sends responses without the §3a signature")
	verifyResponses := flag.Bool("verify-responses", true, "BENCH ONLY: false accepts responses without verifying them (§3a)")
	bench := flag.String("bench", "", "SPIKE plain: one-shot client: load ADDRESS and print one bench line")
	benchOp := flag.String("op", "get", "-bench: get | list")
	benchN := flag.Int("n", 10000, "-bench: requests")
	benchC := flag.Int("c", 1, "-bench: concurrency")
	benchSeed := flag.Int("bench-seed", 0, "server: seed a listing directory with this many children (-bench -op list)")
	victim := flag.String("mitm-victim", "", "SPIKE plain: one-shot client: MODE,ADDRESS — the exchange a plain-mitm mode needs")
	attack := flag.String("attack", "", "SPIKE K-29-3: one-shot client: write mutated copies of an honest request to ADDRESS and report what each was named")
	flag.Parse()

	peer.SignResponses = *signResponses
	peer.VerifyResponses = *verifyResponses
	if *probe != "" {
		os.Exit(dialProbe(*probe))
	}
	if *check != "" {
		os.Exit(runCheck(*check))
	}
	if *bench != "" {
		os.Exit(runBench(*bench, *benchOp, *benchN, *benchC))
	}
	if *victim != "" {
		os.Exit(runVictim(*victim))
	}
	if *attack != "" {
		os.Exit(runAttack(*attack))
	}
	if *channel != "ecs" && *channel != "tls13" && *channel != "plain" {
		fmt.Fprintln(os.Stderr, "host: -channel must be ecs, tls13 or plain")
		os.Exit(2)
	}

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = 0x11 // fixed test seed → stable peer_id (cohort responder seed)
	}
	if *name != "" {
		seed = loadSeedFromName(*name)
	}
	if *seedHex != "" {
		raw, err := hex.DecodeString(*seedHex)
		if err != nil || len(raw) != 32 {
			fmt.Fprintln(os.Stderr, "host: -seed must be 64 hex chars (32 bytes)")
			os.Exit(2)
		}
		seed = raw
	}

	var opts []peer.Option
	if *openGrants {
		opts = append(opts, peer.WithOpenGrants())
	}
	if *validate {
		opts = append(opts, peer.WithConformance())
	}

	p, err := peer.NewPeer(seed, opts...)
	if err != nil {
		fmt.Fprintln(os.Stderr, "host: bootstrap:", err)
		os.Exit(1)
	}
	if *benchSeed > 0 {
		if err := p.SeedBenchListing(*benchSeed); err != nil {
			fmt.Fprintln(os.Stderr, "host: bench seed:", err)
			os.Exit(1)
		}
	}
	ln, err := p.ListenChannel(*port, *channel)
	if err != nil {
		fmt.Fprintln(os.Stderr, "host: listen:", err)
		os.Exit(1)
	}
	defer ln.Close()

	fmt.Printf("LISTENING %d\n", ln.Port())
	fmt.Fprintf(os.Stderr, "host: peer %s on 127.0.0.1:%d (%s)\n", p.LocalPeer(), ln.Port(), ln.Channel())

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	// §4.0 *Close*: stop accepting, stop admitting (503 session_closing), answer what
	// was admitted, send CLOSE on every session — bounded by the drain deadline.
	ln.Close()
	p.Shutdown()
}
