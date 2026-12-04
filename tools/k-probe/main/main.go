// k-probe — command wrapper for tools/k-probe/k_probe.go (package validate). See that file.
// Accepts and ignores the flags a run-s4.sh harness passes to its ORACLE, so it drops into any
// peer's harness through ORACLE=. Always exits 0: a probe measures, it never gates.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"go.entitychurch.org/entity-core-go/cmd/internal/validate"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:7777", "peer address")
	out := flag.String("json-out", "", "write the report here")
	peer := flag.String("peer", "", "peer name for the report")
	phase := flag.String("phase", os.Getenv("KPROBE_PHASE"), "A (mint, revoke, drop, save) or B (after the restart)")
	state := flag.String("state", os.Getenv("KPROBE_STATE"), "phase A's saved tokens")
	flag.String("reference-peer", "", "ignored (harness flag)")
	flag.String("timeout", "", "ignored (harness flag)")
	flag.String("profile", "", "ignored (harness flag)")
	channel := flag.String("channel", "ecs", "channel binding (as validate-peer)")
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		fmt.Fprintln(os.Stderr, "k-probe:", err)
		os.Exit(2)
	}
	r := validate.RunK(*addr, *peer, *phase, *state)
	b, _ := json.MarshalIndent(r, "", "  ")
	if *out != "" {
		_ = os.WriteFile(*out, b, 0o644)
	}
	for _, a := range r.Arms {
		mark := "ok "
		if !a.OK {
			mark = "BAD"
		}
		kind := "   "
		if a.Control {
			kind = "ctl"
		}
		fmt.Printf("%s %s %-58s want %-26s got %3d %-20s %s\n", mark, kind, a.Name, a.Want, a.Status, a.Code, a.Note)
	}
	fmt.Printf("phase %s at %s: %s\n", r.Phase, r.PeerID, r.Verdict)
}
