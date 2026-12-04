// g4-probe — command wrapper for tools/g4-probe/g4_probe.go (package validate). See that file.
// Accepts and ignores the flags a run-s4.sh harness passes to its ORACLE, so it drops into
// any peer's harness through ORACLE=. Always exits 0: a probe measures, it never gates.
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
	flag.String("reference-peer", "", "ignored (harness flag)")
	flag.String("timeout", "", "ignored (harness flag)")
	flag.String("profile", "", "ignored (harness flag)")
	channel := flag.String("channel", "ecs", "channel binding (as validate-peer)")
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		fmt.Fprintln(os.Stderr, "g4-probe:", err)
		os.Exit(2)
	}
	r := validate.RunG4(*addr, *peer)
	b, _ := json.MarshalIndent(r, "", "  ")
	if *out != "" {
		_ = os.WriteFile(*out, b, 0o644)
	}
	for _, a := range r.Arms {
		mark := "ok "
		if !a.OK {
			mark = "BAD"
		}
		fmt.Printf("%s %-42s want %-24s got %3d %s\n", mark, a.Name, a.Want, a.Status, a.Note)
	}
	fmt.Printf("T parent: %s   T expires_at: %s   T' caveats: %s\n", r.TParent, r.TExpires, r.TCaveats)
	fmt.Printf("controls trusted: %v\n-G §0 (A-G-4): %s\nF239: %s\nFF-1: %s (T3 expires_at: %s)\nH7: %s\nH8 today: %s\n", r.Trusted, r.GVerdict, r.F239, r.FF1, r.T3Expires, r.H7, r.H8Today)
}
