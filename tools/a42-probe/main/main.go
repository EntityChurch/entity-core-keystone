// a42-probe — command wrapper for tools/a42-probe/a42_probe.go (package validate). See that file.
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
	flag.String("reference-peer", "", "ignored (harness flag)")
	flag.String("timeout", "", "ignored (harness flag)")
	flag.String("profile", "", "ignored (harness flag)")
	channel := flag.String("channel", "ecs", "channel binding (as validate-peer)")
	flag.Parse()
	if err := validate.UseChannel(*channel); err != nil {
		fmt.Fprintln(os.Stderr, "a42-probe:", err)
		os.Exit(2)
	}
	r := validate.RunA42(*addr, *peer)
	b, _ := json.MarshalIndent(r, "", "  ")
	if *out != "" {
		_ = os.WriteFile(*out, b, 0o644)
	}
	for _, row := range r.Rows {
		kind := "   "
		if row.Control {
			kind = "ctl"
		}
		fmt.Printf("%-18s %s %-20s want: %s\n%22s got:  %s\n", row.Name, kind, row.Result, row.Want, "", row.Got)
	}
	fmt.Printf("%s (%s) at %s: %s\n", r.Peer, r.Draft, r.PeerID, r.Verdict)
}
