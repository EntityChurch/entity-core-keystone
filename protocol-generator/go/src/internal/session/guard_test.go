//go:build !ecseeds

package session

import "testing"

// The known-answer test needs the seeded C build (go test -tags ecseeds). A run without
// the tag would silently not execute it, so it fails here instead: a skip is a failure.
func TestSessionKnownAnswersNeedsTheSeededBuild(t *testing.T) {
	t.Fatal("run the unit suite with -tags ecseeds: the session known-answer test is compiled only there")
}
