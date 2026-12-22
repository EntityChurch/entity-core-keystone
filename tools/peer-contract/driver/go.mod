module kpcdriver

go 1.25.0

// The §4.0 channel (session.go) is entity-core-go's own core/session, at the PINNED oracle
// commit: tools/peer-contract/run.sh extracts a clean `git archive` of it to the path below
// before every build, and stamps the commit into the binary. go.sum pins the rest.
require go.entitychurch.org/entity-core-go/core v0.0.0-00010101000000-000000000000

require (
	golang.org/x/crypto v0.53.0 // indirect
	golang.org/x/sys v0.46.0 // indirect
)

replace go.entitychurch.org/entity-core-go/core => ../../../output/peer-contract/entity-core-go/core
