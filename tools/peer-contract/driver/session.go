// session.go — the `0.8.4.11` §4.0 session, for a peer built to it.
//
// WHICH WIRE, AND WHY IT IS NEVER GUESSED. A peer's contract host speaks exactly one wire: the
// `0.8.2.31` raw-frame hello/nonce handshake, or the `0.8.4.11` session (a channel binding,
// then the responder's hello with its session proof, then `authenticate` with ours). The run
// is told which by `-wire`, which the peer's run-contract.sh passes from the `KPC_WIRE` its
// `contract/artifacts.env` declares — the peer states what its source is built to speak.
// There is no default and no fallback: trying one wire and then the other would let a peer
// that half-speaks either pass on whichever answered, and would make two different
// measurements read as one. A peer on the wrong wire fails at dial, every case recording it.
//
// WHAT IS REUSED, AND WHAT IS NOT. The channel — the `ecs` binding's hybrid X25519 + ML-KEM-768
// exchange and its ChaCha20-Poly1305 transport messages (§4.0a, `ENTITY-CHANNEL-ECS.md`) — is
// entity-core-go's own `core/session` package, built from a clean `git archive` of
// entity-core-go at the PINNED oracle commit (tools/peer-contract/run.sh; tools/oracle-pin.env),
// so the driver speaks the channel byte-for-byte as the oracle that measured the peer does, and
// nothing here re-implements Noise. Only that package is imported: it depends on the standard
// library and golang.org/x/crypto alone, and the driver's go.sum pins that closure. go's
// `core/protocol` (VerifySessionHello, CreateSessionAuthenticate) is NOT imported — it pulls
// in the store and a SQLite driver, and go's own go.sum at the pin does not close over them.
// The session proofs, the hello check and `authenticate` are therefore written here, in this
// driver's own codec, from §4.4, §4.6 and §4.7, in the order go's client follows them:
//
//   - nothing is written before the responder's first frame arrives (§4.2: a frame received
//     before it ends the session);
//   - the responder is authenticated from that frame BEFORE we identify ourselves (§4.7) — a
//     discovery dial, as the oracle's is: the identity that answers is recorded and the
//     `run.identity/handshake-peer-id-matches` case compares it with the readiness record;
//   - `authenticate` carries no `author`, `capability`, `audience` or `expires_at` (§4.2a), and
//     is authored under ECFv1-SHA-256 (§4.5a item 1b);
//   - we advertise only `ecfv1-sha256`, the one format this codec authors, so the session's
//     active format is the floor (§4.5) and every later request this driver signs is under it.
package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"sort"
	"time"

	coresession "go.entitychurch.org/entity-core-go/core/session"
)

const (
	wireLegacy  = "legacy-0.8.2.31"
	wireSession = "session-0.8.4.11"
)

// wireMode is set once, from -wire, before anything dials.
var wireMode string

// sessionImpl names the channel implementation this binary was built with; run.sh stamps it
// with -ldflags so a report says which go commit spoke the channel.
var sessionImpl = "entity-core-go/core/session (unstamped build)"

// rawEntity is an entity read off the wire with its `data` kept as the bytes that crossed.
type rawEntity struct {
	typ  string
	data []byte // raw canonical ECF of `data`
	hash []byte // the `included` key it was filed under
}

func rawFields(m []byte) (map[string][]byte, error) {
	ps, err := rawMapEntries(m)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, p := range ps {
		k, _, err := dec(p.k, 0)
		if err != nil {
			return nil, err
		}
		if ks, ok := k.(string); ok {
			out[ks] = p.v
		}
	}
	return out, nil
}

func rawEntityOf(b []byte) (rawEntity, error) {
	f, err := rawFields(b)
	if err != nil {
		return rawEntity{}, err
	}
	t, _, err := dec(f["type"], 0)
	if err != nil {
		return rawEntity{}, fmt.Errorf("entity type: %w", err)
	}
	ts, ok := t.(string)
	if !ok || f["data"] == nil {
		return rawEntity{}, fmt.Errorf("entity has no text type or no data")
	}
	return rawEntity{typ: ts, data: f["data"]}, nil
}

// floorHash is the entity's content hash recomputed under ECFv1-SHA-256 from what crossed.
func (e rawEntity) floorHash() []byte { return contentHash(e.typ, e.data) }

func (e rawEntity) fields() map[string]interface{} {
	v, _, _ := dec(e.data, 0)
	m, _ := v.(map[string]interface{})
	return m
}

// firstFrame splits the responder's first frame into its root and its `included` entries,
// refusing any `included` entry whose key is not the floor hash of its own type and data
// (§1.8 item 1: a content hash is bound to its {type, data} before anything uses it).
func firstFrame(body []byte) (rawEntity, []rawEntity, error) {
	top, err := rawFields(body)
	if err != nil {
		return rawEntity{}, nil, err
	}
	root, err := rawEntityOf(top["root"])
	if err != nil {
		return rawEntity{}, nil, fmt.Errorf("root: %w", err)
	}
	inc := []rawEntity{}
	if top["included"] != nil {
		ps, err := rawMapEntries(top["included"])
		if err != nil {
			return rawEntity{}, nil, err
		}
		for _, p := range ps {
			kv, _, err := dec(p.k, 0)
			key, ok := kv.([]byte)
			if err != nil || !ok {
				return rawEntity{}, nil, fmt.Errorf("an included key is not a byte string")
			}
			e, err := rawEntityOf(p.v)
			if err != nil {
				return rawEntity{}, nil, fmt.Errorf("included: %w", err)
			}
			if !bytes.Equal(e.floorHash(), key) {
				return rawEntity{}, nil, fmt.Errorf("included %s entry is not filed under its own floor hash", e.typ)
			}
			e.hash = key
			inc = append(inc, e)
		}
	}
	return root, inc, nil
}

// dialECS opens the session over the `ecs` binding and authenticates as seed's identity.
func dialECS(addr string, seed byte, to time.Duration) (*session, error) {
	raw, err := net.DialTimeout("tcp", addr, to)
	if err != nil {
		return nil, err
	}
	_ = raw.SetDeadline(time.Now().Add(to))
	sc, err := coresession.Client(raw)
	if err != nil {
		raw.Close()
		return nil, fmt.Errorf("ecs exchange: %w", err)
	}
	binding := sc.Binding()
	priv := keyOf(seed)
	pub := []byte(priv.Public().(ed25519.PublicKey))
	s := &session{c: sc, to: to, priv: priv, pub: pub, peerID: peerIDOf(pub)}
	peerData := cmap(pair{txt("public_key"), bstr(pub)}, pair{txt("key_type"), txt("ed25519")})
	s.selfEnt = entity("system/peer", peerData)
	s.selfHash = contentHash("system/peer", peerData)
	fail := func(f string, a ...interface{}) (*session, error) {
		sc.Abort() // §4.7: the initiator answers no request, so it ends the session with no byte
		return nil, fmt.Errorf(f, a...)
	}

	// --- the responder's first frame, read before anything is written (§4.1, §4.2).
	_ = sc.SetDeadline(time.Now().Add(to))
	_, body, err := s.recv()
	if err != nil {
		return fail("responder's first frame: %w", err)
	}
	root, inc, err := firstFrame(body)
	if err != nil {
		return fail("responder's first frame: %v", err)
	}
	// §4.7, in its order.
	if root.typ != "system/protocol/connect/hello" {
		return fail("first frame's root is %q, not a hello", root.typ)
	}
	var proof rawEntity
	nProofs := 0
	for _, e := range inc {
		if e.typ == "system/protocol/connect/session-proof" {
			proof, nProofs = e, nProofs+1
		}
	}
	if nProofs != 1 {
		return fail("first frame carries %d session-proofs, not exactly one", nProofs)
	}
	pd := proof.fields()
	proofPeer, _ := pd["peer_id"].(string)
	var proofKey []byte
	for _, e := range inc {
		if e.typ != "system/peer" {
			continue
		}
		d := e.fields()
		pk, _ := d["public_key"].([]byte)
		kt, _ := d["key_type"].(string)
		if kt != "ed25519" || len(pk) != ed25519.PublicKeySize || peerIDOf(pk) != proofPeer {
			continue
		}
		// The candidate is the identity entity: filed under the floor hash of exactly
		// {public_key, key_type} (§4.5a item 1a).
		if !bytes.Equal(e.hash, contentHash("system/peer", cmap(pair{txt("public_key"), bstr(pk)}, pair{txt("key_type"), txt("ed25519")}))) {
			continue
		}
		for _, g := range inc {
			if g.typ != "system/signature" {
				continue
			}
			gd := g.fields()
			tgt, _ := gd["target"].([]byte)
			sgn, _ := gd["signer"].([]byte)
			sig, _ := gd["signature"].([]byte)
			if bytes.Equal(tgt, proof.hash) && bytes.Equal(sgn, e.hash) && ed25519.Verify(pk, proof.hash, sig) {
				proofKey = pk
			}
		}
		if proofKey != nil {
			break
		}
	}
	if proofKey == nil {
		return fail("no ed25519 system/peer deriving to the proof's peer_id %q signs the proof", proofPeer)
	}
	role, _ := pd["role"].(string)
	pb, _ := pd["binding"].([]byte)
	ch, _ := pd["channel"].(string)
	decl, _ := pd["declarations"].([]byte)
	if role != "responder" || !bytes.Equal(pb, binding[:]) {
		return fail("the proof's role is %q, or its binding is not this session's", role)
	}
	if ch != sc.Channel() {
		return fail("the proof names channel %q; this session runs %q", ch, sc.Channel())
	}
	if !bytes.Equal(decl, root.floorHash()) {
		return fail("the proof's declarations are not the hello it arrived with")
	}
	hd := root.fields()
	helloPeer, _ := hd["peer_id"].(string)
	_, hasTS := hd["timestamp"].(uint64)
	protos, _ := hd["protocols"].([]interface{})
	if helloPeer != proofPeer || !hasTS || len(protos) == 0 {
		return fail("the hello's peer_id %q is not the proof's, or it lacks timestamp/protocols", helloPeer)
	}
	if hf, present := hd["hash_formats"]; present {
		common := false
		for _, f := range asList(hf) {
			common = common || f == "ecfv1-sha256"
		}
		if !common {
			return fail("the responder does not advertise ecfv1-sha256, the one format this driver authors")
		}
	}
	s.remotePeerID = proofPeer

	// --- authenticate (§4.6): our declarations, a proof over them and this session's binding.
	authData := cmap(
		pair{txt("peer_id"), txt(s.peerID)},
		pair{txt("public_key"), bstr(pub)},
		pair{txt("key_type"), txt("ed25519")},
		pair{txt("protocols"), arr(txt("entity-core/1.0"))},
		pair{txt("timestamp"), uint64v(uint64(time.Now().UnixMilli()))},
		pair{txt("hash_formats"), arr(txt("ecfv1-sha256"))},
		pair{txt("key_types"), arr(txt("ed25519"))},
	)
	authHash := contentHash("system/protocol/connect/authenticate", authData)
	proofData := cmap(
		pair{txt("role"), txt("initiator")},
		pair{txt("peer_id"), txt(s.peerID)},
		pair{txt("binding"), bstr(binding[:])},
		pair{txt("channel"), txt(sc.Channel())},
		pair{txt("declarations"), bstr(authHash)},
	)
	proofHash := contentHash("system/protocol/connect/session-proof", proofData)
	sigData := s.signatureData(proofHash)
	execData := cmap(
		pair{txt("request_id"), txt(s.rid("auth"))},
		pair{txt("uri"), txt("system/protocol/connect")},
		pair{txt("operation"), txt("authenticate")},
		pair{txt("params"), entity("system/protocol/connect/authenticate", authData)},
	)
	authEnv := cmap(
		pair{txt("root"), entity("system/protocol/execute", execData)},
		pair{txt("included"), cmap(
			pair{bstr(s.selfHash), s.selfEnt},
			pair{bstr(proofHash), entity("system/protocol/connect/session-proof", proofData)},
			pair{bstr(contentHash("system/signature", sigData)), entity("system/signature", sigData)},
		)},
	)
	env2, raw2, err := s.send(authEnv)
	if err != nil {
		sc.Close()
		return nil, fmt.Errorf("authenticate: %w", err)
	}
	if st, _, _ := statusOf(env2); st != 200 {
		sc.Close()
		return nil, fmt.Errorf("authenticate -> %d %s", st, codeOf(env2))
	}
	tok, ok := resultField(env2, "token").([]byte)
	if !ok || len(tok) == 0 {
		sc.Close()
		return nil, fmt.Errorf("authenticate response carried no capability token")
	}
	s.capHash = tok
	// As on the legacy wire: the whole included map is forwarded verbatim on every request —
	// the token, its granter identity and its signature are the chain §5.2 resolves from it.
	if inc, err := rawIncluded(raw2); err == nil {
		s.capMat = inc
	}
	if incMap, ok := env2["included"].(map[string]interface{}); ok {
		for k, v := range incMap {
			ty := ""
			if e, ok := v.(map[string]interface{}); ok {
				ty, _ = e["type"].(string)
				if ty == "system/capability/token" {
					if d, ok := e["data"].(map[string]interface{}); ok {
						if g, ok := d["grantee"].([]byte); ok {
							s.diagGrantee = fmt.Sprintf("%x", g)
						}
					}
				}
			}
			s.diagIncluded = append(s.diagIncluded, k[:8]+"…="+ty)
		}
		sort.Strings(s.diagIncluded)
	}
	return s, nil
}

func asList(v interface{}) []string {
	l, _ := v.([]interface{})
	out := []string{}
	for _, x := range l {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
