package peer

// probe_hooks.go — tools/amend-probe ONLY. This file is NOT part of the go peer: build.sh
// copies it into a SCRATCH copy of protocol-generator/go/src/peer/ (under the build cache)
// so the probe can reach the initiator's unexported pieces (the session proof, the
// authenticate builder, the raw channel). The tree itself is never modified.
//
// Everything here builds INPUTS a conformant initiator would never send: a pre-establishment
// authenticate carrying extra or mistyped members, an EXECUTE whose data is written member by
// member, a capability delegated under the probe's own key with any grantee or lifetime.

import (
	"crypto/rand"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// NowMillis is the probe's clock (the same one the peer package signs with).
func NowMillis() uint64 { return nowMillis() }

// StrList is a CBOR array of text.
func StrList(ss ...string) cbor.Value { return strList(ss...) }

// SetPair replaces key's value in pairs, or appends it.
func SetPair(pairs []cbor.Pair, key string, v cbor.Value) []cbor.Pair {
	out := append([]cbor.Pair(nil), pairs...)
	for i := range out {
		if out[i].Key.Kind == cbor.KindText && out[i].Key.Text == key {
			out[i].Val = v
			return out
		}
	}
	return append(out, cbor.Entry(key, v))
}

// DelPair removes key from pairs.
func DelPair(pairs []cbor.Pair, key string) []cbor.Pair {
	var out []cbor.Pair
	for _, p := range pairs {
		if p.Key.Kind == cbor.KindText && p.Key.Text == key {
			continue
		}
		out = append(out, p)
	}
	return out
}

// RandomID is a fresh request_id.
func RandomID() string { return newRequestID() }

// AuthenticateEntity is the initiator's authenticate params entity (§4.6), as Handshake
// writes it, with no `grant`; edit lets a row add or replace members.
func AuthenticateEntity(local Identity, edit func([]cbor.Pair) []cbor.Pair) Entity {
	params := []cbor.Pair{
		cbor.Entry("peer_id", cbor.Text(local.PeerID())),
		cbor.Entry("public_key", cbor.Bytes(local.PublicKey())),
		cbor.Entry("key_type", cbor.Text("ed25519")),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	}
	if edit != nil {
		params = edit(params)
	}
	return mustEntity("system/protocol/connect/authenticate", cbor.NewMap(params...))
}

// AuthenticateEnvelope is a complete `authenticate` EXECUTE for this session's binding:
// the params entity, the initiator's system/peer, its session proof over the binding and
// the params' hash, and the proof's signature. execEdit edits the EXECUTE's data pairs.
func (cc *ClientConnection) AuthenticateEnvelope(local Identity, paramsEdit func([]cbor.Pair) []cbor.Pair, execEdit func([]cbor.Pair) []cbor.Pair) Envelope {
	auth := AuthenticateEntity(local, paramsEdit)
	proof := sessionProof(cc.io.sc.ChannelName(), "initiator", local.PeerID(), cc.io.sc.Binding(), auth.Hash)
	pairs := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(newRequestID())),
		cbor.Entry("uri", cbor.Text("system/protocol/connect")),
		cbor.Entry("operation", cbor.Text("authenticate")),
		cbor.Entry("params", auth.ToCbor()),
	}
	if execEdit != nil {
		pairs = execEdit(pairs)
	}
	exec := mustEntity("system/protocol/execute", cbor.NewMap(pairs...))
	return NewEnvelope(exec, local.PeerEntity(), proof, local.SignEntity(proof))
}

// ProbeOpen runs the binding's exchange and §4.7's checks on the responder's first frame,
// starts the read loop, and stops BEFORE authenticate: the caller writes its own. On
// return the connection is in the pre-establishment state.
func (cc *ClientConnection) ProbeOpen(local Identity) error {
	_ = cc.raw.SetDeadline(time.Now().Add(AuthenticateDeadline))
	var sc session.Channel
	var err error
	switch cc.channel {
	case session.ChannelTLS13:
		sc, err = session.InitiateTLS13(cc.raw, PreEstablishmentBytes)
	case session.ChannelPlain:
		sc, err = session.InitiatePlain(cc.raw, PreEstablishmentBytes)
	default:
		cc.channel = session.ChannelECS
		sc, err = session.Initiate(cc.raw, PreEstablishmentBytes)
	}
	if err != nil {
		_ = cc.raw.Close()
		return &HandshakeError{Step: "session", Code: err.Error()}
	}
	sc.BeginFrame()
	payload, _, err := readFrameDeclared(sc)
	if err != nil {
		_ = sc.Close()
		return &HandshakeError{Step: "first-frame", Code: "unreadable"}
	}
	first, err := EnvelopeOfFrame(payload)
	if err != nil {
		_ = sc.Close()
		return &HandshakeError{Step: "first-frame", Code: "undecodable"}
	}
	if cc.discover {
		cc.expectPeer = proofPeerOf(first)
	}
	responder, why := authenticateResponder(first, cc.expectPeer, sc.ChannelName(), sc.Binding())
	if why != "" {
		_ = sc.Close()
		return &HandshakeError{Step: "first-frame", Code: why}
	}
	cc.helloHash, cc.remoteHello = first.Root.Hash, first.Root
	_ = cc.raw.SetDeadline(time.Time{})
	tio := newTransportIO(sc)
	cc.io = tio
	c := &conn{onSession: true, binding: sc.Binding(), channel: sc.ChannelName(), suite: sc.Suite(), remotePeerID: cc.expectPeer, remotePeer: responder}
	c.outbound, c.outboundWithin = tio.outbound, tio.outboundWithin
	cc.c, tio.c = c, c
	signer := local
	tio.signer = &signer
	cc.remotePeerID = cc.expectPeer
	go func() {
		tio.readLoop(func(env Envelope) {
			requestID, _ := env.Root.Text("request_id")
			_ = tio.writeResponse(NewEnvelope(MakeResponse(requestID, 404, ErrorResult("handler_not_found", ""))), env.Name())
		})
		tio.closeIO()
	}()
	return nil
}

// Session is the session grant and the entities that verify it.
func (cc *ClientConnection) Session() (token, granterPeer, capSig Entity) {
	return cc.capability, cc.granterPeer, cc.capSignature
}

// Delegate mints a child of parent under by's key (§5.5): granter = by, the given grantee
// and grants, parent = parent's hash, created_at/expires_at as given (expiresAt nil = none).
// It returns the child and by's signature over it.
func Delegate(by Identity, parent Entity, grantee []byte, grants cbor.Value, createdAt uint64, expiresAt *uint64) (Entity, Entity) {
	pairs := []cbor.Pair{
		cbor.Entry("granter", cbor.Bytes(by.IdentityHash())),
		cbor.Entry("grantee", cbor.Bytes(grantee)),
		cbor.Entry("grants", grants),
		cbor.Entry("created_at", cbor.Uint(createdAt)),
		cbor.Entry("parent", cbor.Bytes(parent.Hash)),
	}
	if expiresAt != nil {
		pairs = append(pairs, cbor.Entry("expires_at", cbor.Uint(*expiresAt)))
	}
	tok := mustEntity("system/capability/token", cbor.NewMap(pairs...))
	return tok, by.SignEntity(tok)
}

// ForgedSignature is a system/signature over target naming signer, with random bytes.
func ForgedSignature(target, signer []byte) Entity {
	b := make([]byte, 64)
	_, _ = rand.Read(b)
	return mustEntity("system/signature", cbor.NewMap(
		cbor.Entry("target", cbor.Bytes(target)),
		cbor.Entry("signer", cbor.Bytes(signer)),
		cbor.Entry("algorithm", cbor.Text("ed25519")),
		cbor.Entry("signature", cbor.Bytes(b)),
	))
}

// ExecuteOf materializes an EXECUTE from its data pairs, written member by member.
func ExecuteOf(pairs []cbor.Pair) Entity {
	return mustEntity("system/protocol/execute", cbor.NewMap(pairs...))
}

// SendCloseOnly writes the binding's CLOSE and nothing else (the read loop stays up).
func (cc *ClientConnection) SendCloseOnly() error { return cc.io.sc.SendClose() }
