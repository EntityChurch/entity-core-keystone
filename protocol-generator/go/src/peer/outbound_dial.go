package peer

// outbound_dial.go — `system/validate/dispatch-outbound` reaching a THIRD peer (keystone
// decision, 2026-12-10; the GUIDE-CONFORMANCE §7a.1 gap is routed by the lead).
//
// GUIDE-CONFORMANCE §7a.1 has dispatch-outbound send back to its caller over the inbound
// connection. Core §4.7's row "a dial that names a peer refuses a listener answering as
// another" needs the target to send to a peer B that is NOT the caller, by dialing B. The
// contract, identical at the five M1 peers:
//
//   - `target` names the caller's peer, or is peer-relative → the reentry path, unchanged.
//   - `target` names a peer P that is not the caller → P's transport profiles are read
//     from THIS peer's tree at system/peer/transport/{h}/ (core §4: {h} is the lowercase
//     hex of P's system/peer identity entity's content hash; EXTENSION-NETWORK §6.5.1),
//     ordered (priority asc, profile-id lex) (§6.5.1a D1), and each is dialed with this
//     peer's own dialer, expecting P, until one establishes. §4.7's initiator checks (the
//     responder's first frame is a hello whose proof's peer_id is P, and the rest) run in
//     Handshake; any failure ends that session with no byte sent.
//   - no usable profile, or no establishment, is 503 service_unavailable with a message
//     saying which (the text names no code for a failed establishment). The dialed
//     session stays open after the response, served by this peer and closed at shutdown or
//     by the remote; a session whose establishment failed is never kept. It is not reused.

import (
	"sort"
	"strings"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// transportProfile is one dialable `system/peer/transport/tcp` profile.
type transportProfile struct {
	id       string // the profile-id: the final path segment (§6.5.1a Q2)
	priority uint64
	channel  string // ecs (absent), tls13 or plain (§6.5.1, v1.18)
	hostport string
}

// profileRequired is §6.5.1's MUST list: every profile carries these.
var profileRequired = []string{"peer_id", "transport_type", "endpoint", "supported_ops", "freshness", "nonce_required", "cap_flow"}

// identityHexOfPeerID is {h} for a peer-id: the lowercase hex of the content hash of the
// system/peer identity entity the id names. Only an id in its key_type's declared form
// whose digest IS the public key (Ed25519, identity hash_type) names an entity this peer
// can rebuild; any other names none, and ok is false.
func identityHexOfPeerID(peerID string) (string, bool) {
	id, err := entitycore.ParsePeerID(peerID)
	if err != nil || id.KeyType != entitycore.KeyTypeEd25519 || id.HashType != entitycore.HashTypeIdentity ||
		!entitycore.IsCanonicalPeerID(peerID) {
		return "", false
	}
	return hexOf(PeerEntityOfPublicKey(id.Digest).Hash), true
}

// transportProfilesOf reads P's profiles from this peer's tree, keeps the ones this peer
// can dial, and orders them by (priority asc, profile-id lex). A profile whose
// `transport_type` does not equal its type's suffix is rejected (§6.5.1a D5), as is one
// missing a required field, an endpoint whose url is not tcp://host:port (D4), or a
// `channel` this peer does not speak. The inner `peer_id` is not read: position is the
// authority (D7), and the dial names P whatever the profile says.
func (p *Peer) transportProfilesOf(peerID string) []transportProfile {
	h, ok := identityHexOfPeerID(peerID)
	if !ok {
		return nil
	}
	base := "/" + p.localPeer + "/system/peer/transport/" + h
	var out []transportProfile
	for _, row := range p.store.Listing(base) {
		if row.Hash == "" {
			continue
		}
		e, ok := p.store.GetAt(base + "/" + row.Segment)
		if !ok {
			continue
		}
		if prof, ok := dialableProfile(row.Segment, e); ok {
			out = append(out, prof)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].priority != out[j].priority {
			return out[i].priority < out[j].priority
		}
		return out[i].id < out[j].id
	})
	return out
}

func dialableProfile(id string, e Entity) (transportProfile, bool) {
	const prefix = "system/peer/transport/"
	if !strings.HasPrefix(e.Type, prefix) {
		return transportProfile{}, false
	}
	suffix := e.Type[len(prefix):]
	for _, k := range profileRequired {
		if _, ok := e.Field(k); !ok {
			return transportProfile{}, false
		}
	}
	if tt, ok := e.Text("transport_type"); !ok || tt != suffix {
		return transportProfile{}, false // D5: a mismatch is rejected, fail closed
	}
	if suffix != "tcp" {
		return transportProfile{}, false // the one live transport this peer dials
	}
	ep, _ := e.Field("endpoint")
	urlV, ok := MapField(ep, "url")
	if !ok || urlV.Kind != cbor.KindText || !strings.HasPrefix(urlV.Text, "tcp://") {
		return transportProfile{}, false
	}
	hostport := urlV.Text[len("tcp://"):]
	channel := session.ChannelECS
	if cv, present := e.Field("channel"); present {
		if cv.Kind != cbor.KindText {
			return transportProfile{}, false
		}
		channel = cv.Text
	}
	// ParseAddress names the binding and checks host:port; an unknown channel is refused.
	ch, hp, ok := session.ParseAddress(channel + "://" + hostport)
	if !ok {
		return transportProfile{}, false
	}
	prio := uint64(100)
	if id == "primary" {
		prio = 0
	}
	if pv, present := e.Field("priority"); present {
		if pv.Kind != cbor.KindUint {
			return transportProfile{}, false
		}
		prio = pv.Uint
	}
	return transportProfile{id: id, priority: prio, channel: ch, hostport: hp}, true
}

// dialNamedPeer establishes a session with peerID through its profiles in this peer's
// tree, with this peer's own dialer (it serves the session and carries its grant, §4.4).
// why says what failed when cc is nil: no profile, or no profile established.
func (p *Peer) dialNamedPeer(peerID string) (cc *ClientConnection, why string) {
	profiles := p.transportProfilesOf(peerID)
	if len(profiles) == 0 {
		return nil, "no transport profile for " + peerID + " under system/peer/transport/"
	}
	last := ""
	for _, prof := range profiles {
		c, err := dialChannel(prof.channel, prof.hostport, peerID)
		if err != nil {
			last = prof.id + ": " + err.Error()
			continue
		}
		c.serve = p
		if err := c.Handshake(p.identity); err != nil {
			last = prof.id + ": " + err.Error() // §4.7: the session ended, no byte sent
			c.Abort()                           // and a refused authenticate's session with it
			continue
		}
		return c, ""
	}
	return nil, "no session with " + peerID + " established (" + last + ")"
}
