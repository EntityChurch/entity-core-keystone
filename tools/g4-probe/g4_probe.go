// g4_probe.go — drive core post-0.8.3.33 -G §0 (arch A-G-4) and keystone F239 on the wire.
// **Kind A (probe).** It measures; it does not gate and never enters a conformance number.
//
// WHY THIS EXISTS. Arch's -G removes `system/capability:request` on a defect read from the
// text: request mints a ROOT (`parent: null`) under a presented capability L, nothing links
// that root T back to L, so revoking L leaves T live. Keystone confirmed it by text on
// 2026-11-13 and said so as "not driven". This drives it.
//
// THIS FILE IS NOT A STANDALONE PROGRAM. It is package `validate`, copied by run.sh into a
// CLEAN ARCHIVE of entity-core-go's cmd/internal/validate at the pinned oracle ref, so it
// reuses the oracle's own wire client and token builders instead of a hand-rolled codec.
// Nothing is written into the go tree.
//
// THE SCENARIO (arch's, two parties): O and P are fresh identities on peer B.
//
//	L  = O signs a child of O's connection cap, grantee P  (O delegates L to P)
//	T  = P presents L to B's `request`              (a root B signs, grantee P)
//	C  = P signs a child of L for itself             (the road -G keeps, C-G2)
//	O revokes L at B.  Then P presents L, C and T.
//
// CONTROLS — a result is reported only when both hold:
//   - before: L, C and T are each ADMITTED (else the rig, not the peer, is measured);
//   - after:  L and C are DENIED (else revocation itself is not wired, and T's 200 says nothing).
//
// The measured arm is T after the revocation: 2xx = -G §0 CONFIRMED at this peer; a deny
// means this peer links T to L, which the spec does not require.
//
// F239 ARM: L' = O→P carrying `no_delegation`. Control: a child of L' is DENIED. P presents
// L' to `request` → T'. Measured: T' carries no caveat, and a child of T' is ADMITTED
// (the caveat laundered in one hop).
//
// H7 / H8-TODAY ARMS (2026-11-13, core -H DRAFT 2): see g4H7H8. They measure what -H claims
// verifiers already do (a third-party child) and what it adds (a granter's revoke).
package validate

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// G4Arm is one row of the report.
type G4Arm struct {
	Name   string `json:"name"`
	Want   string `json:"want"`
	Status uint   `json:"status"`
	Note   string `json:"note,omitempty"`
	OK     bool   `json:"ok"`
}

// G4Report is the whole measurement.
type G4Report struct {
	Peer      string  `json:"peer"`
	Addr      string  `json:"addr"`
	Arms      []G4Arm `json:"arms"`
	Trusted   bool    `json:"trusted"`
	GVerdict  string  `json:"g_verdict"`
	F239      string  `json:"f239_verdict"`
	TParent   string  `json:"t_parent"`
	TExpires  string  `json:"t_expires_at"`
	TCaveats  string  `json:"t_prime_caveats"`
	FF1       string  `json:"ff1_verdict"`
	T3Expires string  `json:"t3_expires_at"`
	H7        string  `json:"h7_verdict"`
	H8Today   string  `json:"h8_today_verdict"`
	StartedAt string  `json:"started_at"`
}

func g4TreeGet() types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/tree"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"get"}},
	}
}

func g4Request(c *PeerClient) types.GrantEntry {
	return types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"/" + string(c.RemotePeerID()) + "/*"}},
		Operations: types.CapabilityScope{Include: []string{"request"}},
	}
}

// g4Link is a minted link plus every entity a verifier needs to walk it to B.
type g4Link struct {
	h        hash.Hash
	included map[hash.Hash]entity.Entity
}

// g4Delegate: signer signs a child of parent for grantee. parent==nil means signer's
// connection cap (its chain then comes from signer's AuthenticateIncluded). The child's
// expires_at equals the parent connection cap's (none if it has none), so §5.6 admits it.
func g4Delegate(signer *PeerClient, parent *g4Link, grantee entity.Entity, grants []types.GrantEntry, cav *types.DelegationCaveats, createdAt uint64) (g4Link, error) {
	inc := map[hash.Hash]entity.Entity{}
	var ph hash.Hash
	if parent == nil {
		cc := signer.CapEntity()
		ph = cc.ContentHash
		inc[cc.ContentHash] = cc
		for h, e := range signer.AuthenticateIncluded() {
			inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
		}
	} else {
		ph = parent.h
		for h, e := range parent.included {
			inc[h] = e
		}
	}
	exp, err := signer.ConnectionCapExpiresAt()
	if err != nil {
		return g4Link{}, err
	}
	id := signer.IdentityEntity()
	inc[id.ContentHash] = id
	td := types.CapabilityTokenData{
		Grants:            grants,
		Granter:           types.SingleSigGranter(id.ContentHash),
		Grantee:           grantee.ContentHash,
		Parent:            &ph,
		CreatedAt:         createdAt,
		ExpiresAt:         exp,
		DelegationCaveats: cav,
	}
	capEnt, sigEnt, err := createCapabilityToken(td, signer.Keypair(), id)
	if err != nil {
		return g4Link{}, err
	}
	inc[capEnt.ContentHash] = capEnt
	inc[sigEnt.ContentHash] = sigEnt
	return g4Link{h: capEnt.ContentHash, included: inc}, nil
}

// g4Present: author presents link as the EXECUTE's capability.
func g4Present(author *PeerClient, link g4Link, uri, op string, params entity.Entity, res *types.ResourceTarget) (uint, entity.Envelope, error) {
	raw, err := ecf.Encode(params)
	if err != nil {
		return 0, entity.Envelope{}, err
	}
	id := author.IdentityEntity()
	ed := types.ExecuteData{
		RequestID: author.NextRequestID(), URI: uri, Operation: op, Params: raw,
		Author: id.ContentHash, Capability: link.h, Resource: res,
	}
	ee, err := ed.ToEntity()
	if err != nil {
		return 0, entity.Envelope{}, err
	}
	sig, err := signEntity(ee.ContentHash, author.Keypair(), id)
	if err != nil {
		return 0, entity.Envelope{}, err
	}
	inc := map[hash.Hash]entity.Entity{id.ContentHash: id, sig.ContentHash: sig}
	for h, e := range link.included {
		inc[h] = e
	}
	resp, _, err := author.SendRawEnvelope(entity.NewEnvelope(ee, inc))
	if err != nil {
		return 0, entity.Envelope{}, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return 0, resp, fmt.Errorf("response root %s: %w", resp.Root.Type, err)
	}
	g4LastNote = ""
	if rd.Status < 200 || rd.Status >= 300 {
		var re entity.Entity
		if ecf.Decode(rd.Result, &re) == nil {
			var m map[string]any
			_ = ecf.Decode(re.Data, &m)
			g4LastNote = fmt.Sprintf("%s %v", re.Type, m)
		}
	} else if rd.Status == 0 {
		g4LastNote = "status 0, root " + resp.Root.Type
	}
	return rd.Status, resp, nil
}

// g4LastNote is the decoded error result of the last non-2xx response (diagnostic only).
var g4LastNote string

func g4Get(author *PeerClient, link g4Link) (uint, error) {
	params, res, err := buildSimpleGetParams()
	if err != nil {
		return 0, err
	}
	st, _, err := g4Present(author, link, serverTreeURI(author), "get", params, res)
	return st, err
}

// g4RequestUnder: author presents link to `request`, asking for tree:get. Returns T as a
// presentable link (T, its signature, B's identity via author's AuthenticateIncluded).
func g4RequestUnder(author *PeerClient, link g4Link) (uint, g4Link, *types.CapabilityTokenData, error) {
	params, err := types.CapabilityRequestData{Grants: []types.GrantEntry{g4TreeGet()}}.ToEntity()
	if err != nil {
		return 0, g4Link{}, nil, err
	}
	uri := fmt.Sprintf("entity://%s/system/capability", author.RemotePeerID())
	st, resp, err := g4Present(author, link, uri, "request", params, nil)
	if err != nil || st != 200 {
		return st, g4Link{}, nil, err
	}
	rd, _ := types.ExecuteResponseDataFromEntity(resp.Root)
	var re entity.Entity
	if err := ecf.Decode(rd.Result, &re); err != nil {
		return st, g4Link{}, nil, fmt.Errorf("decode result: %w", err)
	}
	var gd types.CapabilityGrantData
	if err := ecf.Decode(re.Data, &gd); err != nil {
		return st, g4Link{}, nil, fmt.Errorf("decode grant: %w", err)
	}
	tok, ok := resp.Included[gd.Token]
	if !ok {
		return st, g4Link{}, nil, fmt.Errorf("minted token not in response.included")
	}
	inc := map[hash.Hash]entity.Entity{tok.ContentHash: tok}
	found := false
	for h, e := range resp.Included {
		if e.Type != types.TypeSignature {
			continue
		}
		var sd types.SignatureData
		if ecf.Decode(e.Data, &sd) == nil && sd.Target == gd.Token {
			inc[h] = e
			found = true
		}
	}
	if !found {
		return st, g4Link{}, nil, fmt.Errorf("minted token's signature not in response.included")
	}
	for h, e := range author.AuthenticateIncluded() {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	td, err := types.CapabilityTokenDataFromEntity(tok)
	if err != nil {
		return st, g4Link{}, nil, err
	}
	return st, g4Link{h: tok.ContentHash, included: inc}, &td, nil
}

func g4Admit(st uint) bool { return st >= 200 && st < 300 }

// g4OutsideFloor is bound at peer init and outside the §4.4 discovery floor, so a
// get on it is admitted only by authority beyond the floor.
const g4OutsideFloor = "system/capability/policy/default"

func g4GetAt(author *PeerClient, link g4Link, path string) (uint, error) {
	params, _, err := buildSimpleGetParams()
	if err != nil {
		return 0, err
	}
	st, _, err := g4Present(author, link, serverTreeURI(author), "get", params, &types.ResourceTarget{Targets: []string{path}})
	return st, err
}

// g4ConnLink is the client's current connection cap as a presentable link.
func g4ConnLink(c *PeerClient) g4Link {
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range c.AuthenticateIncluded() {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	cc := c.CapEntity()
	inc[cc.ContentHash] = cc
	return g4Link{h: cc.ContentHash, included: inc}
}

// g4FF1 drives arch FF-1: O delegates L3 (configure) to P; P configures its own policy
// entry under L3 with no ttl_ms; P renews and receives T3; O revokes L3. Controls: L3 is
// denied, and a fresh renew no longer reaches the out-of-floor path (the entry is dead).
// Measured: T3, minted before the revocation, still reaches it.
func g4FF1(ctx context.Context, O, P *PeerClient, now uint64, add func(string, string, uint, bool, string), r *G4Report) {
	r.FF1 = "UNMEASURED (a control failed)"
	conf := types.GrantEntry{
		Handlers:   types.CapabilityScope{Include: []string{"system/capability"}},
		Resources:  types.CapabilityScope{Include: []string{"/*/*"}},
		Operations: types.CapabilityScope{Include: []string{"configure"}},
	}
	L3, err := g4Delegate(O, nil, P.IdentityEntity(), []types.GrantEntry{g4TreeGet(), conf}, nil, now)
	if err != nil {
		add("ff1_rig_mint_L3", "mint", 0, false, err.Error())
		return
	}
	pattern := hex.EncodeToString(P.IdentityEntity().ContentHash.Bytes())
	params, err := types.CapabilityPolicyEntryData{PeerPattern: pattern, Grants: []types.GrantEntry{g4TreeGet()}, Notes: "g4-probe FF-1"}.ToEntity()
	if err != nil {
		add("ff1_rig_entry", "build", 0, false, err.Error())
		return
	}
	uri := fmt.Sprintf("entity://%s/system/capability", P.RemotePeerID())
	path := "system/capability/policy/" + pattern
	ok := true
	st, _, err := g4Present(P, L3, uri, "configure", params, &types.ResourceTarget{Targets: []string{path}})
	c := err == nil && st == 200
	ok = ok && c
	add("ff1_configure_own_entry_under_L3", "200", st, c, errNote(err))
	err = P.Renew(ctx)
	c = err == nil
	ok = ok && c
	add("ff1_renew_mints_T3", "200", 0, c, errNote(err))
	T3 := g4ConnLink(P)
	if td, e := types.CapabilityTokenDataFromEntity(P.CapEntity()); e == nil {
		r.T3Expires = "none"
		if td.ExpiresAt != nil {
			r.T3Expires = fmt.Sprint(*td.ExpiresAt)
		}
	}
	st, err = g4GetAt(P, T3, g4OutsideFloor)
	c = err == nil && g4Admit(st)
	ok = ok && c
	add("ff1_before_T3_reaches_out_of_floor", "2xx", st, c, errNote(err))
	rv, why := revokeAtPeer(O, L3.h, L3.included)
	ok = ok && rv
	add("ff1_O_revokes_L3", "200", 0, rv, why)
	st, err = g4GetAt(P, L3, g4OutsideFloor)
	c = err == nil && !g4Admit(st)
	ok = ok && c
	add("ff1_after_L3_denied", "deny", st, c, errNote(err))
	err = P.Renew(ctx)
	if err == nil {
		st, err = g4GetAt(P, g4ConnLink(P), g4OutsideFloor)
	}
	c = err == nil && !g4Admit(st)
	ok = ok && c
	add("ff1_after_fresh_renew_denied (entry dead)", "deny", st, c, errNote(err))
	st, err = g4GetAt(P, T3, g4OutsideFloor)
	esc := err == nil && g4Admit(st)
	add("MEASURED_ff1_after_T3", "2xx = FF-1 confirmed", st, true, errNote(err))
	if ok {
		if esc {
			r.FF1 = "CONFIRMED: T3 (renewed under an entry configured under L3) admitted after L3 revoked"
		} else {
			r.FF1 = "NOT REPRODUCED: T3 denied after L3 revoked"
		}
	}
}

// g4H7H8 measures what core -H DRAFT 2 claims verifiers already do, on today's (0.8.3.33) text.
// H7: P signs a child C3 of L for a THIRD party Q (grantee Q, granter P). Q presents C3.
// Measured: admitted before (a third-party child verifies by §5.5 linkage alone), and denied
// after O revokes L (the marker on L reaches what P caused, which is -H's whole claim).
// H8-today: before that revocation, P revokes C3 presenting L, which covers tree:get only and
// not system/capability:revoke. 0.8.3.33 says "no granter-identity check", so a conformant peer
// refuses; a 2xx means the peer already carries a granter carve-out. Run on a separate L so the
// H8 arm cannot pre-empt the H7 arm's revocation.
func g4H7H8(ctx context.Context, O, P *PeerClient, now uint64, add func(string, string, uint, bool, string), r *G4Report) {
	r.H7, r.H8Today = "UNMEASURED (a control failed)", "UNMEASURED (a control failed)"
	Q, err := NewPeerClient(O.Addr())
	if err == nil {
		err = Q.Connect(ctx)
	}
	if err != nil {
		add("h7_rig_connect_Q", "connect", 0, false, err.Error())
		return
	}
	defer Q.Close()
	Q.PerformHandshake(ctx)
	if !Q.Connected() {
		add("h7_rig_authenticate_Q", "authenticated", 0, false, "")
		return
	}
	L, err := g4Delegate(O, nil, P.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now)
	if err != nil {
		add("h7_rig_mint_L", "mint", 0, false, err.Error())
		return
	}
	C3, err := g4Delegate(P, &L, Q.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+1)
	if err != nil {
		add("h7_rig_mint_C3", "mint", 0, false, err.Error())
		return
	}
	st, err := g4Get(P, L)
	ctl := err == nil && g4Admit(st)
	add("h7_before_L_admitted_for_P", "2xx", st, ctl, errNote(err))
	st, err = g4Get(Q, C3)
	before := err == nil && g4Admit(st)
	add("MEASURED_h7_third_party_child_admitted_for_Q", "2xx = H7 already verifies", st, true, errNote(err))
	rv, why := revokeAtPeer(O, L.h, L.included)
	add("h7_O_revokes_L", "200", 0, rv, why)
	st, err = g4Get(P, L)
	c2 := err == nil && !g4Admit(st)
	add("h7_after_L_denied", "deny", st, c2, errNote(err))
	st, err = g4Get(Q, C3)
	after := err == nil && !g4Admit(st)
	add("MEASURED_h7_after_C3_denied", "deny = the marker on L reaches P's third-party child", st, true, errNote(err))
	if ctl && rv && c2 {
		switch {
		case before && after:
			r.H7 = "HOLDS: a third-party child verifies today, and a marker on its parent ends it"
		case !before:
			r.H7 = "REFUTED: this peer refuses a third-party child today (H7 is new behaviour here)"
		default:
			r.H7 = "REFUTED: the third-party child survives its parent's revocation"
		}
	}

	// H8-today, on its own L' and child C4.
	Lp, err := g4Delegate(O, nil, P.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+2)
	if err != nil {
		add("h8_rig_mint_Lp", "mint", 0, false, err.Error())
		return
	}
	C4, err := g4Delegate(P, &Lp, Q.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+3)
	if err != nil {
		add("h8_rig_mint_C4", "mint", 0, false, err.Error())
		return
	}
	st, err = g4Get(Q, C4)
	ctl = err == nil && g4Admit(st)
	add("h8_before_C4_admitted_for_Q", "2xx", st, ctl, errNote(err))
	params, err := (types.CapabilityRevokeRequestData{Token: C4.h, Reason: "g4-probe H8"}).ToEntity()
	if err != nil {
		add("h8_rig_build_revoke", "build", 0, false, err.Error())
		return
	}
	inc := g4Link{h: Lp.h, included: map[hash.Hash]entity.Entity{}}
	for h, e := range Lp.included {
		inc.included[h] = e
	}
	for h, e := range C4.included {
		inc.included[h] = e
	}
	uri := fmt.Sprintf("entity://%s/system/capability", P.RemotePeerID())
	path := "system/capability/revocations/" + hex.EncodeToString(C4.h.Bytes())
	st, _, err = g4Present(P, inc, uri, "revoke", params, &types.ResourceTarget{Targets: []string{path}})
	refused := err == nil && !g4Admit(st)
	add("MEASURED_h8_granter_revokes_own_child_without_revoke_grant", "deny = 0.8.3.33 conformant; H8 is new", st, true, errNote(err))
	if ctl && err == nil {
		if refused {
			r.H8Today = fmt.Sprintf("REFUSED (%d): no granter path today; H8 is new behaviour", st)
		} else {
			st2, _ := g4Get(Q, C4)
			r.H8Today = fmt.Sprintf("ADMITTED (%d): a granter carve-out exists today, not in 0.8.3.33; C4 afterwards %d", st, st2)
		}
	}
}

// RunG4 drives the scenario against addr. It never returns an error for a peer result;
// only a rig failure is an error, and it is reported in the arms.
func RunG4(addr, peer string) G4Report {
	r := G4Report{Peer: peer, Addr: addr, StartedAt: time.Now().UTC().Format(time.RFC3339)}
	add := func(name, want string, st uint, ok bool, note string) {
		r.Arms = append(r.Arms, G4Arm{Name: name, Want: want, Status: st, OK: ok, Note: note})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	O, err := NewPeerClient(addr)
	if err == nil {
		err = O.Connect(ctx)
	}
	P, err2 := NewPeerClient(addr)
	if err2 == nil {
		err2 = P.Connect(ctx)
	}
	if err != nil || err2 != nil {
		add("rig_connect", "connect", 0, false, fmt.Sprint(err, err2))
		r.GVerdict, r.F239 = "UNMEASURED", "UNMEASURED"
		return r
	}
	defer O.Close()
	defer P.Close()
	O.PerformHandshake(ctx)
	P.PerformHandshake(ctx)
	if !O.Connected() || !P.Connected() {
		add("rig_authenticate", "both authenticated", 0, false, "handshake did not yield a connection cap")
		r.GVerdict, r.F239 = "UNMEASURED", "UNMEASURED"
		return r
	}

	// Rig control: the oracle's own self-chain builder, so a rig fault is told from ours.
	if env, _, err := buildSelfChainExecute(P, validChainCaps(nil, 1), serverTreeURI(P), "get", admitResource()); err == nil {
		cr := admitOutcome(P, env, "rig")
		add("rig_oracle_selfchain_admitted", "2xx", 0, cr.Severity == Pass, cr.Message)
	}
	now := uint64(time.Now().UnixMilli()) - 2000
	grants := []types.GrantEntry{g4TreeGet(), g4Request(P)}
	L, err := g4Delegate(O, nil, P.IdentityEntity(), grants, nil, now)
	if err != nil {
		add("rig_mint_L", "mint", 0, false, err.Error())
		r.GVerdict, r.F239 = "UNMEASURED", "UNMEASURED"
		return r
	}
	C, _ := g4Delegate(P, &L, P.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+1)

	trusted := true
	st, err := g4Get(P, L)
	ok := err == nil && g4Admit(st)
	trusted = trusted && ok
	add("before_L_admitted", "2xx", st, ok, errNote(err))

	st, T, td, err := g4RequestUnder(P, L)
	ok = err == nil && st == 200
	trusted = trusted && ok
	add("request_under_L_mints_T", "200", st, ok, errNote(err))
	if td != nil {
		r.TParent = fmt.Sprint(td.Parent)
		if td.Parent == nil {
			r.TParent = "null (root)"
		}
		r.TExpires = "none"
		if td.ExpiresAt != nil {
			r.TExpires = fmt.Sprint(*td.ExpiresAt)
		}
	}
	if ok {
		st, err = g4Get(P, T)
		ok = err == nil && g4Admit(st)
		trusted = trusted && ok
		add("before_T_admitted", "2xx", st, ok, errNote(err))
	}
	st, err = g4Get(P, C)
	ok = err == nil && g4Admit(st)
	trusted = trusted && ok
	add("before_C_child_of_L_admitted", "2xx", st, ok, errNote(err))

	revoked, why := revokeAtPeer(O, L.h, L.included)
	trusted = trusted && revoked
	add("O_revokes_L", "200", 0, revoked, why)

	st, err = g4Get(P, L)
	ok = err == nil && !g4Admit(st)
	trusted = trusted && ok
	add("after_L_denied", "deny", st, ok, errNote(err))
	st, err = g4Get(P, C)
	ok = err == nil && !g4Admit(st)
	trusted = trusted && ok
	add("after_C_denied (C-G2)", "deny", st, ok, errNote(err))

	r.Trusted = trusted
	r.GVerdict = "UNMEASURED (a control failed)"
	if T.h != (hash.Hash{}) {
		st, err = g4Get(P, T)
		escaped := err == nil && g4Admit(st)
		add("MEASURED_after_T", "2xx = -G §0 confirmed", st, true, errNote(err))
		if trusted {
			if escaped {
				r.GVerdict = "CONFIRMED: T admitted after L revoked"
			} else {
				r.GVerdict = "NOT REPRODUCED: this peer denies T after L revoked"
			}
		}
	}

	// FF-1 arm, on its own client so its renews do not touch P's earlier arms.
	if P3, e := NewPeerClient(O.Addr()); e == nil && P3.Connect(ctx) == nil {
		P3.PerformHandshake(ctx)
		if P3.Connected() {
			g4FF1(ctx, O, P3, now+10, add, &r)
		}
		P3.Close()
	} else {
		r.FF1 = "UNMEASURED (rig)"
	}

	g4H7H8(ctx, O, P, now+20, add, &r)

	// F239 arm.
	yes := true
	L2, err := g4Delegate(O, nil, P.IdentityEntity(), grants, &types.DelegationCaveats{NoDelegation: &yes}, now+2)
	if err != nil {
		add("rig_mint_L2", "mint", 0, false, err.Error())
		r.F239 = "UNMEASURED"
		return r
	}
	f239ok := true
	CL2, _ := g4Delegate(P, &L2, P.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+3)
	st, err = g4Get(P, CL2)
	ok = err == nil && !g4Admit(st)
	f239ok = f239ok && ok
	add("f239_child_of_no_delegation_L2_denied", "deny", st, ok, errNote(err))
	st, T2, td2, err := g4RequestUnder(P, L2)
	ok = err == nil && st == 200
	f239ok = f239ok && ok
	add("f239_request_under_L2_mints_T2", "200", st, ok, errNote(err))
	r.F239 = "UNMEASURED (a control failed)"
	if ok && td2 != nil {
		r.TCaveats = "none"
		if td2.DelegationCaveats != nil {
			r.TCaveats = fmt.Sprintf("%+v", *td2.DelegationCaveats)
		}
		CT2, _ := g4Delegate(P, &T2, P.IdentityEntity(), []types.GrantEntry{g4TreeGet()}, nil, now+4)
		st, err = g4Get(P, CT2)
		laundered := err == nil && g4Admit(st)
		add("MEASURED_f239_child_of_T2", "2xx = F239 confirmed", st, true, errNote(err))
		if f239ok {
			if laundered {
				r.F239 = "CONFIRMED: no_delegation dropped by request; a child of T2 is admitted"
			} else {
				r.F239 = "NOT REPRODUCED: a child of T2 is denied"
			}
		}
	}
	return r
}

func errNote(err error) string {
	if err != nil {
		return err.Error()
	}
	n := g4LastNote
	g4LastNote = ""
	return n
}
