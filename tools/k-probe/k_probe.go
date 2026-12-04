// k_probe.go — drive core post-0.8.3.33 -K DRAFT 2 (+§11.1) at a peer, across a real restart,
// and the target-side half of -I that no check drove (arch -17-c §1).
// **Kind A (probe).** It measures; it does not gate and never enters a conformance number.
//
// WHY THIS EXISTS. Arch's A-17e-3 asks keystone to carry -K's §8 rows, and go's -19-b §4 names
// the ones a validator cannot drive at a peer it did not write: the restart, among others. The
// oracle carries two -K rows over the wire; this carries the restart (F271, which earned -K), the
// re-bound arm, the dropped-unrevoked arm, and the off-protocol arm, and — because -K makes an
// unrecorded root fail first — the only form of arch's owed target-side row that measures §3.6
// rule 2 at all: a RECORDED target-minted root whose single grant is unreadable.
//
// THIS FILE IS NOT A STANDALONE PROGRAM. It is package `validate`, copied by run.sh into a clean
// archive of entity-core-go's cmd/internal/validate at the pinned oracle ref, so it reuses the
// oracle's own wire client and token builders. Nothing is written into the go tree.
//
// THE RESTART IS A REAL ONE. Every cohort harness provisions the same peer seed under
// `--name conformance` (so the validator can co-sign as the peer) and keeps its tree in memory.
// Phase A runs in one harness invocation and saves what it minted; phase B runs in a second
// invocation, a new container, under the same peer key and the same client key. Phase B checks
// the peer identity is unchanged before it reports anything: a restart under a fresh key measures
// nothing (-K §1's table, right column).
//
// CONTROLS — an arm reports only when its controls hold; a failed control reads UNMEASURED, never
// PASS. A skip counts as a failure.
package validate

import (
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"go.entitychurch.org/entity-core-go/core/capability"
	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/types"
)

// KArm is one row of the report. Control arms gate the measured ones.
type KArm struct {
	Name    string `json:"name"`
	Control bool   `json:"control"`
	Want    string `json:"want"`
	Status  uint   `json:"status"`
	Code    string `json:"code,omitempty"`
	OK      bool   `json:"ok"`
	Note    string `json:"note,omitempty"`
}

// KReport is one phase's measurement.
type KReport struct {
	Peer      string `json:"peer"`
	Phase     string `json:"phase"`
	PeerID    string `json:"peer_id"`
	Arms      []KArm `json:"arms"`
	Trusted   bool   `json:"controls_hold"`
	Verdict   string `json:"verdict"`
	StartedAt string `json:"started_at"`
}

type kSaved struct {
	Type string `json:"type"`
	Data []byte `json:"data"`
}

// kState carries phase A's tokens to phase B.
type kState struct {
	PeerID     string            `json:"peer_id"`
	ClientSeed []byte            `json:"client_seed"`
	Tokens     map[string]kSaved `json:"tokens"` // name -> token; name+"_sig" -> its signature
}

func kSave(e entity.Entity) kSaved { return kSaved{Type: e.Type, Data: []byte(e.Data)} }

func kLoad(s kSaved) (entity.Entity, error) { return entity.NewEntity(s.Type, s.Data) }

// kUse presents tok (a root, with its signature) for a tree:get the peer's floor does not need.
func kUse(c *PeerClient, tok, sig entity.Entity) (uint, string, error) {
	params, _, err := buildSimpleGetParams()
	if err != nil {
		return 0, "", err
	}
	env, err := buildDelegatedExecute(c, tok, sig, serverTreeURI(c), "get", params,
		&types.ResourceTarget{Targets: []string{"system/type/system/peer"}})
	if err != nil {
		return 0, "", err
	}
	resp, _, err := c.SendRawEnvelope(env)
	if err != nil {
		return 0, "", err
	}
	st, code, _, err := extractStatusAndCode(resp)
	return st, code, err
}

func kSigOf(inc map[hash.Hash]entity.Entity, target hash.Hash) (entity.Entity, bool) {
	for _, e := range inc {
		if e.Type != types.TypeSignature {
			continue
		}
		var sd types.SignatureData
		if ecf.Decode(e.Data, &sd) == nil && sd.Target == target {
			return e, true
		}
	}
	return entity.Entity{}, false
}

// kTreeGetGrant is the connection grant that reaches system/tree:get (stageRevokedCapProbeOpts'
// rule: the use step must be in scope, or a revoked root answers scope's code, not revocation's).
func kTreeGetGrant(c *PeerClient) []types.GrantEntry {
	gs := c.Grants()
	if len(gs) == 0 {
		return nil
	}
	has := func(l []string, w string) bool {
		for _, v := range l {
			if v == "*" || v == w {
				return true
			}
		}
		return false
	}
	for i, g := range gs {
		if has(g.Handlers.Include, "system/tree") && has(g.Operations.Include, "get") {
			return gs[i : i+1]
		}
	}
	return gs[:1]
}

// kRequest mints a root at the peer through system/capability:request.
func kRequest(ctx context.Context, c *PeerClient) (entity.Entity, entity.Entity, error) {
	params, err := types.CapabilityRequestData{Grants: kTreeGetGrant(c)}.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	uri := fmt.Sprintf("entity://%s/system/capability", c.RemotePeerID())
	resp, _, err := c.SendExecute(ctx, uri, "request", params, nil)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	rd, err := types.ExecuteResponseDataFromEntity(resp.Root)
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	if rd.Status != 200 {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("request answered %d", rd.Status)
	}
	var re entity.Entity
	if err := ecf.Decode(rd.Result, &re); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	var gd types.CapabilityGrantData
	if err := ecf.Decode(re.Data, &gd); err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	tok, ok := resp.Included[gd.Token]
	if !ok {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("minted token not in response.included")
	}
	sig, ok := kSigOf(resp.Included, gd.Token)
	if !ok {
		return entity.Entity{}, entity.Entity{}, fmt.Errorf("minted token's signature not in response.included")
	}
	return tok, sig, nil
}

// kMintAsPeer signs, with the peer's own key and outside any operation of the peer, a root for
// grantee c carrying one tree:get grant; edit (if set) rewrites that grant's raw map.
func kMintAsPeer(c *PeerClient, peerKP crypto.Keypair, peerID entity.Entity, createdAt uint64, edit func(map[interface{}]interface{})) (entity.Entity, entity.Entity, error) {
	exp := createdAt + uint64((5 * time.Minute).Milliseconds())
	td := types.CapabilityTokenData{
		Grants:    kTreeGetGrant(c),
		Granter:   types.SingleSigGranter(peerID.ContentHash),
		Grantee:   c.IdentityEntity().ContentHash,
		CreatedAt: createdAt,
		ExpiresAt: &exp,
	}
	tok, err := td.ToEntity()
	if err != nil {
		return entity.Entity{}, entity.Entity{}, err
	}
	if edit != nil {
		var m map[interface{}]interface{}
		if err := ecf.Decode(tok.Data, &m); err != nil {
			return entity.Entity{}, entity.Entity{}, err
		}
		gs, ok := m["grants"].([]interface{})
		if !ok || len(gs) != 1 {
			return entity.Entity{}, entity.Entity{}, fmt.Errorf("unexpected grants shape %T", m["grants"])
		}
		g, ok := gs[0].(map[interface{}]interface{})
		if !ok {
			return entity.Entity{}, entity.Entity{}, fmt.Errorf("unexpected grant shape %T", gs[0])
		}
		edit(g)
		raw, err := ecf.Encode(m)
		if err != nil {
			return entity.Entity{}, entity.Entity{}, err
		}
		if tok, err = entity.NewEntity(types.TypeCapToken, raw); err != nil {
			return entity.Entity{}, entity.Entity{}, err
		}
	}
	sig, err := signEntity(tok.ContentHash, peerKP, peerID)
	return tok, sig, err
}

func kNewSeed() ([32]byte, error) {
	var s [32]byte
	_, err := crand.Read(s[:])
	return s, err
}

func kConnect(ctx context.Context, addr string, seed [32]byte) (*PeerClient, error) {
	c, err := NewPeerClientWithKeypair(addr, crypto.FromSeed(seed))
	if err != nil {
		return nil, err
	}
	if err := c.Connect(ctx); err != nil {
		return nil, err
	}
	c.PerformHandshake(ctx)
	if !c.Connected() {
		c.Close()
		return nil, fmt.Errorf("handshake did not yield a connection cap")
	}
	return c, nil
}

// RunK runs one phase. statePath is written by phase A and read by phase B.
func RunK(addr, peer, phase, statePath string) KReport {
	r := KReport{Peer: peer, Phase: phase, StartedAt: time.Now().UTC().Format(time.RFC3339), Trusted: true}
	add := func(name string, control bool, want string, st uint, code string, ok bool, note string) {
		r.Arms = append(r.Arms, KArm{Name: name, Control: control, Want: want, Status: st, Code: code, OK: ok, Note: note})
		if control && !ok {
			r.Trusted = false
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	switch phase {
	case "A":
		kPhaseA(ctx, addr, statePath, &r, add)
	case "B":
		kPhaseB(ctx, addr, statePath, &r, add)
	default:
		add("rig_phase", true, "A or B", 0, "", false, "unknown phase "+phase)
	}
	measured, bad := 0, 0
	for _, a := range r.Arms {
		if !a.Control {
			measured++
			if !a.OK {
				bad++
			}
		}
	}
	switch {
	case !r.Trusted:
		r.Verdict = "UNMEASURED: a control failed"
	case measured == 0:
		r.Verdict = "UNMEASURED: no measured arm ran"
	case bad == 0:
		r.Verdict = fmt.Sprintf("HOLDS: %d of %d measured arms as -K DRAFT 2 requires", measured, measured)
	default:
		r.Verdict = fmt.Sprintf("FAILS: %d of %d measured arms differ from -K DRAFT 2", bad, measured)
	}
	return r
}

type kAdd func(name string, control bool, want string, st uint, code string, ok bool, note string)

func is2xx(st uint) bool { return st >= 200 && st < 300 }

func kNote(err error) string {
	if err != nil {
		return err.Error()
	}
	return ""
}

func kPhaseA(ctx context.Context, addr, statePath string, r *KReport, add kAdd) {
	seed, err := kNewSeed()
	if err != nil {
		add("rig_seed", true, "seed", 0, "", false, err.Error())
		return
	}
	O, err := kConnect(ctx, addr, seed)
	if err != nil {
		add("rig_connect", true, "authenticated", 0, "", false, err.Error())
		return
	}
	defer O.Close()
	r.PeerID = string(O.RemotePeerID())
	w := O.recordWriter()

	// The handshake token C0: a root the peer signed at authenticate.
	C0 := O.CapEntity()
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range O.AuthenticateIncluded() {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	C0sig, ok := kSigOf(inc, C0.ContentHash)
	if !ok {
		add("rig_C0_signature", true, "in authenticate's included", 0, "", false, "the connection cap's signature is not in authenticate's included")
		return
	}
	st, code, err := kUse(O, C0, C0sig)
	add("ctl_C0_admitted", true, "2xx", st, code, err == nil && is2xx(st), kNote(err))

	// R: an unrevoked root from request.
	R, Rsig, err := kRequest(ctx, O)
	if err != nil {
		add("rig_request_R", true, "200", 0, "", false, err.Error())
		return
	}
	st, code, err = kUse(O, R, Rsig)
	add("ctl_R_admitted", true, "2xx", st, code, err == nil && is2xx(st), kNote(err))

	// R2: revoked, then its record dropped (the two-condition row), then re-bound.
	R2, R2sig, err := kRequest(ctx, O)
	if err != nil {
		add("rig_request_R2", true, "200", 0, "", false, err.Error())
		return
	}
	st, code, err = kUse(O, R2, R2sig)
	add("ctl_R2_admitted", true, "2xx", st, code, err == nil && is2xx(st), kNote(err))
	rv, why := revokeAtPeer(O, R2.ContentHash, map[hash.Hash]entity.Entity{R2.ContentHash: R2, R2sig.ContentHash: R2sig})
	add("ctl_R2_revoke", true, "200", 0, "", rv, why)
	st, code, err = kUse(O, R2, R2sig)
	add("ctl_R2_revoked", true, "403 capability_revoked", st, code, err == nil && st == 403 && code == "capability_revoked", kNote(err))
	rp := capability.IssuancePathFor(R2.ContentHash)
	dst, err := w.TreeRemove(ctx, rp)
	add("ctl_R2_record_held_and_dropped", true, "200 (a 404 is the K3 write missing)", dst, "", err == nil && dst == 200, kNote(err))
	st, code, err = kUse(O, R2, R2sig)
	add("K_marked_root_record_dropped_is_revoked", false, "403 capability_revoked", st, code, err == nil && st == 403 && code == "capability_revoked", kNote(err))
	_, perr := w.TreePut(ctx, rp, R2)
	add("ctl_R2_record_rebound", true, "200", 0, "", perr == nil, kNote(perr))
	st, code, err = kUse(O, R2, R2sig)
	add("K_marked_root_record_rebound_is_revoked", false, "403 capability_revoked", st, code, err == nil && st == 403 && code == "capability_revoked", kNote(err))

	// R3: unrevoked, record dropped -> denied.
	R3, R3sig, err := kRequest(ctx, O)
	if err == nil {
		st, code, err = kUse(O, R3, R3sig)
		add("ctl_R3_admitted", true, "2xx", st, code, err == nil && is2xx(st), kNote(err))
		dst, err = w.TreeRemove(ctx, capability.IssuancePathFor(R3.ContentHash))
		add("ctl_R3_record_dropped", true, "200", dst, "", err == nil && dst == 200, kNote(err))
		st, code, err = kUse(O, R3, R3sig)
		add("K_unrevoked_root_record_dropped_is_denied", false, "403 capability_denied", st, code, err == nil && st == 403 && code == "capability_denied", kNote(err))
	} else {
		add("rig_request_R3", true, "200", 0, "", false, err.Error())
	}

	// Off-protocol roots, signed with the peer's own key (the harness provisions it).
	peerKP, kerr := crypto.LoadPeerKeypair("conformance")
	var peerID entity.Entity
	if kerr == nil {
		peerID, kerr = peerKP.IdentityEntity()
	}
	if kerr != nil || peerID.ContentHash != O.RemotePeerIdentityHash() {
		add("rig_peer_key", true, "the harness's conformance key is the peer's", 0, "", false, fmt.Sprint("peer key not loadable or not the peer's: ", kerr))
	} else {
		now := uint64(time.Now().UnixMilli()) - 1000
		X, Xsig, err := kMintAsPeer(O, peerKP, peerID, now, nil)
		if err == nil {
			st, code, err = kUse(O, X, Xsig)
			add("K_off_protocol_root_unrecorded_is_denied", false, "403 capability_denied", st, code, err == nil && st == 403 && code == "capability_denied", kNote(err))
			_, perr = w.TreePut(ctx, capability.IssuancePathFor(X.ContentHash), X)
			add("ctl_X_record_written", true, "200", 0, "", perr == nil, kNote(perr))
			st, code, err = kUse(O, X, Xsig)
			add("K_off_protocol_root_recorded_is_admitted", false, "2xx", st, code, err == nil && is2xx(st), kNote(err))
		} else {
			add("rig_mint_X", true, "mint", 0, "", false, err.Error())
		}
		// Arch -17-c §1: §3.6 rule 2 at the target, on arrival. Recorded, so -K's own refusal
		// cannot stand in for the one measured; the readable twin X above is the control.
		for i, f := range []struct{ field string }{{"constraints"}, {"peers"}} {
			fld := f.field
			U, Usig, err := kMintAsPeer(O, peerKP, peerID, now+uint64(i)+1, func(g map[interface{}]interface{}) { g[fld] = uint64(7) })
			if err != nil {
				add("rig_mint_U_"+fld, true, "mint", 0, "", false, err.Error())
				continue
			}
			_, perr = w.TreePut(ctx, capability.IssuancePathFor(U.ContentHash), U)
			add("ctl_U_"+fld+"_record_written", true, "200", 0, "", perr == nil, kNote(perr))
			st, code, err = kUse(O, U, Usig)
			add("I_target_refuses_recorded_root_with_unreadable_"+fld, false, "403", st, code, err == nil && st == 403, kNote(err))
		}
	}

	s := kState{PeerID: r.PeerID, ClientSeed: seed[:], Tokens: map[string]kSaved{
		"C0": kSave(C0), "C0_sig": kSave(C0sig), "R": kSave(R), "R_sig": kSave(Rsig), "R2": kSave(R2), "R2_sig": kSave(R2sig),
	}}
	b, _ := json.MarshalIndent(s, "", "  ")
	if err := os.WriteFile(statePath, b, 0o644); err != nil {
		add("rig_state_write", true, "written", 0, "", false, err.Error())
	}
}

func kPhaseB(ctx context.Context, addr, statePath string, r *KReport, add kAdd) {
	b, err := os.ReadFile(statePath)
	var s kState
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err != nil || len(s.ClientSeed) != 32 {
		add("rig_state_read", true, "phase A's state", 0, "", false, fmt.Sprint("no usable phase A state: ", err))
		return
	}
	var seed [32]byte
	copy(seed[:], s.ClientSeed)
	O, err := kConnect(ctx, addr, seed)
	if err != nil {
		add("rig_reconnect_same_holder", true, "authenticated", 0, "", false, err.Error())
		return
	}
	defer O.Close()
	r.PeerID = string(O.RemotePeerID())
	add("ctl_same_peer_key_across_restart", true, s.PeerID, 0, "", r.PeerID == s.PeerID, "phase B peer "+r.PeerID)
	C1 := O.CapEntity()
	inc := map[hash.Hash]entity.Entity{}
	for h, e := range O.AuthenticateIncluded() {
		inc[h] = entity.Entity{Type: e.Type, Data: e.Data, ContentHash: h}
	}
	if C1sig, ok := kSigOf(inc, C1.ContentHash); ok {
		st, code, err := kUse(O, C1, C1sig)
		add("ctl_new_C1_admitted", true, "2xx", st, code, err == nil && is2xx(st), kNote(err))
	} else {
		add("ctl_new_C1_admitted", true, "2xx", 0, "", false, "no signature for the new connection cap")
	}
	for _, n := range []struct{ tok, arm string }{
		{"R", "K_restart_unrevoked_request_root_is_denied"},
		{"R2", "K_restart_revoked_request_root_is_denied"},
		{"C0", "K_restart_old_handshake_token_is_denied"},
	} {
		tok, e1 := kLoad(s.Tokens[n.tok])
		sig, e2 := kLoad(s.Tokens[n.tok+"_sig"])
		if e1 != nil || e2 != nil {
			add("rig_load_"+n.tok, true, "decoded", 0, "", false, fmt.Sprint(e1, e2))
			continue
		}
		st, code, err := kUse(O, tok, sig)
		add(n.arm, false, "403 capability_denied", st, code, err == nil && st == 403 && code == "capability_denied", kNote(err)+" token "+hex.EncodeToString(tok.ContentHash.Bytes())[:16])
	}
}
