// a42-probe — the -42-A rows: what a responder answers BEFORE ESTABLISHMENT · Kind A (probe)
//
// A probe measures; it does not judge, it does not gate, it never enters a published
// conformance number, and it always exits 0 (docs/VERIFICATION-ARCHITECTURE.md).
//
// ── WHY THIS EXISTS ──────────────────────────────────────────────────────────────────
//
// PROPOSAL-POST-0.8.3.42-A-BEFORE-ESTABLISHMENT-ONLY-AN-AUTHENTICATE-THE-RESPONDER-CAN-READ-IS-ANSWERED
// (DRAFT 3, protocol dev @ de21f4c) changes only what a responder sends before
// establishment, and arch's own account of the round is that NO CHECK IN THE PINNED SET
// REACHES THOSE INPUTS: 1015 · 0F at 0.8.4 could not see the three defects. Go is building
// oracle checks for its §4 rows, and keystone's figure waits for them. Until they land,
// "which of our five responders answers each row differently today" is either measured
// here or guessed from source, and AGENTS.md's standing rule is that a capability claim
// reads `unknown` until a harness executes it.
//
// This file is NOT the oracle's checks and is not a substitute for them. It is keystone's
// own reading of §4, so where it and go's checks disagree, that is a finding about one of
// the two readings, routed to arch, never settled here.
//
// ── EXPECTED VALUES ──────────────────────────────────────────────────────────────────
//
// Every `want` below is -42-A DRAFT 3 §4's expected column, verbatim in substance. The
// plumbing (rawSession, the refused-proof builder, the non-canonical wrapper) is go's
// validator at the pinned ref, reused as k-probe reuses it: transport is not semantics.
//
// ── CONTROLS, AND WHAT EACH ONE RULES OUT ────────────────────────────────────────────
//
//   C-auth   an honest authenticate is accepted (200). Without it a refused P1-b/P4-a
//            reads as a row result when it is our builder.
//   C-401    the refused-proof authenticate alone → 401 then the session ends. P1-a, P4-b
//            and P6-a reuse that builder, so this proves the refusal is the one they mean.
//   C-nc     the non-canonical frame, padded as P4 pads it, on an ESTABLISHED session →
//            400 non_canonical_ecf. Proves the pipelined input fails a §4.11 cause and that
//            its size is inside §4.10(a); otherwise P1-b/P4-a measure nothing.
//   C-1a     the mistyped renew on an established session → 400 invalid_request. Proves
//            P3-a's frame really fails at a member type (step 1a), so its no-byte is P3's.
//   C-g      an authenticate whose OWN end lies past 64 KiB is not answered. P4 is
//            discriminating only if the peer's (g) is crossed by P4's input; hello declares
//            no (g), so it is asserted rather than read. A peer that answers C-g has a larger
//            (g): its P4 rows are marked non-discriminating, never passed, and nothing else is
//            voided. Whether that end carries a byte is G1-g, a 0.8.4 observation and not a
//            -42-A row, kept apart so one finding cannot void P4.
//   C-named  an honest put → 200 with `request` set. Proves the probe reads `request`, so
//            an absent one at P5-a is the peer's.
//
// P2-b (a frame before the responder's first frame) is DECLARED NOT APPLICABLE: over a
// registered binding the responder's first frame may already be in flight when the
// initiator's first DATA leaves, so no initiator can make the input happen on purpose.
package validate

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/fxamacker/cbor/v2"

	"go.entitychurch.org/entity-core-go/core/crypto"
	"go.entitychurch.org/entity-core-go/core/ecf"
	"go.entitychurch.org/entity-core-go/core/entity"
	"go.entitychurch.org/entity-core-go/core/hash"
	"go.entitychurch.org/entity-core-go/core/protocol"
	"go.entitychurch.org/entity-core-go/core/types"
	"go.entitychurch.org/entity-core-go/core/wire"
)

const (
	a42Draft = "-42-A DRAFT 3"
	// a42G is §4.10(g)'s RECOMMENDED bound. Nothing on the wire declares a responder's (g),
	// so C-g asks whether this one is crossed.
	a42G = 64 * 1024
	// a42Pad takes a frame past a42G by a margin the binding's exchange and the
	// authenticate cannot close, and stays far inside §4.10(a)'s 16 MiB.
	a42Pad    = 80 * 1024
	a42Silent = 5 * time.Second
	// a42fWait outlasts §4.10(f) at every M1 peer (each declares 10 s).
	a42fWait = 20 * time.Second
)

type A42Row struct {
	Name    string `json:"name"`
	Control bool   `json:"control"`
	Want    string `json:"want"`
	Got     string `json:"got"`
	// Result is yes | no | non-discriminating | not-applicable | error.
	Result string `json:"result"`
}

type A42Report struct {
	Peer       string   `json:"peer"`
	Draft      string   `json:"draft"`
	PeerID     string   `json:"peer_id"`
	Rows       []A42Row `json:"rows"`
	Trusted    bool     `json:"controls_hold"`
	GCrossed   bool     `json:"g_bound_crossed"`
	Verdict    string   `json:"verdict"`
	StartedAt  string   `json:"started_at"`
	FinishedAt string   `json:"finished_at"`
}

// ---------- inputs ----------

// a42Bytes frames env as it goes on the wire.
func a42Bytes(env entity.Envelope) ([]byte, error) {
	var b bytes.Buffer
	err := wire.WriteEnvelope(&b, env)
	return b.Bytes(), err
}

// a42NonCanonical is root with one included pad entity of pad bytes, framed with the
// wrapper's keys out of ECF order ("included" sorts after "root"). Key order is the
// frame's only fault (go's session_carried builder, which every M1 peer answers
// 400 non_canonical_ecf on an established session).
func a42NonCanonical(root entity.Entity, pad int) ([]byte, error) {
	padRaw, err := cbor.Marshal(make([]byte, pad))
	if err != nil {
		return nil, err
	}
	beside, err := entity.NewEntity("app/a42-pad", cbor.RawMessage(padRaw))
	if err != nil {
		return nil, err
	}
	rootBytes, err := ecf.Encode(root)
	if err != nil {
		return nil, err
	}
	incBytes, err := ecf.Encode(map[hash.Hash]entity.Entity{beside.ContentHash: beside})
	if err != nil {
		return nil, err
	}
	nc := append(append([]byte{0xa2, 0x68}, "included"...), incBytes...)
	nc = append(append(append(nc, 0x64), "root"...), rootBytes...)
	var f bytes.Buffer
	if err := wire.WriteFrame(&f, nc); err != nil {
		return nil, err
	}
	return f.Bytes(), nil
}

func a42RenewRoot(remote crypto.PeerID) (entity.Entity, error) {
	env, err := renewEnvelope(remote)
	return env.Root, err
}

// a42MistypedRenew is a connect:renew whose request_id is an integer: §4.7 step 1a's
// member-type fault, with uri and operation readable.
func a42MistypedRenew() ([]byte, error) {
	p, err := buildAnyParams(map[string]interface{}{})
	if err != nil {
		return nil, err
	}
	praw, err := ecf.Encode(p)
	if err != nil {
		return nil, err
	}
	data, err := ecf.Encode(map[string]interface{}{"request_id": uint64(7), "uri": "system/protocol/connect",
		"operation": "renew", "params": cbor.RawMessage(praw)})
	if err != nil {
		return nil, err
	}
	exec, err := entity.NewEntity(types.TypeExecute, cbor.RawMessage(data))
	if err != nil {
		return nil, err
	}
	return a42Bytes(entity.NewEnvelope(exec, nil))
}

func a42HonestAuth(rs *rawSession, sh protocol.SessionHello) (entity.Envelope, error) {
	kp, _ := crypto.Generate()
	return protocol.CreateSessionAuthenticate(kp, sh.PeerID, rs.ch.Name, rs.binding[:], protocol.DefaultAdvertisedHashFormats(), protocol.DefaultAdvertisedKeyTypes(), nil, nil)
}

// a42RefusedAuth is go's session_authenticate_bad_signature_401 input: the proof signed by
// a key other than authenticate.public_key, within every bound.
func a42RefusedAuth(rs *rawSession, sh protocol.SessionHello) (entity.Envelope, error) {
	kp, _ := crypto.Generate()
	other, _ := crypto.Generate()
	ad := types.SessionAuthenticateData{PeerID: string(kp.PeerID()), PublicKey: kp.PublicKeyBytes(), KeyType: crypto.KeyTypeString(kp.KeyType),
		Protocols: []string{"entity-core/1.0"}, Timestamp: uint64(time.Now().UnixMilli()),
		HashFormats: protocol.DefaultAdvertisedHashFormats(), KeyTypes: protocol.DefaultAdvertisedKeyTypes()}
	return sessionAuthEnvelope(sh.PeerID, ad, types.SessionRoleInitiator, string(kp.PeerID()), Channel, rs.binding[:], other)
}

// ---------- observation ----------

func a42Open(addr string) (*rawSession, protocol.SessionHello, error) {
	rs, err := dialRawSession(addr)
	if err != nil {
		return nil, protocol.SessionHello{}, err
	}
	sh, err := rs.helloAndProof()
	if err != nil {
		rs.close()
		return nil, protocol.SessionHello{}, err
	}
	return rs, sh, nil
}

// a42Next reads one frame and describes it: "200", "400 non_canonical_ecf unnamed", "EOF".
func a42Next(rs *rawSession) (uint, string, bool, string) {
	env, err := rs.readEnvelope()
	if err != nil {
		return 0, "", false, "no frame (" + err.Error() + ")"
	}
	st, code, d, err := extractStatusAndCode(env)
	if err != nil {
		return 0, "", false, "an undecodable frame (" + err.Error() + ")"
	}
	named := d.Request != (hash.Hash{})
	n := "unnamed"
	if named {
		n = "named"
	}
	return st, code, named, fmt.Sprintf("%d %s %s", st, code, n)
}

// ---------- the run ----------

func RunA42(addr, peer string) A42Report {
	rep := A42Report{Peer: peer, Draft: a42Draft, StartedAt: time.Now().UTC().Format(time.RFC3339)}
	add := func(name string, ctl bool, want, got, result string) {
		rep.Rows = append(rep.Rows, A42Row{Name: name, Control: ctl, Want: want, Got: got, Result: result})
	}
	yn := func(ok bool) string {
		if ok {
			return "yes"
		}
		return "no"
	}

	// C-auth
	func() {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add("C-auth", true, "200", err.Error(), "error")
			return
		}
		defer rs.close()
		rep.PeerID = string(sh.PeerID)
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err != nil {
			add("C-auth", true, "200", err.Error(), "error")
			return
		}
		st, _, _, got := a42Next(rs)
		add("C-auth", true, "200", got, yn(st == 200))
	}()

	// C-401 and P6-a are one input; C-401 is the builder's control, P6-a the row.
	func() {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add("P6-a", false, "401 before close", err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42RefusedAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err != nil {
			add("P6-a", false, "401 before close", err.Error(), "error")
			return
		}
		st, _, _, got := a42Next(rs)
		ended, why := rs.endsWithNoFrame(a42Silent)
		add("C-401", true, "401, then the session ends", got+"; then "+why, yn(st == 401 && ended))
		add("P6-a", false, "coded 401 before close", got, yn(st == 401))
	}()

	// C-nc: the P4-sized non-canonical frame on an established session.
	ncControl := func(name string, pad int) {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, true, "400 non_canonical_ecf", err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err != nil {
			add(name, true, "400 non_canonical_ecf", err.Error(), "error")
			return
		}
		if st, _, _, got := a42Next(rs); st != 200 {
			add(name, true, "400 non_canonical_ecf", "authenticate answered "+got, "error")
			return
		}
		root, err := a42RenewRoot(sh.PeerID)
		var f []byte
		if err == nil {
			f, err = a42NonCanonical(root, pad)
		}
		if err == nil {
			err = rs.sendData(f)
		}
		if err != nil {
			add(name, true, "400 non_canonical_ecf", err.Error(), "error")
			return
		}
		st, code, _, got := a42Next(rs)
		add(name, true, "400 non_canonical_ecf", got, yn(st == 400 && code == "non_canonical_ecf"))
	}
	ncControl("C-nc", 0)
	ncControl("C-nc-80KiB", a42Pad)

	// C-1a: the mistyped renew on an established session.
	func() {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add("C-1a", true, "400 invalid_request", err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err == nil {
			if st, _, _, got := a42Next(rs); st != 200 {
				err = fmt.Errorf("authenticate answered %s", got)
			}
		}
		var f []byte
		if err == nil {
			f, err = a42MistypedRenew()
		}
		if err == nil {
			err = rs.sendData(f)
		}
		if err != nil {
			add("C-1a", true, "400 invalid_request", err.Error(), "error")
			return
		}
		st, code, _, got := a42Next(rs)
		add("C-1a", true, "400 invalid_request", got, yn(st == 400 && code == "invalid_request"))
	}()

	// C-g: an authenticate whose own end is past 64 KiB is NOT ANSWERED. That is the whole
	// control: it says the peer's (g) is crossed by P4's input. Whether the end carried a
	// byte is a separate 0.8.4 question (§4.2, §4.10(e)–(h): "close with no byte"), asked on
	// a second dial by G1-g and kept out of the control so one finding does not void P4.
	// gAuth returns reset=true when the peer cut the connection while the authenticate
	// was still being written: the authenticate was not answered, which is C-g's question.
	gAuth := func() (rs *rawSession, reset bool, err error) {
		rs, sh, err := a42Open(addr)
		if err != nil {
			return nil, false, err
		}
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			var blob []byte
			blob, err = cbor.Marshal(make([]byte, a42Pad))
			if err == nil {
				auth, err = withIncluded(auth, "app/a42-g", blob)
			}
		}
		if err != nil {
			rs.close()
			return nil, false, err
		}
		if err = rs.sendFrame(auth); err != nil {
			return rs, true, err
		}
		return rs, false, nil
	}
	func() {
		rs, reset, err := gAuth()
		if err != nil && !reset {
			add("C-g", true, "the authenticate is not answered (the peer's (g) is crossed)", err.Error(), "error")
			return
		}
		defer rs.close()
		if reset {
			rep.GCrossed = true
			add("C-g", true, "the authenticate is not answered (the peer's (g) is crossed)", "the peer cut the connection while the authenticate was being written ("+err.Error()+")", "yes")
			return
		}
		ok, why := rs.endsWithNoFrame(a42Silent)
		rep.GCrossed = ok
		add("C-g", true, "the authenticate is not answered (the peer's (g) is crossed)", why, yn(ok))
	}()
	func() {
		rs, _, err := gAuth()
		if rs == nil {
			add("G1-g", false, "no byte (0.8.4 §4.2, §4.10(g); not a -42-A row)", err.Error(), "error")
			return
		}
		defer rs.close()
		ok, why := rs.endsWithNoByte(a42Silent)
		add("G1-g", false, "no byte (0.8.4 §4.2, §4.10(g); not a -42-A row)", why, yn(ok))
	}()

	// G1-f, G1-f-partial: §4.10(f)'s deadline ends a session before establishment with no byte
	// (0.8.4 §4.10(e)–(h): "close with no byte"). go's reference sent a CLOSE on this path from a
	// generic cleanup (go -02-e §2) and declined a row because no wire declares (f). Each M1 peer
	// declares (f) = 10 s in its source, so a42fWait outlasts every one of them; a peer whose (f) is
	// longer reads "stayed open", which says so rather than passing. -partial leaves half a frame
	// in flight when (f) fires, the path where a reader is mid-read.
	fRow := func(name string, partial bool) {
		want := "no byte when §4.10(f) expires (0.8.4; not a -42-A row)"
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		defer rs.close()
		if partial {
			var ab []byte
			auth, err := a42HonestAuth(rs, sh)
			if err == nil {
				ab, err = a42Bytes(auth)
			}
			if err == nil {
				err = rs.sendData(ab[:len(ab)/2])
			}
			if err != nil {
				add(name, false, want, err.Error(), "error")
				return
			}
		}
		ok, why := rs.endsWithNoByte(a42fWait)
		add(name, false, want, why, yn(ok))
	}
	fRow("G1-f", false)
	fRow("G1-f-partial", true)

	// P1 and P4: an authenticate, accepted or refused, and a non-canonical frame behind it.
	pipelined := func(name, want string, refuse bool, pad int, oneMessage bool) {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		defer rs.close()
		var auth entity.Envelope
		if refuse {
			auth, err = a42RefusedAuth(rs, sh)
		} else {
			auth, err = a42HonestAuth(rs, sh)
		}
		var ab, nc []byte
		if err == nil {
			ab, err = a42Bytes(auth)
		}
		if err == nil {
			var root entity.Entity
			root, err = a42RenewRoot(sh.PeerID)
			if err == nil {
				nc, err = a42NonCanonical(root, pad)
			}
		}
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		if oneMessage {
			err = rs.sendData(append(append([]byte(nil), ab...), nc...))
		} else if err = rs.sendData(ab); err == nil {
			err = rs.sendData(nc)
		}
		if err != nil {
			// Every input byte that left was ours to send; the peer ended the session first.
			add(name, false, want, "the peer cut the connection while the input was being written, the authenticate unanswered ("+err.Error()+")", "no")
			return
		}
		st1, _, _, got1 := a42Next(rs)
		if refuse {
			ended, why := rs.endsWithNoFrame(a42Silent)
			add(name, false, want, got1+"; then "+why, yn(st1 == 401 && ended))
			return
		}
		st2, code2, _, got2 := a42Next(rs)
		add(name, false, want, got1+"; then "+got2, yn(st1 == 200 && st2 == 400 && code2 == "non_canonical_ecf"))
	}
	pipelined("P1-a", "the authenticate's 401, then the close; nothing answers the pipelined frame", true, 0, true)
	pipelined("P1-b", "200, then 400 non_canonical_ecf on the established session (in that order)", false, 0, true)

	// P4: discriminating only where C-g showed the peer's (g) is crossed by this input.
	p4 := func(name, want string, refuse, one bool) {
		pipelined(name, want, refuse, a42Pad, one)
		if !rep.GCrossed {
			r := &rep.Rows[len(rep.Rows)-1]
			if r.Result == "yes" {
				r.Result = "non-discriminating"
			}
		}
	}
	p4("P4-a/one-message", "200, then 400 non_canonical_ecf; never a close with no byte", false, true)
	p4("P4-a/separate", "200, then 400 non_canonical_ecf; never a close with no byte", false, false)
	p4("P4-b/one-message", "401, then the close; nothing answers the pipelined frame", true, true)
	p4("P4-b/separate", "401, then the close; nothing answers the pipelined frame", true, false)

	// Q-close is a KEYSTONE row (2026-12-02, DRAFT 6 §4.2's CLOSE-first): the refused
	// authenticate and the initiator's CLOSE are written back to back, nothing read between,
	// so the CLOSE is already waiting when the responder decides. go's rows send their CLOSE
	// only after reading the responder's, and so cannot see a responder whose CLOSE is sent
	// from another task than its drain and lost to the queued one (haskell until a10133c4:
	// 401, then a bare transport end, 20/20).
	func() {
		const name, want = "Q-close", "401, then the responder's CLOSE, with the initiator's CLOSE already queued"
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42RefusedAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err == nil {
			err = rs.sendClose()
		}
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		st, _, _, got := a42Next(rs)
		ok, why := rs.endsWithClose(5 * time.Second)
		if ok {
			why = "the responder's CLOSE"
		}
		add(name, false, want, got+"; then "+why, yn(st == 401 && ok))
	}()

	// X-1 and X-2 are KEYSTONE'S rows, not -42-A §4's: a frame past the nesting-depth bound
	// pipelined behind an authenticate. DRAFT 3's §4.2 judges it after the authenticate,
	// "a frame on the established session", which is a coded 400 invalid_request (§4.10(d),
	// §4.11) when the authenticate is accepted. §4.2's unedited size-and-depth sentence,
	// §4.10(d) and §9's resource-bounds row say a frame past the bound "before
	// establishment" ends the session with no byte, "whatever the frame", and this one
	// arrived before establishment. The want below is DRAFT 3's §4.2 reading, stated so a
	// "no" here is a measurement of which reading a peer took, not a verdict on it.
	deepPipelined := func(name, want string, refuse bool) {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		defer rs.close()
		var auth, deep entity.Envelope
		if refuse {
			auth, err = a42RefusedAuth(rs, sh)
		} else {
			auth, err = a42HonestAuth(rs, sh)
		}
		if err == nil {
			deep, err = renewEnvelope(sh.PeerID)
		}
		if err == nil {
			deep, err = withIncluded(deep, "app/a42-depth", append(bytes.Repeat([]byte{0x81}, 65-3), 0xf6))
		}
		var ab, db []byte
		if err == nil {
			ab, err = a42Bytes(auth)
		}
		if err == nil {
			db, err = a42Bytes(deep)
		}
		if err != nil {
			add(name, false, want, err.Error(), "error")
			return
		}
		if err := rs.sendData(append(append([]byte(nil), ab...), db...)); err != nil {
			add(name, false, want, "the peer cut the connection while the input was being written ("+err.Error()+")", "no")
			return
		}
		st1, _, _, got1 := a42Next(rs)
		if refuse {
			ended, why := rs.endsWithNoFrame(a42Silent)
			add(name, false, want, got1+"; then "+why, yn(st1 == 401 && ended))
			return
		}
		if st1 != 200 {
			add(name, false, want, got1, "no")
			return
		}
		_ = rs.conn.SetReadDeadline(time.Now().Add(a42Silent))
		st2, code2, _, got2 := a42Next(rs)
		add(name, false, want, got1+"; then "+got2, yn(st2 == 400 && code2 == "invalid_request"))
	}
	// C-d: the same deep frame alone on an established session → 400 invalid_request, so
	// X-1's input is §4.10(d)'s and nothing else.
	func() {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add("C-d", true, "400 invalid_request", err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err == nil {
			if st, _, _, got := a42Next(rs); st != 200 {
				err = fmt.Errorf("authenticate answered %s", got)
			}
		}
		var deep entity.Envelope
		if err == nil {
			deep, err = renewEnvelope(sh.PeerID)
		}
		if err == nil {
			deep, err = withIncluded(deep, "app/a42-depth", append(bytes.Repeat([]byte{0x81}, 65-3), 0xf6))
		}
		if err == nil {
			err = rs.sendFrame(deep)
		}
		if err != nil {
			add("C-d", true, "400 invalid_request", err.Error(), "error")
			return
		}
		st, code, _, got := a42Next(rs)
		add("C-d", true, "400 invalid_request", got, yn(st == 400 && code == "invalid_request"))
	}()
	deepPipelined("X-1 (keystone)", "200, then 400 invalid_request on the session (DRAFT 3 §4.2's reading; §4.10(d)'s unedited sentence reads no byte)", false)
	deepPipelined("X-2 (keystone)", "401, then the close; nothing answers the deep frame (both readings agree)", true)

	// P2-a: G1-d's depth arm, unchanged; listed because §4.7 no longer contradicts it.
	func() {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add("P2-a", false, "no byte", err.Error(), "error")
			return
		}
		defer rs.close()
		auth, err := a42HonestAuth(rs, sh)
		if err == nil {
			auth, err = withIncluded(auth, "app/a42-depth", append(bytes.Repeat([]byte{0x81}, 65-3), 0xf6))
		}
		if err == nil {
			err = rs.sendFrame(auth)
		}
		if err != nil {
			add("P2-a", false, "no byte", err.Error(), "error")
			return
		}
		ok, why := rs.endsWithNoByte(a42Silent)
		add("P2-a", false, "no byte", why, yn(ok))
	}()
	add("P2-b", false, "no byte, where a harness can send before the responder's first frame",
		"declared not applicable: over a registered binding the responder's first frame may already be in flight when the initiator's first DATA leaves", "not-applicable")

	// P3: a renew before establishment, mistyped or non-canonical → no byte.
	p3 := func(name string, build func(crypto.PeerID) ([]byte, error)) {
		rs, sh, err := a42Open(addr)
		if err != nil {
			add(name, false, "no byte", err.Error(), "error")
			return
		}
		defer rs.close()
		f, err := build(sh.PeerID)
		if err == nil {
			err = rs.sendData(f)
		}
		if err != nil {
			add(name, false, "no byte", err.Error(), "error")
			return
		}
		ok, why := rs.endsWithNoByte(a42Silent)
		add(name, false, "no byte; never a coded 400", why, yn(ok))
	}
	p3("P3-a", func(crypto.PeerID) ([]byte, error) { return a42MistypedRenew() })
	p3("P3-b", func(p crypto.PeerID) ([]byte, error) {
		root, err := a42RenewRoot(p)
		if err != nil {
			return nil, err
		}
		return a42NonCanonical(root, 0)
	})

	// P5-a and C-named, through the validator's own client.
	func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		// A fresh key, as k-probe does: NewPeerClient's default identity is the harness's
		// "conformance" key, which under the reference run is the peer's own.
		kp, _ := crypto.Generate()
		c, err := NewPeerClientWithKeypair(addr, kp)
		if err == nil {
			err = c.Connect(ctx)
		}
		if err == nil {
			c.PerformHandshake(ctx)
			if !c.Connected() {
				err = fmt.Errorf("handshake did not yield a connection cap")
			}
		}
		if err != nil {
			add("C-named", true, "200, named", err.Error(), "error")
			add("P5-a", false, "400 invalid_params, named", err.Error(), "error")
			return
		}
		nonce := make([]byte, 6)
		_, _ = crand.Read(nonce)
		path := "system/validate/a42-" + hex.EncodeToString(nonce) + "/p5"
		uri := fmt.Sprintf("entity://%s/system/tree", c.remotePeerID)
		put := func(tag string, expected interface{}, withExpected bool) (uint, string, bool, error) {
			md, _ := ecf.Encode(map[string]string{"v": tag})
			ent, err := entity.NewEntity("system/validate/a42", cbor.RawMessage(md))
			if err != nil {
				return 0, "", false, err
			}
			raw, err := ecf.Encode(ent)
			if err != nil {
				return 0, "", false, err
			}
			m := map[string]interface{}{"entity": cbor.RawMessage(raw)}
			if withExpected {
				m["expected_hash"] = expected
			}
			data, err := ecf.Encode(m)
			if err != nil {
				return 0, "", false, err
			}
			params, err := entity.NewEntity(types.TypeTreePutRequest, cbor.RawMessage(data))
			if err != nil {
				return 0, "", false, err
			}
			env, _, err := c.SendExecute(ctx, uri, "put", params, &types.ResourceTarget{Targets: []string{path}})
			if err != nil {
				return 0, "", false, err
			}
			st, code, d, err := extractStatusAndCode(env)
			if err == nil && st == 0 {
				err = fmt.Errorf("the answer is not a response: root type %q", env.Root.Type)
			}
			return st, code, d.Request != (hash.Hash{}), err
		}
		st, code, named, err := put("seed", nil, false)
		if err != nil {
			add("C-named", true, "200, named", err.Error(), "error")
		} else {
			add("C-named", true, "200, named", fmt.Sprintf("%d %s named=%v", st, code, named), yn(st == 200 && named))
		}
		for _, in := range []struct {
			label string
			v     []byte
		}{{"h''", []byte{}}, {"h'00'", []byte{0x00}}} {
			st, code, named, err := put("p5", in.v, true)
			name := "P5-a/" + in.label
			if err != nil {
				add(name, false, "400 invalid_params, named", err.Error(), "error")
				continue
			}
			add(name, false, "400 invalid_params, named; never an unnamed 400 invalid_request",
				fmt.Sprintf("%d %s named=%v", st, code, named), yn(st == 400 && code == "invalid_params" && named))
		}
	}()

	rep.Trusted = true
	for _, r := range rep.Rows {
		if r.Control && r.Name != "C-g" && r.Result != "yes" {
			rep.Trusted = false
		}
	}
	var bad []string
	for _, r := range rep.Rows {
		if !r.Control && (r.Result == "no" || r.Result == "error") {
			bad = append(bad, r.Name)
		}
	}
	switch {
	case !rep.Trusted:
		rep.Verdict = "CONTROLS DO NOT HOLD — no row is a reading"
	case len(bad) == 0:
		rep.Verdict = "every drivable row answers as " + a42Draft + " §4 expects"
	default:
		rep.Verdict = fmt.Sprintf("answers differently from %s §4 at: %v", a42Draft, bad)
	}
	rep.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	return rep
}
