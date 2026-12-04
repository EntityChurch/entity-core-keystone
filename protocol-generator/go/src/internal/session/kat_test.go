//go:build ecseeds

package session

// Known-answer test: protocol-generator/shared/test-vectors/session/session-vectors.json
// (corpus `session`, first pin against ENTITY-CORE-PROTOCOL 0.8.3.26 §4.0), replayed
// from BOTH roles, byte for byte — the offer, the prologue, M1, M2, h after M1, h, the
// two Split() keys, the retry prologue's set, and all seven transport rows.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type katSet struct {
	Prologue, M1, M2, HAfterM1, H, K1, K2 string
}

type katFile struct {
	Inputs struct {
		Suite, Offer                                   string
		InitiatorX25519Private, ResponderX25519Private string
		InitiatorMlkem768SeedDZ, ResponderEncapsM      string
	}
	Handshake, RetryK1 katSet
	Transport          []struct {
		Dir  string
		Type byte
		Body string
		T    string
	}
}

func (k *katFile) UnmarshalJSON(b []byte) error {
	var raw struct {
		Inputs    map[string]string `json:"inputs"`
		Handshake map[string]string `json:"handshake"`
		RetryK1   map[string]string `json:"retry_k1"`
		Transport []struct {
			Dir  string `json:"dir"`
			Type byte   `json:"type"`
			Body string `json:"body"`
			T    string `json:"t"`
		} `json:"transport"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	in := raw.Inputs
	k.Inputs.Suite, k.Inputs.Offer = in["suite"], in["offer"]
	k.Inputs.InitiatorX25519Private, k.Inputs.ResponderX25519Private = in["initiator_x25519_private"], in["responder_x25519_private"]
	k.Inputs.InitiatorMlkem768SeedDZ, k.Inputs.ResponderEncapsM = in["initiator_mlkem768_seed_d_z"], in["responder_encaps_m"]
	set := func(m map[string]string) katSet {
		return katSet{m["prologue"], m["m1"], m["m2"], m["h_after_m1"], m["h"], m["k1"], m["k2"]}
	}
	k.Handshake, k.RetryK1 = set(raw.Handshake), set(raw.RetryK1)
	for _, t := range raw.Transport {
		k.Transport = append(k.Transport, struct {
			Dir  string
			Type byte
			Body string
			T    string
		}{t.Dir, t.Type, t.Body, t.T})
	}
	return nil
}

const katPath = "../../../../shared/test-vectors/session/session-vectors.json"

func loadKAT(t *testing.T) *katFile {
	t.Helper()
	b, err := os.ReadFile(katPath)
	if err != nil {
		t.Fatalf("read %s: %v", katPath, err)
	}
	var k katFile
	if err := json.Unmarshal(b, &k); err != nil {
		t.Fatal(err)
	}
	return &k
}

func hx(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

type katCounter struct {
	t       *testing.T
	matched int
	total   int
}

func (c *katCounter) eq(what string, got, want []byte) {
	c.t.Helper()
	c.total++
	if !bytes.Equal(got, want) {
		c.t.Errorf("%s:\n  got  %x\n  want %x", what, got, want)
		return
	}
	c.matched++
}

// replay runs one handshake set from both roles. Returns the two established states.
func replay(t *testing.T, c *katCounter, k *katFile, set katSet, name string, k_ int) (ini, res *Noise) {
	t.Helper()
	offer := hx(t, k.Inputs.Offer)
	c.eq(name+" prologue", prologue(offer, k_), hx(t, set.Prologue))
	P := hx(t, set.Prologue)

	// Initiator role: produce M1, consume the corpus M2.
	ini, err := NewSeeded(Initiator, P, hx(t, k.Inputs.InitiatorX25519Private), hx(t, k.Inputs.InitiatorMlkem768SeedDZ), nil)
	if err != nil {
		t.Fatal(err)
	}
	m1, err := ini.WriteHandshake()
	if err != nil {
		t.Fatal(err)
	}
	c.eq(name+" initiator M1", m1, hx(t, set.M1))
	h1, _ := ini.HandshakeHash()
	c.eq(name+" initiator h_after_m1", h1, hx(t, set.HAfterM1))
	if err := ini.ReadHandshake(hx(t, set.M2)); err != nil {
		t.Fatalf("%s initiator reading the corpus M2: %v", name, err)
	}
	h, _ := ini.HandshakeHash()
	c.eq(name+" initiator h", h, hx(t, set.H))
	k1, k2, err := ini.SplitKeys()
	if err != nil {
		t.Fatal(err)
	}
	c.eq(name+" initiator k1", k1, hx(t, set.K1))
	c.eq(name+" initiator k2", k2, hx(t, set.K2))

	// Responder role: consume the corpus M1, produce M2.
	res, err = NewSeeded(Responder, P, hx(t, k.Inputs.ResponderX25519Private), nil, hx(t, k.Inputs.ResponderEncapsM))
	if err != nil {
		t.Fatal(err)
	}
	if err := res.ReadHandshake(hx(t, set.M1)); err != nil {
		t.Fatalf("%s responder reading the corpus M1: %v", name, err)
	}
	h1, _ = res.HandshakeHash()
	c.eq(name+" responder h_after_m1", h1, hx(t, set.HAfterM1))
	m2, err := res.WriteHandshake()
	if err != nil {
		t.Fatal(err)
	}
	c.eq(name+" responder M2", m2, hx(t, set.M2))
	h, _ = res.HandshakeHash()
	c.eq(name+" responder h", h, hx(t, set.H))
	k1, k2, err = res.SplitKeys()
	if err != nil {
		t.Fatal(err)
	}
	c.eq(name+" responder k1", k1, hx(t, set.K1))
	c.eq(name+" responder k2", k2, hx(t, set.K2))
	return ini, res
}

func TestSessionKnownAnswers(t *testing.T) {
	k := loadKAT(t)
	c := &katCounter{t: t}
	if k.Inputs.Suite != Suite {
		t.Fatalf("corpus suite %q, ours %q", k.Inputs.Suite, Suite)
	}
	offer, err := EncodeOffer([]string{Suite})
	if err != nil {
		t.Fatal(err)
	}
	c.eq("offer", offer, hx(t, k.Inputs.Offer))

	ini, res := replay(t, c, k, k.Handshake, "handshake", 0)
	defer ini.Free()
	defer res.Free()
	ri, rr := replay(t, c, k, k.RetryK1, "retry_k1", 1)
	ri.Free()
	rr.Free()

	// Transport: each row sealed by its sender and opened by its receiver, in order.
	for i, row := range k.Transport {
		send, recv := ini, res
		if row.Dir == "r2i" {
			send, recv = res, ini
		}
		body := hx(t, row.Body)
		got, err := send.Seal(row.Type, body)
		if err != nil {
			t.Fatalf("transport %d seal: %v", i, err)
		}
		c.eq("transport "+itoa(i)+" "+row.Dir, got, hx(t, row.T))
		typ, opened, err := recv.Open(hx(t, row.T)[2:])
		if err != nil || typ != row.Type || !bytes.Equal(opened, body) {
			t.Errorf("transport %d open: type %d body %x err %v", i, typ, opened, err)
		}
	}
	t.Logf("KAT: %d/%d fields matched", c.matched, c.total)
	if c.matched != c.total || c.total != 1+2*(1+10)+7 {
		t.Fatalf("KAT: %d/%d fields matched", c.matched, c.total)
	}
}

func itoa(i int) string { return string(rune('0' + i)) }
