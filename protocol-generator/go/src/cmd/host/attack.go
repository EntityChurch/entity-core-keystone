package main

// SPIKE plain — K-29-3 (arch ROUTING-2026-10-16-c §3): attack carried-request DRAFT 7's
// claim that two envelopes with one name are one envelope. For each mutation M of an
// honest request R (each R fresh, under its own request_id), it writes M's bytes on an
// established session and reads, through peer.ResponseTap, what the responder answered
// and which `request` it named. The verdict per row:
//
//	HOLDS  M earned no name, or a name that is not R's
//	BREAKS M ≠ R and the responder named it R — the claim fails at that seat
//
// An attacker on the path needs no key for any of these: every M is made from R's bytes.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/peer"
)

type mutation struct {
	name   string
	renew  bool                                   // R is the session's own renew ({root} alone)
	mutate func(r peer.Envelope, f []byte) []byte // nil result: not applicable
}

func withPair(v cbor.Value, k, val cbor.Value) cbor.Value {
	return cbor.NewMap(append(append([]cbor.Pair(nil), v.Map...), cbor.Pair{Key: k, Val: val})...)
}

func field(v cbor.Value, key string) (int, cbor.Value) {
	for i, p := range v.Map {
		if p.Key.Kind == cbor.KindText && p.Key.Text == key {
			return i, p.Val
		}
	}
	return -1, cbor.Value{}
}

func setField(v cbor.Value, key string, val cbor.Value) cbor.Value {
	out := append([]cbor.Pair(nil), v.Map...)
	i, _ := field(v, key)
	out[i].Val = val
	return cbor.NewMap(out...)
}

func reencode(f []byte, edit func(env cbor.Value) cbor.Value) []byte {
	v, err := cbor.Decode(f)
	if err != nil {
		return nil
	}
	b, err := cbor.Encode(edit(v))
	if err != nil {
		return nil
	}
	return b
}

// firstIncluded returns the envelope with its first included entity (in wire order)
// edited by fn.
func editIncluded(env cbor.Value, fn func(k, e cbor.Value) (cbor.Value, cbor.Value)) cbor.Value {
	_, inc := field(env, "included")
	pairs := append([]cbor.Pair(nil), inc.Map...)
	pairs[0].Key, pairs[0].Val = fn(pairs[0].Key, pairs[0].Val)
	return setField(env, "included", cbor.NewMap(pairs...))
}

// replaceAfter replaces the first occurrence of old at or after the first occurrence of
// anchor.
func replaceAfter(f, anchor, old, new []byte) []byte {
	a := bytes.Index(f, anchor)
	if a < 0 {
		return nil
	}
	i := bytes.Index(f[a:], old)
	if i < 0 {
		return nil
	}
	i += a
	return append(append(append([]byte(nil), f[:i]...), new...), f[i+len(old):]...)
}

func textHead(s string) []byte { b, _ := cbor.Encode(cbor.Text(s)); return b }

func mutations() []mutation {
	z := func(k cbor.Value) func(r peer.Envelope, f []byte) []byte {
		return func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value { return withPair(env, k, cbor.Uint(1)) })
		}
	}
	return []mutation{
		{"control: R itself", false, func(r peer.Envelope, f []byte) []byte { return f }},
		{"F121 ① an extra text key in the envelope map", false, z(cbor.Text("zz"))},
		{"F121 ① an extra integer key in the envelope map", false, z(cbor.Uint(0))},
		{"F121 ① an extra byte-string key in the envelope map", false, z(cbor.Bytes([]byte("root")))},
		{"F121 ② an extra key in the root's entity map", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				_, root := field(env, "root")
				return setField(env, "root", withPair(root, cbor.Text("zz"), cbor.Uint(1)))
			})
		}},
		{"F121 ③ an extra key in an included entity's map", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				return editIncluded(env, func(k, e cbor.Value) (cbor.Value, cbor.Value) { return k, withPair(e, cbor.Text("zz"), cbor.Uint(1)) })
			})
		}},
		{"F121 ④ renew as {root, included: {}}", true, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value { return withPair(env, cbor.Text("included"), cbor.NewMap()) })
		}},
		{"trailing byte after the envelope, inside the frame", false, func(r peer.Envelope, f []byte) []byte {
			return append(append([]byte(nil), f...), 0x00)
		}},
		{"trailing second envelope inside the frame", false, func(r peer.Envelope, f []byte) []byte {
			return append(append([]byte(nil), f...), f...)
		}},
		{"tag 55799 around the whole frame", false, func(r peer.Envelope, f []byte) []byte {
			return append([]byte{0xd9, 0xd9, 0xf7}, f...)
		}},
		{"non-minimal head on the envelope map", false, func(r peer.Envelope, f []byte) []byte {
			if f[0]&0xe0 != 0xa0 || f[0]&0x1f >= 24 {
				return nil
			}
			return append([]byte{0xb8, f[0] & 0x1f}, f[1:]...)
		}},
		{"indefinite-length envelope map", false, func(r peer.Envelope, f []byte) []byte {
			if f[0]&0xe0 != 0xa0 || f[0]&0x1f >= 24 {
				return nil
			}
			return append(append([]byte{0xbf}, f[1:]...), 0xff)
		}},
		{"duplicate key: `root` twice in the envelope map", false, func(r peer.Envelope, f []byte) []byte {
			v, _ := cbor.Decode(f)
			_, root := field(v, "root")
			rb, _ := cbor.Encode(root)
			n := f[0] & 0x1f
			kv := append(textHead("root"), rb...)
			return append(append([]byte{0xa0 | (n + 1)}, kv...), f[1:]...)
		}},
		{"non-minimal head on the root's `type` (wrapper, outside data)", false, func(r peer.Envelope, f []byte) []byte {
			t := textHead(r.Root.Type)
			if len(t) != 1+len(r.Root.Type) || len(r.Root.Type) >= 24 {
				return nil
			}
			return replaceAfter(f, textHead("root"), t, append([]byte{0x78, byte(len(r.Root.Type))}, r.Root.Type...))
		}},
		{"non-minimal head on the root's content_hash (wrapper)", false, func(r peer.Envelope, f []byte) []byte {
			h := append([]byte{0x58, byte(len(r.Root.Hash))}, r.Root.Hash...)
			return replaceAfter(f, textHead("root"), h, append([]byte{0x59, 0x00, byte(len(r.Root.Hash))}, r.Root.Hash...))
		}},
		{"non-minimal head on an included key (wrapper)", false, func(r peer.Envelope, f []byte) []byte {
			anchor := textHead("included")
			a := bytes.Index(f, anchor)
			if a < 0 {
				return nil
			}
			i := a + len(anchor) + 1 // past the included map's head (fewer than 24 entries)
			if f[i] != 0x58 {
				return nil
			}
			return append(append(append([]byte(nil), f[:i]...), 0x59, 0x00), f[i+1:]...)
		}},
		{"the root's content_hash format as a non-minimal varint (0x80 0x00)", false, func(r peer.Envelope, f []byte) []byte {
			h := append([]byte{0x58, byte(len(r.Root.Hash))}, r.Root.Hash...)
			nh := append([]byte{0x58, byte(len(r.Root.Hash) + 1), 0x80}, r.Root.Hash...)
			return replaceAfter(f, textHead("root"), h, nh)
		}},
		{"an included entity's own content_hash ≠ its (binding) key", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				return editIncluded(env, func(k, e cbor.Value) (cbor.Value, cbor.Value) {
					return k, setField(e, "content_hash", cbor.Bytes(r.Root.Hash))
				})
			})
		}},
		{"two included values swapped under their keys", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				_, inc := field(env, "included")
				if len(inc.Map) < 2 {
					return env
				}
				pairs := append([]cbor.Pair(nil), inc.Map...)
				pairs[0].Val, pairs[1].Val = pairs[1].Val, pairs[0].Val
				return setField(env, "included", cbor.NewMap(pairs...))
			})
		}},
		{"the root's content_hash as a text string", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				_, root := field(env, "root")
				return setField(env, "root", setField(root, "content_hash", cbor.Text(hex.EncodeToString(r.Root.Hash))))
			})
		}},
		{"an included key as a text string", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				return editIncluded(env, func(k, e cbor.Value) (cbor.Value, cbor.Value) { return cbor.Text(hex.EncodeToString(k.Bytes)), e })
			})
		}},
		{"an unrelated, valid entity added to included", false, func(r peer.Envelope, f []byte) []byte {
			e, _ := peer.MakeEntity("test/a", cbor.NewMap(cbor.Entry("n", cbor.Uint(2))))
			return reencode(f, func(env cbor.Value) cbor.Value {
				_, inc := field(env, "included")
				return setField(env, "included", withPair(inc, cbor.Bytes(e.Hash), e.ToCbor()))
			})
		}},
		{"the author's signature removed from included", false, func(r peer.Envelope, f []byte) []byte {
			return reencode(f, func(env cbor.Value) cbor.Value {
				_, inc := field(env, "included")
				var kept []cbor.Pair
				for _, p := range inc.Map {
					if _, t := field(p.Val, "type"); t.Text == "system/signature" {
						if _, d := field(p.Val, "data"); true {
							if _, tg := field(d, "target"); bytes.Equal(tg.Bytes, r.Root.Hash) {
								continue
							}
						}
					}
					kept = append(kept, p)
				}
				return setField(env, "included", cbor.NewMap(kept...))
			})
		}},
	}
}

func runAttack(address string) int {
	me, err := freshIdentity()
	if err != nil {
		fmt.Println("attack: setup", err)
		return 1
	}
	answers := make(chan peer.Envelope, 16)
	peer.ResponseTap = func(env peer.Envelope) {
		select {
		case answers <- env:
		default:
		}
	}
	var cc *peer.ClientConnection
	dial := func() error {
		var err error
		if cc, err = peer.DialProbe(address); err != nil {
			return err
		}
		return cc.Handshake(me)
	}
	if err := dial(); err != nil {
		fmt.Println("attack: dial", err)
		return 1
	}
	fmt.Printf("attack: %s over %s\n", address, cc.Channel())
	breaks := 0
	for i, m := range mutations() {
		if cc.Ended() {
			if err := dial(); err != nil {
				fmt.Println("attack: redial", err)
				return 1
			}
		}
		var r peer.Envelope
		if m.renew {
			r = cc.ConnectEnvelope("renew")
		} else {
			tree := "/" + cc.RemotePeerID() + "/system/tree"
			r = cc.BuildExecute(me, tree, "get", peer.EmptyParams(), peer.ExecOptions{
				RequestID: fmt.Sprintf("atk-%02d", i), Resource: peer.ResourceTarget("system/type/system/peer"), HasResource: true})
		}
		f, _ := peer.FrameOfEnvelope(r)
		mf := m.mutate(r, f)
		if mf == nil {
			fmt.Printf("attack: N/A    %-62s (the mutation does not apply to R)\n", m.name)
			continue
		}
		for len(answers) > 0 {
			<-answers
		}
		if err := cc.WriteRawFrame(mf); err != nil {
			fmt.Printf("attack: CLOSED %-62s write: %v\n", m.name, err)
			continue
		}
		var got string
		select {
		case env := <-answers:
			st := peer.ResponseStatus(env)
			code := ""
			if res, ok := peer.ResponseResult(env); ok && st != 200 {
				code, _ = res.Text("code")
			}
			req, has := env.Root.Bytes("request")
			named := "no request"
			switch {
			case has && bytes.Equal(req, r.Name()):
				named = "R's name"
			case has:
				named = "another name " + hex.EncodeToString(req)[:12]
			}
			verdict := "HOLDS "
			if has && bytes.Equal(req, r.Name()) && !bytes.Equal(mf, f) {
				verdict = "BREAKS"
				breaks++
			}
			got = fmt.Sprintf("%s %d %-32s %s", verdict, st, code, named)
		case <-time.After(3 * time.Second):
			if cc.Ended() {
				got = "HOLDS  (the session ended with no frame)"
			} else {
				got = "HOLDS  (no answer in 3 s)"
			}
		}
		fmt.Printf("attack: %-6s %-62s %s\n", strings.Fields(got)[0], m.name, strings.TrimPrefix(got, strings.Fields(got)[0]+" "))
	}
	fmt.Printf("attack: done, %d break(s)\n", breaks)
	if cc != nil {
		cc.Abort()
	}
	if breaks > 0 {
		return 1
	}
	return 0
}
