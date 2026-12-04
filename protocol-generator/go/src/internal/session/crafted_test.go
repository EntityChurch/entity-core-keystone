//go:build ecseeds

package session

// Messages a conformant sender never seals, crafted with the session's own send key
// (seeded build only): each ends the session at the receiver (§4.0).

import (
	"errors"
	"testing"
)

func readAll(c *Conn) error {
	buf := make([]byte, 64)
	for {
		if _, err := c.Read(buf); err != nil {
			return err
		}
	}
}

func TestSessionCraftedMalformedMessages(t *testing.T) {
	cases := map[string]func(c *Conn) []byte{
		"unknown type 0x03": func(c *Conn) []byte { return c.noise.SealAny(0x03, []byte("x")) },
		"type 0x00":         func(c *Conn) []byte { return c.noise.SealAny(0x00, nil) },
		"CLOSE with a body": func(c *Conn) []byte { return c.noise.SealAny(TypeClose, []byte{0}) },
		"DATA after CLOSE": func(c *Conn) []byte {
			cl := c.noise.SealAny(TypeClose, nil)
			return append(cl, c.noise.SealAny(TypeData, []byte("late"))...)
		},
		"CLOSE not on a frame boundary": func(c *Conn) []byte {
			d := c.noise.SealAny(TypeData, []byte{0, 0, 0, 9, 'p'}) // a frame header and 1 of 9 bytes
			return append(d, c.noise.SealAny(TypeClose, nil)...)
		},
	}
	for name, craft := range cases {
		ini, res := established(t)
		go ini.Raw().Write(craft(ini))
		res.BeginFrame()
		buf := make([]byte, 4)
		var err error
		if name == "CLOSE not on a frame boundary" {
			// The frame reader takes the header and one body byte, then needs more.
			if _, err = res.Read(buf); err == nil {
				_, err = res.Read(buf)
				if err == nil {
					_, err = res.Read(buf)
				}
			}
		} else if name == "DATA after CLOSE" {
			_, err = res.Read(buf)
			if err == ErrPeerClosed {
				// A well-formed CLOSE ends that direction; reading on is refused, and the
				// late DATA is never opened as data.
				_, _, err2 := res.ReadMessage()
				if !errors.Is(err2, ErrFailed) {
					t.Errorf("%s: the message after CLOSE opened (%v)", name, err2)
				}
				continue
			}
		} else {
			err = readAll(res)
		}
		if !errors.Is(err, ErrFailed) {
			t.Errorf("%s: %v, want ErrFailed", name, err)
		}
	}
}

// Sealing or opening at nonce 2⁶⁴ − 1 fails (§4.0), and one below it does not.
func TestSessionNonceCeiling(t *testing.T) {
	ini, res := established(t)
	ini.noise.SetNonces(^uint64(0)-1, 0)
	res.noise.SetNonces(0, ^uint64(0)-1)
	m, err := ini.noise.Seal(TypeData, []byte("last"))
	if err != nil {
		t.Fatalf("seal at 2^64-2: %v", err)
	}
	if _, _, err := res.noise.Open(m[2:]); err != nil {
		t.Fatalf("open at 2^64-2: %v", err)
	}
	if _, err := ini.noise.Seal(TypeData, []byte("x")); !errors.Is(err, ErrFailed) {
		t.Errorf("seal at 2^64-1: %v, want ErrFailed", err)
	}
	if _, _, err := res.noise.Open(m[2:]); !errors.Is(err, ErrFailed) {
		t.Errorf("open at 2^64-1: %v, want ErrFailed", err)
	}
}
