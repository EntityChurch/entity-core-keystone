// Command tls13vector — SPIKE (branch spike/tls13-vector): the INITIATOR half of
// channel DRAFT 4 §9's cross-implementation tls13 exporter vector (keystone K-27-3).
// Never part of the peer binary (cmd/host): a separate command.
//
// It dials once and runs the peer's own tls13 initiator (session.InitiateTLS13With)
// with every random byte crypto/tls draws taken from tls.Config.Rand, a deterministic
// stream: block i = SHA-256(seed ‖ uint64be(i)). At go 1.25 that covers the client
// random, the legacy session id, the X25519 share and the ML-KEM-768 seed. It reads
// the responder's first frame, checks it with the peer's own §4.7 checks, rebuilds it
// with the peer's own constructor from the same fixed inputs, and prints both.
//
//	tls13vector -addr 127.0.0.1:7901 -seed <text> -peer-seed <hex> -timestamp <ms>
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/entity-core/entity-core-protocol-go/internal/session"
	"github.com/entity-core/entity-core-protocol-go/peer"
)

// detRand is block i = SHA-256(seed ‖ uint64be(i)), read in order — except that a
// read of exactly ONE byte answers 0x00 and does not advance the stream.
//
// Why: crypto/ecdh's X25519 GenerateKey calls randutil.MaybeReadByte(rand) before it
// reads its 32-byte scalar, and MaybeReadByte reads one byte with probability 1/2,
// decided by math/rand — on purpose, "to ensure that callers do not depend on
// non-guaranteed behaviour". With a plain stream the scalar and the ML-KEM seed after
// it shift by one byte on half the runs (measured: 160 vs 161 bytes drawn). No other
// draw in a TLS 1.3 client handshake is one byte long, so this rule removes exactly
// that coin and nothing else.
type detRand struct {
	seed []byte
	i    uint64
	buf  []byte
	n    int
	ones int // one-byte reads answered (MaybeReadByte's coin)
}

func (r *detRand) Read(p []byte) (int, error) {
	if len(p) == 1 {
		p[0] = 0
		r.ones++
		return 1, nil
	}
	for k := range p {
		if len(r.buf) == 0 {
			var ctr [8]byte
			binary.BigEndian.PutUint64(ctr[:], r.i)
			r.i++
			h := sha256.Sum256(append(append([]byte(nil), r.seed...), ctr[:]...))
			r.buf = h[:]
		}
		p[k] = r.buf[0]
		r.buf = r.buf[1:]
	}
	r.n += len(p)
	return len(p), nil
}

// recConn records every byte each way.
type recConn struct {
	net.Conn
	mu      sync.Mutex
	in, out bytes.Buffer
}

func (c *recConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	c.in.Write(p[:n])
	c.mu.Unlock()
	return n, err
}

func (c *recConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func out(k, v string) { fmt.Printf("vector-go: %s %s\n", k, v) }

func fail(why string) {
	out("error", why)
	os.Exit(1)
}

func main() {
	addr := flag.String("addr", "", "the responder's host:port")
	seed := flag.String("seed", "", "the initiator's randomness seed (text)")
	peerSeedHex := flag.String("peer-seed", "", "the responder's 32-byte identity seed (hex)")
	ts := flag.Uint64("timestamp", 0, "the responder hello's timestamp (ms)")
	flag.Parse()
	peerSeed, err := hex.DecodeString(*peerSeedHex)
	if err != nil || len(peerSeed) != 32 || *seed == "" || *addr == "" {
		fail("usage: -addr host:port -seed text -peer-seed hex32 -timestamp ms")
	}

	raw, err := net.Dial("tcp", *addr)
	if err != nil {
		fail(err.Error())
	}
	rc := &recConn{Conn: raw}
	rnd := &detRand{seed: []byte(*seed)}
	var keylog bytes.Buffer
	cfg := session.TLS13ClientConfig()
	cfg.Rand = rnd
	cfg.KeyLogWriter = &keylog
	cfg.Time = func() time.Time { return time.Unix(1760486400, 0) } // fixed; nothing in a full handshake reads it
	tc, err := session.InitiateTLS13With(rc, -1, cfg)
	if err != nil {
		fail("handshake: " + err.Error())
	}
	cs := tc.TLS().ConnectionState()
	out("rand_bytes_at_handshake", fmt.Sprint(rnd.n))
	out("rand_one_byte_reads", fmt.Sprint(rnd.ones))
	drawsAndShared(*seed, rc)
	out("cipher_suite", tls.CipherSuiteName(cs.CipherSuite))
	out("group", cs.CurveID.String())
	out("alpn", cs.NegotiatedProtocol)
	for _, l := range strings.Split(strings.TrimSpace(keylog.String()), "\n") {
		out("keylog", l)
	}
	h := tc.Binding()
	out("exporter", hex.EncodeToString(h))
	if len(cs.PeerCertificates) > 0 {
		out("cert_der", hex.EncodeToString(cs.PeerCertificates[0].Raw))
	}

	// The responder's first frame, as it arrived (one DATA message = one §1.6 frame).
	tc.BeginFrame()
	var hdr [4]byte
	if _, err := io.ReadFull(tc, hdr[:]); err != nil {
		fail("read frame: " + err.Error())
	}
	payload := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	if _, err := io.ReadFull(tc, payload); err != nil {
		fail("read frame: " + err.Error())
	}
	got, err := peer.EnvelopeOfFrame(payload)
	if err != nil {
		fail("decode frame: " + err.Error())
	}

	// The same frame built here, by this peer's constructor, from the same inputs.
	p, err := peer.NewPeer(peerSeed)
	if err != nil {
		fail(err.Error())
	}
	own := p.ResponderFirstFrameAt(session.ChannelTLS13, h, *ts)
	ownPayload, err := peer.FrameOfEnvelope(own)
	if err != nil {
		fail(err.Error())
	}
	out("first_frame", hex.EncodeToString(append(hdr[:], payload...)))
	out("first_frame_own", hex.EncodeToString(append(binary.BigEndian.AppendUint32(nil, uint32(len(ownPayload))), ownPayload...)))
	out("first_frame_agree", fmt.Sprint(bytes.Equal(payload, ownPayload)))
	out("hello_hash", hex.EncodeToString(own.Root.Hash))
	for _, row := range [][2]string{{"proof_hash", "system/protocol/connect/session-proof"}, {"signature_hash", "system/signature"}} {
		for _, e := range own.Included { // a map: printed in a fixed order
			if e.Type == row[1] {
				out(row[0], hex.EncodeToString(e.Hash))
			}
		}
	}
	if why := peer.VerifyResponderFirstFrame(got, p.LocalPeer(), session.ChannelTLS13, h); why != "" {
		out("first_frame_verifies", "false "+why)
	} else {
		out("first_frame_verifies", "true")
	}

	_ = tc.WriteData([]byte{0}) // the responder waits for one message, then sends close_notify
	_ = raw.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.Copy(io.Discard, tc.TLS())
	_ = raw.Close()
	rc.mu.Lock()
	out("wire_c2s", hex.EncodeToString(rc.out.Bytes()))
	out("wire_s2c", hex.EncodeToString(rc.in.Bytes()))
	rc.mu.Unlock()
}

// drawsAndShared names every value the initiator drew, in draw order, checks each
// against what crossed the wire, and derives the hybrid shared secret from the
// ServerHello's key_share: ML-KEM-768 shared secret ‖ X25519 shared secret.
func drawsAndShared(seed string, rc *recConn) {
	r := &detRand{seed: []byte(seed)}
	draw := func(n int) []byte { b := make([]byte, n); _, _ = r.Read(b); return b }
	random, sid, scalar, kemSeed := draw(32), draw(32), draw(32), draw(64)
	out("draw_client_random", hex.EncodeToString(random))
	out("draw_legacy_session_id", hex.EncodeToString(sid))
	out("draw_x25519_scalar", hex.EncodeToString(scalar))
	out("draw_mlkem768_seed", hex.EncodeToString(kemSeed))
	x, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		fail(err.Error())
	}
	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		fail(err.Error())
	}
	rc.mu.Lock()
	c2s, s2c := append([]byte(nil), rc.out.Bytes()...), append([]byte(nil), rc.in.Bytes()...)
	rc.mu.Unlock()
	share := append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...)
	out("draws_match_client_hello", fmt.Sprint(bytes.Contains(c2s, random) && bytes.Contains(c2s, sid) && bytes.Contains(c2s, share)))
	// ServerHello: the first record (type 22), handshake type 2; its key_share (0x0033)
	// carries group 0x11ec and key_exchange = ML-KEM ciphertext (1088) ‖ X25519 (32).
	if len(s2c) < 5 || s2c[0] != 22 {
		fail("no ServerHello record")
	}
	sh := s2c[5 : 5+int(binary.BigEndian.Uint16(s2c[3:5]))]
	if sh[0] != 2 {
		fail("first handshake message is not a ServerHello")
	}
	b := sh[4:]
	b = b[2+32:]        // legacy_version, random
	b = b[1+int(b[0]):] // legacy_session_id_echo
	b = b[2+1:]         // cipher_suite, legacy_compression_method
	exts := b[2 : 2+int(binary.BigEndian.Uint16(b[:2]))]
	var ke []byte
	for len(exts) >= 4 {
		typ, l := binary.BigEndian.Uint16(exts[:2]), int(binary.BigEndian.Uint16(exts[2:4]))
		if typ == 0x0033 {
			ke = exts[4+4 : 4+l] // group(2) ‖ len(2) ‖ key_exchange
		}
		exts = exts[4+l:]
	}
	if len(ke) != 1088+32 {
		fail(fmt.Sprintf("server key_exchange is %d bytes, want 1120", len(ke)))
	}
	kemShared, err := dk.Decapsulate(ke[:1088])
	if err != nil {
		fail(err.Error())
	}
	pub, err := ecdh.X25519().NewPublicKey(ke[1088:])
	if err != nil {
		fail(err.Error())
	}
	xShared, err := x.ECDH(pub)
	if err != nil {
		fail(err.Error())
	}
	out("server_mlkem768_ciphertext", hex.EncodeToString(ke[:1088]))
	out("server_x25519_share", hex.EncodeToString(ke[1088:]))
	out("shared_secret", hex.EncodeToString(append(kemShared, xShared...)))
}
