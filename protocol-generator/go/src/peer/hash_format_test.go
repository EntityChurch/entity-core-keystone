package peer

// R-e of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — a Reserved code is refused AS A CODE
// IN AN ADDRESS (§1.2, 0.8.3.8/.12): a carried content_hash whose FORMAT this peer
// does not compute is 400 unsupported_content_hash_format, decided before any
// recompute. A supported format with a wrong digest stays 400 hash_mismatch.
// (The precedence of this refusal against other failures is §4.7 step 1 — held
// with R-f. The code for the single-failure input is not held.)

import (
	"bytes"
	"testing"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

func carrying(e Entity, hash []byte) cbor.Value {
	return cbor.NewMap(
		cbor.Entry("type", cbor.Text(e.Type)),
		cbor.Entry("data", e.Data),
		cbor.Entry("content_hash", cbor.Bytes(hash)),
	)
}

func reHash(format byte, n int) []byte {
	return append([]byte{format}, bytes.Repeat([]byte{0xAB}, n)...)
}

var reEntity = mustEntity("primitive/any", cbor.NewMap(cbor.Entry("v", cbor.Uint(1))))

// (2) a Reserved format (0x02, SHA-512) in an address. PLANT: drop the
// DecodeHashFormat test in EntityOfCbor — it then reads hash_mismatch.
func TestReReservedFormatIsUnsupportedNotMismatch(t *testing.T) {
	_, err := EntityOfCbor(carrying(reEntity, reHash(0x02, 64)))
	if err != ErrUnsupportedHashFormat {
		t.Fatalf("0x02 content_hash: got %v, want ErrUnsupportedHashFormat", err)
	}
	if st, code := preAdmissionRefusal(err); st != 400 || code != "unsupported_content_hash_format" {
		t.Fatalf("mapped to %d %q", st, code)
	}
}

// Antecedent: a SUPPORTED format with a wrong digest is still hash_mismatch.
// PLANT: refuse every carried hash that does not bind as "unsupported".
func TestReWrongDigestStaysHashMismatch(t *testing.T) {
	wrong := append([]byte(nil), reEntity.Hash...)
	wrong[len(wrong)-1] ^= 0xFF
	if _, err := EntityOfCbor(carrying(reEntity, wrong)); err != ErrHashMismatch {
		t.Fatalf("0x00 with a wrong digest: got %v, want ErrHashMismatch", err)
	}
}

// Antecedent: a malformed format varint is not "a code we do not run" — it keeps
// its old answer. PLANT: compare the first byte instead of decoding the varint.
func TestReMalformedFormatVarintIsNotUnsupported(t *testing.T) {
	if _, err := EntityOfCbor(carrying(reEntity, []byte{0x80})); err == ErrUnsupportedHashFormat {
		t.Fatal("a truncated format varint was classified as an unsupported format")
	}
}

// The same Reserved code in an `included` entity: the envelope refuses with it.
func TestReReservedFormatInIncludedRefusesTheEnvelope(t *testing.T) {
	h := reHash(0x02, 64)
	env := cbor.NewMap(
		cbor.Entry("root", reEntity.ToCbor()),
		cbor.Entry("included", cbor.NewMap(cbor.Pair{Key: cbor.Bytes(h), Val: carrying(reEntity, h)})),
	)
	if _, err := EnvelopeOfCbor(env); err != ErrUnsupportedHashFormat {
		t.Fatalf("envelope with a 0x02 included entity: got %v", err)
	}
}

// (3) a hello offering a reserved identifier ALONGSIDE a supported one is not
// refused for it — it simply does not intersect. Regression row (already true).
// PLANT: refuse the hello when hash_formats names any unknown identifier.
func TestReReservedIdentifierInOfferListDoesNotRefuse(t *testing.T) {
	f := newRD(t)
	defer f.done()
	// The handshake above already completed; drive a second peer's hello on a
	// fresh connection with the offer list under test.
	ln, err := f.p.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cc, err := Dial("127.0.0.1", ln.Port())
	if err != nil {
		t.Fatal(err)
	}
	defer cc.Close()
	hello := mustEntity("system/protocol/connect/hello", cbor.NewMap(
		cbor.Entry("peer_id", cbor.Text(f.me.PeerID())),
		cbor.Entry("nonce", cbor.Bytes(randomBytes(32))),
		cbor.Entry("protocols", strList("entity-core/1.0")),
		cbor.Entry("timestamp", cbor.Uint(nowMillis())),
		cbor.Entry("hash_formats", strList("ecfv1-sha512", "ecfv1-sha256")),
		cbor.Entry("key_types", strList("ed25519")),
	))
	env, ok := cc.send(NewEnvelope(MakeExecute(cc.nextRequestID(), "system/protocol/connect", "hello", hello)))
	if !ok {
		t.Fatal("no response to hello")
	}
	if s := ResponseStatus(env); s != 200 {
		t.Fatalf("hello offering [sha512, sha256] answered %d, want 200", s)
	}
}
