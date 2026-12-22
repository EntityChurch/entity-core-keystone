package peer

// wire.go — Wire framing (§1.6) + the two message builders (§3.2 EXECUTE, §3.3
// EXECUTE_RESPONSE). Frame := [4-byte BE length][CBOR payload]. The payload is a
// CBOR-encoded envelope (§3.1).
//
// Only EXECUTE and EXECUTE_RESPONSE are wire message types (§3.3); hello /
// authenticate are OPERATIONS on system/protocol/connect, not message types.
//
// §4.10(a) resource bound: a finite max inbound payload (MaxFrame, 16 MiB) is
// enforced by checking the LENGTH PREFIX before buffering the body — an
// over-limit frame is rejected as 413 payload_too_large at read time, and since
// 0.8.2.25 (N14) that rejection MUST be EMITTED: §4.10(a)'s "SHOULD … and
// otherwise MAY close after a best-effort coded frame" became a MUST, because
// the over-size condition is detected at the length prefix with the connection
// intact and nothing spent. §4.11 is the emission shape for the whole class.
// The transport still closes afterwards — the body was never drained, so the
// framing is lost — but the close is now in addition to the frame, not instead
// of it. The recommended (informative) default is 16 MiB.

import (
	"encoding/binary"
	"errors"
	"io"
	"unicode/utf8"

	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
	"github.com/entity-core/entity-core-protocol-go/internal/session"
)

// MaxFrame is the §4.10(a) finite inbound-payload bound (16 MiB, the informative
// default). A length prefix exceeding it is rejected before the body is read.
const MaxFrame = 16 * 1024 * 1024

// ErrFrameTooLarge signals a length prefix exceeding MaxFrame (→ 413
// payload_too_large). Reported BEFORE the body is buffered (§4.10(a)).
var ErrFrameTooLarge = errors.New("peer: inbound frame exceeds max payload (413 payload_too_large)")

// ErrTruncatedFrame signals a frame that never completed: a partial length prefix,
// or a prefix declaring N bytes followed by fewer. §4.11's framing arm names this
// input explicitly — "un-parseable, truncated or non-canonical CBOR, or a length
// prefix that never completes" — and answers `400 invalid_request`.
//
// IT IS A SEPARATE VALUE FROM io.EOF BECAUSE THE TWO ARE DIFFERENT EVENTS AND
// io.ReadFull COLLAPSES THEM. A clean io.EOF at a frame boundary is an ordinary
// close and is owed nothing; a stream that ends mid-frame is a REFUSAL and is
// owed a coded frame. io.ReadFull answers io.EOF for "zero bytes read" and
// io.ErrUnexpectedEOF for "some", so a prefix declaring 100 bytes followed by
// immediate close is indistinguishable from an idle hangup unless the distinction
// is made HERE, where the frame boundary is known.
//
// IT IS ALSO ONLY THE TRANSPORT ENDING (K-08r-1, core 0.8.4.11 §4.11's framing row): "A
// truncated frame is one the transport ended mid-frame; a frame cut by a `CLOSE` is
// §4.0's malformed message and ends the session with no byte". A frame stream that stops
// mid-frame for any other reason — a CLOSE not on a frame boundary, a malformed binding
// message (both session.ErrFailed), a read error — is NOT this value: readFrameDeclared
// hands that error back as it is, and the session ends with no byte.
var ErrTruncatedFrame = errors.New("peer: truncated inbound frame (400 invalid_request)")

// transportEnded reports whether a read error that cut a frame is the TRANSPORT ending:
// io.EOF / io.ErrUnexpectedEOF from a plain reader, session.ErrTruncated from a session
// channel (the transport ended without a received CLOSE, §4.0 (4)).
func transportEnded(err error) bool {
	return err == io.EOF || err == io.ErrUnexpectedEOF || errors.Is(err, session.ErrTruncated)
}

// ReadFrame reads one length-prefixed frame and returns its CBOR payload. The
// length prefix is validated against MaxFrame before any body bytes are read
// (§4.10(a)). A clean io.EOF at a frame boundary propagates unchanged; anything
// that ends mid-frame becomes ErrTruncatedFrame.
func ReadFrame(r io.Reader) ([]byte, error) {
	b, _, err := readFrameDeclared(r)
	return b, err
}

// readFrameDeclared is ReadFrame that also reports the DECLARED length, which an
// oversize refusal needs to resynchronize the stream (R-j, §4.11): the prefix
// completed, so discarding exactly that many bytes lands on the next frame.
func readFrameDeclared(r io.Reader) ([]byte, uint32, error) {
	var hdr [4]byte
	if n, err := io.ReadFull(r, hdr[:]); err != nil {
		if n > 0 && transportEnded(err) {
			return nil, 0, ErrTruncatedFrame // partial length prefix, then the transport ended
		}
		// Nothing read: an ordinary close, not a refusal. Or a cut that is not the
		// transport ending (a CLOSE mid-frame): §4.0's malformed message, no byte.
		return nil, 0, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > MaxFrame {
		return nil, n, ErrFrameTooLarge // §4.10(a): reject before buffering
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		if transportEnded(err) {
			return nil, n, ErrTruncatedFrame // declared n, delivered fewer, transport ended
		}
		return nil, n, err // cut by a CLOSE (or a malformed message): §4.0, no byte
	}
	return body, n, nil
}

// WriteFrame writes payload as a length-prefixed frame.
func WriteFrame(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// EnvelopeOfFrame decodes a frame payload into an Envelope.
func EnvelopeOfFrame(payload []byte) (Envelope, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return Envelope{}, err
	}
	return EnvelopeOfCbor(v)
}

// preAdmissionRefusal maps a pre-admission failure to the (status, code) §4.11
// assigns its CAUSE. "The frame obligation belongs to the class; the CODE belongs
// to the cause [MUST]" — a single code for the class would answer an honest
// caller under the wrong reason and send them to the wrong layer.
//
//	connect-auth proof-of-possession   401 authentication_failed   (§4.6/§4.7 — the
//	                                                                connect handler's,
//	                                                                not this function's)
//	envelope over the configured max    413 payload_too_large       (§4.10(a), N14)
//	resolution integrity (mis-keyed)    400 hash_mismatch           (§5.2a, §1.8)
//	framing / never becomes an Envelope 400 invalid_request         (§4.7, §4.11)
//	root is neither EXECUTE nor
//	  EXECUTE_RESPONSE                  400 invalid_request         (§3.3, §4.11 — in
//	                                                                dispatch, not here)
//
//	non-canonical ECF — bytes that
//	  DO decode as CBOR and are not
//	  canonical, any member, anywhere   400 non_canonical_ecf       (§1.11, §4.7,
//	                                                                §4.11 arm 5a; ECF
//	                                                                §6.3, §9.2)
//
// The last row is a CLASS (0.8.2.27): a tag at any position (0.8.3.23 widened it
// from `data` to the envelope, entity wrappers and the whole frame), a non-minimal
// integer or length, an indefinite length, keys out of order, a duplicate key, a
// non-shortest or non-canonical float. cbor.Decode marks every member
// errors.Is(err, cbor.ErrNonCanonical) and leaves bytes that do not decode — the
// framing arm — unmarked. Until the 0.8.3.23 sweep only the tag reached this code;
// the rest answered invalid_request, and key order and float width were admitted.
func preAdmissionRefusal(err error) (uint64, string) {
	switch {
	case err == ErrFrameTooLarge:
		return 413, "payload_too_large"
	case err == ErrHashMismatch:
		return 400, "hash_mismatch"
	case err == ErrUnsupportedHashFormat:
		return 400, "unsupported_content_hash_format"
	case errors.Is(err, cbor.ErrNonCanonical):
		return 400, "non_canonical_ecf"
	default:
		return 400, "invalid_request"
	}
}

// framingRefusal reports whether a ReadFrame error is a REFUSAL owed a coded
// frame (§4.11) rather than an ordinary end of connection. A closed or reset
// socket is not a refusal of anything and there is nobody left to answer.
func framingRefusal(err error) bool {
	return err == ErrFrameTooLarge || err == ErrTruncatedFrame
}

// salvageRequestID recovers ONLY the request_id from a frame the strict decoder
// rejected, so the rejection can be delivered as a CORRELATED response rather
// than as the uncorrelated best-effort frame §4.11 falls back to.
//
// The frame stays rejected. Nothing else is read out of it: no entity is built,
// nothing is stored, and the offending item is never interpreted. cbor.DecodeSalvage
// reads every non-canonical member liberally, and a tag is looked THROUGH at each
// step of the path (the whole frame, the root, its data, the request_id itself) —
// a tag anywhere is a refusal since 0.8.3.23, and the id it wraps still survives.
// Bytes that do not decode at all have no id to salvage.
func salvageRequestID(payload []byte) (string, bool) {
	v, err := cbor.DecodeSalvage(payload)
	if err != nil {
		return "", false
	}
	v = untag(v)
	if v.Kind != cbor.KindMap {
		return "", false
	}
	rootV, ok := MapField(v, "root")
	if rootV = untag(rootV); !ok || rootV.Kind != cbor.KindMap {
		return "", false
	}
	dataV, ok := MapField(rootV, "data")
	if dataV = untag(dataV); !ok || dataV.Kind != cbor.KindMap {
		return "", false
	}
	ridV, ok := MapField(dataV, "request_id")
	if ridV = untag(ridV); !ok || ridV.Kind != cbor.KindText {
		return "", false
	}
	// The well-formedness pass reads invalid UTF-8 (P-6), so an id that is ITSELF
	// invalid UTF-8 is not echoed: our response would carry a text string no ECF
	// decoder accepts. That refusal goes uncorrelated (§4.11's best-effort frame).
	if !utf8.ValidString(ridV.Text) {
		return "", false
	}
	return ridV.Text, true
}

// untag looks through any number of tags wrapping v (salvage only).
func untag(v cbor.Value) cbor.Value {
	for v.Kind == cbor.KindTag && v.TagItem != nil {
		v = *v.TagItem
	}
	return v
}

// FrameOfEnvelope encodes an Envelope to a frame payload.
func FrameOfEnvelope(env Envelope) ([]byte, error) {
	return cbor.Encode(env.ToCbor())
}

// ── EXECUTE builder (§3.2) ──────────────────────────────────────────────────

// execOpts carries optional EXECUTE fields.
type execOpts struct {
	author     []byte
	audience   string
	capability []byte
	resource   cbor.Value
	hasRes     bool
	expiresAt  *uint64
	once       bool
	extra      []cbor.Pair
}

// execOpt configures an EXECUTE.
type execOpt func(*execOpts)

func withAuthor(h []byte) execOpt     { return func(o *execOpts) { o.author = h } }
func withCapability(h []byte) execOpt { return func(o *execOpts) { o.capability = h } }

// withAudience names the peer the request is for (§3.2 0.8.3.26: required on every
// EXECUTE that carries `author`; inside the signed entity).
func withAudience(peerID string) execOpt { return func(o *execOpts) { o.audience = peerID } }
// withExpiresAt is the author's signed deadline (SPIKE plain §4; carried-request DRAFT 2).
func withExpiresAt(ms uint64) execOpt { return func(o *execOpts) { o.expiresAt = &ms } }

// withOnce writes `once: true`. Since 0.8.3.40 it is not a core member (an unknown one,
// ignored, §2.10); the option stays so a test can send one.
func withOnce() execOpt { return func(o *execOpts) { o.once = true } }

// withExtra appends members to the EXECUTE's data before it is hashed (and signed).
func withExtra(ps []cbor.Pair) execOpt { return func(o *execOpts) { o.extra = ps } }

func withResource(r cbor.Value) execOpt {
	return func(o *execOpts) { o.resource = r; o.hasRes = true }
}

// MakeExecute builds a system/protocol/execute entity (§3.2). params is the
// inner params entity carried verbatim in the data.
//
// D-6's sender half (amendment DRAFT 2, §4.2a "a connect EXECUTE is SENT with no `author`
// and no `capability`" [MUST]): for a connect path, in any of §1.4's spellings and for
// any peer, the author, its audience and the capability are NOT WRITTEN, whatever the
// caller asked — every authored send of this peer (BuildExecute, outboundDispatch) builds
// its EXECUTE here, so no general execute path can author a connect operation. `extra`
// is the one deliberate escape hatch (a check's way to send what this peer never writes).
//
// D-13 (DRAFT 3, F155 a) widens the sender rule: "a connect EXECUTE is SENT with none of
// `author`, `capability`, `audience` and `expires_at`" — so `expires_at` is dropped here
// too (BuildExecute stamps a default deadline on every authored send).
// BEFORE (2026-10-18, DRAFT 2): author, capability and audience only — a connect
// EXECUTE built with withExpiresAt carried it.
func MakeExecute(requestID, uri, operation string, params Entity, opts ...execOpt) Entity {
	var o execOpts
	for _, fn := range opts {
		fn(&o)
	}
	if isConnectPath(uri) {
		o.author, o.capability, o.audience, o.expiresAt = nil, nil, "", nil
	}
	pairs := []cbor.Pair{
		cbor.Entry("request_id", cbor.Text(requestID)),
		cbor.Entry("uri", cbor.Text(uri)),
		cbor.Entry("operation", cbor.Text(operation)),
		cbor.Entry("params", params.ToCbor()),
	}
	if o.author != nil {
		pairs = append(pairs, cbor.Entry("author", cbor.Bytes(o.author)))
	}
	if o.audience != "" {
		pairs = append(pairs, cbor.Entry("audience", cbor.Text(o.audience)))
	}
	if o.capability != nil {
		pairs = append(pairs, cbor.Entry("capability", cbor.Bytes(o.capability)))
	}
	if o.hasRes {
		pairs = append(pairs, cbor.Entry("resource", o.resource))
	}
	if o.expiresAt != nil {
		pairs = append(pairs, cbor.Entry("expires_at", cbor.Uint(*o.expiresAt)))
	}
	if o.once {
		pairs = append(pairs, cbor.Entry("once", cbor.Bool(true)))
	}
	pairs = append(pairs, o.extra...)
	return mustEntity("system/protocol/execute", cbor.NewMap(pairs...))
}

// isConnectPath reports whether uri addresses a connect handler — this peer's or any
// other's — in any of §1.4's spellings: peer-relative `system/protocol/connect`,
// absolute `/{peer}/system/protocol/connect`, or `entity://{peer}/system/protocol/connect`.
// It is the SENDER's test (D-6), so it names no local peer.
func isConnectPath(uri string) bool {
	u := normalizeURI(uri)
	const tail = "system/protocol/connect"
	if u == tail {
		return true
	}
	if len(u) < len(tail)+3 || u[0] != '/' || u[len(u)-len(tail):] != tail || u[len(u)-len(tail)-1] != '/' {
		return false
	}
	seg := u[1 : len(u)-len(tail)-1]
	for i := 0; i < len(seg); i++ {
		if seg[i] == '/' {
			return false
		}
	}
	return seg != ""
}

// ── EXECUTE_RESPONSE builder (§3.3) ─────────────────────────────────────────

// MakeResponse builds a system/protocol/execute/response entity (§3.3).
func MakeResponse(requestID string, status uint64, result Entity) Entity {
	return mustEntity("system/protocol/execute/response", cbor.NewMap(
		cbor.Entry("request_id", cbor.Text(requestID)),
		cbor.Entry("status", cbor.Uint(status)),
		cbor.Entry("result", result.ToCbor()),
	))
}

// ── error result + empty params ─────────────────────────────────────────────

// ErrorResult builds a system/protocol/error entity {code[, message]}.
func ErrorResult(code, message string) Entity {
	pairs := []cbor.Pair{cbor.Entry("code", cbor.Text(code))}
	if message != "" {
		pairs = append(pairs, cbor.Entry("message", cbor.Text(message)))
	}
	return mustEntity("system/protocol/error", cbor.NewMap(pairs...))
}

// EmptyParams is the empty-params shape (§3.2): a primitive/any whose data is
// the canonical empty map.
func EmptyParams() Entity { return mustEntity("primitive/any", emptyMap()) }

// ResourceTarget builds a resource {targets: [...]} value.
func ResourceTarget(targets ...string) cbor.Value {
	return cbor.NewMap(cbor.Entry("targets", strList(targets...)))
}
