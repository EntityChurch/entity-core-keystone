// Package peer implements the Entity Core Protocol V7 Layers 1-4 + foundation:
// the peer machinery (identity, wire framing, the store, the capability core,
// the four MUST system handlers + the §6.5 dispatch chain, and the TCP
// transport) on top of the S2 codec (package entitycore + internal/{cbor,
// base58,varint}).
//
// This is a clean-room reimplementation from the V7 specification, authored
// without reading the entity-core-go reference oracle's source.
//
// model.go holds the materialized entity {type, data, content_hash} (§1.1, §3.4)
// and the protocol envelope (§3.1), sitting directly on the S2 codec's Value
// model. An entity's content_hash covers ONLY {type, data} (§1.1); the wire form
// carries content_hash as a third field so entities are self-describing across
// serialization (§3.1). data is an ARBITRARY ECF value (NOT necessarily a map —
// A-JAVA-010); the field accessors return nothing when data is not a map.
package peer

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sort"

	entitycore "github.com/entity-core/entity-core-protocol-go"
	"github.com/entity-core/entity-core-protocol-go/internal/cbor"
)

// Entity is a materialized entity: its declared type, its arbitrary-ECF data
// value, and the 33-byte content_hash (format byte 0x00 ‖ 32-byte SHA-256
// digest) computed over the canonical ECF of {type, data}.
type Entity struct {
	Type string
	Data cbor.Value
	Hash []byte
}

// MakeEntity materializes an entity, computing its content_hash under the
// ecfv1-sha256 floor (format code 0x00).
func MakeEntity(typ string, data cbor.Value) (Entity, error) {
	h, err := entitycore.Entity{Type: typ, Data: data}.ContentHash(entitycore.FormatECFv1SHA256)
	if err != nil {
		return Entity{}, err
	}
	return Entity{Type: typ, Data: data, Hash: h}, nil
}

// mustEntity materializes an entity, panicking on a codec error. Used only for
// peer-internal construction where the inputs are known-encodable (programmer
// error if not — [error_model].panic_policy).
func mustEntity(typ string, data cbor.Value) Entity {
	e, err := MakeEntity(typ, data)
	if err != nil {
		panic("peer: unencodable internal entity: " + err.Error())
	}
	return e
}

// ── data-map field accessors (data is an arbitrary ECF value) ───────────────

// MapField returns the value bound to key in a map Value, or zero-Value+false.
func MapField(m cbor.Value, key string) (cbor.Value, bool) {
	if m.Kind != cbor.KindMap {
		return cbor.Value{}, false
	}
	for i := range m.Map {
		k := m.Map[i].Key
		if k.Kind == cbor.KindText && k.Text == key {
			return m.Map[i].Val, true
		}
	}
	return cbor.Value{}, false
}

// Field fetches key from the entity's data map.
func (e Entity) Field(key string) (cbor.Value, bool) { return MapField(e.Data, key) }

// Text returns key's value as a string if it is a text value.
func (e Entity) Text(key string) (string, bool) {
	v, ok := e.Field(key)
	if !ok || v.Kind != cbor.KindText {
		return "", false
	}
	return v.Text, true
}

// Bytes returns key's value as a byte slice if it is a byte string.
func (e Entity) Bytes(key string) ([]byte, bool) {
	v, ok := e.Field(key)
	if !ok || v.Kind != cbor.KindBytes {
		return nil, false
	}
	return v.Bytes, true
}

// Uint returns key's value as a uint64 if it is an unsigned integer.
func (e Entity) Uint(key string) (uint64, bool) {
	v, ok := e.Field(key)
	if !ok || v.Kind != cbor.KindUint {
		return 0, false
	}
	return v.Uint, true
}

// SubEntity decodes a nested entity carried at key (a map with type/data/
// content_hash).
func (e Entity) SubEntity(key string) (Entity, bool) {
	v, ok := e.Field(key)
	if !ok || v.Kind != cbor.KindMap {
		return Entity{}, false
	}
	sub, err := EntityOfCbor(v)
	if err != nil {
		return Entity{}, false
	}
	return sub, true
}

// SubEntities decodes an ARRAY of nested entities carried at key.
//
// GUIDE-CONFORMANCE §7a.1's `reentry_granters` / `reentry_cap_signatures` are
// plural carriers [0.8.2.19] — arrays, with the single-granter case an array of
// one. ok=false means the key is absent or is not an array; an array whose
// members do not all decode is a MALFORMED carrier and is also ok=false, never
// a silently shorter list, because the caller's all-or-none test would then read
// a partial credential as a complete one.
func (e Entity) SubEntities(key string) ([]Entity, bool) {
	v, ok := e.Field(key)
	if !ok || v.Kind != cbor.KindArray {
		return nil, false
	}
	out := make([]Entity, 0, len(v.Array))
	for _, item := range v.Array {
		if item.Kind != cbor.KindMap {
			return nil, false
		}
		sub, err := EntityOfCbor(item)
		if err != nil {
			return nil, false
		}
		out = append(out, sub)
	}
	return out, true
}

// ── wire form: an entity carries its content_hash ──────────────────────────

// ToCbor serializes the entity to its wire map {type, data, content_hash}.
func (e Entity) ToCbor() cbor.Value {
	return cbor.NewMap(
		cbor.Entry("type", cbor.Text(e.Type)),
		cbor.Entry("data", e.Data),
		cbor.Entry("content_hash", cbor.Bytes(e.Hash)),
	)
}

// ErrBadEntity signals a STRUCTURALLY malformed wire entity or envelope — a
// missing/ill-typed `type`, an absent `data`, a non-map root, an `included` key
// that is not a byte string. These are bytes that never become an Envelope at
// all, which §4.11's framing arm answers `400 invalid_request`.
var ErrBadEntity = errors.New("peer: bad entity")

// ErrHashMismatch signals a §1.8 / §3.1 RESOLUTION-INTEGRITY failure, which is a
// different cause from ErrBadEntity and takes a different code: an entity whose
// carried content_hash is not content_hash({type, data}), or an `included` entry
// whose MAP KEY does not bind to the entity filed under it.
//
// §5.2a pins this arm: "A peer that refuses at the decode boundary MUST answer
// `400 hash_mismatch` [MUST] (mood corrected 0.8.2.24)", and in the same breath
// "`400 non_canonical_ecf` is NOT conformant here [MUST]". That code is
// ENTITY-CBOR-ENCODING §5.4's, for a CBOR TAG-POLICY violation — a major-type-6
// item in a data-field position — and a mis-keyed included entry carries no tag.
// Its encoding is canonical; what is false is the claim the KEY makes, so the
// remedy `non_canonical_ecf` selects (*re-encode*) sends an honest caller to the
// wrong layer. This peer answered non_canonical_ecf for every decode-boundary
// refusal until 0.8.2.24 (measured on the wire: arc-probe B1/B2).
var ErrHashMismatch = errors.New("peer: content_hash does not bind (400 hash_mismatch)")

// ErrUnsupportedHashFormat signals a carried content_hash whose FORMAT byte this
// peer does not compute (§1.2, 0.8.3.8/.12): a Reserved code, or any format other
// than 0x00 — the only one this peer recomputes at ingest. "What is emitted and
// refused is a CODE in an address", so this is 400 unsupported_content_hash_format,
// and it is decided BEFORE the recompute: nothing was mis-hashed, the address names
// an algorithm we do not run. Until 2026-10-01 it read 400 hash_mismatch.
var ErrUnsupportedHashFormat = errors.New("peer: content_hash names an unsupported format (400 unsupported_content_hash_format)")

// EntityOfCbor parses a wire entity map, recomputes the hash from {type, data},
// and validates it against the carried content_hash (§1.8 fidelity:
// validate-before-trust). The recomputed hash is trusted, not the wire bytes.
func EntityOfCbor(m cbor.Value) (Entity, error) {
	typV, ok := MapField(m, "type")
	if !ok || typV.Kind != cbor.KindText {
		return Entity{}, ErrBadEntity
	}
	data, ok := MapField(m, "data")
	if !ok {
		return Entity{}, ErrBadEntity
	}
	e, err := MakeEntity(typV.Text, data)
	if err != nil {
		return Entity{}, err
	}
	if carried, ok := MapField(m, "content_hash"); ok && carried.Kind == cbor.KindBytes {
		// The format is a VARINT (§1.2), so decode it with the codec rather than
		// reading a byte: a malformed one keeps its old answer (the carried hash
		// cannot bind), a well-formed one other than 0x00 is a code we do not run.
		if code, _, err := entitycore.DecodeHashFormat(carried.Bytes); err == nil && code != 0x00 {
			return Entity{}, ErrUnsupportedHashFormat // §1.2: a code in an address
		}
		if !bytesEqual(carried.Bytes, e.Hash) {
			return Entity{}, ErrHashMismatch // §1.8 content_hash mismatch
		}
	}
	return e, nil
}

// ── envelope (§3.1) ─────────────────────────────────────────────────────────

// Included is the envelope's included-entity set, keyed by content_hash (hex).
type Included map[string]Entity

// Get returns the included entity with content_hash h, or false.
func (in Included) Get(h []byte) (Entity, bool) {
	e, ok := in[hex.EncodeToString(h)]
	return e, ok
}

// Add inserts an entity keyed by its content_hash.
func (in Included) Add(e Entity) { in[hex.EncodeToString(e.Hash)] = e }

// Envelope is the wire envelope {root, included} (§3.1).
type Envelope struct {
	Root     Entity
	Included Included
}

// NewEnvelope builds an envelope from a root entity and zero or more included
// entities (each keyed by its own content_hash).
func NewEnvelope(root Entity, included ...Entity) Envelope {
	in := make(Included, len(included))
	for _, e := range included {
		in.Add(e)
	}
	return Envelope{Root: root, Included: in}
}

// ToCbor serializes the envelope to its wire map {root, included}.
func (env Envelope) ToCbor() cbor.Value {
	inc := make([]cbor.Pair, 0, len(env.Included))
	for hexKey, e := range env.Included {
		raw, err := hex.DecodeString(hexKey)
		if err != nil {
			continue
		}
		inc = append(inc, cbor.Pair{Key: cbor.Bytes(raw), Val: e.ToCbor()})
	}
	// DRAFT 7 (§3.1, F121): `included` is present only when it has entries. An
	// envelope with none is {root} alone — a session operation with no author, the one
	// honest request that carries nothing in `included`.
	if len(inc) == 0 {
		return cbor.NewMap(cbor.Entry("root", env.Root.ToCbor()))
	}
	return cbor.NewMap(
		cbor.Entry("root", env.Root.ToCbor()),
		cbor.Pair{Key: cbor.Text("included"), Val: cbor.NewMap(inc...)},
	)
}

// EnvelopeOfCbor parses a FRAME's envelope map: the receive boundary short of the
// whole-frame canonical decode, which cbor.Decode has already done. It refuses, in
// carried-request DRAFT 7's order:
//
//   - a wrapper that is not closed (§3.1, F121): the envelope map holds `root` and,
//     only when it has entries, `included`, and nothing else; every entity map directly
//     in it holds `type`, `data` and `content_hash`, and nothing else → ErrBadEntity
//     (400 invalid_request). A key count on map heads, never a pass over content;
//   - a root that is not a core/entity (put step 1; F119: no content_hash) → ErrBadEntity;
//   - a content_hash or `included` key that is not a well-formed system/hash →
//     ErrBadEntity; one under a format we do not run, whatever its width →
//     ErrUnsupportedHashFormat (put step 1, DRAFT 7);
//   - a hash that does not bind, or an entry not filed under its own hash →
//     ErrHashMismatch (§1.8, §5.2a).
//
// What passes is an envelope the name identifies (§3a): see Envelope.Name. A
// system/envelope or core/entity held inside `data` is content and is never parsed
// here; it stays open (§2.10).
func EnvelopeOfCbor(m cbor.Value) (Envelope, error) {
	if m.Kind != cbor.KindMap {
		return Envelope{}, ErrBadEntity
	}
	rootC, hasRoot := MapField(m, "root")
	incC, hasInc := MapField(m, "included")
	if !hasRoot || len(m.Map) != 1+boolInt(hasInc) || !wireEntityShape(rootC) {
		return Envelope{}, ErrBadEntity
	}
	if hasInc && (incC.Kind != cbor.KindMap || len(incC.Map) == 0) {
		return Envelope{}, ErrBadEntity // included is present only with entries
	}
	for _, pair := range incC.Map {
		if pair.Key.Kind != cbor.KindBytes || !wireEntityShape(pair.Val) {
			return Envelope{}, ErrBadEntity
		}
	}
	// Every listed hash is well-formed and under a format we run, before any binds.
	// DRAFT 3 D-12 (F154): inside this cause MALFORMED WINS, order-independently — every
	// hash of the envelope is classified, and the cause answers ErrBadEntity (400
	// invalid_request) if ANY is malformed, ErrUnsupportedHashFormat otherwise. A hash
	// that does not decode is malformed at every peer whatever formats it runs, so the
	// same bytes get the same answer at peers with different §1.2 format sets.
	// BEFORE (2026-10-18, DRAFT 2): the first failing hash in walk order answered, so an
	// unsupported key sorting before a wrong-width SHA-256 key was
	// unsupported_content_hash_format, and the other order invalid_request.
	hashes := []cbor.Value{mustField(rootC, "content_hash")}
	for _, pair := range incC.Map {
		hashes = append(hashes, pair.Key, mustField(pair.Val, "content_hash"))
	}
	var hashErr error
	for _, h := range hashes {
		switch err := hashForm(h); err {
		case nil:
		case ErrUnsupportedHashFormat:
			if hashErr == nil {
				hashErr = err
			}
		default:
			hashErr = err // malformed wins over unsupported
		}
	}
	if hashErr != nil {
		return Envelope{}, hashErr
	}
	root, err := EntityOfCbor(rootC)
	if err != nil {
		return Envelope{}, err
	}
	included := make(Included, len(incC.Map))
	for _, pair := range incC.Map {
		e, err := EntityOfCbor(pair.Val)
		if err != nil {
			return Envelope{}, err
		}
		if !bytesEqual(pair.Key.Bytes, e.Hash) {
			// §3.1 key != content_hash — §1.8's resolution-integrity obligation,
			// mechanism (a) "bind the key". §5.2a's code is hash_mismatch.
			return Envelope{}, ErrHashMismatch
		}
		included.Add(e)
	}
	return Envelope{Root: root, Included: included}, nil
}

// wireEntityShape: an entity map directly in a frame's envelope holds exactly `type`
// (non-empty text), `data` and `content_hash` (a byte string) — §3.1's closed wrapper
// (F121) and core/entity's test (put step 1). Nothing else is read.
func wireEntityShape(v cbor.Value) bool {
	if v.Kind != cbor.KindMap || len(v.Map) != 3 {
		return false
	}
	t, okT := MapField(v, "type")
	_, okD := MapField(v, "data")
	h, okH := MapField(v, "content_hash")
	return okT && t.Kind == cbor.KindText && t.Text != "" && okD && okH && h.Kind == cbor.KindBytes
}

// hashForm is put step 1's well-formedness of a system/hash, with DRAFT 7's width
// sentence: a value that does not decode (empty, a truncated varint, a format with an
// empty digest) → ErrBadEntity; a code we do not run, reserved or unallocated, →
// ErrUnsupportedHashFormat whatever its length (a reserved code's width is an earmark);
// a code we run at the wrong length → ErrBadEntity.
func hashForm(v cbor.Value) error {
	if v.Kind != cbor.KindBytes {
		return ErrBadEntity
	}
	code, n, err := entitycore.DecodeHashFormat(v.Bytes)
	if err != nil || n >= len(v.Bytes) {
		return ErrBadEntity
	}
	if code != entitycore.FormatECFv1SHA256 {
		return ErrUnsupportedHashFormat
	}
	if len(v.Bytes) != n+sha256.Size {
		return ErrBadEntity
	}
	return nil
}

func mustField(m cbor.Value, key string) cbor.Value {
	v, _ := MapField(m, key)
	return v
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// Name is carried-request DRAFT 6/7 §3a's name of an envelope, the value of a
// response's `request`: SHA-256 over the ECF array [root.content_hash, every
// `included` key in ECF §1.3 order (encoded length first, then bytewise)], as a
// system/hash under 0x00. It reuses the hashes the envelope carries — no pass over
// content. A responder issues it only for an envelope EnvelopeOfFrame accepted, where
// every listed hash binds and the encoding is canonical; one function for the caller
// (over the envelope it writes) and the responder (over the envelope it received).
func (env Envelope) Name() []byte {
	pre := env.namePreimage()
	if pre == nil {
		return nil
	}
	sum := sha256.Sum256(pre)
	return append([]byte{0x00}, sum[:]...)
}

// namePreimage is the ECF array Name hashes (exposed to the known-answer test).
func (env Envelope) namePreimage() []byte {
	keys := make([][]byte, 0, len(env.Included))
	for _, e := range env.Included {
		keys = append(keys, e.Hash)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) < len(keys[j])
		}
		return bytes.Compare(keys[i], keys[j]) < 0
	})
	items := make([]cbor.Value, 0, 1+len(keys))
	items = append(items, cbor.Bytes(env.Root.Hash))
	for _, k := range keys {
		items = append(items, cbor.Bytes(k))
	}
	pre, err := cbor.Encode(cbor.Value{Kind: cbor.KindArray, Array: items})
	if err != nil {
		return nil
	}
	return pre
}

// ── small helpers ───────────────────────────────────────────────────────────

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// hexOf renders octets as lowercase hex (the address-space + tree-path
// convention: tree paths like system/signature/{hash} MUST be lowercase).
func hexOf(b []byte) string { return hex.EncodeToString(b) }
