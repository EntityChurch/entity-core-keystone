// Package varint implements the unsigned LEB128 ("multicodec-style") varint
// used by the Entity Core Protocol for hash format codes (V7 §1.2), peer-id
// key_type/hash_type fields (§1.5) and other framing codes (§7.3, NORMATIVE).
//
// This is the N1 invariant: format/key/hash codes are LEB128 varints, NOT
// fixed-width bytes. Every currently-allocated code is < 0x80 and so encodes as
// a single byte — byte-identical to a fixed field today — but the framing MUST
// route through a real varint primitive so codes >= 0x80 (2+ bytes) work and
// non-minimal encodings are rejected on decode. (Note: stdlib encoding/binary's
// Uvarint is the same unsigned-LEB128 wire form, but we own it here so the
// minimal-encoding rejection and the §7.3 framing are explicit and local.)
package varint

import "errors"

// ErrNonMinimal is returned when a decoded varint uses more bytes than the
// minimal encoding of its value (a canonicalisation violation).
var ErrNonMinimal = errors.New("varint: non-minimal encoding")

// ErrTruncated is returned when the input ends mid-varint.
var ErrTruncated = errors.New("varint: truncated")

// ErrOverflow is returned when a varint does not fit in a uint64.
var ErrOverflow = errors.New("varint: value overflows uint64")

// ErrTooLong is returned for a varint of more than MaxLen bytes: §7.3 *One encoding*
// (core 0.8.4.13) — "a varint of more than one byte whose final byte is 0x00, or of
// more than nine bytes, is malformed". A ten-byte varint is malformed even when its
// value fits a uint64 (80×9 01 is 2^63).
var ErrTooLong = errors.New("varint: more than nine bytes")

// MaxLen is the longest varint §7.3 admits.
const MaxLen = 9

// Encode appends the unsigned LEB128 encoding of v to dst and returns the
// extended slice.
func Encode(dst []byte, v uint64) []byte {
	for v >= 0x80 {
		dst = append(dst, byte(v)|0x80)
		v >>= 7
	}
	return append(dst, byte(v))
}

// EncodeTo returns the unsigned LEB128 encoding of v.
func EncodeTo(v uint64) []byte {
	return Encode(make([]byte, 0, 10), v)
}

// Decode reads one minimal unsigned LEB128 varint from b, returning the value
// and the number of bytes consumed. A non-minimal encoding (a trailing 0x00
// continuation group that does not contribute value) is rejected with
// ErrNonMinimal — canonical framing requires the shortest form.
func Decode(b []byte) (value uint64, n int, err error) {
	var shift uint
	for i := 0; i < len(b); i++ {
		c := b[i]
		if i == MaxLen {
			// §7.3 One encoding: a tenth byte makes the varint malformed, whatever
			// value it would carry. BEFORE (until 2026-12-09): a tenth byte of 0x01
			// was admitted (the top bit of a uint64), so 80×9 01 decoded as code 2^63
			// and a hash under it answered unsupported_content_hash_format, not 400
			// invalid_request.
			return 0, 0, ErrTooLong
		}
		value |= uint64(c&0x7f) << shift
		if c&0x80 == 0 {
			// Last byte: reject a non-minimal terminator (a zero byte
			// that adds nothing, except the single-byte value 0 itself).
			if c == 0 && i != 0 {
				return 0, 0, ErrNonMinimal
			}
			return value, i + 1, nil
		}
		shift += 7
		if shift >= 64 {
			return 0, 0, ErrOverflow
		}
	}
	return 0, 0, ErrTruncated
}
