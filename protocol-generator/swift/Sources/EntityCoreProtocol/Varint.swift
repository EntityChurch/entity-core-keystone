// Varint.swift — multicodec-style LEB128 varints (V7 §7.3, normative).
//
// N1: ALL format-code / key_type / hash_type framing routes through these
// primitives, NOT a hard-coded "read 1 byte". Codes 0–127 encode as a single
// byte (no continuation bit); codes ≥128 extend to 2+ bytes. Today's allocated
// codes are all < 0x80, so they are byte-identical to a fixed-width field — the
// trap is hard-coding that. The synthetic `format_code 128` / `key_type 128`
// conformance vectors prove the multi-byte path.

public enum Varint {
    /// Encode a value as a multicodec-style LEB128 varint (little-endian groups
    /// of 7 bits; continuation bit 0x80 set on every byte except the last).
    public static func encode(_ value: UInt64) -> [UInt8] {
        var v = value
        var out: [UInt8] = []
        repeat {
            var byte = UInt8(v & 0x7f)
            v >>= 7
            if v != 0 { byte |= 0x80 }
            out.append(byte)
        } while v != 0
        return out
    }

    /// The longest varint §7.3 *One encoding* admits: nine bytes (63 bits of value).
    public static let maxBytes = 9

    /// Decode a varint from `bytes` starting at `offset`. Returns the value and
    /// the new offset past the varint. Throws on truncation or on a varint of more
    /// than `maxBytes` (nine) bytes. Rejects non-minimal encodings (a trailing 0x00
    /// continuation group that adds no value) per canonical-varint discipline.
    ///
    /// core 0.8.4.13 §7.3 *One encoding* `[MUST]` (CBOR §4.5): "A varint of more than one byte
    /// whose final byte is `0x00`, or of more than nine bytes, is malformed." The length bound is
    /// asked BEFORE a tenth byte is read, so every site that decodes through here — an `included`
    /// key and a `content_hash` (`Wire.hashForm`, 400 invalid_request), the EXECUTE's `capability`
    /// (member types, 400 invalid_request), a carried `parent` (`Capability.collectCarried`, 403
    /// capability_denied), a peer-id — reads a ten-byte code as malformed, never as a format.
    /// BEFORE (until 2026-12-09): the bound was ten bytes (`shift >= 64`), so `80×9 01` decoded as
    /// the format code 2^63 (400 unsupported_content_hash_format) and `80×9 02` overflowed to
    /// the code 0x00 — a ten-byte spelling of the floor format.
    public static func decode(_ bytes: [UInt8], at offset: Int) throws(CodecError) -> (value: UInt64, next: Int) {
        var result: UInt64 = 0
        var shift: UInt64 = 0
        var idx = offset
        while true {
            guard idx < bytes.count else { throw .truncated }
            if idx - offset >= maxBytes { throw .malformed("varint longer than nine bytes (§7.3 One encoding)") }
            let byte = bytes[idx]
            idx += 1
            result |= UInt64(byte & 0x7f) << shift
            if (byte & 0x80) == 0 {
                // Minimal-encoding check: a multi-byte varint whose final group is
                // 0 would have been encodable in fewer bytes.
                if byte == 0 && idx - offset > 1 {
                    throw .nonCanonicalECF("non-minimal varint")
                }
                return (result, idx)
            }
            shift += 7
        }
    }
}
