#!/usr/bin/env python3
"""verify.py — SPIKE. Checks plain-binding-vectors.publishable.json two ways, stdlib only.

ENTITY-CHANNEL-PLAIN.md §2: binding value = SHA-256("entity-core-plain/1" || r_i || r_r),
with the openings  initiator "ECP" 0x01 || r_i  and  responder 0x00 || r_r.

Way 1 is hashlib.sha256. Way 2 is a from-scratch FIPS 180-4 SHA-256 below, so the
vector does not rest on one library. Both must equal each row's binding_value_hex, and
each row's opening bytes must be the §2 framing of its r_i / r_r.

    python3 verify.py [plain-binding-vectors.publishable.json]   # exit 0 = every row agreed
"""
import hashlib, json, os, struct, sys

K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

def sha256(msg):
    def rotr(x, n): return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF
    h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    m = msg + b"\x80" + b"\x00" * ((55 - len(msg)) % 64) + struct.pack(">Q", 8 * len(msg))
    for blk in range(0, len(m), 64):
        w = list(struct.unpack(">16I", m[blk:blk + 64]))
        for t in range(16, 64):
            s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3)
            s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10)
            w.append((w[t - 16] + s0 + w[t - 7] + s1) & 0xFFFFFFFF)
        a, b, c, d, e, f, g, hh = h
        for t in range(64):
            t1 = (hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[t] + w[t]) & 0xFFFFFFFF
            t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & 0xFFFFFFFF
            a, b, c, d, e, f, g, hh = (t1 + t2) & 0xFFFFFFFF, a, b, c, (d + t1) & 0xFFFFFFFF, e, f, g
        h = [(x + y) & 0xFFFFFFFF for x, y in zip(h, [a, b, c, d, e, f, g, hh])]
    return b"".join(struct.pack(">I", x) for x in h)

assert sha256(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"  # FIPS 180-2 B.1

path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "plain-binding-vectors.publishable.json")
v = json.load(open(path))
prefix = v["prefix_utf8"].encode()
fails = 0
for row in v["vectors"]:
    ri, rr = bytes.fromhex(row["r_i_hex"]), bytes.fromhex(row["r_r_hex"])
    ok = len(ri) == 32 and len(rr) == 32
    ok &= row["initiator_opening_hex"] == (b"ECP\x01" + ri).hex()
    ok &= row["responder_opening_hex"] == (b"\x00" + rr).hex()
    w1, w2 = hashlib.sha256(prefix + ri + rr).digest(), sha256(prefix + ri + rr)
    ok &= w1.hex() == w2.hex() == row["binding_value_hex"]
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {row['id']}: hashlib {w1.hex()[:16]}… from-scratch {w2.hex()[:16]}… want {row['binding_value_hex'][:16]}…")
print(f"verify: {'every row agreed' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
