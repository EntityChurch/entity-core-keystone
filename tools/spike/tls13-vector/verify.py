#!/usr/bin/env python3
"""verify.py — SPIKE. A third computation, from scratch and stdlib only (hashlib, hmac):

1. FROM THE DRAWS (when the vector carries them): each end's key share recomputed from
   that end's random draws alone — X25519 (RFC 7748) and ML-KEM-768 (FIPS 203, KeyGen
   from the initiator's 64-byte seed d||z, Encaps from the responder's 32-byte m and the
   initiator's encapsulation key) — checked against the key_share bytes inside the
   ClientHello / ServerHello records; the randoms and session id found at their places in
   those records; and the hybrid shared secret recomputed from the draws.
2. The RFC 8446 §7.1 key schedule from that shared secret and the plaintext
   ClientHello/ServerHello, checked against BOTH stacks' key logs, then the RFC 8446 §7.5
   exporter (RFC 9266 label, empty context) checked against both ends, and the negative
   row (the empty-string Derive-Secret context, F104).

Reads both the internal vector (tls13-exporter-vector.json) and the publishable one
(tls13-exporter-vectors.publishable.json).

    python3 verify.py <vector.json>      # exit 0 = every check agreed
"""
import hashlib, hmac, json, sys

v = json.load(open(sys.argv[1]))
fails = 0

def check(what, got, *wants):
    global fails
    ok = all(got.hex() == w for w in wants)
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}: {got.hex()[:32]}…" + ("" if ok else f" want {[w[:32] for w in wants]}"))

def check_true(what, ok):
    global fails
    fails += not ok
    print(("ok  " if ok else "FAIL") + " " + what)

# ── X25519 (RFC 7748 §5) ────────────────────────────────────────────────────────
P25519 = 2**255 - 19

def x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % P25519; AA = A * A % P25519
        B = (x2 - z2) % P25519; BB = B * B % P25519
        E = (AA - BB) % P25519
        C = (x3 + z3) % P25519; D = (x3 - z3) % P25519
        DA = D * A % P25519; CB = C * B % P25519
        x3 = (DA + CB) ** 2 % P25519
        z3 = x1 * (DA - CB) ** 2 % P25519
        x2 = AA * BB % P25519
        z2 = E * (AA + 121665 * E) % P25519
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")

X25519_BASE = (9).to_bytes(32, "little")

# ── ML-KEM-768 (FIPS 203) ───────────────────────────────────────────────────────
Q, N, K, ETA1, ETA2, DU, DV = 3329, 256, 3, 2, 2, 10, 4

def bitrev7(i): return int(f"{i:07b}"[::-1], 2)
ZETAS = [pow(17, bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * bitrev7(i) + 1, Q) for i in range(128)]

def ntt(f):
    f = list(f); i = 1; ln = 128
    while ln >= 2:
        for start in range(0, 256, 2 * ln):
            z = ZETAS[i]; i += 1
            for j in range(start, start + ln):
                t = z * f[j + ln] % Q
                f[j + ln] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        ln //= 2
    return f

def ntt_inv(f):
    f = list(f); i = 127; ln = 2
    while ln <= 128:
        for start in range(0, 256, 2 * ln):
            z = ZETAS[i]; i -= 1
            for j in range(start, start + ln):
                t = f[j]
                f[j] = (t + f[j + ln]) % Q
                f[j + ln] = z * (f[j + ln] - t) % Q
        ln *= 2
    return [x * 3303 % Q for x in f]

def mul_ntt(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h

def add(f, g): return [(a + b) % Q for a, b in zip(f, g)]

def sample_ntt(seed34):
    n = 840
    while True:
        c = hashlib.shake_128(seed34).digest(n)
        a, p = [], 0
        while len(a) < 256 and p + 3 <= len(c):
            d1 = c[p] + 256 * (c[p + 1] % 16); d2 = c[p + 1] // 16 + 16 * c[p + 2]; p += 3
            if d1 < Q: a.append(d1)
            if d2 < Q and len(a) < 256: a.append(d2)
        if len(a) == 256: return a
        n *= 2

def bits_le(b): return [(x >> j) & 1 for x in b for j in range(8)]

def cbd(eta, b):
    bits = bits_le(b)
    return [(sum(bits[2 * i * eta + j] for j in range(eta)) - sum(bits[2 * i * eta + eta + j] for j in range(eta))) % Q
            for i in range(256)]

def prf(eta, s, n): return hashlib.shake_256(s + bytes([n])).digest(64 * eta)

def byte_encode(d, f):
    bits = [(x >> j) & 1 for x in f for j in range(d)]
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(len(bits) // 8))

def byte_decode(d, b):
    bits = bits_le(b); m = Q if d == 12 else 1 << d
    return [sum(bits[i * d + j] << j for j in range(d)) % m for i in range(256)]

def compress(d, f): return [((x << d) + Q // 2) // Q % (1 << d) for x in f]
def decompress(d, f): return [(y * Q + (1 << (d - 1))) >> d for y in f]

def matrix(rho): return [[sample_ntt(rho + bytes([j, i])) for j in range(K)] for i in range(K)]

def mlkem768_keygen_ek(d):
    rho, sigma = (lambda g: (g[:32], g[32:]))(hashlib.sha3_512(d + bytes([K])).digest())
    A = matrix(rho); nn = 0
    s = []
    for _ in range(K): s.append(cbd(ETA1, prf(ETA1, sigma, nn))); nn += 1
    e = []
    for _ in range(K): e.append(cbd(ETA1, prf(ETA1, sigma, nn))); nn += 1
    sh, eh = [ntt(x) for x in s], [ntt(x) for x in e]
    t = []
    for i in range(K):
        acc = eh[i]
        for j in range(K): acc = add(acc, mul_ntt(A[i][j], sh[j]))
        t.append(acc)
    return b"".join(byte_encode(12, x) for x in t) + rho

def mlkem768_encaps(ek, m):
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    key, r = g[:32], g[32:]
    t = [byte_decode(12, ek[384 * i:384 * (i + 1)]) for i in range(K)]
    rho = ek[384 * K:]
    A = matrix(rho); nn = 0
    y = []
    for _ in range(K): y.append(cbd(ETA1, prf(ETA1, r, nn))); nn += 1
    e1 = []
    for _ in range(K): e1.append(cbd(ETA2, prf(ETA2, r, nn))); nn += 1
    e2 = cbd(ETA2, prf(ETA2, r, nn))
    yh = [ntt(x) for x in y]
    u = []
    for i in range(K):
        acc = [0] * 256
        for j in range(K): acc = add(acc, mul_ntt(A[j][i], yh[j]))
        u.append(add(ntt_inv(acc), e1[i]))
    mu = decompress(1, byte_decode(1, m))
    acc = [0] * 256
    for j in range(K): acc = add(acc, mul_ntt(t[j], yh[j]))
    vv = add(add(ntt_inv(acc), e2), mu)
    c = b"".join(byte_encode(DU, compress(DU, x)) for x in u) + byte_encode(DV, compress(DV, vv))
    return c, key

# ── the records ────────────────────────────────────────────────────────────────
def first_handshake(recs):
    # the first type-22 record each way is plaintext: ClientHello / ServerHello
    r = next(x for x in recs if x["content_type"] == 22)
    return bytes.fromhex(r["record_hex"])[5:]

def hello_fields(msg):
    """(random, legacy_session_id, {extension type: data}) of a ClientHello/ServerHello."""
    p = 4 + 2
    rnd = msg[p:p + 32]; p += 32
    sid = msg[p + 1:p + 1 + msg[p]]; p += 1 + msg[p]
    if msg[0] == 1:
        p += 2 + int.from_bytes(msg[p:p + 2], "big")   # cipher_suites
        p += 1 + msg[p]                                 # compression methods
    else:
        p += 2 + 1                                      # cipher_suite, compression
    end = p + 2 + int.from_bytes(msg[p:p + 2], "big"); p += 2
    exts = {}
    while p < end:
        t, ln = int.from_bytes(msg[p:p + 2], "big"), int.from_bytes(msg[p + 2:p + 4], "big")
        exts[t] = msg[p + 4:p + 4 + ln]; p += 4 + ln
    return rnd, sid, exts

X25519MLKEM768 = 0x11EC

def key_share(exts, client):
    d = exts[51]
    if client: d = d[2:]
    while d:
        g, ln = int.from_bytes(d[:2], "big"), int.from_bytes(d[2:4], "big")
        if g == X25519MLKEM768: return d[4:4 + ln]
        d = d[4 + ln:]
    raise SystemExit("no X25519MLKEM768 key_share")

ch = first_handshake(v["wire"]["initiator_to_responder"])
sh = first_handshake(v["wire"]["responder_to_initiator"])
assert ch[0] == 1 and sh[0] == 2, "first messages are not ClientHello/ServerHello"
shared = bytes.fromhex(v["shared_secret_hex"])

# ── 1. from the draws ──────────────────────────────────────────────────────────
inputs = v.get("inputs", {})
idraws = inputs.get("initiator_draws") or v.get("initiator_draws")
rdraws = inputs.get("responder_draws")
c_rnd, c_sid, c_ext = hello_fields(ch)
s_rnd, s_sid, s_ext = hello_fields(sh)
c_ks, s_ks = key_share(c_ext, True), key_share(s_ext, False)
c_ek, c_x = c_ks[:1184], c_ks[1184:]
s_ct, s_x = s_ks[:1088], s_ks[1088:]
if idraws:
    D = {k: bytes.fromhex(x) for k, x in idraws.items()}
    check("initiator client_random is the ClientHello random", c_rnd, idraws["client_random"])
    check("initiator legacy_session_id is the ClientHello session id", c_sid, idraws["legacy_session_id"])
    check("initiator X25519 share = X25519(x25519_scalar, 9)", x25519(D["x25519_scalar"], X25519_BASE), c_x.hex())
    check("initiator ML-KEM-768 encapsulation key = KeyGen(d = seed[:32])", mlkem768_keygen_ek(D["mlkem768_seed"][:32]), c_ek.hex())
if rdraws:
    R = {k: bytes.fromhex(x) for k, x in rdraws.items() if k != "sequence"}
    check("responder server_random is the ServerHello random", s_rnd, rdraws["server_random"])
    check("responder legacy_session_id echoes the initiator's (not a draw)", s_sid, c_sid.hex())
    check("responder X25519 share = X25519(x25519_scalar, 9)", x25519(R["x25519_scalar"], X25519_BASE), s_x.hex())
    ct, kem_ss = mlkem768_encaps(c_ek, R["mlkem768_encaps_m"])
    check("responder ML-KEM-768 ciphertext = Encaps(initiator ek, m)", ct, s_ct.hex())
    check("hybrid shared secret = ML-KEM(m) || X25519(responder scalar, initiator share)",
          kem_ss + x25519(R["x25519_scalar"], c_x), shared.hex())
    seq = rdraws["sequence"]
    named = {d["draw"] for d in seq}
    check_true(f"every responder draw ({len(seq)}) is named and given as bytes: {sorted(named)}",
               all(d["hex"] == rdraws[d["draw"]] for d in seq if d["draw"] in rdraws))
if idraws and rdraws:
    check("hybrid shared secret from the initiator's side = ML-KEM(m) || X25519(initiator scalar, responder share)",
          kem_ss + x25519(D["x25519_scalar"], s_x), shared.hex())
if not rdraws:
    print("note the vector gives the responder's randomness as a seed, not as draws: draw checks skipped for that end")

# ── 2. the key schedule and the exporter ────────────────────────────────────────
H = {"TLS_AES_256_GCM_SHA384": hashlib.sha384, "TLS_AES_128_GCM_SHA256": hashlib.sha256,
     "TLS_CHACHA20_POLY1305_SHA256": hashlib.sha256}[v["negotiated"]["cipher_suite"]]
L = H().digest_size

def extract(salt, ikm): return hmac.new(salt, ikm, H).digest()
def expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), H).digest(); out += t; i += 1
    return out[:n]
def expand_label(secret, label, ctx, n):
    full = b"tls13 " + label
    return expand(secret, n.to_bytes(2, "big") + bytes([len(full)]) + full + bytes([len(ctx)]) + ctx, n)
def derive(secret, label, th): return expand_label(secret, label, th, L)
def h(b): return H(b).digest()

kl = v["key_log"]
kg = kl.get("initiator_go") or kl["initiator"]
kh = kl.get("responder_haskell") or kl["responder"]
zero = bytes(L)
early = extract(zero, zero)
check("client_early_traffic_secret (logged by the responder; no early data is sent)", derive(early, b"c e traffic", h(ch)), kh["CLIENT_EARLY_TRAFFIC_SECRET"])
hs = extract(derive(early, b"derived", h(b"")), shared)
th_sh = h(ch + sh)
check("client_handshake_traffic_secret", derive(hs, b"c hs traffic", th_sh), kg["CLIENT_HANDSHAKE_TRAFFIC_SECRET"], kh["CLIENT_HANDSHAKE_TRAFFIC_SECRET"])
check("server_handshake_traffic_secret", derive(hs, b"s hs traffic", th_sh), kg["SERVER_HANDSHAKE_TRAFFIC_SECRET"], kh["SERVER_HANDSHAKE_TRAFFIC_SECRET"])
master = extract(derive(hs, b"derived", h(b"")), zero)
check("master_secret (responder instrumentation)", master, kh["ENTITY_VECTOR_MASTER_SECRET"])
th_sf = bytes.fromhex(v["transcript_hash_ch_sf_hex"])
# the CH..SF hash is taken from the responder's log; the two application secrets below,
# which the initiator logged independently, confirm it is the hash the initiator used too
check("client_application_traffic_secret_0", derive(master, b"c ap traffic", th_sf), kg["CLIENT_TRAFFIC_SECRET_0"], kh["CLIENT_TRAFFIC_SECRET_0"])
check("server_application_traffic_secret_0", derive(master, b"s ap traffic", th_sf), kg["SERVER_TRAFFIC_SECRET_0"], kh["SERVER_TRAFFIC_SECRET_0"])
ems = derive(master, b"exp master", th_sf)
check("exporter_master_secret", ems, kh["EXPORTER_SECRET"])
e = v["exporter"]
label = e["label"].encode()
ctx = bytes.fromhex(e["context_hex"])
x = expand_label(derive(ems, label, h(b"")), b"exporter", h(ctx), e["length"])
cb = e["computed_by"]
check("exporter (RFC 8446 §7.5, Hash(\"\"))", x, e["value_hex"], *cb.values())
stock = expand_label(derive(ems, label, b""), b"exporter", h(ctx), e["length"])
neg = e.get("stock_tls_2_4_3_value_hex") or next(n["value_hex"] for n in v["negative"] if n["id"] == "exporter-empty-derive-secret-context")
check("negative row: exporter with the empty string as Derive-Secret context (F104)", stock, neg)
# the binding value inside the signed proof is the exporter
frame = bytes.fromhex(v["first_frame"]["frame_hex"])
check_true("the first frame's session proof carries the exporter as its binding", x in frame)
print(f"verify: {'every check agreed' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
