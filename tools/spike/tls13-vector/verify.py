#!/usr/bin/env python3
"""verify.py — SPIKE (branch spike/tls13-vector). A third computation, from scratch
and stdlib only (hashlib, hmac): the RFC 8446 §7.1 key schedule from the vector's
shared secret and its plaintext ClientHello/ServerHello, checked against BOTH stacks'
key logs, then the RFC 8446 §7.5 exporter (RFC 9266 label, empty context), checked
against both ends, and the F104 stock value.

    python3 verify.py tls13-exporter-vector.json      # exit 0 = every check agreed
"""
import hashlib, hmac, json, sys

v = json.load(open(sys.argv[1]))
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

def handshake_msgs(recs):
    # the first type-22 record each way is plaintext: ClientHello / ServerHello
    r = next(x for x in recs if x["content_type"] == 22)
    b = bytes.fromhex(r["record_hex"])[5:]
    return b

ch = handshake_msgs(v["wire"]["initiator_to_responder"])
sh = handshake_msgs(v["wire"]["responder_to_initiator"])
assert ch[0] == 1 and sh[0] == 2, "first messages are not ClientHello/ServerHello"
shared = bytes.fromhex(v["shared_secret_hex"])
kg, kh = v["key_log"]["initiator_go"], v["key_log"]["responder_haskell"]
fails = 0
def check(what, got, *wants):
    global fails
    ok = all(got.hex() == w for w in wants)
    fails += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}: {got.hex()[:32]}…" + ("" if ok else f" want {[w[:32] for w in wants]}"))

zero = bytes(L)
early = extract(zero, zero)
check("client_early_traffic_secret (logged by haskell; no early data is sent)", derive(early, b"c e traffic", h(ch)), kh["CLIENT_EARLY_TRAFFIC_SECRET"])
hs = extract(derive(early, b"derived", h(b"")), shared)
th_sh = h(ch + sh)
check("client_handshake_traffic_secret", derive(hs, b"c hs traffic", th_sh), kg["CLIENT_HANDSHAKE_TRAFFIC_SECRET"], kh["CLIENT_HANDSHAKE_TRAFFIC_SECRET"])
check("server_handshake_traffic_secret", derive(hs, b"s hs traffic", th_sh), kg["SERVER_HANDSHAKE_TRAFFIC_SECRET"], kh["SERVER_HANDSHAKE_TRAFFIC_SECRET"])
master = extract(derive(hs, b"derived", h(b"")), zero)
check("master_secret (haskell instrumentation)", master, kh["ENTITY_VECTOR_MASTER_SECRET"])
th_sf = bytes.fromhex(v["transcript_hash_ch_sf_hex"])
# the CH..SF hash is taken from the responder's log; the two application secrets below,
# which the initiator logged independently, confirm it is the hash Go used too
check("client_application_traffic_secret_0", derive(master, b"c ap traffic", th_sf), kg["CLIENT_TRAFFIC_SECRET_0"], kh["CLIENT_TRAFFIC_SECRET_0"])
check("server_application_traffic_secret_0", derive(master, b"s ap traffic", th_sf), kg["SERVER_TRAFFIC_SECRET_0"], kh["SERVER_TRAFFIC_SECRET_0"])
ems = derive(master, b"exp master", th_sf)
check("exporter_master_secret", ems, kh["EXPORTER_SECRET"])
label = v["exporter"]["label"].encode()
ctx = bytes.fromhex(v["exporter"]["context_hex"])
x = expand_label(derive(ems, label, h(b"")), b"exporter", h(ctx), v["exporter"]["length"])
e = v["exporter"]
check("exporter (RFC 8446 §7.5, Hash(\"\"))", x, e["value_hex"], e["computed_by"]["initiator_go"], e["computed_by"]["responder_haskell_patched"])
stock = expand_label(derive(ems, label, b""), b"exporter", h(ctx), v["exporter"]["length"])
check("stock tls 2.4.3 exporter (empty context, F104)", stock, e["stock_tls_2_4_3_value_hex"])
# the binding value inside the signed proof is the exporter
frame = bytes.fromhex(v["first_frame"]["frame_hex"])
fails += x not in frame
print(("ok  " if x in frame else "FAIL") + " the first frame's session proof carries the exporter as its binding")
print(f"verify: {'every check agreed' if not fails else f'{fails} FAILED'}")
sys.exit(1 if fails else 0)
