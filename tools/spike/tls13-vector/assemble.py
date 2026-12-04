#!/usr/bin/env python3
"""assemble.py — SPIKE (branch spike/tls13-vector). Builds tls13-exporter-vector.json
from one patched run and one stock run of run.sh, after checking every run of each
variant agrees on everything except the one line that is meant to vary
(rand_one_byte_reads: Go's MaybeReadByte coin, see README).

    python3 assemble.py <dir with run-patched-N.txt and run-stock-N.txt> > tls13-exporter-vector.json
"""
import glob, json, sys

d = sys.argv[1]

def parse(path):
    kv, keylog = {}, {}
    inputs = None
    for line in open(path):
        line = line.rstrip("\n")
        if line.startswith("inputs: "):
            inputs = dict(p.split("=", 1) for p in line[8:].split(" ") if "=" in p)
            # the go seed text contains spaces: take it whole
            inputs["go_seed_text"] = line.split("go_seed_text=", 1)[1].split(" hs_debug_seed=", 1)[0]
            continue
        if not line.startswith("vector-"):
            continue
        who, key, val = line.split(" ", 2)
        who = who[len("vector-"):-1]
        if key == "keylog":
            label, _cr, secret = val.split(" ")
            keylog.setdefault(who, {})[label] = secret
        else:
            kv[(who, key)] = val
    return inputs, kv, keylog

def runs(variant):
    out = []
    for p in sorted(glob.glob(f"{d}/run-{variant}-*.txt")):
        inputs, kv, kl = parse(p)
        coin = kv.pop(("go", "rand_one_byte_reads"))
        out.append((inputs, kv, kl, coin))
    first = out[0]
    for r in out[1:]:
        if r[:3] != first[:3]:
            sys.exit(f"{variant}: runs disagree beyond the coin")
    return first, sorted({r[3] for r in out}), len(out)

(inp, pk, pkl, _), pcoins, pn = runs("patched")
(sinp, sk, skl, _), scoins, sn = runs("stock")
assert inp == sinp

def records(hexs):
    b = bytes.fromhex(hexs)
    recs = []
    while b:
        t, l = b[0], int.from_bytes(b[3:5], "big")
        recs.append({"content_type": t, "record_hex": b[: 5 + l].hex()})
        b = b[5 + l:]
    return recs

vector = {
    "vector": "tls13 exporter (entity-core channel DRAFT 4 §4.2, §9) — SPIKE, keystone K-27-3",
    "status": "spike; produced on branch spike/tls13-vector; not a published corpus",
    "provenance": {
        "date": "2026-10-15",
        "initiator": "Go 1.25.12 crypto/tls (keystone go spike peer's tls13 initiator, session.InitiateTLS13With, cmd/tls13vector)",
        "responder": "Haskell tls 2.4.3 (Hackage tarball sha256 a2dd0f85131af99d2b7def0c7128699092dc04fe67926ffb8fc52c62c1a9c551) + tls-patches/01 (F104: Derive-Secret context Hash(\"\") in the exporter, one argument) + tls-patches/02 (log-only key-log lines); keystone haskell spike peer's tlsServerWith, vector/Tls13Vector.hs",
        "stock_responder": "the same, WITHOUT patch 01",
        "container": "localhost/entity-core-keystone/ghc-toolchain:spike-tls13, --network=none, one loopback",
        "runs": {"patched": pn, "stock": sn, "go_maybereadbyte_coin_values_seen": {"patched": pcoins, "stock": scoins}},
    },
    "inputs": {
        "initiator_rand": {
            "rule": "block i = SHA-256(seed_text_utf8 || uint64be(i)), bytes read in order; a read of exactly one byte returns 0x00 and does not advance the stream",
            "seed_text": inp["go_seed_text"],
        },
        "responder_tls_debug_seed_hex": inp["hs_debug_seed"],
        "responder_tls_debug_seed_rule": "crypton Crypto.Random.seedFromInteger of this 256-bit big-endian integer; the context DRG (ChaChaDRG) the tls package draws every random byte from. Stack-specific: a third stack reproduces the responder from the wire values below, not from this seed",
        "responder_certificate_ed25519_seed_hex": inp["cert_seed"],
        "responder_certificate_serial_hex": inp["cert_serial"],
        "responder_identity_ed25519_seed_hex": inp["peer_seed"],
        "responder_hello_timestamp_ms": int(inp["timestamp"]),
    },
    "initiator_draws": {k[1][len("draw_"):]: v for k, v in pk.items() if k[0] == "go" and k[1].startswith("draw_")},
    "negotiated": {"cipher_suite": pk[("go", "cipher_suite")], "group": pk[("go", "group")], "alpn": pk[("go", "alpn")]},
    "certificate_der_hex": pk[("hs", "cert_der")],
    "wire": {"initiator_to_responder": records(pk[("go", "wire_c2s")]), "responder_to_initiator": records(pk[("go", "wire_s2c")])},
    "server_key_share": {"mlkem768_ciphertext_hex": pk[("go", "server_mlkem768_ciphertext")], "x25519_hex": pk[("go", "server_x25519_share")]},
    "shared_secret_hex": pk[("go", "shared_secret")],
    "shared_secret_rule": "ML-KEM-768 shared secret || X25519 shared secret (draft-ietf-tls-ecdhe-mlkem), computed by the initiator from its draws and the ServerHello key_share",
    "key_log": {"initiator_go": pkl["go"], "responder_haskell": pkl["hs"]},
    "transcript_hash_ch_sf_hex": pkl["hs"]["ENTITY_VECTOR_TRANSCRIPT_HASH_CH_SF"],
    "exporter": {
        "label": "EXPORTER-Channel-Binding", "context_hex": "", "length": 32,
        "value_hex": pk[("go", "exporter")],
        "computed_by": {"initiator_go": pk[("go", "exporter")], "responder_haskell_patched": pk[("hs", "exporter")]},
        "stock_tls_2_4_3_value_hex": sk[("hs", "exporter")],
        "stock_rule": "Derive-Secret(exporter_master_secret, label, \"\") — the empty string where RFC 8446 §7.5 requires Hash(\"\") (F104)",
    },
    "first_frame": {
        "frame_hex": pk[("hs", "first_frame")],
        "hello_hash_hex": pk[("go", "hello_hash")],
        "session_proof_hash_hex": pk[("go", "proof_hash")],
        "signature_hash_hex": pk[("go", "signature_hash")],
        "channel": "tls13",
        "built_by_responder_haskell_equals_built_by_initiator_go": pk[("go", "first_frame_agree")] == "true",
        "initiator_go_section_4_7_checks": pk[("go", "first_frame_verifies")],
        "against_stock_responder": {"initiator_go_section_4_7_checks": sk[("go", "first_frame_verifies")]},
    },
}
for a, b in [(("hs", "hello_hash"), ("go", "hello_hash")), (("hs", "proof_hash"), ("go", "proof_hash")),
             (("hs", "signature_hash"), ("go", "signature_hash")), (("hs", "cert_der"), ("go", "cert_der")),
             (("hs", "first_frame"), ("go", "first_frame"))]:
    assert pk[a] == pk[b], (a, b)
json.dump(vector, sys.stdout, indent=2)
print()
