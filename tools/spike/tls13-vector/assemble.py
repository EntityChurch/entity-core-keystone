#!/usr/bin/env python3
"""assemble.py — SPIKE (branch spike/tls13-vector). Builds tls13-exporter-vector.json
from one patched run and one stock run of run.sh, after checking every run of each
variant agrees on everything except the one line that is meant to vary
(rand_one_byte_reads: Go's MaybeReadByte coin, see README).

    python3 assemble.py <dir with run-patched-N.txt and run-stock-N.txt> > tls13-exporter-vector.json
    python3 assemble.py --publishable <dir> > tls13-exporter-vectors.publishable.json

The default form is the internal vector as first committed (the responder's randomness
as a crypton seed); it ignores the draw lines, so it reproduces that file byte for byte.
--publishable writes the form ENTITY-CHANNEL-TLS13.md §6 asks for: every random draw of
both ends as the bytes it produced (the responder's from the ENTITY_VECTOR_DRAW key-log
lines of tls-patches/02), and no seed in a normative field.
"""
import glob, json, sys

publishable = sys.argv[1] == "--publishable"
d = sys.argv[-1]

def parse(path):
    kv, keylog, draws = {}, {}, []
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
            if label == "ENTITY_VECTOR_DRAW":
                draws.append(secret)   # every responder random draw, in order
                continue
            keylog.setdefault(who, {})[label] = secret
        else:
            kv[(who, key)] = val
    return inputs, kv, keylog, draws

def runs(variant):
    out = []
    for p in sorted(glob.glob(f"{d}/run-{variant}-*.txt")):
        inputs, kv, kl, dr = parse(p)
        coin = kv.pop(("go", "rand_one_byte_reads"))
        out.append((inputs, kv, kl, coin, dr))
    first = out[0]
    for r in out[1:]:
        if r[:3] != first[:3] or r[4] != first[4]:
            sys.exit(f"{variant}: runs disagree beyond the coin")
    return first, sorted({r[3] for r in out}), len(out)

(inp, pk, pkl, _, pdraws), pcoins, pn = runs("patched")
(sinp, sk, skl, _, sdraws), scoins, sn = runs("stock")
assert inp == sinp
# the seed is the same, so the stock build draws the same bytes; only its exporter differs
assert pdraws == sdraws

def records(hexs):
    b = bytes.fromhex(hexs)
    recs = []
    while b:
        t, l = b[0], int.from_bytes(b[3:5], "big")
        recs.append({"content_type": t, "record_hex": b[: 5 + l].hex()})
        b = b[5 + l:]
    return recs

# The responder's draws, in the order tls 2.4.3 makes them on this handshake (full
# TLS 1.3 handshake, X25519MLKEM768, no HelloRetryRequest, no NewSessionTicket):
#   ServerHello13: newSession (the context's own session id, 32 bytes) → encapsulateGroup:
#   the X25519 scalar (32), then ML-KEM-768 Encaps' m (32) → serverRandom (32).
# verify.py confirms each role from the bytes alone; the assertions here only refuse a
# run whose draw count or shape changed.
RESPONDER_DRAW_ROLES = ["internal_session_id", "x25519_scalar", "mlkem768_encaps_m", "server_random"]
assert [len(x) for x in pdraws] == [64] * 4, [len(x) for x in pdraws]
rd = dict(zip(RESPONDER_DRAW_ROLES, pdraws))
sh_rec = bytes.fromhex(records(pk[("go", "wire_s2c")])[0]["record_hex"])
assert sh_rec[5] == 2 and sh_rec[11:43].hex() == rd["server_random"], "4th draw is not the ServerHello random"
sh_sid = sh_rec[44:44 + sh_rec[43]].hex()
assert sh_sid == pk[("go", "draw_legacy_session_id")], "ServerHello does not echo the session id"
assert all(rd["internal_session_id"] not in r["record_hex"]
           for w in ("wire_c2s", "wire_s2c") for r in records(pk[("go", w)]))

def publishable_form(iv):
    e, ff, i = iv["exporter"], iv["first_frame"], iv["inputs"]
    return {
        "vector": "entity-core tls13 channel binding: the binding value (TLS exporter) and the signed session proof for fixed handshake inputs",
        "spec": {
            "binding_value": "ENTITY-CHANNEL-TLS13.md §4: the RFC 9266 exporter (label EXPORTER-Channel-Binding, empty context, 32 bytes) computed as RFC 8446 §7.5 defines it, including the Hash(\"\") context of its Derive-Secret step",
            "vector_rule": "ENTITY-CHANNEL-TLS13.md §6: the fixed inputs are what each random draw produced, never a seed",
            "session_proof": "ENTITY-CORE-PROTOCOL.md §4.6",
            "protocol_text": "0.8.3.28",
        },
        "status": "draft vector; two TLS stacks agree on every value below, and a third computation recomputes them from the draws",
        "stacks": {
            "initiator": "Go crypto/tls 1.25.x",
            "responder": "Haskell tls 2.4.3 with a one-line fix: the exporter's Derive-Secret context is Hash(\"\"), not the empty string (RFC 8446 §7.5)",
            "recomputation": "verify.py beside this file, Python standard library only (hashlib, hmac): X25519 (RFC 7748), ML-KEM-768 KeyGen and Encaps (FIPS 203), the RFC 8446 §7.1 key schedule and the §7.5 exporter",
        },
        "inputs": {
            "initiator_draws": iv["initiator_draws"],
            "initiator_draws_note": "every random byte the initiator drew, in order. mlkem768_seed is the 64-byte FIPS 203 seed d || z of ML-KEM.KeyGen_internal(d, z); x25519_scalar is used as RFC 7748 clamps it",
            "responder_draws": {
                "server_random": rd["server_random"],
                "x25519_scalar": rd["x25519_scalar"],
                "mlkem768_encaps_m": rd["mlkem768_encaps_m"],
                "internal_session_id": rd["internal_session_id"],
                "sequence": [{"draw": r, "hex": rd[r], "bytes": len(rd[r]) // 2} for r in RESPONDER_DRAW_ROLES],
            },
            "responder_draws_note": "sequence is every random byte the responder drew, in order. mlkem768_encaps_m is the 32-byte m of ML-KEM.Encaps_internal(ek, m), ek being the initiator's encapsulation key from its ClientHello key_share. internal_session_id is the responder stack's own resumption-state identifier: it reaches no byte of this vector (no NewSessionTicket is sent) and is listed only so that the sequence is complete. The ServerHello's legacy_session_id is not a draw: it echoes the initiator's",
            "responder_certificate_ed25519_seed_hex": i["responder_certificate_ed25519_seed_hex"],
            "responder_certificate_serial_hex": i["responder_certificate_serial_hex"],
            "responder_identity_ed25519_seed_hex": i["responder_identity_ed25519_seed_hex"],
            "responder_hello_timestamp_ms": i["responder_hello_timestamp_ms"],
            "keys_note": "the four inputs above are keys, a serial and a clock, not random draws. Ed25519 signing is deterministic (RFC 8032), so the certificate, its CertificateVerify, and the first frame's signatures follow from them",
        },
        "negotiated": iv["negotiated"],
        "certificate_der_hex": iv["certificate_der_hex"],
        "wire": iv["wire"],
        "wire_note": "every TLS record each way, in order; the first record each way is the plaintext ClientHello / ServerHello",
        "server_key_share": iv["server_key_share"],
        "shared_secret_hex": iv["shared_secret_hex"],
        "shared_secret_rule": "ML-KEM-768 shared secret || X25519 shared secret (X25519MLKEM768, draft-ietf-tls-ecdhe-mlkem)",
        "key_log": {"initiator": iv["key_log"]["initiator_go"], "responder": iv["key_log"]["responder_haskell"]},
        "key_log_note": "NSS key-log labels. ENTITY_VECTOR_MASTER_SECRET, ENTITY_VECTOR_TRANSCRIPT_HASH_CH_SF and EXPORTER_SECRET are the master secret, Transcript-Hash(ClientHello..server Finished) and the exporter_master_secret, logged by the responder for this vector",
        "transcript_hash_ch_sf_hex": iv["transcript_hash_ch_sf_hex"],
        "exporter": {
            "label": e["label"], "context_hex": e["context_hex"], "length": e["length"],
            "value_hex": e["value_hex"],
            "computed_by": {"initiator": e["computed_by"]["initiator_go"], "responder": e["computed_by"]["responder_haskell_patched"]},
        },
        "first_frame": {
            "frame_hex": ff["frame_hex"], "hello_hash_hex": ff["hello_hash_hex"],
            "session_proof_hash_hex": ff["session_proof_hash_hex"], "signature_hash_hex": ff["signature_hash_hex"],
            "channel": ff["channel"],
            "built_by_responder_equals_built_by_initiator": ff["built_by_responder_haskell_equals_built_by_initiator_go"],
            "initiator_session_proof_checks_pass": ff["initiator_go_section_4_7_checks"] == "true",
            "note": "the responder's first frame: hello, system/peer and the session proof, whose binding is exporter.value_hex",
        },
        "negative": [{
            "id": "exporter-empty-derive-secret-context",
            "what": "the exporter computed with Derive-Secret(exporter_master_secret, label, \"\"), the empty string where RFC 8446 §7.5 requires Hash(\"\"), for the same handshake",
            "value_hex": e["stock_tls_2_4_3_value_hex"],
            "expect": "not the binding value: a session proof whose binding is this value is refused",
            "observed": "Haskell tls 2.4.3 without the fix computes this value, and the initiator refuses that responder's first frame (" + ff["against_stock_responder"]["initiator_go_section_4_7_checks"] + ")",
        }],
        "provenance_internal": {
            "normative": False,
            "note": "how the draws above were produced. NOT inputs: a seed means something only to the generator that consumed it; a third stack reproduces this vector from inputs.*_draws",
            "initiator_rand_rule": i["initiator_rand"]["rule"],
            "initiator_rand_seed_text": i["initiator_rand"]["seed_text"],
            "responder_tls_debug_seed_hex": i["responder_tls_debug_seed_hex"],
            "responder_tls_debug_seed_rule": i["responder_tls_debug_seed_rule"],
            "responder_tls_tarball_sha256": "a2dd0f85131af99d2b7def0c7128699092dc04fe67926ffb8fc52c62c1a9c551",
            "runs": iv["provenance"]["runs"],
            "date": iv["provenance"]["date"],
        },
    }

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
if publishable:
    vector = publishable_form(vector)
json.dump(vector, sys.stdout, indent=2)
print()
