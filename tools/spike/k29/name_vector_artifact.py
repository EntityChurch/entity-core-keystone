#!/usr/bin/env python3
"""The envelope's name (ECF §5.3) as corpus rows, for K-30-2: `envelope-name-vectors.{diag,cbor}`.

Every value is recomputed here from the definitions, with no CBOR library (heads written by hand,
as in name_vector.py). The .cbor is the canonical-ECF encoding of the same rows the .diag shows,
and is the artifact to cite; the .diag is its readable source. Writes both next to this file and
prints their sha256. Re-running must reproduce both files byte-identically.

Entity hash (ecfv1-sha256): 0x00 || SHA-256(ECF({"type": t, "data": d})).
Name: 0x00 || SHA-256(ECF([root.content_hash, k1, ..., kn])), the included keys in ECF §4.1 canonical order
(encoded length first, then bytewise).
"""
import hashlib, os, sys

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 0x100: return bytes([major << 5 | 24, n])
    if n < 0x10000: return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([major << 5 | 26]) + n.to_bytes(4, "big")

def enc(v):
    if isinstance(v, bool): raise TypeError("no bools in these rows")
    if isinstance(v, int): return head(0, v)
    if isinstance(v, str): b = v.encode(); return head(3, len(b)) + b
    if isinstance(v, bytes): return head(2, len(v)) + v
    if isinstance(v, list): return head(4, len(v)) + b"".join(enc(x) for x in v)
    if isinstance(v, dict):
        pairs = sorted(((enc(k), enc(x)) for k, x in v.items()), key=lambda kv: (len(kv[0]), kv[0]))
        return head(5, len(pairs)) + b"".join(k + x for k, x in pairs)
    raise TypeError(type(v))

def entity_hash(e):
    return b"\x00" + hashlib.sha256(enc({"type": e["type"], "data": e["data"]})).digest()

def name_of(root, included):
    keys = sorted((entity_hash(e) for e in included), key=lambda k: (len(enc(k)), enc(k)))
    pre = enc([entity_hash(root)] + keys)
    return keys, pre, b"\x00" + hashlib.sha256(pre).digest()

ROOT = {"type": "test/request-name", "data": {"n": 1}}
A = {"type": "test/a", "data": {"n": 2}}
B = {"type": "test/b", "data": {"n": 3}}

CASES = [
    ("envelope_name.1", "root and two included entries; test/b's key sorts first (00223f… < 0084f9…)", ROOT, [A, B]),
    ("envelope_name.2", "the same entries listed in the other order: the name does not depend on the order written", ROOT, [B, A]),
    ("envelope_name.3", "root only: an envelope with no included entries is named by a one-element array", ROOT, []),
]

rows = []
for rid, desc, root, inc in CASES:
    keys, pre, name = name_of(root, inc)
    rows.append({"id": rid, "description": desc, "kind": "envelope_name",
                 "input": {"root": root, "included": inc},
                 "root_hash": entity_hash(root), "included_keys": keys,
                 "preimage": pre, "name": name})

# The values go's reference implementation pins (core/protocol/request_name_test.go) and keystone's
# -16-b packet reproduced: a mismatch here means this script is wrong, not the corpus.
assert rows[0]["name"].hex() == "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
assert rows[0]["root_hash"].hex().startswith("00b57304") and rows[0]["included_keys"][0].hex().startswith("00223f")
assert rows[1]["name"] == rows[0]["name"]

def diag(v, ind=""):
    if isinstance(v, int): return str(v)
    if isinstance(v, str): return '"' + v + '"'
    if isinstance(v, bytes): return "h'" + v.hex() + "'"
    if isinstance(v, list):
        if not v: return "[]"
        return "[" + ", ".join(diag(x, ind) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join(diag(k) + ": " + diag(x, ind) for k, x in v.items()) + "}"
    raise TypeError(type(v))

out = os.path.dirname(os.path.abspath(__file__))
hdr = """/
  Envelope name vectors (ECF §5.3), proposed rows for the ecf-conformance corpus
  Spec:       ENTITY-CBOR-ENCODING.md §5.3 (the name), §5 (entity hash, ecfv1-sha256),
              §4.1 (canonical order of the keys); ENTITY-CORE-PROTOCOL.md §3.3 restates it (`request`).
  Kind:       envelope_name — from `input` compute `root_hash`, `included_keys` (ECF §4.1
              order), `preimage` (ECF of [root_hash, keys...]) and `name`; each MUST equal.
  Format:     CBOR diagnostic notation, RFC 8949 §8. The sibling `.cbor` is the
              canonical-ECF encoding of this array and is the artifact to cite.
/
"""
body = "[\n" + ",\n".join("  " + diag(r) for r in rows) + "\n]\n"
open(os.path.join(out, "envelope-name-vectors.diag"), "w").write(hdr + "\n" + body)
open(os.path.join(out, "envelope-name-vectors.cbor"), "wb").write(enc(rows))
for f in ("envelope-name-vectors.cbor", "envelope-name-vectors.diag"):
    print(hashlib.sha256(open(os.path.join(out, f), "rb").read()).hexdigest(), f)
