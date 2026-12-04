#!/usr/bin/env python3
"""Carried-request DRAFT 7 §3a, the envelope's name, rebuilt from the definitions alone.

Entity hash (ECF §5, ecfv1-sha256): 0x00 || SHA-256(ECF({"type": t, "data": d})).
Name: 0x00 || SHA-256(ECF([root.content_hash, k1, ..., kn])), keys in ECF §1.3 order
(encoded-length first, then bytewise). CBOR heads are written by hand here.
"""
import hashlib

def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 0x100: return bytes([major << 5 | 24, n])
    if n < 0x10000: return bytes([major << 5 | 25]) + n.to_bytes(2, "big")
    return bytes([major << 5 | 26]) + n.to_bytes(4, "big")

def text(s): b = s.encode(); return head(3, len(b)) + b
def bstr(b): return head(2, len(b)) + b

def ecf_map(pairs):  # pairs: [(encoded_key, encoded_value)]
    pairs = sorted(pairs, key=lambda kv: (len(kv[0]), kv[0]))
    return head(5, len(pairs)) + b"".join(k + v for k, v in pairs)

def entity_hash(t, data_ecf):
    return b"\x00" + hashlib.sha256(ecf_map([(text("type"), text(t)), (text("data"), data_ecf)])).digest()

root = entity_hash("test/request-name", bytes.fromhex("a1616e01"))
inc = [entity_hash("test/a", bytes.fromhex("a1616e02")), entity_hash("test/b", bytes.fromhex("a1616e03"))]
keys = sorted(inc, key=lambda k: (len(bstr(k)), bstr(k)))
pre = head(4, 1 + len(keys)) + bstr(root) + b"".join(bstr(k) for k in keys)
name = b"\x00" + hashlib.sha256(pre).digest()
print("root     ", root.hex()); [print("included ", k.hex()) for k in keys]
print("preimage ", len(pre), pre.hex()); print("name     ", name.hex())
