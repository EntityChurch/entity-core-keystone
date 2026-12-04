#!/usr/bin/env python3
"""f117-probe.py — SPIKE (branch spike/plain only). Which `request` does a responder name
when it refuses a root before admission (carried-request DRAFT 4 §3a, F117)?

Drives one connection per shape over the `plain` binding (36/33-byte exchange, then
len16 ‖ 0x01 ‖ body in the clear), reads the responder's first frame, and sends the shaped
frame in `authenticate`'s place, where §4.11 still owes a coded refusal (landed §4.11
"Inside a session"). Nothing is signed, so it needs no key and no CBOR library. It prints,
per shape, the status, code, request_id, and the `request` named, read against the two
hashes a reader could mean: CANON (SHA-256 over the ECF re-encoding of {type, data}) and
RAW (SHA-256 over {type, data} rebuilt from the bytes as sent, where those differ).

  python3 f117-probe.py HOST:PORT [HOST:PORT ...]
  python3 f117-probe.py --dump FILE   # one line per shape: name, payload, CANON, RAW, expect (hex,
                                      # tab-separated), for a driver that runs them on an
                                      # established session
"""
import hashlib, os, socket, struct, sys

# ── a minimal CBOR encoder: canonical by default, with escape hatches ──────────
def head(major, n):
    if n < 24: return bytes([major << 5 | n])
    if n < 256: return bytes([major << 5 | 24, n])
    if n < 65536: return bytes([major << 5 | 25]) + struct.pack('>H', n)
    return bytes([major << 5 | 26]) + struct.pack('>I', n)
def u(n): return head(0, n)
def b(x): return head(2, len(x)) + x
def t(s): s = s.encode(); return head(3, len(s)) + s
def tag(n, item): return head(6, n) + item
def m(pairs, canonical=True):
    """pairs: [(encoded_key, encoded_val)]; ECF order is length-first, then bytewise."""
    if canonical: pairs = sorted(pairs, key=lambda kv: (len(kv[0]), kv[0]))
    return head(5, len(pairs)) + b''.join(k + v for k, v in pairs)

# ── a minimal CBOR decoder for the response ────────────────────────────────────
def dec(buf, i=0):
    ib = buf[i]; mj, ai = ib >> 5, ib & 31; i += 1
    if ai < 24: n = ai
    elif ai == 24: n = buf[i]; i += 1
    elif ai == 25: n = struct.unpack('>H', buf[i:i+2])[0]; i += 2
    elif ai == 26: n = struct.unpack('>I', buf[i:i+4])[0]; i += 4
    elif ai == 27: n = struct.unpack('>Q', buf[i:i+8])[0]; i += 8
    else: raise ValueError('indefinite')
    if mj == 0: return n, i
    if mj == 1: return -1 - n, i
    if mj == 2: return bytes(buf[i:i+n]), i + n
    if mj == 3: return buf[i:i+n].decode(), i + n
    if mj == 4:
        out = []
        for _ in range(n): v, i = dec(buf, i); out.append(v)
        return out, i
    if mj == 5:
        out = {}
        for _ in range(n):
            k, i = dec(buf, i); v, i = dec(buf, i); out[k if not isinstance(k, list) else tuple(k)] = v
        return out, i
    if mj == 6: v, i = dec(buf, i); return ('tag', n, v), i
    if mj == 7: return {20: False, 21: True, 22: None}.get(n, n), i
    raise ValueError(mj)

# ── the plain binding ──────────────────────────────────────────────────────────
def recvn(s, n):
    out = b''
    while len(out) < n:
        c = s.recv(n - len(out))
        if not c: raise EOFError
        out += c
    return out

class Plain:
    def __init__(self, addr):
        host, port = addr.rsplit(':', 1)
        self.s = socket.create_connection((host, int(port)), timeout=5)
        self.s.sendall(b'ECP\x01' + os.urandom(32))
        r = recvn(self.s, 33)
        if r[0] != 0: raise RuntimeError('plain refused')
        self.buf = b''
    def _msg(self):
        n = struct.unpack('>H', recvn(self.s, 2))[0]
        body = recvn(self.s, n)
        return body[0], body[1:]
    def frame(self):
        while True:
            if len(self.buf) >= 4:
                n = struct.unpack('>I', self.buf[:4])[0]
                if len(self.buf) >= 4 + n:
                    f, self.buf = self.buf[4:4+n], self.buf[4+n:]
                    return f
            typ, body = self._msg()
            if typ != 0x01: return None  # CLOSE or other: no frame
            self.buf += body
    def send(self, payload):
        stream = struct.pack('>I', len(payload)) + payload
        self.s.sendall(struct.pack('>H', 1 + len(stream)) + b'\x01' + stream)

# ── the shapes ─────────────────────────────────────────────────────────────────
EXEC = 'system/protocol/execute'
def data_pairs(rid, op=None):
    return [(t('request_id'), t(rid)), (t('uri'), t('/x/system/tree')), (t('operation'), op if op is not None else t('get'))]
def ecf_hash(type_enc, data_enc):
    return b'\x00' + hashlib.sha256(m([(t('type'), type_enc), (t('data'), data_enc)])).digest()
def envelope(root_pairs):
    return m([(t('root'), m(root_pairs)), (t('included'), m([]))])

def shapes():
    out = []
    def add(name, root_pairs, canon, raw=None, expect=''):
        out.append((name, envelope(root_pairs), canon, raw, expect))
    d = m(data_pairs('p-1', u(5))); add('S1 integer operation (go row)', [(t('type'), t(EXEC)), (t('data'), d), (t('content_hash'), b(ecf_hash(t(EXEC), d)))], ecf_hash(t(EXEC), d), expect='CANON')
    d = m(data_pairs('p-2')); add('S2 content_hash does not bind', [(t('type'), t(EXEC)), (t('data'), d), (t('content_hash'), b(b'\x00' + b'\xab' * 32))], ecf_hash(t(EXEC), d), expect='CANON')
    d = m(data_pairs('p-3')); add('S3 no type', [(t('data'), d)], None, expect='id only')
    d = m(data_pairs('p-4')); add('S4 type not text', [(t('type'), u(5)), (t('data'), d)], None, expect='id only')
    d = m(data_pairs('p-5')); add('S5 content_hash format 0x7f', [(t('type'), t(EXEC)), (t('data'), d), (t('content_hash'), b(b'\x7f' + b'\xab' * 32))], None, expect='id only')
    d = m(data_pairs('p-6')); add('S6 third root type', [(t('type'), t('primitive/any')), (t('data'), d)], ecf_hash(t('primitive/any'), d), expect='CANON')
    # S7: data keys out of ECF order — decodes, not canonical (400 non_canonical_ecf)
    canon_d = m(data_pairs('p-7')); raw_d = m(list(reversed(sorted(data_pairs('p-7'), key=lambda kv: (len(kv[0]), kv[0])))), canonical=False)
    add('S7 data keys out of order', [(t('type'), t(EXEC)), (t('data'), raw_d)], ecf_hash(t(EXEC), canon_d), raw=b'\x00' + hashlib.sha256(m([(t('type'), t(EXEC)), (t('data'), raw_d)])).digest(), expect='?')
    # S8: a tag around the uri value inside data (400 non_canonical_ecf; no ECF form)
    tagged = [(k, tag(32, v) if k == t('uri') else v) for k, v in data_pairs('p-8')]
    untagged_d = m(data_pairs('p-8')); tagged_d = m(tagged)
    add('S8 tag inside data', [(t('type'), t(EXEC)), (t('data'), tagged_d)], ecf_hash(t(EXEC), untagged_d), raw=b'\x00' + hashlib.sha256(m([(t('type'), t(EXEC)), (t('data'), tagged_d)])).digest(), expect='?')
    # S9: a non-minimal integer head (uint 5 as 0x18 0x05) for `operation` — non-canonical
    nm = [(k, b'\x18\x05' if k == t('operation') else v) for k, v in data_pairs('p-9')]
    nm_d = m(nm); canon_nm = m(data_pairs('p-9', u(5)))
    add('S9 non-minimal integer', [(t('type'), t(EXEC)), (t('data'), nm_d)], ecf_hash(t(EXEC), canon_nm), raw=b'\x00' + hashlib.sha256(m([(t('type'), t(EXEC)), (t('data'), nm_d)])).digest(), expect='?')
    return out

def short(h): return h.hex()[:14] if h else '-'

def run(addr):
    print(f'== {addr}')
    for name, payload, canon, raw, expect in shapes():
        try:
            c = Plain(addr)
            if c.frame() is None: print(f'  {name:34} no first frame'); continue
            c.send(payload)
            f = c.frame()
        except Exception as e:
            print(f'  {name:34} {type(e).__name__}: no answer'); continue
        if f is None: print(f'  {name:34} closed with no frame'); continue
        env, _ = dec(f); root = env.get('root', {}); data = root.get('data', {})
        st = data.get('status'); rid = data.get('request_id'); req = data.get('request')
        code = ''
        res = data.get('result')
        if isinstance(res, dict): code = res.get('data', {}).get('code', '')
        named = 'none' if req is None else 'CANON' if req == canon else 'RAW' if raw and req == raw else 'other:' + short(req)
        print(f'  {name:34} {st} {code:32} rid={rid!s:5} request={named:10} (expect {expect})')

if __name__ == '__main__':
    if sys.argv[1:2] == ['--dump']:
        with open(sys.argv[2], 'w') as f:
            for name, payload, canon, raw, expect in shapes():
                f.write('\t'.join([name, payload.hex(), (canon or b'').hex(), (raw or b'').hex(), expect]) + '\n')
    else:
        for a in sys.argv[1:]: run(a)
