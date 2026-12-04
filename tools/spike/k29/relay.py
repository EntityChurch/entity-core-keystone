#!/usr/bin/env python3
"""relay.py LISTEN_PORT TARGET_PORT — transparent plain-binding relay; logs every frame's envelope keys
(client→server) whose root is an EXECUTE carrying no `author` (a session operation)."""
import socket, struct, sys, threading, importlib.util
spec = importlib.util.spec_from_file_location("p", "/k/f117-probe.py"); p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
lp, tp = int(sys.argv[1]), int(sys.argv[2])
def pump(src, dst, tag, parse):
    buf = b''; pre = 36 if tag == 'C>S' else 33; got = b''; fbuf = b''
    while True:
        c = src.recv(65536)
        if not c: dst.close(); return
        dst.sendall(c)
        if not parse: continue
        buf += c
        if pre:
            take = min(pre, len(buf)); buf = buf[take:]; pre -= take
        while len(buf) >= 2:
            n = struct.unpack('>H', buf[:2])[0]
            if len(buf) < 2 + n: break
            body = buf[2:2+n]; buf = buf[2+n:]
            if body[:1] != b'\x01': continue
            fbuf += body[1:]
            while len(fbuf) >= 4:
                fl = struct.unpack('>I', fbuf[:4])[0]
                if len(fbuf) < 4 + fl: break
                payload = fbuf[4:4+fl]; fbuf = fbuf[4+fl:]
                try:
                    env, _ = p.dec(payload)
                    root = env.get('root', {}); d = root.get('data', {}) if isinstance(root, dict) else {}
                    if root.get('type') == 'system/protocol/execute' and 'author' not in d:
                        inc = env.get('included', None)
                        print(f"{tag} op={d.get('operation')!s:14} uri={d.get('uri')} envelope_keys={sorted(env.keys())} included={'absent' if inc is None else len(inc)}", flush=True)
                except Exception as e:
                    print(f"{tag} undecodable {e}", flush=True)
ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind(('127.0.0.1', lp)); ls.listen(64)
while True:
    a, _ = ls.accept(); b = socket.create_connection(('127.0.0.1', tp))
    threading.Thread(target=pump, args=(a, b, 'C>S', True), daemon=True).start()
    threading.Thread(target=pump, args=(b, a, 'S>C', False), daemon=True).start()
