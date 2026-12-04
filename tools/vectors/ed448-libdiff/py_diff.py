import json, sys
from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey
from cryptography.exceptions import InvalidSignature
import cryptography
from entity_core.crypto.signing import verify_for_key_type
from entity_core.crypto.identity import KEY_TYPE_ED448

def raw(pk, m, s):
    try:
        Ed448PublicKey.from_public_bytes(pk).verify(s, m); return True
    except Exception:
        return False

def seat(pk, m, s):
    try:
        return verify_for_key_type(KEY_TYPE_ED448, pk, m, s)
    except Exception as e:
        return "raise:" + type(e).__name__

print("cryptography", cryptography.__version__)
from cryptography.hazmat.backends.openssl import backend; print(backend.openssl_version_text())
for v in json.load(open(sys.argv[1]))["vectors"]:
    pk, m, s = (bytes.fromhex(v[k]) for k in ("public_key", "message", "signature"))
    print(f"{v['name']}\t{v['expect']}\topenssl={raw(pk,m,s)}\tpy-seat={seat(pk,m,s)}")
