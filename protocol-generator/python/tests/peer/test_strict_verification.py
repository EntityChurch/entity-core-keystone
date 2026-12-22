"""§7.3 *Strict verification*: the exact refusal set, against the shared keystone corpora.

Every vector's ``expect`` must be returned: accepting a ``refuse`` vector is too lenient,
refusing an ``accept`` vector (a mixed-order ``A`` whose equation holds) is too strict.
"""

import json
from pathlib import Path

import pytest

from entity_core.signature import verify_ed448, verify_ed25519

_TV = Path(__file__).resolve().parents[3] / "shared" / "test-vectors"


def _vectors(corpus: str) -> list[dict]:
    return json.loads((_TV / corpus / f"{corpus}-vectors.json").read_text())["vectors"]


@pytest.mark.parametrize("corpus,verify", [("ed25519-strict", verify_ed25519),
                                           ("ed448-strict", verify_ed448)])
def test_exact_refusal_set(corpus, verify):
    vs = _vectors(corpus)
    assert vs, corpus
    wrong = [v["name"] for v in vs
             if verify(bytes.fromhex(v["public_key"]), bytes.fromhex(v["signature"]),
                       bytes.fromhex(v["message"])) != (v["expect"] == "accept")]
    assert not wrong, f"{corpus}: wrong verdict on {wrong}"
