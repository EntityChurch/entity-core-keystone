#!/usr/bin/env python3
"""type-floor-gate — the corpus's core type floor is what every M1 peer's own test pins.

WHY THIS EXISTS. Since 0.8.3.39 a published core type is measured against the specification's own
block, and the shared `type-registry` corpus (a harvest of one implementation's registry) stopped
being the thing a render is measured against. From 2026-11-27 to 2026-12-09 every type that moved
was pinned in each M1 peer's own type-registry test and NOT in the corpus, so a peer catching up
from 0.8.2.31 had to collect its type floor from five peers' test files (catch-up pilot note 18).
`type-registry-core-vectors.{cbor,diag}` is that floor in one place, rendered from the text by
`protocol-generator/shared/tools/render-type-floor/`. This gate keeps the one place honest: the
day an M1 peer moves a type and the corpus does not, or the corpus moves and a peer does not, it
fails — in the commit that caused it.

WHAT IT CHECKS.
  1. artifact-is-expected: the core .cbor decodes to {name, tree_path, content_hash, data} rows,
     each content_hash is SHA-256(ECF({type: "system/type", data})) of its own data, and the .diag
     carries the same (name, content_hash) set. (source-produces-artifact is the generator's own
     `--check`, run beside this in `make lint`.)
  2. per M1 peer (the roster's M1 rows, tools/peer-tiers.tsv; a row with no extractor FAILS): the
     digest the peer's own type-registry test asserts for each type equals the corpus's, except a
     DECLARED divergence, which must still differ AND still equal the value declared for it — so a
     divergence that closes, or moves, fails too.
  3. coverage floor per peer, so a parser that silently stops matching cannot pass vacuously.

HOW A PEER'S PINS ARE READ (each is what that peer's test asserts, not what it renders):
  go       src/peer/type_registry_test.go `floorTypeHashes` — the whole floor.
  ocaml    the harvested corpus .diag, overlaid by test/type_registry.ml `overrides`.
  haskell  the harvested corpus, overlaid by test/TypeRegistrySpec.hs `aheadOfCorpus` (ours half).
  swift    the harvested corpus minus `aheadOfCorpus`, plus every "name": "hex" render pin there.
  lean     Selftest.lean's `typeHashOf "T" == "00hex"` / `== CONST` pins (a subset; lean reads no corpus).

USAGE tools/type-floor-gate.py [--quiet] [--self-test]
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PG = ROOT / "protocol-generator"
CORPUS = PG / "shared" / "test-vectors" / "type-registry"
CORE_CBOR, CORE_DIAG = "type-registry-core-vectors.cbor", "type-registry-core-vectors.diag"
HARVEST_DIAG = "type-registry-vectors.diag"
ROSTER = ROOT / "tools" / "peer-tiers.tsv"

# A divergence is declared with the value the peers DO pin, so it is pinned both ways.
DECLARED = {
    "system/deletion-marker": (
        "2a887a7ed8cf9c479c1f5038e4ea8aa39108e1b5cf5c7850dff857968c068dc0",
        "register F354: NTS §4.9 writes `\"fields\": {}` and ECF §4.1 Rule 6 forbids dropping it; the "
        "peers publish the type without `fields`. Fixed at each peer when a conformance check drives it.",
    ),
}

# Minimum number of floor types a peer's pins must cover (check 3).
MIN_COVERAGE = {"go": 54, "ocaml": 54, "haskell": 54, "swift": 53, "lean": 8}

HEX = r"([0-9a-f]{64})"
NAME = r"((?:primitive|core|system)/[a-z0-9/_-]+|entity)"


def _gen():
    spec = importlib.util.spec_from_file_location(
        "render_type_floor", PG / "shared" / "tools" / "render-type-floor" / "render_type_floor.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


# ---- a minimal CBOR reader: enough for the corpus (maps, arrays, text, bytes, uint, bool) ----

def _read(b: bytes, i: int):
    ib = b[i]
    major, ai = ib >> 5, ib & 31
    i += 1
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        w = 1 << (ai - 24)
        n = int.from_bytes(b[i:i + w], "big")
        i += w
    else:
        raise ValueError(f"unsupported CBOR head 0x{ib:02x}")
    if major == 0:
        return n, i
    if major == 2:
        return b[i:i + n], i + n
    if major == 3:
        return b[i:i + n].decode("utf-8"), i + n
    if major == 4:
        out = []
        for _ in range(n):
            v, i = _read(b, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(n):
            k, i = _read(b, i)
            v, i = _read(b, i)
            out[k] = v
        return out, i
    if major == 7 and ai in (20, 21, 22):
        return {20: False, 21: True, 22: None}[ai], i
    raise ValueError(f"unsupported CBOR major {major}")


def decode(b: bytes):
    v, i = _read(b, 0)
    if i != len(b):
        raise ValueError(f"{len(b) - i} trailing bytes")
    return v


def diag_pairs(p: Path) -> dict:
    return {m.group(1): m.group(2)
            for m in re.finditer(rf'"name": "([^"]+)", [^\n]*?"content_hash": "ecf-sha256:{HEX}"', p.read_text())}


def corpus_floor(corpus: Path) -> tuple[dict, list]:
    gen, errs = _gen(), []
    rows = decode((corpus / CORE_CBOR).read_bytes())
    floor = {}
    for r in rows:
        if set(r) != {"name", "tree_path", "content_hash", "data"}:
            errs.append(f"core .cbor row {r.get('name')!r} has keys {sorted(r)}")
            continue
        want = "ecf-sha256:" + hashlib.sha256(gen.ecf({"type": "system/type", "data": decode(r["data"])})).hexdigest()
        if r["content_hash"] != want:
            errs.append(f"core .cbor {r['name']}: content_hash is not the hash of its own data")
        if r["tree_path"] != f"system/type/{r['name']}":
            errs.append(f"core .cbor {r['name']}: tree_path {r['tree_path']!r}")
        floor[r["name"]] = r["content_hash"][len("ecf-sha256:"):]
    if diag_pairs(corpus / CORE_DIAG) != floor:
        errs.append("core .diag and .cbor disagree on the (name, content_hash) set")
    return floor, errs


# ---- per-peer extractors: what each M1 peer's own test asserts ----

def _code(text: str, comment: str) -> str:
    return "\n".join(l for l in text.splitlines() if not l.lstrip().startswith(comment))


def pins_go(harvest):
    t = _code((PG / "go/src/peer/type_registry_test.go").read_text(), "//")
    body = t.split("var floorTypeHashes = map[string]string{", 1)[1].split("\n}", 1)[0]
    return dict(re.findall(rf'"{NAME}":\s*"{HEX}"', body))


def pins_ocaml(harvest):
    t = _code((PG / "ocaml/test/type_registry.ml").read_text(), "(*")
    body = t.split("let overrides =", 1)[1].split("let () =", 1)[0]
    body = re.sub(r"\(\*.*?\*\)", "", body, flags=re.S)
    return {**harvest, **dict(re.findall(rf'\("{NAME}",\s*"{HEX}"\)', body))}


def pins_haskell(harvest):
    t = _code((PG / "haskell/test/TypeRegistrySpec.hs").read_text(), "--")
    body = t.split("aheadOfCorpus =", 1)[1].split("parseVector ::", 1)[0]
    ahead = re.findall(rf'\(\s*"{NAME}"\s*,\s*\((?:Just "[0-9a-f]{{64}}"|Nothing)\s*,\s*"{HEX}"\s*\)\s*\)', body, re.S)
    return {**harvest, **dict(ahead)}


def pins_swift(harvest):
    t = _code((PG / "swift/Tests/EntityCoreProtocolTests/TypeRegistryTests.swift").read_text(), "//")
    ahead = set(re.findall(rf'"{NAME}"', t.split("static let aheadOfCorpus: Set<String> = [", 1)[1].split("]", 1)[0]))
    renders = dict(re.findall(rf'^\s*"{NAME}":\s*"{HEX}",?\s*$', t, re.M))
    consts = dict(re.findall(rf'static let (\w+) = "{HEX}"', t))
    for n, c in re.findall(rf'digests\["{NAME}"\],\s*Self\.(\w+)\)', t):
        if c in consts:
            renders[n] = consts[c]
    # An ahead name with no render pin is asserted only to DIFFER from the harvest; it is not a
    # pin, so it is left out (and counted against coverage) rather than guessed.
    out = {n: d for n, d in harvest.items() if n not in ahead}
    out.update(renders)
    return out


def pins_lean(harvest):
    t = _code((PG / "lean/Selftest.lean").read_text(), "--")
    consts = dict(re.findall(rf'^def ([A-Z0-9_]+) : String := "00{HEX}"', t, re.M))
    out = dict(re.findall(rf'typeHashOf "{NAME}" == "00{HEX}"', t))
    for n, c in re.findall(rf'typeHashOf "{NAME}" == ([A-Z0-9_]+)\b', t):
        if c in consts:
            out[n] = consts[c]
    return out


EXTRACTORS = {"go": pins_go, "ocaml": pins_ocaml, "haskell": pins_haskell, "swift": pins_swift, "lean": pins_lean}


def m1_peers() -> list[str]:
    rows = [l.split("\t") for l in ROSTER.read_text().splitlines() if l and not l.startswith("#")]
    hdr = rows[0]
    ti = hdr.index("tier")
    return [r[0] for r in rows[1:] if len(r) > ti and r[ti] == "M1"]


def run(corpus: Path, quiet: bool) -> int:
    floor, errs = corpus_floor(corpus)
    # The peers that read the harvest iterate their OWN 54-type floor against it, so only the
    # unconditional names are asserted through it; a conditional type counts only where pinned.
    # The conditional names are the ones the artifact's own header lists (it records its source,
    # which need not be the newest vendored text).
    head = (corpus / CORE_DIAG).read_text().split("\n/\n", 1)[0]
    cond_part = head.split("conditional class:", 1)[1].split("Format:", 1)[0] if "conditional class:" in head else ""
    conditional = set(re.findall(NAME, cond_part)) - {"system/type", "system/signature"}
    harvest = {n: d for n, d in diag_pairs(corpus / HARVEST_DIAG).items() if n in floor and n not in conditional}
    report = []
    for peer in m1_peers():
        ex = EXTRACTORS.get(peer)
        if ex is None:
            errs.append(f"{peer} is M1 and this gate has no extractor for its type-registry pins — add one")
            continue
        pins = {n: d for n, d in ex(harvest).items() if n in floor}
        if len(pins) < MIN_COVERAGE.get(peer, 54):
            errs.append(f"{peer}: only {len(pins)} floor types read from its pins (floor {MIN_COVERAGE.get(peer, 54)}) "
                        "— the extractor stopped matching, or the peer stopped pinning")
        eq = 0
        for n, d in sorted(pins.items()):
            if n in DECLARED:
                peer_val, why = DECLARED[n]
                if d == floor[n]:
                    errs.append(f"{peer} {n}: declared divergence CLOSED (the peer now pins the corpus value) "
                                "— remove it from DECLARED")
                elif d != peer_val:
                    errs.append(f"{peer} {n}: pins {d[:12]}…, neither the corpus's {floor[n][:12]}… nor the "
                                f"declared {peer_val[:12]}…")
                continue
            if d == floor[n]:
                eq += 1
            else:
                errs.append(f"{peer} {n}: the peer's test pins {d[:12]}…, the corpus floor is {floor[n][:12]}…")
        report.append(f"{peer} {eq}/{len(pins) - sum(1 for n in pins if n in DECLARED)} equal"
                      + (f" + {sum(1 for n in pins if n in DECLARED)} declared" if any(n in DECLARED for n in pins) else ""))
    if errs:
        print("type-floor-gate: FAIL", file=sys.stderr)
        for e in errs:
            print("  " + e, file=sys.stderr)
        return 1
    if not quiet:
        print(f"type-floor-gate: {len(floor)} types in the core floor corpus; M1 pins: " + " · ".join(report))
    else:
        print("lint: type-registry core floor == every M1 peer's pinned digests (" + " · ".join(report) + ")")
    return 0


def self_test() -> int:
    """Plants: each must turn the gate red, and the unplanted copy must stay green."""
    fails = 0
    with tempfile.TemporaryDirectory(dir=ROOT / "output" if (ROOT / "output").is_dir() else None) as td:
        base = Path(td) / "tr"
        shutil.copytree(CORPUS, base)
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            rc0 = run(base, True)
        if rc0 != 0:
            print("self-test: the UNPLANTED copy is red", file=sys.stderr)
            return 1
        gen = _gen()

        def plant(name, mutate, expect):
            nonlocal fails
            d = Path(td) / name
            shutil.copytree(base, d)
            rows = decode((d / CORE_CBOR).read_bytes())
            mutate(rows)
            for r in rows:
                r["content_hash"] = "ecf-sha256:" + hashlib.sha256(
                    gen.ecf({"type": "system/type", "data": decode(r["data"])})).hexdigest()
            (d / CORE_CBOR).write_bytes(gen.ecf(rows))
            diag = "\n".join(f'  {{ "name": "{r["name"]}", "tree_path": "{r["tree_path"]}", '
                             f'"content_hash": "{r["content_hash"]}", "data": h\'{r["data"].hex()}\' }}' for r in rows)
            (d / CORE_DIAG).write_text("[\n" + diag + "\n]\n")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
                rc = run(d, True)
            # Caught means red FOR THE PLANTED REASON, at every M1 peer that pins the type.
            hits = sum(expect in l for l in err.getvalue().splitlines())
            ok = rc != 0 and hits >= 4
            print(f"self-test plant {name}: {'caught' if ok else 'MISSED'} ({hits} peer rows name it)")
            fails += not ok

        def drop_field(rows):  # a field gone from a floor type every M1 peer pins
            for r in rows:
                if r["name"] == "system/bounds":
                    data = decode(r["data"])
                    del data["fields"]["chain_depth"]
                    r["data"] = gen.ecf(data)

        def close_f354(rows):  # the corpus written as the peers publish: the declared divergence closes
            for r in rows:
                if r["name"] == "system/deletion-marker":
                    r["data"] = gen.ecf({"name": "system/deletion-marker"})

        plant("bounds-without-chain_depth", drop_field, "system/bounds: the peer's test pins")
        plant("deletion-marker-without-fields", close_f354, "system/deletion-marker: declared divergence CLOSED")
    return 1 if fails else 0


def main() -> int:
    if "--self-test" in sys.argv:
        return self_test()
    return run(CORPUS, "--quiet" in sys.argv)


if __name__ == "__main__":
    sys.exit(main())
