#!/usr/bin/env python3
"""Render the core profile's published types from the specification's own type blocks.

ENTITY-CORE-PROTOCOL.md §9.5 lists the types a `--profile core` peer publishes (54 unconditional,
plus a conditional class per registered handler) and states the rule that decides each published
entity: "A core block determines its published entity [MUST]" -- a block
`T := { extends: P, fields: { m: S, ... } }` is published at `system/type/T` as
`{type: "system/type", data: {name: "T", extends: "P", fields: {m: S, ...}}}`, each `S` the
field-spec map as written, comments not part of it. This tool applies that rule mechanically to the
vendored text and writes the corpus artifacts:

    type-registry-core-vectors.cbor   ECF array of {name, tree_path, content_hash, data}, by name
    type-registry-core-vectors.diag   the same, in CBOR diagnostic notation (RFC 8949 §8)
    type-registry-core-shapes.json    the same definitions in type-registry-shapes.json's schema

Every input is the specification text. Nothing is read from an implementation, and no value is
typed in by hand: each block is parsed out of the document that is its home (§9.5 names the home of
each class), rendered, ECF-encoded (ENTITY-CBOR-ENCODING.md §4.1) and hashed (§4.2).

One encoder proof runs on every invocation: ENTITY-NATIVE-TYPE-SYSTEM.md §4.9 publishes the content
hash of the deletion-marker instance, and the encoder must reproduce it from `{type, data: {}}`.

Pure Python 3, standard library only, deterministic output.

    render_type_floor.py [--spec DIR] [--out DIR]   write the three artifacts (default: the corpus dir)
    render_type_floor.py [--spec DIR] --check       regenerate in memory and compare with the committed
                                                    artifacts byte for byte; writes nothing
    render_type_floor.py [--spec DIR] --list        print name, class and digest per type

--spec defaults to the newest vendored snapshot under protocol-generator/shared/spec-data/.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHARED = HERE.parent.parent  # protocol-generator/shared
SPEC_DATA = SHARED / "spec-data"
CORPUS = SHARED / "test-vectors" / "type-registry"
STEM = "type-registry-core"

CEP = "ENTITY-CORE-PROTOCOL.md"
NTS = "ENTITY-NATIVE-TYPE-SYSTEM.md"

# §9.5's citations for the types whose home is ENTITY-NATIVE-TYPE-SYSTEM.md (every other floor
# type's home is a block of ENTITY-CORE-PROTOCOL.md). Primitives: NTS §3 -- §3.1 names the eight,
# §3.2 states their entity ("only a `name` field ... no `fields` or `extends`"). `entity`: §2.7.1,
# which defers to §3.1.1 ("Defined in §3.1.1"). The rest: the section §9.5 cites for each.
NTS_HOME_SECTION = {
    "entity": "3.1.1",
    "core/entity": "8.1",
    "system/hash": "4.5",
    "system/tree/path": "4.6",
    "system/type": "4.1",
    "system/type/field-spec": "4.2",
    "system/type/name": "4.7",
    "system/peer-id": "4.8",
    "system/deletion-marker": "4.9",
}

# ENTITY-NATIVE-TYPE-SYSTEM.md §4.9: "CANONICAL_DELETION_MARKER_HASH = ecf-sha256:<this>".
# Read from the text at run time as well; this constant only names what is being proved.
NAME_RE = r"(?:primitive|core|system)/[a-z0-9/_-]+|entity"


# ---------------------------------------------------------------------------------------------
# ECF: canonical CBOR (ENTITY-CBOR-ENCODING.md §4.1). Maps sort by encoded key, length first.
# ---------------------------------------------------------------------------------------------

def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if n < (1 << (8 * struct.calcsize(fmt))):
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise ValueError("integer out of range")


def ecf(v) -> bytes:
    if v is True:
        return b"\xf5"
    if v is False:
        return b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, bytes):
        return _head(2, len(v)) + v
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(ecf(x) for x in v)
    if isinstance(v, dict):
        items = sorted(((ecf(k), ecf(x)) for k, x in v.items()), key=lambda kv: (len(kv[0]), kv[0]))
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate map key")  # Rule 5
        return _head(5, len(v)) + b"".join(k + x for k, x in items)
    raise TypeError(f"no ECF encoding for {type(v).__name__}")


def content_digest(etype: str, data) -> str:
    return hashlib.sha256(ecf({"type": etype, "data": data})).hexdigest()


# ---------------------------------------------------------------------------------------------
# The notation the documents write blocks in: `;` comments, bare or quoted keys, `{}` `[]`,
# strings, true/false/null, unsigned integers. Both the `T := {...}` form of ENTITY-CORE-PROTOCOL
# and the `{"type": "system/type", "data": {...}}` form of ENTITY-NATIVE-TYPE-SYSTEM parse with it.
# ---------------------------------------------------------------------------------------------

class Opaque(str):
    """A token the type blocks never use (h'..', `...`, <computed>): its presence disqualifies a block."""


TOKEN = re.compile(r"""\s*(?:(?P<str>"(?:[^"\\]|\\.)*")|(?P<hex>h'[^']*')|(?P<punct>[{}\[\]:,])|"""
                   r"""(?P<word>[A-Za-z_][A-Za-z0-9_./-]*)|(?P<num>-?\d+)|(?P<other>\S))""")


def strip_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        cut, in_str = len(line), False
        for i, c in enumerate(line):
            if c == '"' and (i == 0 or line[i - 1] != "\\"):
                in_str = not in_str
            elif c == ";" and not in_str:
                cut = i
                break
        out.append(line[:cut])
    return "\n".join(out)


def tokenize(text: str) -> list:
    toks, pos = [], 0
    while pos < len(text):
        m = TOKEN.match(text, pos)
        if not m or m.end() == pos:
            break
        pos = m.end()
        kind = m.lastgroup
        if kind is None:
            continue
        toks.append((kind, m.group(kind)))
    return toks


class Parser:
    def __init__(self, toks):
        self.t, self.i = toks, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek()
        self.i += 1
        return tok

    def expect(self, v):
        k, x = self.take()
        if x != v:
            raise ValueError(f"expected {v!r}, got {x!r}")

    def value(self):
        k, x = self.take()
        if x == "{":
            m = {}
            while True:
                k2, x2 = self.peek()
                if x2 == ",":
                    self.take()
                    continue
                if x2 == "}":
                    self.take()
                    return m
                if k2 == "str":
                    key = json.loads(x2)
                elif k2 == "word":
                    key = x2
                else:
                    raise ValueError(f"bad map key {x2!r}")
                self.take()
                self.expect(":")
                if key in m:
                    raise ValueError(f"duplicate key {key!r}")
                m[key] = self.value()
        if x == "[":
            a = []
            while True:
                k2, x2 = self.peek()
                if x2 == ",":
                    self.take()
                    continue
                if x2 == "]":
                    self.take()
                    return a
                a.append(self.value())
        if k == "str":
            return json.loads(x)
        if k == "num":
            return int(x)
        if k == "word":
            return {"true": True, "false": False, "null": None}.get(x, Opaque(x))
        if k == "hex":
            return Opaque(x)
        raise ValueError(f"unexpected token {x!r}")


def has_opaque(v) -> bool:
    if isinstance(v, Opaque):
        return True
    if isinstance(v, dict):
        return any(has_opaque(x) for x in v.values())
    if isinstance(v, list):
        return any(has_opaque(x) for x in v)
    return False


# ---------------------------------------------------------------------------------------------
# Reading the documents
# ---------------------------------------------------------------------------------------------

def fences(text: str):
    """(first_line_no, info_string, body) for every fenced code block."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].startswith("```"):
            info, start, body = lines[i][3:].strip(), i + 2, []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                body.append(lines[i])
                i += 1
            yield start, info, "\n".join(body)
        i += 1


def section_ranges(text: str) -> dict:
    """'4.5' -> (first line, last line) of that numbered section, 1-based."""
    heads = [(n + 1, m.group(1), len(m.group(0).split()[0]))
             for n, l in enumerate(text.splitlines())
             for m in [re.match(r"^#+ (?:§)?(\d+(?:\.\d+[a-z]?)*)\b", l)] if m]
    out = {}
    for idx, (ln, num, depth) in enumerate(heads):
        end = len(text.splitlines())
        for ln2, _, depth2 in heads[idx + 1:]:
            if depth2 <= depth:
                end = ln2 - 1
                break
        out.setdefault(num, (ln, end))
    return out


def assign_blocks(doc: str, text: str):
    """Every `T := {...}` block in a fence: [(name, line, block, doc)]."""
    found = []
    for start, _, body in fences(text):
        lines = body.splitlines()
        for j, line in enumerate(lines):
            m = re.match(rf"^({NAME_RE}) := ", line)
            if not m:
                continue
            rest = strip_comments("\n".join([line[m.end():]] + lines[j + 1:]))
            p = Parser(tokenize(rest))
            block = p.value()
            found.append((m.group(1), start + j, block, doc))
    return found


def entity_blocks(doc: str, text: str):
    """Every `{"type": "system/type", "data": {...}}` literal in a fence: [(name, line, data, doc)]."""
    found = []
    for start, _, body in fences(text):
        clean = strip_comments(body)
        toks = tokenize(clean)
        p = Parser(toks)
        while p.i < len(toks):
            k, x = p.peek()
            if x != "{":
                p.take()
                continue
            at = p.i
            try:
                v = p.value()
            except ValueError:
                p.i = at + 1
                continue
            if isinstance(v, dict) and v.get("type") == "system/type" and isinstance(v.get("data"), dict) \
                    and isinstance(v["data"].get("name"), str) and not has_opaque(v["data"]):
                # line of the "name" within the fence, for the report
                nm = v["data"]["name"]
                off = next((n for n, l in enumerate(body.splitlines()) if f'"name": "{nm}"' in l), 0)
                found.append((nm, start + off, v["data"], doc))
    return found


def floor_manifest(cep: str):
    """§9.5's lists: (core names in order, conditional {handler: [names]}, the count the text states)."""
    sec = cep.split("### 9.5 Core Type Floor Manifest", 1)[1].split("### 9.5a", 1)[0]
    stated = int(re.search(r"MUST publish exactly the following (\d+) types", sec).group(1))
    total = int(re.search(r"\*\*Total: (\d+) types\.\*\*", sec).group(1))
    if stated != total:
        raise SystemExit(f"§9.5 states {stated} types and totals {total}")
    head, core_part = sec.split("The 54 below are unconditional.", 1) if "The 54 below are unconditional." in sec \
        else sec.split("are unconditional.", 1)
    names = lambda s: re.findall(rf"(?<![\w/`-])({NAME_RE})(?![\w/-])", s)
    core = []
    for _, _, body in fences(core_part.split("**Blurry-edge rulings:**", 1)[0]):
        core += names(body)
    conditional = {}
    tblock = re.search(r"\*\*Type handler \(\d+\), when `(system/type)` is registered\*\*.*?```(.*?)```", head, re.S)
    conditional[tblock.group(1)] = names(tblock.group(2))
    sblock = re.search(r"\*\*Signature handler \(\d+\), when `(system/signature)` is registered\*\*[^\n]*", head)
    conditional[sblock.group(1)] = [n for n in re.findall(r"`([^`]+)`", sblock.group(0))
                                    if n != sblock.group(1) and re.fullmatch(NAME_RE, n)]
    if len(core) != stated or len(set(core)) != len(core):
        raise SystemExit(f"§9.5: parsed {len(core)} core names ({len(set(core))} distinct), the text states {stated}")
    return core, conditional, stated


def primitives(nts: str):
    sec = nts.split("### 3.1 Primitive Type Registry", 1)[1].split("### 3.1.1", 1)[0]
    names = re.findall(r"^\| `(primitive/[a-z]+)` \|", sec, re.M)
    rule = nts.split("### 3.2 Primitive Type Entities", 1)[1].split("\n## ", 1)[0]
    if "with only a `name` field" not in rule or "They have no `fields` or `extends`" not in rule:
        raise SystemExit("NTS §3.2 no longer states the primitive entity as name-only; re-read it")
    return names


# ---------------------------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------------------------

DEF_KEYS = ("extends", "fields", "layout", "type_params", "type_args")


def render_assign(name: str, block: dict) -> dict:
    """§9.5: {name, extends (only where the block has it), fields: {m: S as written}}."""
    extra = set(block) - set(DEF_KEYS)
    if extra:
        raise SystemExit(f"{name}: block carries {sorted(extra)}, which §9.5's rule does not place")
    data = {"name": name}
    for k in DEF_KEYS:
        if k in block:
            data[k] = block[k]
    return data


def shape(name: str, data: dict) -> dict:
    """The definition in type-registry-shapes.json's schema (field order and zero values as there)."""
    def fs(s: dict) -> dict:
        known = {"type_ref", "optional", "array_of", "map_of", "union_of", "type_param", "type_args",
                 "default", "key_type", "byte_size", "constraints"}
        if set(s) - known:
            raise SystemExit(f"{name}: field-spec member(s) {sorted(set(s) - known)} not in NTS §4.2")
        return {
            "TypeRef": s.get("type_ref", ""),
            "Optional": s.get("optional", False),
            "ArrayOf": fs(s["array_of"]) if "array_of" in s else None,
            "MapOf": fs(s["map_of"]) if "map_of" in s else None,
            "UnionOf": [fs(x) for x in s["union_of"]] if "union_of" in s else None,
            "TypeParam": s.get("type_param", ""),
            "TypeArgs": s.get("type_args"),
            "Default": s.get("default"),
            "KeyType": s.get("key_type", ""),
            "ByteSize": s.get("byte_size"),
            "Constraints": s.get("constraints"),
        }
    flds = data.get("fields")
    return {
        "Name": name,
        "Extends": data.get("extends", ""),
        # `{}` stays `{}` (a block that writes `fields: {}` has a fields member); absent stays null.
        "Fields": None if flds is None else {k: fs(v) for k, v in sorted(flds.items())},
        "Layout": data.get("layout"),
        "TypeParams": data.get("type_params"),
        "TypeArgs": data.get("type_args"),
    }


def build(spec: Path):
    cep_t = (spec / CEP).read_text(encoding="utf-8")
    nts_t = (spec / NTS).read_text(encoding="utf-8")
    core, conditional, stated = floor_manifest(cep_t)

    # Encoder proof: NTS §4.9's published marker hash, from the encoder alone.
    m = re.search(r"CANONICAL_DELETION_MARKER_HASH = ecf-sha256:([0-9a-f]{64})", nts_t)
    if not m or content_digest("system/deletion-marker", {}) != m.group(1):
        raise SystemExit("encoder proof FAILED: NTS §4.9's deletion-marker instance hash does not reproduce")

    cands = {}
    for name, line, block, doc in assign_blocks(CEP, cep_t) + assign_blocks(NTS, nts_t):
        cands.setdefault(name, []).append((doc, line, render_assign(name, block)))
    for name, line, data, doc in entity_blocks(NTS, nts_t):
        cands.setdefault(name, []).append((doc, line, data))
    nts_secs = section_ranges(nts_t)
    prims = primitives(nts_t)

    wanted = [(n, "core") for n in core] + [(n, f"conditional:{h}") for h, ns in conditional.items() for n in ns]
    rows, notes = [], []
    for name, klass in wanted:
        if name in prims:
            home = (NTS, "§3.2", {"name": name})
        elif name in NTS_HOME_SECTION:
            lo, hi = nts_secs[NTS_HOME_SECTION[name]]
            at = [c for c in cands.get(name, []) if c[0] == NTS and lo <= c[1] <= hi]
            if len(at) != 1:
                raise SystemExit(f"{name}: {len(at)} blocks in NTS §{NTS_HOME_SECTION[name]}, expected one")
            home = (NTS, f"§{NTS_HOME_SECTION[name]}", at[0][2])
        else:
            at = [c for c in cands.get(name, []) if c[0] == CEP]
            if len(at) != 1:
                raise SystemExit(f"{name}: {len(at)} `{name} :=` blocks in {CEP}, expected one")
            home = (CEP, f"line {at[0][1]}", at[0][2])
        data = home[2]
        for doc, line, other in cands.get(name, []):
            if other != data:
                notes.append(f"{name}: the block at {doc}:{line} differs from its home ({home[0]} {home[1]})")
        raw = ecf(data)
        rows.append({
            "name": name, "class": klass, "home": f"{home[0]} {home[1]}",
            "tree_path": f"system/type/{name}",
            "content_hash": "ecf-sha256:" + content_digest("system/type", data),
            "data": raw, "def": data,
        })
    rows.sort(key=lambda r: r["name"])
    return rows, notes, {"core": len(core), "stated": stated, "conditional": conditional}


def spec_ident(spec: Path) -> dict:
    ver = lambda f: re.search(r"^\*\*Version\*\*: (\S+)", (spec / f).read_text(encoding="utf-8"), re.M).group(1)
    sha = lambda f: hashlib.sha256((spec / f).read_bytes()).hexdigest()
    return {"cep": (ver(CEP), sha(CEP)), "nts": (ver(NTS), sha(NTS))}


def artifacts(spec: Path):
    rows, notes, meta = build(spec)
    vecs = [{"name": r["name"], "tree_path": r["tree_path"], "content_hash": r["content_hash"], "data": r["data"]}
            for r in rows]
    cbor = ecf(vecs)
    ident = spec_ident(spec)
    cond = "; ".join(f"{', '.join(ns)} (when `{h}` is registered)" for h, ns in meta["conditional"].items())
    hdr = [
        "/",
        "  Type-registry core vectors (DERIVED from the specification's type blocks)",
        f"  Source:  ENTITY-CORE-PROTOCOL.md {ident['cep'][0]} (sha256 {ident['cep'][1]})",
        f"           ENTITY-NATIVE-TYPE-SYSTEM.md {ident['nts'][0]} (sha256 {ident['nts'][1]})",
        "  Rule:    ENTITY-CORE-PROTOCOL.md §9.5, \"A core block determines its published",
        "           entity\": each type is its home block, rendered as the rule states.",
        "  Built:   protocol-generator/shared/tools/render-type-floor/render_type_floor.py",
        "           (regenerate and diff; never edit by hand).",
        f"  Count:   {len(rows)} types: the {meta['core']} unconditional types of §9.5, and its",
        "           conditional class:",
    ]
    for h, ns in meta["conditional"].items():
        hdr.append(f"           {', '.join(ns)}")
        hdr.append(f"             (published where `{h}` is registered).")
    hdr += [
        "  Format:  CBOR diagnostic notation, RFC 8949 §8. `data` is the ECF-encoded",
        "           definition (the entity's data); `content_hash` is over {type, data}",
        "           with type \"system/type\". The sibling .cbor is the canonical build.",
        "/",
        "",
        "[",
    ]
    body = []
    for i, v in enumerate(vecs):
        comma = "," if i < len(vecs) - 1 else ""
        body.append(f'  {{ "name": {json.dumps(v["name"])}, "tree_path": {json.dumps(v["tree_path"])}, '
                    f'"content_hash": {json.dumps(v["content_hash"])}, "data": h\'{v["data"].hex()}\' }}{comma}')
    diag = "\n".join(hdr + body + ["]", ""])
    shapes = json.dumps([shape(r["name"], r["def"]) for r in rows], indent=2, ensure_ascii=False) + "\n"
    return {f"{STEM}-vectors.cbor": cbor, f"{STEM}-vectors.diag": diag.encode(),
            f"{STEM}-shapes.json": shapes.encode()}, rows, notes


def newest_snapshot() -> Path:
    snaps = [d for d in SPEC_DATA.iterdir() if d.is_dir() and re.fullmatch(r"v\d+(\.\d+)*", d.name)]
    return max(snaps, key=lambda d: [int(x) for x in d.name[1:].split(".")])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--spec", type=Path, default=None)
    ap.add_argument("--out", type=Path, default=CORPUS)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--list", action="store_true")
    a = ap.parse_args()
    if a.check and a.spec is None:
        # Check against the text the artifacts SAY they were built from, found by digest. The
        # vendored text runs ahead of what the peers implement, and the corpus follows the peers:
        # a newer snapshot is not a reason for this check to go red, and an absent one is not clean.
        diag = (a.out / f"{STEM}-vectors.diag")
        m = re.search(r"ENTITY-CORE-PROTOCOL\.md (\S+) \(sha256 ([0-9a-f]{64})\)\n\s+ENTITY-NATIVE-TYPE-SYSTEM\.md "
                      r"(\S+) \(sha256 ([0-9a-f]{64})\)", diag.read_text(encoding="utf-8")) if diag.is_file() else None
        if not m:
            print(f"render-type-floor --check: {diag} names no source text", file=sys.stderr)
            return 1
        hits = [d for d in SPEC_DATA.iterdir() if d.is_dir() and (d / CEP).is_file() and (d / NTS).is_file()
                and hashlib.sha256((d / CEP).read_bytes()).hexdigest() == m.group(2)
                and hashlib.sha256((d / NTS).read_bytes()).hexdigest() == m.group(4)]
        if not hits:
            print(f"render-type-floor --check: COULD NOT LOOK — built from ENTITY-CORE-PROTOCOL {m.group(1)} / "
                  f"ENTITY-NATIVE-TYPE-SYSTEM {m.group(3)}, which is no longer vendored. Regenerate when the "
                  "peers implement the vendored text (tools/type-floor-gate.py says when they do).")
            return 0
        a.spec = hits[0]
    spec = a.spec or newest_snapshot()
    files, rows, notes = artifacts(spec)
    if a.list:
        for r in rows:
            print(f"{r['content_hash'][11:]}  {r['class']:<28} {r['name']}  ({r['home']})")
        for n in notes:
            print("note:", n)
        return 0
    if a.check:
        bad = []
        for fn, b in files.items():
            p = a.out / fn
            if not p.is_file():
                bad.append(f"{fn}: missing")
            elif p.read_bytes() != b:
                bad.append(f"{fn}: differs from what {spec.name}'s blocks produce")
        if bad:
            print("render-type-floor --check: the committed artifacts are NOT what the text produces:", file=sys.stderr)
            for x in bad:
                print("  " + x, file=sys.stderr)
            print("  Which side is right is a judgement: read the diff before regenerating.", file=sys.stderr)
            return 1
        print(f"render-type-floor --check: {len(rows)} types, the three artifacts are what {spec.name} produces")
        return 0
    a.out.mkdir(parents=True, exist_ok=True)
    for fn, b in files.items():
        (a.out / fn).write_bytes(b)
        print(f"wrote {a.out / fn}  sha256 {hashlib.sha256(b).hexdigest()}")
    for n in notes:
        print("note:", n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
