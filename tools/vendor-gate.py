#!/usr/bin/env python3
"""vendor-gate — the two vendored corpora are still COPIES, and the published pins are still TRUE.

WHY THIS EXISTS. `ecf-conformance/` and `crypto-agility/` under protocol-generator/shared/test-vectors/
are byte-for-byte copies of entity-core-protocol `specs/test-vectors/`. Nothing checked that they
stayed copies: by 2026-12-08 ours lacked `envelope-name-vectors.{cbor,diag}` (added upstream seven weeks
earlier) and two prose files had drifted, and keystone told the spec's authors a known answer "is in no
shared corpus" by searching its own stale copy (register F353; memory ORACLE-AND-PINS, the negative-claim
rule, ratified 2026-12-09 with this gate as its enforcement point).

TWO CHECKS.
  1. pins (offline, always enforced): every row of the README's *Current pins* table names a file whose
     sha256 on disk is the digest the table publishes.
  2. copies (needs the sibling): every file under each vendored corpus equals the source's file at the
     ref the newest spec snapshot's MANIFEST.md records (`Source ref | **`dev` @ `<sha>`**`), and the two
     directories hold the same set of names — a file missing HERE is the F353 failure.
     A clean clone has no sibling: that prints COULD NOT LOOK and passes, because blocking every adopter's
     lint on a repository they do not have is wrong; `--strict` makes it a failure (use it before a
     release and after any re-vendor). Could not look is never reported as clean.

USAGE tools/vendor-gate.py [--quiet] [--strict] [--self-test]
  VENDOR_GATE_SOURCE=<path to an entity-core-protocol checkout>  (default ../entity-core-protocol)
"""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

VENDORED = ("ecf-conformance", "crypto-agility")
TV = Path("protocol-generator/shared/test-vectors")
SPEC_DATA = Path("protocol-generator/shared/spec-data")
PIN_ROW = re.compile(r"^\| `([^`]+)` \| `([0-9a-f]{64})` \|\s*$")
SOURCE_REF = re.compile(r"\| Source ref \| \*\*`[^`]+` @ `([0-9a-f]{7,40})`\*\*")


def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def check_pins(root: Path) -> list[str]:
    errs = []
    readme = root / TV / "README.md"
    text = readme.read_text()
    sec = text.split("## Current pins", 1)
    if len(sec) < 2:
        return [f"{readme}: no '## Current pins' section"]
    body = sec[1].split("\n## ", 1)[0]
    rows = [PIN_ROW.match(l) for l in body.splitlines()]
    rows = [m for m in rows if m]
    if not rows:
        return [f"{readme}: the Current pins table has no rows"]
    for m in rows:
        f = root / TV / m.group(1)
        if not f.is_file():
            errs.append(f"pin names {m.group(1)}, which does not exist")
        elif sha(f) != m.group(2):
            errs.append(f"{m.group(1)}: on disk {sha(f)[:12]}…, the README publishes {m.group(2)[:12]}…")
    for name in VENDORED:
        for f in sorted((root / TV / name).iterdir()):
            if f.suffix in (".cbor", ".diag") and not any(m.group(1) == f"{name}/{f.name}" for m in rows):
                errs.append(f"{name}/{f.name} is vendored and has no row in Current pins")
    return errs


def source_ref(root: Path) -> str | None:
    snaps = sorted((d for d in (root / SPEC_DATA).iterdir() if d.is_dir() and d.name.startswith("v")),
                   key=lambda d: [int(x) for x in d.name[1:].split(".")])
    m = SOURCE_REF.search((snaps[-1] / "MANIFEST.md").read_text()) if snaps else None
    return m.group(1) if m else None


def git(src: Path, *args: str) -> tuple[int, bytes]:
    r = subprocess.run(["git", "-C", str(src), *args], capture_output=True)
    return r.returncode, r.stdout


def check_copies(root: Path, src: Path) -> tuple[list[str], str | None]:
    """(errors, could-not-look reason)."""
    ref = source_ref(root)
    if not ref:
        return [f"the newest snapshot's MANIFEST.md records no 'Source ref' commit"], None
    if not (src / ".git").exists():
        return [], f"no source checkout at {src}"
    if git(src, "cat-file", "-e", f"{ref}^{{commit}}")[0] != 0:
        return [], f"the source checkout lacks {ref} (fetch it)"
    errs = []
    for name in VENDORED:
        rc, out = git(src, "ls-tree", "-r", "--name-only", ref, f"specs/test-vectors/{name}/")
        theirs = {Path(p).name for p in out.decode().split()} if rc == 0 else set()
        ours = {f.name for f in (root / TV / name).iterdir() if f.is_file()}
        for n in sorted(theirs - ours):
            errs.append(f"{name}/{n}: in the source at {ref}, MISSING here")
        for n in sorted(ours - theirs):
            errs.append(f"{name}/{n}: here, absent from the source at {ref}")
        for n in sorted(ours & theirs):
            _, blob = git(src, "show", f"{ref}:specs/test-vectors/{name}/{n}")
            if blob != (root / TV / name / n).read_bytes():
                errs.append(f"{name}/{n}: differs from the source at {ref}")
    return errs, None


def run(root: Path, src: Path, strict: bool, quiet: bool) -> int:
    errs = check_pins(root)
    cerrs, cannot = check_copies(root, src)
    errs += cerrs
    for e in errs:
        print(f"vendor-gate: FAIL — {e}", file=sys.stderr)
    if cannot:
        print(f"vendor-gate: COULD NOT LOOK — {cannot}; the copies are unchecked, NOT clean"
              + (" (--strict: failing)" if strict else ""), file=sys.stderr)
        if strict:
            return 2
    if errs:
        return 1
    if not quiet:
        print("vendor-gate: PASS — every published pin matches its file"
              + ("" if cannot else ", and both vendored corpora equal their source at the pinned ref"))
    return 0


def self_test() -> int:
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        src, me = d / "protocol", d / "keystone"
        sv = src / "specs/test-vectors"
        for name in VENDORED:
            (sv / name).mkdir(parents=True)
            (sv / name / "a-vectors.cbor").write_bytes(name.encode())
            (sv / name / "CHANGELOG.md").write_text("log\n")
        subprocess.run(["git", "init", "-q", str(src)], check=True)
        subprocess.run(["git", "-C", str(src), "add", "."], check=True)
        subprocess.run(["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "-qm", "x"], check=True)
        ref = git(src, "rev-parse", "HEAD")[1].decode().strip()
        (me / SPEC_DATA / "v0.8.4.11").mkdir(parents=True)
        (me / SPEC_DATA / "v0.8.4.11/MANIFEST.md").write_text(f"| Source ref | **`dev` @ `{ref[:7]}`** |\n")
        rows = []
        for name in VENDORED:
            (me / TV / name).mkdir(parents=True)
            for f in (sv / name).iterdir():
                (me / TV / name / f.name).write_bytes(f.read_bytes())
            rows.append(f"| `{name}/a-vectors.cbor` | `{sha(me / TV / name / 'a-vectors.cbor')}` |")
        readme = me / TV / "README.md"
        readme.write_text("# x\n\n## Current pins\n\n| Artifact | sha256 |\n|---|---|\n" + "\n".join(rows) + "\n\n## next\n")
        assert run(me, src, False, True) == 0, "a faithful copy is clean"
        assert run(me, d / "nowhere", False, True) == 0, "no sibling passes without --strict"
        assert run(me, d / "nowhere", True, True) == 2, "--strict refuses could-not-look"
        (sv / "ecf-conformance/b-vectors.cbor").write_bytes(b"new")
        subprocess.run(["git", "-C", str(src), "add", "."], check=True)
        subprocess.run(["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@t",
                        "commit", "-qm", "y"], check=True)
        assert run(me, src, False, True) == 0, "a file added AFTER the pinned ref is not owed"
        ref2 = git(src, "rev-parse", "HEAD")[1].decode().strip()
        (me / SPEC_DATA / "v0.8.4.11/MANIFEST.md").write_text(f"| Source ref | **`dev` @ `{ref2[:7]}`** |\n")
        assert run(me, src, False, True) == 1, "a file at the pinned ref missing here is the F353 failure"
        (me / TV / "ecf-conformance/b-vectors.cbor").write_bytes(b"new")
        assert run(me, src, False, True) == 1, "a vendored .cbor with no pin row fails"
        readme.write_text(readme.read_text().replace("\n\n## next", f"\n| `ecf-conformance/b-vectors.cbor` | `{sha(me / TV / 'ecf-conformance/b-vectors.cbor')}` |\n\n## next"))
        assert run(me, src, False, True) == 0, "copied and pinned is clean"
        (me / TV / "crypto-agility/CHANGELOG.md").write_text("edited\n")
        assert run(me, src, False, True) == 1, "an edited copy fails"
        (me / TV / "crypto-agility/CHANGELOG.md").write_text("log\n")
        (me / TV / "ecf-conformance/a-vectors.cbor").write_bytes(b"tampered")
        assert run(me, src, False, True) == 1, "a pin that no longer matches its file fails"
    print("vendor-gate self-test: PASS")
    return 0


def main() -> int:
    a = sys.argv[1:]
    if "--self-test" in a:
        return self_test()
    root = Path(__file__).resolve().parent.parent
    src = Path(os.environ.get("VENDOR_GATE_SOURCE", root.parent / "entity-core-protocol"))
    return run(root, src, "--strict" in a, "--quiet" in a)


if __name__ == "__main__":
    sys.exit(main())
