#!/usr/bin/env python3
"""s3-gate — every tier-M1 peer carries a GREEN S3 smoke run taken at its CURRENT tree and the pinned oracle.

WHY THIS EXISTS. haskell's S3 smoke (`run-s3.sh`) was red 11 of 24 for five days (2026-11-27 → 12-02) and
nothing noticed: `938afd6f` changed the peer (renew cancels the token it replaces), the smoke kept presenting
the cancelled token, and the sign-off set (census, restart probe, interop) never runs S3. Memory recorded it as
prose (HARNESSES-AND-AXES, the fresh-mint entry), which by AGENTS.md's own rule is theater. Arch made it part of
the sign-off (`-02-i` §3: "make your smoke-test runner part of that sign-off; it is your gate to own").

WHY THE TREE AND NOT ONLY THE PIN. kprobe-gate keys on the oracle commit because a restart result moves when
the oracle does. haskell's S3 broke on a CODE change with the pin standing still, so a pin-keyed gate would
have stayed green through all five days. The report therefore records a digest of the peer's tracked files
(working-tree content, `status/` excluded — the report lives there) and the gate fails when it moves.

WHAT IT CHECKS (GATING), for every peer whose tier in tools/peer-tiers.tsv is M1:
  1. protocol-generator/<peer>/status/S3-REPORT.json exists (written only by
     `tools/run-axis-sweep.sh s3 --to-status <peers>`, never by hand);
  2. its `result` is GREEN (run-s3.sh exited 0);
  3. its `oracle_commit` is the `commit` in tools/oracle-pin.env (S3 runs against the reference peer);
  4. its `tree_digest` is the peer's tree as it is now — any change to the peer since the run fails here.
     The tree includes the peer's DECLARED out-of-tree inputs (`[build] external_inputs` in its profile.toml).

AND, FOR EVERY PEER (not only M1): 5. every C-ABI component a peer's files name (`ffi-generator/c-abi/<component>/…`,
prose `*.md` and status/ excepted) lies under one of its declared `external_inputs`.

WHY 4's INPUTS AND 5 (2026-12-09). go, haskell, lean and ocaml compile or link C-ABI sources from
`ffi-generator/` (c's `ecs_session.c` `#include`s `session.c`; lean links the Rust implementation), so a change there
moved what those peers run while their S3 records, keyed on `protocol-generator/<peer>/` alone, kept reading current.
Declared rather than derived so the input set is reviewable; 5 makes the declaration complete, because a declaration
with no check is the same gap with a file attached. A bare `ffi-generator/c-abi` (a comment, a CI path) names no
component and is not an input.

  python3 tools/s3-gate.py
  python3 tools/s3-gate.py --self-test
  python3 tools/s3-gate.py --record <peer> <rc> <seconds> <log>   # the sweep's writer
"""
import datetime
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = "S3-REPORT.json"


def pin_commit(root):
    for line in (root / "tools" / "oracle-pin.env").read_text().splitlines():
        m = re.match(r"^commit\s*=\s*([0-9a-f]{7,40})", line)
        if m:
            return m.group(1)
    return None


def m1_peers(root):
    out = []
    for line in (root / "tools" / "peer-tiers.tsv").read_text().splitlines():
        if not line or line.startswith("#") or line.startswith("peer\t"):
            continue
        f = line.split("\t")
        if len(f) >= 2 and f[1] == "M1":
            out.append(f[0])
    return out


CABI_REF = re.compile(r"ffi-generator/c-abi/[A-Za-z0-9_.\-/]+")


def external_inputs(root, peer):
    """The repo-relative paths outside protocol-generator/<peer>/ that the peer's build reads, as it declares them."""
    import tomllib
    prof = root / "protocol-generator" / peer / "profile.toml"
    if not prof.is_file():
        return []
    v = tomllib.loads(prof.read_text()).get("build", {}).get("external_inputs", [])
    return [x.rstrip("/") for x in v]


def peer_files(root, base):
    r = subprocess.run(["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard",
                        "--", base], capture_output=True, check=True)
    return sorted(p for p in r.stdout.decode().split("\0") if p)


def undeclared_cabi(root, peer):
    """Check 5: each C-ABI component the peer's files name, resolved to its longest existing path, that no declared
    input covers. Returns [(reference, file)]."""
    base = f"protocol-generator/{peer}/"
    decl = external_inputs(root, peer)
    out = []
    for rel in peer_files(root, base):
        if rel.startswith(base + "status/") or rel.endswith(".md"):
            continue
        f = root / rel
        if not f.is_file():
            continue
        for m in set(CABI_REF.findall(f.read_text(errors="ignore"))):
            segs = m.rstrip("./-").split("/")
            while len(segs) > 3 and not (root / "/".join(segs)).exists():
                segs.pop()
            ref = "/".join(segs)
            if len(segs) < 3 or not (root / ref).exists():
                continue
            if not any(ref == d or ref.startswith(d + "/") for d in decl):
                out.append((ref, rel))
    return sorted(set(out))


def all_peers(root):
    return sorted(p.parent.name for p in (root / "protocol-generator").glob("*/profile.toml"))


def tree_digest(root, peer):
    """sha256 over (path, content) of every file under the peer that git does not ignore — tracked or not —
    status/ excluded, as on disk now. Untracked files count because a new test written before S3 runs and
    committed after it is the same tree: keyed on tracked files only, committing it moved the digest with no
    content change (2026-12-02, four of five M1 peers on their DRAFT 5 commits)."""
    base = f"protocol-generator/{peer}/"
    # README.md opens with a line GENERATED from status/ (tools/readme-status.py), so it moves with every
    # census exactly as status/ does, and prose cannot change a smoke result (2026-12-21).
    rels = [r for r in peer_files(root, base) if not r.startswith(base + "status/") and r != base + "README.md"]
    for d in external_inputs(root, peer):  # declared out-of-tree inputs (check 5 keeps the list complete)
        rels += peer_files(root, d + "/") if (root / d).is_dir() else [d]
    h = hashlib.sha256()
    for rel in sorted(set(rels)):
        f = root / rel
        h.update(rel.encode() + b"\0")
        h.update(hashlib.sha256(f.read_bytes()).digest() if f.is_file() else b"<absent>")
    return h.hexdigest()


def check(root):
    errs = []
    pin = pin_commit(root)
    if not pin:
        return ["tools/oracle-pin.env has no commit line"]
    for p in m1_peers(root):
        rp = root / "protocol-generator" / p / "status" / REPORT
        fix = f"run tools/run-axis-sweep.sh s3 --to-status {p}"
        if not rp.exists():
            errs.append(f"{p}: no status/{REPORT} — {fix}")
            continue
        try:
            d = json.loads(rp.read_text())
        except ValueError as e:
            errs.append(f"{p}: {REPORT} does not parse: {e}")
            continue
        if d.get("result") != "GREEN":
            errs.append(f"{p}: S3 is {d.get('result')} (rc={d.get('rc')}) — fix the peer or its smoke, then {fix}")
        if d.get("oracle_commit") != pin:
            errs.append(f"{p}: S3 taken at oracle {d.get('oracle_commit')}, pin is {pin} — {fix}")
        if d.get("tree_digest") != tree_digest(root, p):
            errs.append(f"{p}: the peer's tree moved since S3 ran ({str(d.get('tree_digest'))[:12]}…) — {fix}")
    for p in all_peers(root):
        for ref, rel in undeclared_cabi(root, p):
            errs.append(f"{p}: {rel} names {ref}, which no `[build] external_inputs` entry in its profile.toml covers"
                        " — declare it, or a change there leaves this peer's recorded results looking current")
    return errs


def record(root, peer, rc, secs, log):
    # rc=125 is podman refusing to create the container (image absent, runtime
    # down): a could-not-look, never a peer verdict. Writing RED here would
    # overwrite a real measurement with a statement about this host. The
    # sweep reports it as NOT-RUN; the last measured report stands.
    if int(rc) == 125:
        print(f"s3-gate: {peer}: container could not be created (rc=125) — "
              "not recorded; the existing report stands", file=sys.stderr)
        return 0
    tail = []
    lp = Path(log)
    if lp.exists():
        tail = [l for l in lp.read_text(errors="replace").splitlines() if l.strip()][-3:]
    rep = {
        "peer": peer,
        "axis": "s3",
        "result": "GREEN" if int(rc) == 0 else "RED",
        "rc": int(rc),
        "seconds": int(secs),
        "oracle_commit": pin_commit(root),
        "tree_digest": tree_digest(root, peer),
        "taken_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "log_tail": tail,
    }
    out = root / "protocol-generator" / peer / "status" / REPORT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rep, indent=2) + "\n")
    return 0


def self_test():
    def tree(report_for):
        t = Path(tempfile.mkdtemp())
        subprocess.run(["git", "init", "-q", str(t)], check=True)
        (t / "tools").mkdir()
        (t / "tools" / "oracle-pin.env").write_text("ref = abc1234\ncommit = abc1234\n")
        (t / "tools" / "peer-tiers.tsv").write_text("# x\npeer\ttier\ngo\tM1\tx\nc\tM2\tx\n")
        src = t / "protocol-generator" / "go" / "src"
        src.mkdir(parents=True)
        (src / "a.go").write_text("package a\n")
        (src / "cabi.c").write_text('#include "../../../ffi-generator/c-abi/impl-c/src/session.c"\n')
        (t / "protocol-generator" / "go" / "profile.toml").write_text(
            '[build]\nexternal_inputs = ["ffi-generator/c-abi/impl-c"]\n')
        cabi = t / "ffi-generator" / "c-abi" / "impl-c" / "src"
        cabi.mkdir(parents=True)
        (cabi / "session.c").write_text("int s;\n")
        (t / "ffi-generator" / "c-abi" / "impl-rust").mkdir()
        (t / "ffi-generator" / "c-abi" / "impl-rust" / "lib.rs").write_text("\n")
        (t / "protocol-generator" / "go" / "status").mkdir()
        subprocess.run(["git", "-C", str(t), "add", "-A"], check=True)
        if report_for is not None:
            rep = {"result": "GREEN", "rc": 0, "oracle_commit": "abc1234", "tree_digest": tree_digest(t, "go")}
            rep = report_for(rep, t)
            if rep is not None:
                (t / "protocol-generator" / "go" / "status" / REPORT).write_text(json.dumps(rep))
        return t
    ok = lambda r, t: r
    assert check(tree(ok)) == [], check(tree(ok))

    def edited_after(r, t):  # the haskell shape: the peer changes, S3 is not re-run
        (t / "protocol-generator" / "go" / "src" / "a.go").write_text("package a // changed\n")
        return r

    def status_only(r, t):  # a status/ edit (the report itself, a census) does not invalidate S3
        (t / "protocol-generator" / "go" / "status" / "CONFORMANCE-REPORT.md").write_text("x\n")
        subprocess.run(["git", "-C", str(t), "add", "-A"], check=True)
        return r
    assert check(tree(status_only)) == [], check(tree(status_only))

    def readme_only(r, t):  # the generated README line moves with every census; it does not invalidate S3
        (t / "protocol-generator" / "go" / "README.md").write_text("# go\nchanged\n")
        subprocess.run(["git", "-C", str(t), "add", "-A"], check=True)
        return r
    assert check(tree(readme_only)) == [], check(tree(readme_only))

    def untracked_then_tracked(r, t):  # a file new at the run and committed after it is not a moved tree
        (t / "protocol-generator" / "go" / "src" / "b_test.go").write_text("package a\n")
        r = {**r, "tree_digest": tree_digest(t, "go")}
        subprocess.run(["git", "-C", str(t), "add", "-A"], check=True)
        return r
    assert check(tree(untracked_then_tracked)) == [], check(tree(untracked_then_tracked))

    def new_file_after(r, t):  # but a file that appears after the run is
        (t / "protocol-generator" / "go" / "src" / "c.go").write_text("package a\n")
        return r
    def cabi_edited_after(r, t):  # the gap this closes: only the declared C-ABI input moves
        (t / "ffi-generator" / "c-abi" / "impl-c" / "src" / "session.c").write_text("int s; // changed\n")
        return r

    def undeclared_reference(r, t):  # a peer names a component it does not declare (here a second one)
        (t / "protocol-generator" / "go" / "src" / "b.c").write_text("/* links ffi-generator/c-abi/impl-rust/lib.rs */\n")
        return {**r, "tree_digest": tree_digest(t, "go")}

    def bare_cabi_and_prose(r, t):  # a bare c-abi mention, and prose, name no input: clean
        (t / "protocol-generator" / "go" / "src" / "c.c").write_text("/* see ffi-generator/c-abi. */\n")
        (t / "protocol-generator" / "go" / "NOTES.md").write_text("ffi-generator/c-abi/impl-rust/lib.rs\n")
        return {**r, "tree_digest": tree_digest(t, "go")}
    assert check(tree(bare_cabi_and_prose)) == [], check(tree(bare_cabi_and_prose))

    plants = {
        "missing report": None,
        "a declared C-ABI input moved after the run": cabi_edited_after,
        "an undeclared C-ABI component": undeclared_reference,
        "red": lambda r, t: {**r, "result": "RED", "rc": 1},
        "stale pin": lambda r, t: {**r, "oracle_commit": "0000000"},
        "tree moved after the run": edited_after,
        "a file added after the run": new_file_after,
        "no digest": lambda r, t: {k: v for k, v in r.items() if k != "tree_digest"},
    }
    for name, fn in plants.items():
        assert check(tree(fn)), f"plant '{name}' was not caught"

    # A could-not-look (rc=125) must leave a GREEN report untouched; a real
    # failure (rc=1) must overwrite it with RED.
    t = tree(ok)
    rp = t / "protocol-generator" / "go" / "status" / REPORT
    before = rp.read_text()
    record(t, "go", 125, 0, t / "absent.log")
    assert rp.read_text() == before, "rc=125 overwrote a measured report"
    record(t, "go", 1, 0, t / "absent.log")
    assert json.loads(rp.read_text())["result"] == "RED", "rc=1 was not recorded RED"
    print(f"s3-gate self-test: control clean (a status/-only edit, committing a file present at the run, a bare c-abi mention and prose stay clean), {len(plants)} plants caught, rc=125 not recorded")
    return 0


def main():
    if "--self-test" in sys.argv:
        return self_test()
    if len(sys.argv) == 6 and sys.argv[1] == "--record":
        return record(ROOT, *sys.argv[2:])
    errs = check(ROOT)
    for e in errs:
        print("s3-gate: " + e, file=sys.stderr)
    if errs:
        return 1
    print(f"lint: s3-gate — {len(m1_peers(ROOT))} M1 peers carry a GREEN S3 smoke at their current tree and the pinned oracle")
    return 0


if __name__ == "__main__":
    sys.exit(main())
