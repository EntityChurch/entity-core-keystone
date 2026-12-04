#!/usr/bin/env python3
"""zlabel-gate — every `podman run` that mounts with `:Z` must also pass `--security-opt label=disable`.

WHY THIS EXISTS
  `:Z` gives a bind mount a PRIVATE SELinux label. When two containers mount the same tree with
  `:Z`, the second one takes the label away from the first mid-run, and the first then fails on a file
  it just wrote ("permission denied", or "cd: ... Not a directory"). It reads as a build failure and is
  not one. `--security-opt label=disable` on the run removes the race.

  Bit us twice, in two shapes: 2026-10-01 (four M1 port workers in parallel; lean's proof step,
  "permission denied") and 2026-10-07 (the C-ABI's two independent builders running the FFI gate's
  `:Z` mounts side by side; "Not a directory"). The memory entry
  (docs/agents/memory/CONTAINERS-AND-BUILD.md) named this gate as the promotion; this is it.

WHAT IT ASSERTS
  It counts, over every tracked shell script and makefile, the `podman run` invocations (backslash
  continuations joined) that mount something `:Z` and do not carry `label=disable`. 108 legacy
  invocations (100 once the FFI gate was fixed) carried the unlabelled form when the gate landed, so it is a RATCHET: the count may
  not exceed CEILING, and when a change lowers it the gate fails until CEILING is lowered to match, so
  the ratchet never silently loosens. New code therefore always carries the flag.

USAGE
  python3 tools/zlabel-gate.py [--quiet] [--list] | --self-test
  exit 0 ok · 1 count above the ceiling, or below it with the ceiling not lowered
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CEILING = 100  # lower this when you fix one; never raise it

ZMOUNT = re.compile(r"""-v\s+\S+:[^\s'"]*\bZ\b""")


def invocations(text):
    """Yield (line_no, joined_command) for every `podman run`, continuations joined."""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        start = i
        cmd = lines[i]
        while cmd.rstrip().endswith("\\") and i + 1 < len(lines):
            i += 1
            cmd = cmd.rstrip()[:-1] + " " + lines[i]
        i += 1
        stripped = cmd.lstrip()
        if stripped.startswith("#"):
            continue
        if "podman run" in cmd:
            yield start + 1, cmd


def offenders_in(text):
    return [(n, c) for n, c in invocations(text) if ZMOUNT.search(c) and "label=disable" not in c]


def tracked_files(root):
    out = subprocess.run(["git", "-C", str(root), "ls-files", "*.sh", "*.mk", "Makefile", "**/Makefile"],
                         capture_output=True, text=True, check=True).stdout.split()
    return sorted(set(out))


def scan(root):
    found = []
    for rel in tracked_files(root):
        p = root / rel
        try:
            text = p.read_text(errors="replace")
        except (FileNotFoundError, IsADirectoryError):
            continue
        for n, _ in offenders_in(text):
            found.append(f"{rel}:{n}")
    return found


def run(quiet=False, show=False):
    found = scan(ROOT)
    n = len(found)
    if show:
        print("\n".join(found))
    if n > CEILING:
        print(f"zlabel-gate: FAIL — {n} `podman run` with a `:Z` mount and no `--security-opt label=disable` "
              f"(ceiling {CEILING}). Add the flag to the new one(s); `--list` names them.", file=sys.stderr)
        return 1
    if n < CEILING:
        print(f"zlabel-gate: FAIL — the count fell to {n}; lower CEILING in tools/zlabel-gate.py from "
              f"{CEILING} to {n} so the ratchet holds.", file=sys.stderr)
        return 1
    if not quiet:
        print(f"zlabel-gate: PASS — {n} unlabelled `:Z` runs, at the ceiling ({CEILING}); none new.")
    return 0


def self_test():
    ok = True

    def expect(label, text, want):
        nonlocal ok
        got = len(offenders_in(text))
        good = got == want
        ok &= good
        print(f"  {'PASS' if good else 'FAIL'} {label}: {got} offender(s), want {want}")

    expect("plant: unlabelled :Z on one line", 'podman run --rm -v "$PWD":/work:Z img true\n', 1)
    expect("plant: unlabelled :Z across a continuation", 'podman run --rm \\\n  -v "$ROOT":/work:Z \\\n  img true\n', 1)
    expect("plant: :z,ro form is not :Z", 'podman run -v a:/b:ro img\n', 0)
    expect("labelled :Z is accepted", 'podman run --security-opt label=disable -v "$PWD":/work:Z img\n', 0)
    expect("labelled across a continuation is accepted",
           'podman run \\\n  --security-opt label=disable \\\n  -v x:/w:Z img\n', 0)
    expect("a comment is not a run", '# podman run -v x:/w:Z img\n', 0)
    expect("podman build is not a run", 'podman build -v x:/w:Z .\n', 0)
    # The ratchet itself: one more offender in the tree must fail the real scan.
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["git", "init", "-q", d], check=True)
        Path(d, "a.sh").write_text('podman run -v x:/w:Z img\n')
        subprocess.run(["git", "-C", d, "add", "a.sh"], check=True)
        n = len(scan(Path(d)))
        good = n == 1
        ok &= good
        print(f"  {'PASS' if good else 'FAIL'} plant: scan finds a tracked offender ({n})")
    print("zlabel-gate self-test:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    a = sys.argv[1:]
    if "--self-test" in a:
        sys.exit(self_test())
    sys.exit(run(quiet="--quiet" in a, show="--list" in a))
