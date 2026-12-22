#!/usr/bin/env python3
"""zlabel-gate — no `:Z`/`:z` on any mount, and every `podman run` that bind-mounts passes `--security-opt label=disable`.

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
  meta's CONVENTION-BUILD-MAKE-PODMAN invariant 6 (amended 2026-11-28): mount with `--security-opt
  label=disable` and NO `:z`/`:Z` suffix. Over every tracked shell script and makefile, a `podman run`
  (backslash continuations joined) is an offender if any `-v` carries a `z`/`Z` option, or if it has a
  `-v` and no `label=disable`. The ceiling is 0. It was a ratchet at 100 unlabelled `:Z` runs until
  2026-12-09, when all of them (and every labelled `:Z`, every `:z`, the profile `dev_loop`s, CI workflows
  and commented examples) were converted in one pass; the census's own mount was one of the 100.
  meta's `mount-label-check.sh` reported 4 of them: it does not read the `"$X":/work:Z` quoting.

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
CEILING = 0  # strict since 2026-12-09; never raise it

ZMOUNT = re.compile(r"""-v\s+\S+:[^\s'"]*\b[zZ]\b""")
MOUNT = re.compile(r"""(^|\s)-v\s""")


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
    return [(n, c) for n, c in invocations(text)
            if ZMOUNT.search(c) or (MOUNT.search(c) and "label=disable" not in c)]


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
        print(f"zlabel-gate: FAIL — {n} `podman run` with a `:z`/`:Z` mount, or a mount without `--security-opt label=disable` "
              f"(ceiling {CEILING}). Drop the suffix and add the flag; `--list` names them.", file=sys.stderr)
        return 1
    if n < CEILING:
        print(f"zlabel-gate: FAIL — the count fell to {n}; lower CEILING in tools/zlabel-gate.py from "
              f"{CEILING} to {n} so the ratchet holds.", file=sys.stderr)
        return 1
    if not quiet:
        print(f"zlabel-gate: PASS — no `:z`/`:Z` mount, every bind-mounting `podman run` carries label=disable.")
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
    expect("plant: a mount without label=disable", 'podman run -v a:/b:ro img\n', 1)
    expect("plant: labelled :Z is still a relabel suffix", 'podman run --security-opt label=disable -v "$PWD":/work:Z img\n', 1)
    expect("plant: :z,ro", 'podman run --security-opt label=disable -v a:/b:z,ro img\n', 1)
    expect("labelled, no suffix, is accepted", 'podman run --security-opt label=disable -v "$PWD":/work img\n', 0)
    expect("labelled across a continuation is accepted",
           'podman run \\\n  --security-opt label=disable \\\n  -v x:/w:ro img\n', 0)
    expect("a run with no mount needs no flag", 'podman run --rm img true\n', 0)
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
