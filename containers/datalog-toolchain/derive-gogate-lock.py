#!/usr/bin/env python3
"""Derive the GO-gate crate's Cargo.lock from the peer's committed Cargo.lock.

The gogate crate (containers/datalog-toolchain/gogate/) declares exactly the peer's
dependency set (`ascent = "=0.8.0"`, default-features off), so its transitive closure
IS the peer's protocol-generator/datalog/Cargo.lock with the root package renamed. One
lockfile, one closure; a drifted peer lock still fails the selftest's `--locked`.

usage: derive-gogate-lock.py <peer Cargo.lock> <out Cargo.lock>
"""
import re
import sys

PEER_ROOT = "entity-core-protocol-datalog"
GOGATE_NAME, GOGATE_VERSION = "datalog-gogate", "0.1.0"

src, out = sys.argv[1], sys.argv[2]
head, *pkgs = open(src).read().split("\n[[package]]\n")
pkgs = [p.strip("\n") for p in pkgs]
roots = [i for i, p in enumerate(pkgs) if p.startswith(f'name = "{PEER_ROOT}"\n')]
if len(roots) != 1:
    sys.exit(f"derive-gogate-lock: peer root {PEER_ROOT!r} found {len(roots)} times, want 1")
root = pkgs.pop(roots[0])
pkgs.append(re.sub(r'\Aname = .*\nversion = .*\n',
                   f'name = "{GOGATE_NAME}"\nversion = "{GOGATE_VERSION}"\n', root))
pkgs.sort(key=lambda p: re.findall(r'^(?:name|version) = "(.*)"', p, re.M)[:2])
with open(out, "w") as f:
    f.write(head.rstrip("\n") + "\n" + "".join(f"\n[[package]]\n{p}\n" for p in pkgs))
