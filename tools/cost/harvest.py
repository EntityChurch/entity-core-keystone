#!/usr/bin/env python3
"""cost-ledger harvest — what keeping the cohort in step actually costs, per session, per peer.

WHY THIS EXISTS (2026-12-05)
  The operator's question: building a peer from scratch took one or two sessions; catching
  one up to a new spec revision seems to cost far more. Is that real, and can we predict it?
  Nobody had tracked it. A one-off read of the Claude Code transcripts answered it once
  (from-scratch ~0.3M output tokens per peer; the Sept recipe sweep ~0.22M; M1's catch-up to
  0.8.4 ~1.7-2.2M, driven by draft churn and a ~0.25M-per-peer floor per revision). This
  tool makes that a standing measurement instead of an archaeology project.

WHAT IT READS
  The Claude Code transcripts for this repo: every directory under ~/.claude/projects whose
  name is this repo's path with each non-alphanumeric character replaced by '-' (sessions
  started in a subdirectory get their own directory with a longer name, and are included).
  One top-level *.jsonl per session; its subagents under <session>/subagents/*.jsonl.
  Assistant messages are de-duplicated by message id (a streamed message is logged more
  than once, and the last usage wins).

WHAT IT WRITES — docs/status/COST-LEDGER.csv (internal, never published)
  One row per (session, peer). `peer` is a roster peer when the message's tool calls touched
  protocol-generator/<peer>/; a message touching several splits evenly; a message touching
  none is `-`, the cohort-wide work (packets, trackers, re-pins, docs, gates). A message
  touching no peer path but doing peer-source or oracle work inherits the last peer named
  in the same transcript. `-` is the per-revision overhead the one-off read found, so it is
  a row in its own right, never spread over peers.
  NO PROMPT OR RESPONSE TEXT IS WRITTEN. Every column is an id, a timestamp, a pin or a
  number; the self-test asserts it.

PINS — what the work was measured against
  spec_pin is the peer's `spec_pin` in tools/peer-tiers.tsv, and oracle_ref / check_set the
  `ref` and core executed check-set digest in tools/oracle-pin.env, AS THEY STOOD at the
  last commit before the session ended. Release cuts re-author dev's history, so dev's
  commit dates are only true from the last cut on; each earlier window is read from the
  archive ref that kept real dates (SEGMENTS). Outside every window the pin is `unknown`,
  which is a value — never a guess. A new cut adds a row to SEGMENTS.

MERGE
  A session still present in the transcripts is recomputed; a ledger row for a session whose
  transcript has since been cleaned up is KEPT. The ledger only grows.

USAGE
  python3 tools/cost/harvest.py               # harvest, merge, write the ledger
  python3 tools/cost/harvest.py --summary     # and print totals by month and by peer
  python3 tools/cost/harvest.py --self-test   # offline; part of `make lint`
  make cost                                   # the same as --summary
"""
from __future__ import annotations

import argparse
import collections
import csv
import datetime as dt
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
LEDGER = Path("docs/status/COST-LEDGER.csv")
PEER_RE = re.compile(r"protocol-generator/([a-z0-9][a-z0-9_+-]*)/")

# (ref, real dates from, real dates until) — see PINS above. ISO 8601 with offset.
SEGMENTS = [
    ("archive/dev-0.8.2", "2026-07-10T00:00:00-05:00", "2026-08-25T23:59:59-05:00"),
    ("archive/dev-0.8.3", "2026-08-26T00:00:00-05:00", "2026-09-23T23:59:59-05:00"),
    ("archive/dev-0.8.4", "2026-09-24T00:00:00-05:00", "2026-12-03T22:22:00-06:00"),
    ("dev",               "2026-12-03T22:22:00-06:00", "9999-12-31T00:00:00+00:00"),
]

CLASSES = ["peer_src", "oracle", "packets", "docs", "tools", "spec", "git", "other"]
FIELDS = (["session", "start", "end", "session_active_h", "subagents", "peer", "spec_pin",
           "oracle_ref", "check_set", "msgs", "input", "output", "cache_write", "cache_read"]
          + [f"out_{c}" for c in CLASSES] + ["model"])


def activity(s: str) -> str:
    """One class per tool call, first match wins. Coarse on purpose: the question is the
    SHARE of effort that went to peers versus cohort overhead, not a time sheet."""
    if re.search(r"docs/outbox|TRACKER-|watermark|SPEC-FINDINGS|shared/findings/", s):
        return "packets"
    if re.search(r"validate-peer|run-s4|census|oracle-bootstrap|k-probe|s4-oracles|CONFORMANCE-REPORT", s):
        return "oracle"
    # Every code root a peer keeps, not only `src/`: swift `Sources/` `Tests/`, prolog `prolog/` `c/`,
    # ruby `exe/`, dart `bin/` `tool/`, the contract hosts, odin `host/`, lean `proofs/`. Missing
    # one files that peer's code writes under `other` (swift's whole 0.8.4 catch-up did).
    if re.search(r"protocol-generator/[a-z0-9_+-]+/(src|lib|app|cbits|ffi|test|tests|Sources|Tests|prolog|c|exe"
                 r"|bin|tool|include|contract|host|proofs|templates|run-s|Makefile|Package\.swift)\b", s):
        return "peer_src"
    if re.search(r"spec-data|MANIFEST|spec-pin", s):
        return "spec"
    if re.search(r"make lint|tools/|gate\.py|Makefile|containers/", s):
        return "tools"
    if re.search(r"AGENTS\.md|docs/|research/|status/|CHANGELOG|\.md\b", s):
        return "docs"
    if re.search(r"\bgit (commit|push|log|diff|status|show)", s):
        return "git"
    return "other"


def ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def roster(repo: Path) -> set[str]:
    p = repo / "tools/peer-tiers.tsv"
    names = set()
    for line in p.read_text().splitlines():
        if line and not line.startswith("#") and not line.startswith("peer\t"):
            names.add(line.split("\t")[0])
    return names


def transcript_dirs(repo: Path, projects: Path) -> list[Path]:
    key = re.sub(r"[^A-Za-z0-9]", "-", str(repo.resolve()))
    if not projects.is_dir():
        return []
    return sorted(d for d in projects.iterdir() if d.is_dir() and d.name.startswith(key))


def read_messages(path: Path) -> tuple[dict, list[dt.datetime]]:
    """message id -> {usage, model, ts, calls[str]}; plus every timestamp in the file."""
    msgs: dict[str, dict] = {}
    times: list[dt.datetime] = []
    for line in path.open(errors="replace"):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        t = d.get("timestamp")
        if t:
            times.append(ts(t))
        if d.get("type") != "assistant":
            continue
        m = d.get("message") or {}
        mid = m.get("id") or d.get("uuid")
        e = msgs.setdefault(mid, {"usage": {}, "model": None, "ts": t, "calls": []})
        if m.get("usage"):
            e["usage"] = m["usage"]
        e["model"] = m.get("model") or e["model"]
        for b in m.get("content") or []:
            if isinstance(b, dict) and b.get("type") == "tool_use":
                e["calls"].append(json.dumps(b.get("input", {})))
    return msgs, times


def active_hours(times: list[dt.datetime]) -> float:
    times = sorted(times)
    return sum(g for g in ((b - a).total_seconds() for a, b in zip(times, times[1:])) if g < 1800) / 3600


class Pins:
    def __init__(self, repo: Path, segments=SEGMENTS):
        self.repo, self.segments, self.cache = repo, segments, {}

    def _git(self, *args) -> str | None:
        p = subprocess.run(["git", "-C", str(self.repo), *args], capture_output=True, text=True)
        return p.stdout.strip() if p.returncode == 0 else None

    def _ref(self, name: str) -> str | None:
        for r in (name, f"origin/{name}"):
            if self._git("rev-parse", "-q", "--verify", r):
                return r
        return None

    def at(self, when: dt.datetime) -> tuple[str | None, dict]:
        """(oracle_ref, check_set, {peer: spec_pin}) at the last commit before `when`."""
        for name, lo, hi in self.segments:
            if ts(lo) <= when < ts(hi):
                ref = self._ref(name)
                if not ref:
                    break
                c = self._git("rev-list", "-1", f"--before={when.isoformat()}", ref)
                if not c:
                    break
                if c not in self.cache:
                    self.cache[c] = self._read(c)
                return self.cache[c]
        return ("unknown", "unknown", {})

    def _read(self, c: str):
        env = self._git("show", f"{c}:tools/oracle-pin.env") or ""
        kv = {}
        for line in env.splitlines():
            m = re.match(r"\s*([a-z_0-9]+)\s*=\s*([^\s#]+)", line)
            if m:
                kv[m.group(1)] = m.group(2)
        ref = kv.get("ref", "unknown")
        cs = (kv.get("core_executed_check_set_digest") or kv.get("check_set_digest") or "unknown")[:8]
        tiers = self._git("show", f"{c}:tools/peer-tiers.tsv") or ""
        pins, header = {}, None
        for line in tiers.splitlines():
            if not line or line.startswith("#"):
                continue
            cols = line.split("\t")
            if header is None:
                header = cols
                continue
            if "spec_pin" in header and len(cols) > header.index("spec_pin"):
                pins[cols[0]] = cols[header.index("spec_pin")]
        return (ref, cs, pins)


def harvest(repo: Path, projects: Path, pins: Pins) -> list[dict]:
    peers = roster(repo)
    rows: list[dict] = []
    for tdir in transcript_dirs(repo, projects):
        for top in sorted(tdir.glob("*.jsonl")):
            sid = top.stem
            files = [top] + sorted((tdir / sid / "subagents").glob("*.jsonl"))
            agg: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
            models: collections.Counter = collections.Counter()
            all_times: list[dt.datetime] = []
            for f in files:
                msgs, times = read_messages(f)
                all_times += times
                last_peer = None
                for e in sorted(msgs.values(), key=lambda e: e["ts"] or ""):
                    touched = sorted({p for c in e["calls"] for p in PEER_RE.findall(c) if p in peers})
                    klass = collections.Counter(activity(c) for c in e["calls"]).most_common(1)
                    klass = klass[0][0] if klass else "other"
                    if touched:
                        last_peer = touched[-1]
                    elif klass in ("peer_src", "oracle") and last_peer:
                        touched = [last_peer]
                    targets = touched or ["-"]
                    u = e["usage"]
                    share = 1 / len(targets)
                    for p in targets:
                        a = agg[p]
                        a["msgs"] += share
                        a["input"] += (u.get("input_tokens") or 0) * share
                        a["output"] += (u.get("output_tokens") or 0) * share
                        a["cache_write"] += (u.get("cache_creation_input_tokens") or 0) * share
                        a["cache_read"] += (u.get("cache_read_input_tokens") or 0) * share
                        a[f"out_{klass}"] += (u.get("output_tokens") or 0) * share
                    if e["model"]:
                        models[e["model"]] += 1
            if not all_times or not agg:
                continue
            start, end = min(all_times), max(all_times)
            oref, cset, spins = pins.at(end)
            for p, a in sorted(agg.items()):
                row = {"session": sid, "start": start.isoformat(timespec="minutes"),
                       "end": end.isoformat(timespec="minutes"),
                       "session_active_h": f"{active_hours(all_times):.2f}",
                       "subagents": len(files) - 1, "peer": p,
                       "spec_pin": spins.get(p, "unknown") if p != "-" else "-",
                       "oracle_ref": oref, "check_set": cset,
                       "model": models.most_common(1)[0][0] if models else "unknown"}
                for k in ["msgs", "input", "output", "cache_write", "cache_read"] + [f"out_{c}" for c in CLASSES]:
                    row[k] = round(a.get(k, 0))
                rows.append(row)
    return rows


def merge(existing: list[dict], fresh: list[dict]) -> list[dict]:
    present = {r["session"] for r in fresh}
    kept = [r for r in existing if r["session"] not in present]
    out = kept + fresh
    out.sort(key=lambda r: (r["start"], r["session"], r["peer"]))
    return out


def read_ledger(p: Path) -> list[dict]:
    if not p.is_file():
        return []
    with p.open() as fh:
        return list(csv.DictReader(fh))


def write_ledger(p: Path, rows: list[dict]) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=FIELDS, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in FIELDS})


def summary(rows: list[dict]) -> None:
    by_month: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    by_peer: collections.Counter = collections.Counter()
    sessions_m: dict[str, set] = collections.defaultdict(set)
    for r in rows:
        m = r["start"][:7]
        out = int(r["output"])
        by_month[m]["output"] += out
        by_month[m]["overhead" if r["peer"] == "-" else "peers"] += out
        sessions_m[m].add(r["session"])
        if r["peer"] != "-":
            by_peer[r["peer"]] += out
    print("month     sessions  output   to peers  cohort-wide (-)")
    for m in sorted(by_month):
        c = by_month[m]
        print(f"{m}   {len(sessions_m[m]):6d}  {c['output']/1e6:6.2f}M  {c['peers']/1e6:6.2f}M   "
              f"{c['overhead']/1e6:6.2f}M ({c['overhead']/max(c['output'],1):.0%})")
    print("\nper peer, output tokens, all time (top 20):")
    for p, v in by_peer.most_common(20):
        print(f"  {p:22s} {v/1e6:6.2f}M")
    print(f"\n{len(rows)} ledger rows, {len({r['session'] for r in rows})} sessions")


def self_test() -> int:
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        repo = td / "repo"
        (repo / "tools").mkdir(parents=True)
        (repo / "tools/peer-tiers.tsv").write_text("# x\npeer\ttier\tlast_measured_pin\tspec_pin\tnote\ngo\tM1\tabc\t0.8.4\tx\nzig\tM3\tabc\t0.8.2.31\tx\n")
        (repo / "tools/oracle-pin.env").write_text("ref = 4d8a5999\ncore_executed_check_set_digest = 920cb19dffff   # 1028\n")
        g = lambda *a, **kw: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, **kw)
        g("init", "-q", "-b", "dev")
        g("add", "-A")
        env = {"GIT_AUTHOR_DATE": "2026-12-04T10:00:00-06:00", "GIT_COMMITTER_DATE": "2026-12-04T10:00:00-06:00",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t",
               "PATH": "/usr/bin:/bin"}
        g("commit", "-q", "-m", "x", env=env)
        projects = td / "projects"
        tdir = projects / re.sub(r"[^A-Za-z0-9]", "-", str(repo.resolve()))
        (tdir / "s1" / "subagents").mkdir(parents=True)

        def msg(mid, t, out, calls, text="SECRET PROMPT TEXT"):
            content = [{"type": "text", "text": text}] + [{"type": "tool_use", "name": "Bash", "input": {"command": c}} for c in calls]
            return json.dumps({"type": "assistant", "timestamp": t, "message": {"id": mid, "model": "m",
                               "usage": {"input_tokens": 10, "output_tokens": out, "cache_creation_input_tokens": 0,
                                         "cache_read_input_tokens": 100}, "content": content}})
        user = json.dumps({"type": "user", "timestamp": "2026-12-05T10:00:00Z", "message": {"content": "SECRET PROMPT TEXT"}})
        (tdir / "s1.jsonl").write_text("\n".join([
            user,
            msg("a", "2026-12-05T10:01:00Z", 100, ["cat protocol-generator/go/src/x.go"]),
            msg("a", "2026-12-05T10:01:01Z", 100, ["cat protocol-generator/go/src/x.go"]),   # duplicate id
            msg("b", "2026-12-05T10:02:00Z", 50, ["make lint"]),                              # cohort-wide
            msg("c", "2026-12-05T10:03:00Z", 40, ["run-s4.sh"]),                              # inherits go
            msg("d", "2026-12-05T10:04:00Z", 60, ["vi protocol-generator/go/src/a protocol-generator/zig/src/b"]),
            msg("e", "2026-12-05T10:05:00Z", 7, ["cat protocol-generator/shared/x protocol-generator/nope/README"]),
        ]) + "\n")
        (tdir / "s1" / "subagents" / "agent-1.jsonl").write_text(
            msg("f", "2026-12-05T10:06:00Z", 20, ["edit docs/outbox/ROUTING-x.md"]) + "\n")

        rows = harvest(repo, projects, Pins(repo))
        by = {r["peer"]: r for r in rows}
        errs = []
        if set(by) != {"go", "zig", "-"}:
            errs.append(f"peers {sorted(by)} != ['-', 'go', 'zig'] (shared/ and non-roster names must not be peers)")
        else:
            if by["go"]["output"] != 100 + 40 + 30:
                errs.append(f"go output {by['go']['output']} != 170 (dedupe, inherit, even split)")
            if by["zig"]["output"] != 30:
                errs.append(f"zig output {by['zig']['output']} != 30 (even split)")
            if by["-"]["output"] != 50 + 7 + 20:
                errs.append(f"cohort-wide output {by['-']['output']} != 77 (incl. the subagent)")
            if by["-"]["out_packets"] != 20:
                errs.append("the subagent's outbox edit was not classed as packets")
            if by["go"]["spec_pin"] != "0.8.4" or by["zig"]["spec_pin"] != "0.8.2.31":
                errs.append(f"spec pins not read at the commit: {by['go']['spec_pin']}, {by['zig']['spec_pin']}")
            if by["go"]["oracle_ref"] != "4d8a5999" or by["go"]["check_set"] != "920cb19d":
                errs.append("oracle pin not read at the commit")
            if by["go"]["subagents"] != 1:
                errs.append("subagent count wrong")
        # every peer code root is peer work, and a status file under a peer is not
        for path in ["protocol-generator/swift/Sources/Peer/x.swift", "protocol-generator/prolog/prolog/a.pl",
                     "protocol-generator/ruby/exe/peer", "protocol-generator/rust/contract/host.rs"]:
            if activity(f"vi {path}") != "peer_src":
                errs.append(f"{path} not classed as peer_src")
        if activity("vi protocol-generator/swift/status/PHASE-S4.md") == "peer_src":
            errs.append("a peer's status file was classed as peer_src")
        # no prompt/response text may reach the ledger
        led = td / "L.csv"
        write_ledger(led, rows)
        if "SECRET" in led.read_text():
            errs.append("transcript TEXT reached the ledger")
        # a session dated before every segment reads `unknown`, never a guess
        early = Pins(repo).at(ts("2026-01-01T00:00:00Z"))
        if early[0] != "unknown":
            errs.append("a date outside every segment did not read unknown")
        # merge keeps a session whose transcript is gone, and replaces one that is present
        old = [dict(rows[0], session="gone"), dict(rows[0], output="999999")]
        merged = merge(old, rows)
        if not any(r["session"] == "gone" for r in merged):
            errs.append("merge dropped a row whose transcript was cleaned up")
        if any(str(r["output"]) == "999999" for r in merged):
            errs.append("merge kept a stale row for a session still present")
        for e in errs:
            print(f"cost-harvest self-test: FAIL — {e}", file=sys.stderr)
        if errs:
            return 1
    print("cost-harvest self-test: dedupe, peer attribution, inheritance, split, subagents, pins, "
          "unknown outside segments, merge, and no transcript text — all hold")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--projects", type=Path, default=Path.home() / ".claude" / "projects")
    a = ap.parse_args()
    if a.self_test:
        return self_test()
    dirs = transcript_dirs(REPO, a.projects)
    if not dirs:
        print(f"cost-harvest: no transcripts for this repo under {a.projects} — could not look. "
              "The ledger is left as it is.", file=sys.stderr)
        return 2
    fresh = harvest(REPO, a.projects, Pins(REPO))
    path = REPO / LEDGER
    old = read_ledger(path)
    rows = merge(old, fresh)
    write_ledger(path, rows)
    kept = len({r["session"] for r in rows}) - len({r["session"] for r in fresh})
    print(f"cost-harvest: {len(dirs)} transcript dir(s), {len({r['session'] for r in fresh})} session(s) "
          f"harvested, {kept} kept from the ledger whose transcripts are gone → {LEDGER} ({len(rows)} rows)")
    if a.summary:
        print()
        summary(rows)
    return 0


if __name__ == "__main__":
    sys.exit(main())
