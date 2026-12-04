#!/usr/bin/env python3
"""tools/channel-interop — every ordered server/client pair of N peer hosts × the channel bindings.

Each peer's host runs in its OWN toolchain image; the two containers of a pair share one podman
pod, so they share loopback and nothing else (the pod has no network). Every build and every
container is resource-capped (tools/podman-caps.sh). The rows a client runs, and the host CLI both
ends follow, are protocol-generator/shared/channel-interop/CHECKS.md; this driver reads the row
names from that table and holds every client to all of them.

    tools/channel-interop/run.sh                       # every wired peer, ecs tls13 plain
    PEERS="go haskell" BINDINGS="tls13" tools/channel-interop/run.sh
    NOBUILD=1 tools/channel-interop/run.sh             # reuse output/channel-interop/bin/

A pair PASSES only if the client exits 0, prints its `check: done` line, and printed PASS for
every row CHECKS.md lists. A row it did not print is `FAIL (not run)`. A pair that cannot run — a
peer that did not build, a server that never printed LISTENING, a TODO row named in PEERS — is a
FAIL, never a skip. Exit status: 0 only when every pair passed.
"""
import datetime
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
CHECKS = os.path.join(ROOT, 'protocol-generator', 'shared', 'channel-interop', 'CHECKS.md')
OUT = os.path.join(ROOT, 'output', 'channel-interop')
BINDINGS = os.environ.get('BINDINGS', 'ecs tls13 plain').split()
SERVER_LIFE = int(os.environ.get('SERVER_LIFE', '240'))   # seconds a server container may live
CLIENT_LIFE = int(os.environ.get('CLIENT_LIFE', '180'))   # seconds a -check client may run
LISTEN_WAIT = float(os.environ.get('LISTEN_WAIT', '60'))   # seconds to wait for LISTENING
BASE_PORT = int(os.environ.get('BASE_PORT', '7600'))


def caps():
    out = subprocess.run(['bash', '-c', '. "$1/tools/podman-caps.sh"; printf "%s\\n%s" "$PODMAN_RUN_CAPS" "$PODMAN_BUILD_CAPS"', '_', ROOT],
                         capture_output=True, text=True, env=dict(os.environ, REPO_ROOT=ROOT))
    run_caps, _, build_caps = out.stdout.partition('\n')
    if not run_caps.strip():
        sys.exit('channel-interop: tools/podman-caps.sh gave no PODMAN_RUN_CAPS; refusing to run uncapped')
    return run_caps.split(), build_caps.split()


def check_rows():
    rows = []
    for line in open(CHECKS):
        m = re.match(r'^\|\s*\d+\s*\|\s*`([a-z0-9_]+)`\s*\|', line)
        if m:
            rows.append(m.group(1))
    if not rows:
        sys.exit('channel-interop: no rows read from ' + CHECKS)
    return rows


def peers_table():
    rows = []
    for line in open(os.path.join(HERE, 'peers.tsv')):
        if line.startswith('#') or not line.strip():
            continue
        cols = line.rstrip('\n').split('\t')
        if cols[0] == 'peer':
            continue
        if len(cols) != 5:
            sys.exit('channel-interop: peers.tsv row has %d columns, want 5: %r' % (len(cols), line))
        rows.append(dict(zip(['peer', 'image', 'build', 'server', 'client'], cols)))
    return rows


def podman(args, **kw):
    return subprocess.run(['podman'] + args, capture_output=True, text=True, **kw)


def build(p, run_caps, log):
    """Build p's host into output/channel-interop/bin/<peer>/host. Returns an error string or ''."""
    if p['image'] == 'TODO':
        return 'TODO row: not wired (' + p['build'] + ')'
    bindir = os.path.join(OUT, 'bin', p['peer'])
    cache = os.path.join(OUT, 'build', p['peer'])
    os.makedirs(bindir, exist_ok=True)
    os.makedirs(cache, exist_ok=True)
    host = os.path.join(bindir, 'host')
    if os.environ.get('NOBUILD') == '1':
        return '' if os.access(host, os.X_OK) else 'NOBUILD=1 and no host at ' + host
    r = podman(['run', '--rm'] + run_caps + ['--network=none', '--security-opt', 'label=disable',
               '-v', ROOT + ':/work:ro', '-v', cache + ':/build', '-v', bindir + ':/out',
               p['image'], 'bash', '-lc', p['build']])
    with open(log, 'w') as f:
        f.write(r.stdout + r.stderr)
    if r.returncode != 0 or not os.access(host, os.X_OK):
        return 'build failed (rc=%d), see %s' % (r.returncode, os.path.relpath(log, ROOT))
    return ''


def addr_for(binding, port):
    return '%s://127.0.0.1:%d' % (binding, port)


def run_pair(pod, srv, cli, binding, port, run_caps, logdir):
    """Run one ordered pair. Returns (verdict, failing rows, note)."""
    tag = '%s-%s-%s' % (binding, srv['peer'], cli['peer'])
    sname = 'ci-srv-%s-%d' % (tag, os.getpid())
    srv_argv = srv['server'].replace('{HOST}', '/h/host').replace('{PORT}', str(port)).replace('{CHANNEL}', binding).split()
    cli_argv = cli['client'].replace('{HOST}', '/h/host').replace('{ADDR}', addr_for(binding, port)).split()
    common = ['--pod', pod] + run_caps + ['--security-opt', 'label=disable']
    r = podman(['run', '-d', '--name', sname, '--timeout', str(SERVER_LIFE)] + common +
               ['-v', os.path.join(OUT, 'bin', srv['peer']) + ':/h:ro', srv['image']] + srv_argv)
    if r.returncode != 0:
        return 'FAIL', [], 'server did not start: ' + (r.stderr.strip().splitlines() or ['?'])[-1]
    try:
        end = time.time() + LISTEN_WAIT
        listening = False
        while time.time() < end:
            logs = podman(['logs', sname]).stdout
            if re.search(r'^LISTENING \d+', logs, re.M):
                listening = True
                break
            st = podman(['inspect', '-f', '{{.State.Running}}', sname]).stdout.strip()
            if st == 'false':
                break
            time.sleep(0.2)
        if not listening:
            return 'FAIL', [], 'server never printed LISTENING'
        c = podman(['run', '--rm', '--timeout', str(CLIENT_LIFE)] + common +
                   ['-v', os.path.join(OUT, 'bin', cli['peer']) + ':/h:ro', cli['image']] + cli_argv)
        with open(os.path.join(logdir, tag + '.cli.log'), 'w') as f:
            f.write(c.stdout + ('\n--- stderr ---\n' + c.stderr if c.stderr else ''))
        return judge(c.returncode, c.stdout)
    finally:
        logs = podman(['logs', sname])
        with open(os.path.join(logdir, tag + '.srv.log'), 'w') as f:
            f.write(logs.stdout + logs.stderr)
        podman(['rm', '-f', '-t', '2', sname])


def judge(rc, out):
    got = {}
    done = None
    for line in out.splitlines():
        m = re.match(r'^check: (PASS|FAIL) (\S+)', line)
        if m:
            got[m.group(2)] = m.group(1)
        m = re.match(r'^check: done (\d+) pass, (\d+) fail', line)
        if m:
            done = (int(m.group(1)), int(m.group(2)))
    failing = []
    for row in ROWS:
        if row not in got:
            failing.append(row + ' (not run)')
        elif got[row] != 'PASS':
            failing.append(row)
    if 'setup' in got:
        failing.insert(0, 'setup')
    note = ''
    if done is None:
        note = 'no `check: done` line (rc=%d)' % rc
    elif rc != 0 and not failing:
        note = 'exit %d with every row PASS' % rc
    verdict = 'PASS' if (rc == 0 and done is not None and not failing) else 'FAIL'
    return verdict, failing, note


def cell(v, failing):
    """A matrix cell: PASS; SETUP (the client never got a session); F k/N (k of the N rows
    did not pass, unrun rows included); FAIL (the pair could not run at all)."""
    if v == 'PASS':
        return 'PASS'
    if 'setup' in failing:
        return 'SETUP'
    return 'F %d/%d' % (len(failing), len(ROWS)) if failing else 'FAIL'


def main():
    global ROWS
    ROWS = check_rows()
    run_caps, _ = caps()
    table = peers_table()
    want = os.environ.get('PEERS', '').split()
    if want:
        names = {p['peer'] for p in table}
        for w in want:
            if w not in names:
                sys.exit('channel-interop: PEERS names %r, which peers.tsv has no row for' % w)
        peers = [p for p in table if p['peer'] in want]
    else:
        peers = [p for p in table if p['image'] != 'TODO']
        todo = [p['peer'] for p in table if p['image'] == 'TODO']
        if todo:
            print('channel-interop: not in this run (TODO rows in peers.tsv, not wired): ' + ' '.join(todo))
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    logdir = os.path.join(OUT, 'runs', stamp)
    os.makedirs(logdir, exist_ok=True)
    print('channel-interop: %d rows from CHECKS.md; peers: %s; bindings: %s; logs: %s'
          % (len(ROWS), ' '.join(p['peer'] for p in peers), ' '.join(BINDINGS), os.path.relpath(logdir, ROOT)))
    print('channel-interop: caps: ' + ' '.join(run_caps))

    broken = {}
    for p in peers:
        err = build(p, run_caps, os.path.join(logdir, 'build-%s.log' % p['peer']))
        print('build %-8s %s' % (p['peer'], 'ok' if not err else 'FAIL — ' + err))
        if err:
            broken[p['peer']] = err

    pod = 'ci-interop-%d' % os.getpid()
    r = podman(['pod', 'create', '--name', pod, '--network', 'none'])
    if r.returncode != 0:
        sys.exit('channel-interop: pod create failed: ' + r.stderr)
    results = {}
    port = BASE_PORT
    try:
        for binding in BINDINGS:
            for srv in peers:
                for cli in peers:
                    port += 1
                    key = (binding, srv['peer'], cli['peer'])
                    if srv['peer'] in broken or cli['peer'] in broken:
                        who = srv['peer'] if srv['peer'] in broken else cli['peer']
                        results[key] = ('FAIL', [], 'cannot run: %s: %s' % (who, broken[who]))
                    else:
                        results[key] = run_pair(pod, srv, cli, binding, port, run_caps, logdir)
                    v, failing, note = results[key]
                    if 'setup' in failing:
                        what = 'setup failed: no session, 0/%d rows ran' % len(ROWS)
                    elif failing:
                        what = '%d/%d rows fail: %s' % (len(failing), len(ROWS), ', '.join(failing))
                    elif v == 'PASS':
                        what = 'all %d rows pass' % len(ROWS)
                    else:
                        what = 'did not run'
                    print('%-4s %-6s server=%-8s client=%-8s %s%s' % (v, binding, srv['peer'], cli['peer'], what,
                          ('  [' + note + ']') if note else ''), flush=True)
    finally:
        podman(['pod', 'rm', '-f', pod])

    # The matrix, per binding: rows are servers, columns clients.
    names = [p['peer'] for p in peers]
    w = max([8] + [len(n) for n in names]) + 2
    print('')
    for binding in BINDINGS:
        print('%s — server ↓ / client →' % binding)
        print(' ' * w + ''.join(n.ljust(w) for n in names))
        for s in names:
            cells = []
            for c in names:
                v, failing, note = results[(binding, s, c)]
                cells.append(cell(v, failing).ljust(w))
            print(s.ljust(w) + ''.join(cells))
        print('')
    npass = sum(1 for v in results.values() if v[0] == 'PASS')
    with open(os.path.join(logdir, 'summary.tsv'), 'w') as f:
        f.write('binding\tserver\tclient\tverdict\tfailing\tnote\n')
        for (b, s, c), (v, failing, note) in sorted(results.items()):
            f.write('\t'.join([b, s, c, v, ','.join(failing), note]) + '\n')
    print('channel-interop: %d pairs pass, %d fail (of %d; %d peers × %d bindings, ordered pairs)'
          % (npass, len(results) - npass, len(results), len(peers), len(BINDINGS)))
    sys.exit(0 if npass == len(results) else 1)


if __name__ == '__main__':
    main()
