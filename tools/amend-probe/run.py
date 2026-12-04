#!/usr/bin/env python3
"""tools/amend-probe — drive the amendment's wire-observable inputs against each peer host.

For each peer in tools/channel-interop/peers.tsv (default: the five M1 rows), runs its host as
a `plain` server in its OWN toolchain image, and the probe (built by build.sh) in the go image,
the two sharing one network-less podman pod's loopback. Every container is resource-capped
(tools/podman-caps.sh). Each peer gets a fresh server, because Part B (last) overwrites a grant.

    tools/amend-probe/run.py                          # go haskell lean ocaml swift
    PEERS="ocaml swift" REPEAT=16 tools/amend-probe/run.py
    NOBUILD=1 tools/amend-probe/run.py                # reuse hosts already built
    ONLY='^d5_' tools/amend-probe/run.py              # a subset of rows (regex)

Hosts: built with peers.tsv's build line into output/amend-probe/hosts/<peer>/ (REUSE_INTEROP=1 reuses
output/channel-interop/bin/<peer>/host instead — only if you know it is current).
Writes only under output/amend-probe/. Prints a row × peer matrix of raw outcomes; it judges
nothing — README.md says what each outcome means.
"""
import datetime
import importlib.util
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..'))
OUT = os.path.join(ROOT, 'output', 'amend-probe')
GO_IMAGE = os.environ.get('PROBE_IMAGE', 'localhost/entity-core-keystone/go:latest')
PEERS = os.environ.get('PEERS', 'go haskell lean ocaml swift').split()
REPEAT = os.environ.get('REPEAT', '8')
ONLY = os.environ.get('ONLY', '')
LISTEN_WAIT = float(os.environ.get('LISTEN_WAIT', '60'))
SERVER_LIFE = int(os.environ.get('SERVER_LIFE', '900'))
PROBE_LIFE = int(os.environ.get('PROBE_LIFE', '600'))
PORT = int(os.environ.get('PORT', '7790'))

spec = importlib.util.spec_from_file_location('ci', os.path.join(ROOT, 'tools', 'channel-interop', 'run.py'))
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)


# `ref` is entity-core-go's reference peer (output/s4-oracles/entity-peer, the pinned oracle
# build), started the way protocol-generator/shared/tools/refpeer.sh starts it — `-open-access`
# — plus `-accept-plain`, because plain is off by default there and the probe speaks only plain.
REF = {'peer': 'ref', 'image': GO_IMAGE, 'build': '',
       'server': '/h/entity-peer -addr 127.0.0.1:{PORT} -open-access -accept-plain',
       'ready': r'Ready to accept connections'}


def host_dir(p, run_caps, logdir):
    if p['peer'] == 'ref':
        # REF_DIR selects a candidate's build (e.g. output/s4-oracles-cand-<sha>); the default is the
        # PIN, so before a re-pin the ref column answers to the previous cut.
        d = os.path.join(ROOT, os.environ.get('REF_DIR', os.path.join('output', 's4-oracles')))
        return d, '' if os.access(os.path.join(d, 'entity-peer'), os.X_OK) else 'no %s/entity-peer' % os.path.relpath(d, ROOT)
    # The interop driver's hosts are reused ONLY on request: they are whatever tree they
    # were built from, and a stale host measures an older peer (2026-10-17: they predated
    # 2e617d3d's authenticate.grant fix).
    reuse = os.path.join(ROOT, 'output', 'channel-interop', 'bin', p['peer'])
    if os.environ.get('REUSE_INTEROP') == '1' and os.access(os.path.join(reuse, 'host'), os.X_OK):
        return reuse, ''
    d = os.path.join(OUT, 'hosts', p['peer'])
    cache = os.path.join(OUT, 'hostbuild', p['peer'])
    os.makedirs(d, exist_ok=True)
    os.makedirs(cache, exist_ok=True)
    if os.environ.get('NOBUILD') == '1':
        return d, '' if os.access(os.path.join(d, 'host'), os.X_OK) else 'NOBUILD=1 and no host'
    r = ci.podman(['run', '--rm'] + run_caps + ['--network=none', '--security-opt', 'label=disable',
                  '-v', ROOT + ':/work:ro', '-v', cache + ':/build', '-v', d + ':/out', p['image'], 'bash', '-lc', p['build']])
    with open(os.path.join(logdir, 'build-%s.log' % p['peer']), 'w') as f:
        f.write(r.stdout + r.stderr)
    if r.returncode != 0 or not os.access(os.path.join(d, 'host'), os.X_OK):
        return d, 'build failed (rc=%d)' % r.returncode
    return d, ''


def run_peer(pod, p, hdir, run_caps, logdir, port):
    sname = 'amend-srv-%s-%d' % (p['peer'], os.getpid())
    argv = p['server'].replace('{HOST}', '/h/host').replace('{PORT}', str(port)).replace('{CHANNEL}', 'plain').split()
    common = ['--pod', pod] + run_caps + ['--security-opt', 'label=disable']
    r = ci.podman(['run', '-d', '--name', sname, '--timeout', str(SERVER_LIFE)] + common + ['-v', hdir + ':/h:ro', p['image']] + argv)
    if r.returncode != 0:
        return None, 'server did not start: ' + r.stderr.strip()[-200:]
    try:
        end = time.time() + LISTEN_WAIT
        while time.time() < end:
            lg = ci.podman(['logs', sname])
            if re.search(p.get('ready', r'^LISTENING \d+'), lg.stdout + lg.stderr, re.M):
                break
            if ci.podman(['inspect', '-f', '{{.State.Running}}', sname]).stdout.strip() == 'false':
                return None, 'server exited before LISTENING'
            time.sleep(0.2)
        else:
            return None, 'server never printed LISTENING'
        args = ['/p/amendprobe', '-repeat', REPEAT]
        if ONLY:
            args += ['-only', ONLY]
        c = ci.podman(['run', '--rm', '--timeout', str(PROBE_LIFE)] + common +
                      ['-v', os.path.join(OUT, 'bin') + ':/p:ro', GO_IMAGE] + args + ['plain://127.0.0.1:%d' % port])
        with open(os.path.join(logdir, p['peer'] + '.probe.log'), 'w') as f:
            f.write(c.stdout + ('\n--- stderr ---\n' + c.stderr if c.stderr else ''))
        rows = {}
        for line in c.stdout.splitlines():
            m = re.match(r'^probe: (\S+)\t([^\t]*)\t?(.*)$', line)
            if m:
                rows[m.group(1)] = (m.group(2), m.group(3))
        done = 'probe: done' in c.stdout
        return rows, '' if done else 'probe did not finish (rc=%d)' % c.returncode
    finally:
        logs = ci.podman(['logs', sname])
        with open(os.path.join(logdir, p['peer'] + '.srv.log'), 'w') as f:
            f.write(logs.stdout + logs.stderr)
        ci.podman(['rm', '-f', '-t', '2', sname])


def main():
    if not os.access(os.path.join(OUT, 'bin', 'amendprobe'), os.X_OK):
        sys.exit('amend-probe: no output/amend-probe/bin/amendprobe — run tools/amend-probe/build.sh first')
    run_caps, _ = ci.caps()
    table = {p['peer']: p for p in ci.peers_table()}
    table['ref'] = REF
    for w in PEERS:
        if w not in table or table[w]['image'] == 'TODO':
            sys.exit('amend-probe: peers.tsv has no wired row for %r' % w)
    stamp = datetime.datetime.now().strftime('%Y%m%dT%H%M%S')
    logdir = os.path.join(OUT, 'runs', stamp)
    os.makedirs(logdir, exist_ok=True)
    print('amend-probe: peers %s; logs %s; caps %s' % (' '.join(PEERS), os.path.relpath(logdir, ROOT), ' '.join(run_caps)))
    results, notes = {}, {}
    for i, name in enumerate(PEERS):
        p = table[name]
        hdir, err = host_dir(p, run_caps, logdir)
        if err:
            notes[name] = err
            results[name] = {}
            print('%-8s %s' % (name, err))
            continue
        pod = 'amend-probe-%s-%d' % (name, os.getpid())
        r = ci.podman(['pod', 'create', '--name', pod, '--network', 'none'])
        if r.returncode != 0:
            sys.exit('amend-probe: pod create failed: ' + r.stderr)
        try:
            rows, note = run_peer(pod, p, hdir, run_caps, logdir, PORT + i)
        finally:
            ci.podman(['pod', 'rm', '-f', pod])
        results[name] = rows or {}
        notes[name] = note
        print('%-8s %d rows%s' % (name, len(results[name]), ('  [' + note + ']') if note else ''), flush=True)

    order = []
    for name in PEERS:
        for row in results[name]:
            if row not in order:
                order.append(row)
    with open(os.path.join(logdir, 'matrix.tsv'), 'w') as f:
        f.write('row\t' + '\t'.join(PEERS) + '\n')
        for row in order:
            f.write(row + '\t' + '\t'.join(results[n].get(row, ('(not run)', ''))[0] for n in PEERS) + '\n')
    w = max(len(r) for r in order) + 2 if order else 10
    print('\n' + 'row'.ljust(w) + ''.join(n.ljust(26) for n in PEERS))
    for row in order:
        print(row.ljust(w) + ''.join(results[n].get(row, ('(not run)', ''))[0][:25].ljust(26) for n in PEERS))
    # Every row where the seats disagree, printed and written whether or not it is the row
    # under study. At 2026-10-17 a `targets: []` split sat in the matrix unreported because the
    # matrix was read for the rows of interest; this list is what a report must account for.
    split = [row for row in order if row != 'setup_session_grant' and len(PEERS) > 1 and
             len({results[n].get(row, ('(not run)', ''))[0] for n in PEERS}) > 1]
    with open(os.path.join(logdir, 'splits.tsv'), 'w') as f:
        f.write('row\t' + '\t'.join(PEERS) + '\n')
        for row in split:
            f.write(row + '\t' + '\t'.join(results[n].get(row, ('(not run)', ''))[0] for n in PEERS) + '\n')
    print('\namend-probe: %d of %d rows split across %s (splits.tsv): %s' %
          (len(split), len(order), ' '.join(PEERS), ' '.join(split) if split else 'none'))
    print('amend-probe: matrix and per-row details in %s' % os.path.relpath(logdir, ROOT))
    sys.exit(0 if all(not v for v in notes.values()) else 1)


if __name__ == '__main__':
    main()
