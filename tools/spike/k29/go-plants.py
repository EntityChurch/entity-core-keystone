#!/usr/bin/env python3
"""go-plants.py — SPIKE K-29: execute the Go spike peer's nine DRAFT 7 plants (k29_test.go header) against a
scratch-edited tree, each restored afterwards; prints RED/GREEN per plant. Run from the host: python3 go-plants.py [P1 ...]
SRC below is the worktree path; edit it for another checkout. Needs the go image and a GOCACHE dir at /tmp/k29/gocache."""
import subprocess, shutil, sys, os
SRC="/tmp/spike-plain/protocol-generator/go/src/peer"
P=[
 ("P1","model.go","!hasRoot || len(m.Map) != 1+boolInt(hasInc) ||","!hasRoot ||","TestPreBoundaryRefusalsCarryNoName","F121 ①"),
 ("P2","model.go","if v.Kind != cbor.KindMap || len(v.Map) != 3 {","if v.Kind != cbor.KindMap {","TestPreBoundaryRefusalsCarryNoName","F121 ②"),
 ("P3","model.go","	pre := env.namePreimage()\n	if pre == nil {\n		return nil\n	}","	if true {\n		return env.Root.Hash\n	}\n	pre := env.namePreimage()","TestRequestNameKnownAnswer|TestBrokenCopyIsNamedAsTheCopy","name"),
 ("P4","model.go","		if len(keys[i]) != len(keys[j]) {\n			return len(keys[i]) < len(keys[j])\n		}\n","","TestRequestNameOrdersKeysLengthFirst","preimage"),
 ("P5","transport.go","	if _, named := env.Root.Bytes(\"request\"); !named {\n		DiscardedResponses.Add(1)\n		return\n	}","	if _, named := env.Root.Bytes(\"request\"); !named {\n		if len(calls) == 1 && ResponseStatus(env) >= 400 && io.signedBySessionPeer(env) {\n			calls[0].ch <- env\n			return\n		}\n		DiscardedResponses.Add(1)\n		return\n	}","TestCallerDiscardsUnverifiedResponses","a signed refusal with no request"),
 ("P6","transport.go","pendingCall{ch: ch, req: req.Name()}","pendingCall{ch: ch, req: req.Root.Hash}","TestCallerDiscardsUnverifiedResponses","names the root's hash"),
 ("P7","model.go","	if err := hashForm(mustField(rootC, \"content_hash\")); err != nil {\n		return Envelope{}, err\n	}","	if _, has := MapField(rootC, \"content_hash\"); has {\n		if err := hashForm(mustField(rootC, \"content_hash\")); err != nil {\n			return Envelope{}, err\n		}\n	}","TestPreBoundaryRefusalsCarryNoName","F119"),
 ("P7b","model.go","if v.Kind != cbor.KindMap || len(v.Map) != 3 {\n		return false\n	}","if v.Kind != cbor.KindMap || len(v.Map) > 3 {\n		return false\n	}\n	if _, has := MapField(v, \"content_hash\"); !has {\n		return true\n	}","TestPreBoundaryRefusalsCarryNoName","F119"),
 ("P8","model.go","	if code != entitycore.FormatECFv1SHA256 {\n		return ErrUnsupportedHashFormat\n	}","	if code == 0x02 && len(v.Bytes) != n+64 {\n		return ErrBadEntity\n	}\n	if code != entitycore.FormatECFv1SHA256 {\n		return ErrUnsupportedHashFormat\n	}","TestPreBoundaryRefusalsCarryNoName","0x02 at 33 bytes"),
 ("P9","model.go","	if len(inc) == 0 {\n		return cbor.NewMap(cbor.Entry(\"root\", env.Root.ToCbor()))\n	}","","TestAnEnvelopeWithNoEntriesHasNoIncluded","included present"),
]
only=sys.argv[1:]
COMBO={"P7":["P7b"]}
byid={p[0]:p for p in P}
for pid,f,old,new,tests,expect in P:
    if pid=="P7b": continue
    if only and pid not in only: continue
    path=f"{SRC}/{f}"; bak=f"/tmp/k29/plants/{f}.bak"
    shutil.copy(path,bak)
    s=open(path).read(); assert s.count(old)==1,(pid,s.count(old)); s=s.replace(old,new)
    for extra in COMBO.get(pid,[]):
        _,_,o2,n2,_,_=byid[extra]; assert s.count(o2)==1,(extra,); s=s.replace(o2,n2)
    open(path,"w").write(s)
    try:
        cmd=["timeout","300","podman","run","--rm","--memory=4g","--memory-swap=4g","--pids-limit=2048","--cpus=4","--network=none","--security-opt","label=disable","-v","/tmp/spike-plain:/work","-v","/tmp/k29/gocache:/tmp/gc","localhost/entity-core-keystone/go:latest","sh","-c",f"cd /work/protocol-generator/go/src && GOWORK=off GOFLAGS=-buildvcs=false GOCACHE=/tmp/gc CGO_ENABLED=1 go test -tags ecseeds -count=1 -timeout 120s -run '^({tests})$' ./peer 2>&1"]
        out=subprocess.run(cmd,capture_output=True,text=True).stdout
        red="--- FAIL" in out; hit=expect in out
        fails=sorted({l.split()[2] for l in out.splitlines() if l.startswith("--- FAIL")})
        print(f"{pid}: {'RED' if red else 'GREEN (plant NOT caught)'} expect-line={'yes' if hit else 'no'} failing={fails}")
        if not red: print(out[-1500:])
    finally:
        shutil.copy(bak,path)
