// F271 restart probe. Built by tools/restart-probe/run.sh together with the peer-contract driver wire.go.
// F271 probe (scratch, not a gate): does a peer that keeps its key across a restart
// re-admit a capability it revoked before the restart?
package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func start(cmdline, addr string) *exec.Cmd {
	p := strings.Fields(cmdline)
	c := exec.Command(p[0], p[1:]...)
	c.Stdout, c.Stderr = nil, nil
	if err := c.Start(); err != nil {
		fmt.Println("START-ERR", err)
		os.Exit(2)
	}
	for i := 0; i < 150; i++ {
		if k, err := net.DialTimeout("tcp", addr, 200*time.Millisecond); err == nil {
			k.Close()
			time.Sleep(300 * time.Millisecond)
			return c
		}
		time.Sleep(100 * time.Millisecond)
	}
	fmt.Println("NO-LISTEN")
	os.Exit(2)
	return nil
}

func stop(c *exec.Cmd) {
	_ = c.Process.Signal(syscall.SIGTERM)
	d := make(chan struct{})
	go func() { c.Wait(); close(d) }()
	select {
	case <-d:
	case <-time.After(5 * time.Second):
		c.Process.Kill()
		<-d
	}
	time.Sleep(500 * time.Millisecond)
}

func show(label string, f func() (map[string]interface{}, error)) int {
	e, err := f()
	if err != nil {
		fmt.Printf("%-44s ERR %v\n", label, err)
		return -1
	}
	st, code, _ := statusOf(e)
	fmt.Printf("%-44s %d %s\n", label, st, code)
	return st
}

func main() {
	addr, startCmd, restartCmd := os.Args[1], os.Args[2], os.Args[3]
	to := 5 * time.Second
	const seed = 0x42
	probe := func(s *session, tag string) (map[string]interface{}, error) {
		return s.authedExecute(tag, "system/tree", "get", emptyParams(), []string{"system/peer/self"})
	}

	p := start(startCmd, addr)
	s1, err := dialSession(addr, seed, to)
	if err != nil {
		fmt.Println("DIAL1", err)
		stop(p)
		os.Exit(2)
	}
	T, M := s1.capHash, s1.capMat
	fmt.Printf("token T = %x\n", T[:8])
	show("1. T presented before revoke (control)", func() (map[string]interface{}, error) { return probe(s1, "c1") })
	rv := entity("system/capability/revoke-request", cmap(pair{txt("token"), bstr(T)}, pair{txt("reason"), txt("f271")}))
	show("2. revoke T", func() (map[string]interface{}, error) {
		return s1.authedExecute("rv", "system/capability", "revoke", rv, []string{"system/capability/revocations/" + fmt.Sprintf("%x", T)})
	})
	s1.close()
	s1b, err := dialSession(addr, seed, to)
	if err != nil {
		fmt.Println("DIAL1b", err)
		stop(p)
		os.Exit(2)
	}
	s1b.capHash, s1b.capMat = T, M
	show("3. T presented after revoke, same process", func() (map[string]interface{}, error) { return probe(s1b, "c3") })
	s1b.close()
	stop(p)

	p2 := start(restartCmd, addr)
	s2, err := dialSession(addr, seed, to)
	if err != nil {
		fmt.Println("DIAL2", err)
		stop(p2)
		os.Exit(2)
	}
	fmt.Printf("after restart, peer_id same as before: %v\n", s2.remotePeerID == s1.remotePeerID)
	s2.capHash, s2.capMat = T, M
	show("4. T presented AFTER RESTART", func() (map[string]interface{}, error) { return probe(s2, "c4") })
	s2.close()
	stop(p2)
}
