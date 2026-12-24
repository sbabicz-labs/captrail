//go:build amd64 || arm64

package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestLiveDetach(t *testing.T) {
	// Be the parent so this works with Yama's restricted-ptrace setting.
	cmd := exec.Command("/bin/sh", "-c", "while :; do test -r /proc/self/status; done")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	b := sample()
	b.Mode = "attach"
	if err := b.trace(cmd.Process.Pid, 200*time.Millisecond, nil); err != nil {
		t.Fatal(err)
	}
	if b.Tasks < 1 || len(b.Calls) == 0 {
		t.Fatal("no live observations")
	}
	deadline := time.Now().Add(time.Second)
	for {
		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "TracerPid:\t0\n") {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("child still traced")
		}
		time.Sleep(time.Millisecond)
	}
}
