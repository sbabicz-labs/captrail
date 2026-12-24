//go:build amd64 || arm64

package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func sample() baseline {
	code := 0
	return baseline{Schema: schema, Arch: runtime.GOARCH, Mode: "launch", Exit: &code, Tasks: 1, Calls: map[string]*call{}, Hints: map[string]string{}}
}

func save(t *testing.T, b baseline) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "input.json")
	data, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestEvidence(t *testing.T) {
	b := sample()
	b.observe(0, "chroot", [6]uint64{}, -1, true)
	b.observe(0, "socket", [6]uint64{syscall.AF_INET, syscall.SOCK_RAW}, -1, true)
	if len(b.Hints) != 0 {
		t.Fatal("a denial suggested a capability")
	}
	b.observe(0, "socket", [6]uint64{syscall.AF_UNIX, syscall.SOCK_STREAM}, 3, false)
	if len(b.Hints) != 0 {
		t.Fatal("stream socket suggested CAP_NET_RAW")
	}
	b.observe(0, "socket", [6]uint64{syscall.AF_INET, syscall.SOCK_RAW | syscall.SOCK_CLOEXEC}, 4, false)
	if b.Hints["CAP_NET_RAW"] == "" {
		t.Fatal("missing raw IP evidence")
	}
	if b.Calls["socket"].Errors["EPERM"] != 1 || b.Calls["socket"].Success != 2 || b.Calls["socket"].Families["AF_INET"] != 1 {
		t.Fatal("bad counters")
	}
}

// Evaluate the small classic BPF instruction set the launcher emits, including foreign ABI input.
func evaluate(t *testing.T, code []syscall.SockFilter, arch, nr, arg uint32) uint32 {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(code); pc++ {
		ins := code[pc]
		switch ins.Code {
		case 0x20:
			a = map[uint32]uint32{0: nr, 4: arch, 16: arg}[ins.K]
		case 0x15:
			if a == ins.K {
				pc += int(ins.Jt)
			} else {
				pc += int(ins.Jf)
			}
		case 0x06:
			return ins.K
		default:
			t.Fatal("unexpected BPF instruction")
		}
	}
	t.Fatal("BPF fell off end")
	return 0
}

func TestPolicies(t *testing.T) {
	a, b := sample(), sample()
	a.Calls["socket"] = &call{Success: 1, Families: map[string]uint64{"AF_UNIX": 1}}
	a.Calls["mount"] = &call{Errors: map[string]uint64{"EPERM": 1}}
	a.Calls["connect"] = &call{Errors: map[string]uint64{"EINPROGRESS": 1}}
	a.Calls["clone3"] = &call{Errors: map[string]uint64{"ENOSYS": 1}}
	a.Calls["read"] = &call{Errors: map[string]uint64{"EACCES": 1}}
	a.Paths = map[string]string{"/%i\nExecStart=/bad": "w"}
	a.Initial.Effective = []string{"CAP_SYS_ADMIN"}
	b.Calls["read"] = &call{Success: 3}
	b.Calls["socket"] = &call{Success: 1, Families: map[string]uint64{"AF_INET6": 1}}
	b.Calls["socketpair"] = &call{Success: 1, Families: map[string]uint64{"AF_UNIX": 1}}
	paths := []string{save(t, a), save(t, b)}
	p, err := readPolicy(paths)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"connect", "execve", "exit", "exit_group", "read", "rt_sigreturn", "socket", "socketpair"}
	if !slices.Equal(p.allow, want) || !slices.Equal(p.enosys, []string{"clone3"}) {
		t.Fatal(p)
	}
	const allow, kill, deny, unimplemented = 0x7fff0000, 0x80000000, 0x50001, 0x50026
	for _, c := range []struct{ arch, nr, domain, want uint32 }{
		{0, syscall.SYS_READ, 0, kill},
		{nativeArch, syscall.SYS_READ, 0, allow},
		{nativeArch, syscall.SYS_WRITE, 0, deny},
		{nativeArch, syscall.SYS_READ | 0x40000000, 0, deny},
		{nativeArch, syscall.SYS_MOUNT, 0, deny},
		{nativeArch, 435, 0, unimplemented},
		{nativeArch, syscall.SYS_SOCKET, syscall.AF_UNIX, allow},
		{nativeArch, syscall.SYS_SOCKET, syscall.AF_INET6, allow},
		{nativeArch, syscall.SYS_SOCKET, syscall.AF_INET, deny},
		{nativeArch, syscall.SYS_SOCKETPAIR, syscall.AF_INET6, deny},
		{nativeArch, syscall.SYS_EXIT_GROUP, 0, allow},
	} {
		if got := evaluate(t, p.filter(), c.arch, c.nr, c.domain); got != c.want {
			t.Errorf("case %+v got %#x", c, got)
		}
	}
	unit := p.systemd("")
	if !strings.Contains(unit, "NoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n") ||
		!strings.Contains(unit, "RestrictAddressFamilies=AF_INET6 AF_UNIX") || strings.Contains(unit, "ExecStart") || strings.Contains(unit, "CAP_SYS_ADMIN") {
		t.Fatal(unit)
	}
	raw, _ := json.Marshal(p.oci())
	if !strings.Contains(string(raw), `"defaultAction":"SCMP_ACT_ERRNO"`) || strings.Contains(string(raw), "mount") {
		t.Fatal(string(raw))
	}
	slices.Reverse(paths)
	reversed, err := readPolicy(paths)
	if err != nil {
		t.Fatal(err)
	}
	reverseJSON, _ := json.Marshal(reversed.oci())
	if string(raw) != string(reverseJSON) || unit != reversed.systemd("") {
		t.Fatal("order affects policy")
	}
}

func TestRejectInvalidProfiles(t *testing.T) {
	for _, mutate := range []func(*baseline){
		func(b *baseline) { b.Arch = "foreign" },
		func(b *baseline) { b.Schema = "wrong" },
		func(b *baseline) { b.Calls["read"] = nil },
		func(b *baseline) { b.Calls["read\nExecStart=/bad"] = &call{Success: 1} },
		func(b *baseline) { b.Calls["-"] = &call{Success: 1} },
		func(b *baseline) { b.Calls["socket"] = &call{Success: 1} },
		func(b *baseline) {
			b.Calls["socket"] = &call{Success: 1, Families: map[string]uint64{"AF_UNIX\nExecStart=/bad": 1}}
		},
	} {
		b := sample()
		b.Calls["read"] = &call{Success: 1}
		mutate(&b)
		if _, err := readPolicy([]string{save(t, b)}); err == nil {
			t.Fatal("invalid baseline accepted")
		}
	}
	for _, cap := range []string{"CAP_KILL,", "CAP_SYS_ADMIN\nExecStart=/bad", "CAP_FAKE", "all"} {
		if _, err := parseCaps(cap); err == nil {
			t.Fatal("invalid capability accepted")
		}
	}
}

func TestReduce(t *testing.T) {
	available, _ := parseCaps("CAP_SYS_CHROOT,CAP_CHOWN,CAP_NET_RAW")
	if available != 1|1<<18|1<<13 {
		t.Fatalf("wrong bits: %x", available)
	}
	first := true
	result, err := reduce(available, func(mask uint64) (bool, error) {
		if first && mask != 0 || mask&^available != 0 {
			t.Fatal("unsafe candidate")
		}
		first = false
		return mask&(1<<18) != 0, nil
	})
	if err != nil || !slices.Equal(capNames(result), []string{"CAP_SYS_CHROOT"}) {
		t.Fatal(result, err)
	}
	if _, err = reduce(available, func(uint64) (bool, error) { return false, nil }); err == nil {
		t.Fatal("accepted failing workload")
	}
	aborted := errors.New("trial aborted")
	if _, err = reduce(available, func(uint64) (bool, error) { return false, aborted }); !errors.Is(err, aborted) {
		t.Fatal("lost trial error")
	}
}
