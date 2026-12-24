//go:build amd64 || arm64

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var syscallNames = strings.Fields(syscallTable)

const schema = "captrail/v1"
const maxProfile = 8 << 20

type baseline struct {
	Schema  string            `json:"schema"`
	Arch    string            `json:"arch"`
	Mode    string            `json:"mode"`
	Exit    *int              `json:"exit_code,omitempty"`
	Tasks   int               `json:"tasks_seen"`
	Initial security          `json:"initial_security"`
	Calls   map[string]*call  `json:"syscalls"`
	Hints   map[string]string `json:"capabilities_to_test,omitempty"`
	Paths   map[string]string `json:"opened_paths,omitempty"`
	Missed  int               `json:"unresolved_paths,omitempty"`
}

type call struct {
	Success  uint64            `json:"succeeded"`
	Errors   map[string]uint64 `json:"errors,omitempty"`
	Families map[string]uint64 `json:"socket_families,omitempty"`
}

type security struct {
	UID         int      `json:"effective_uid"`
	NoNewPrivs  int      `json:"no_new_privs"`
	Seccomp     int      `json:"seccomp_mode"`
	Effective   []string `json:"effective"`
	Permitted   []string `json:"permitted"`
	Bounding    []string `json:"bounding"`
	Ambient     []string `json:"ambient"`
	Inheritable []string `json:"inheritable"`
}

func status(pid int) (security, error) {
	var s security
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return s, err
	}
	values := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		key, val, _ := strings.Cut(line, ":")
		values[key] = strings.TrimSpace(val)
	}
	uids := strings.Fields(values["Uid"])
	if len(uids) != 4 {
		return s, errors.New("invalid process UID record")
	}
	for dst, raw := range map[*int]string{&s.UID: uids[1], &s.NoNewPrivs: values["NoNewPrivs"], &s.Seccomp: values["Seccomp"]} {
		*dst, err = strconv.Atoi(raw)
		if err != nil {
			return s, errors.New("incomplete process status")
		}
	}
	for key, dst := range map[string]*[]string{"CapEff": &s.Effective, "CapPrm": &s.Permitted, "CapBnd": &s.Bounding, "CapAmb": &s.Ambient, "CapInh": &s.Inheritable} {
		n, e := strconv.ParseUint(values[key], 16, 64)
		if e != nil {
			return s, errors.New("incomplete process capabilities")
		}
		*dst = capNames(n)
	}
	return s, nil
}

func record(path string, pid int, duration time.Duration, paths bool, command []string) (int, error) {
	// Catch accidental replays before starting the workload. O_EXCL below closes the race.
	if _, err := os.Lstat(path); err == nil {
		return 0, fmt.Errorf("refusing to overwrite %q", path)
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	b := baseline{Schema: schema, Arch: runtime.GOARCH, Mode: "launch", Calls: make(map[string]*call), Hints: make(map[string]string)}
	if paths {
		b.Paths = make(map[string]string)
	}
	if pid != 0 {
		b.Mode = "attach"
	}
	if err := b.trace(pid, duration, command); err != nil {
		return 0, err
	}
	data, err := json.MarshalIndent(&b, "", "  ")
	if err != nil {
		return 0, err
	}
	if len(data) >= maxProfile {
		return 0, errors.New("trace exceeds 8 MiB, try a shorter run or omit -paths")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, err
	}
	if _, err = f.Write(append(data, '\n')); err != nil {
		f.Close()
		return 0, err
	}
	if err = f.Close(); err != nil {
		return 0, err
	}
	fmt.Fprintf(os.Stderr, "captrail: %d tasks, %d distinct calls, %d capability hints, %d paths (%d unresolved)\n", b.Tasks, len(b.Calls), len(b.Hints), len(b.Paths), b.Missed)
	for _, capability := range slices.Sorted(maps.Keys(b.Hints)) {
		fmt.Fprintf(os.Stderr, "  test without %s (%s)\n", capability, b.Hints[capability])
	}
	if b.Exit != nil {
		return *b.Exit, nil
	}
	return 0, nil
}

func (b *baseline) path(pid int, link, access string) {
	if b.Paths == nil {
		return
	}
	name, err := os.Readlink(fmt.Sprintf("/proc/%d/%s", pid, link))
	if err != nil || access == "" {
		b.Missed++
		return
	}
	if !strings.HasPrefix(name, "/") {
		return
	}
	if _, ok := b.Paths[name]; !ok && len(b.Paths) >= 4096 {
		b.Missed++
		return
	}
	modes := b.Paths[name] + access
	var ordered string
	for _, mode := range "rwxp" {
		if strings.ContainsRune(modes, mode) {
			ordered += string(mode)
		}
	}
	b.Paths[name] = ordered
}

func (b *baseline) opened(pid int, fd int64) {
	if b.Paths == nil {
		return
	}
	// The returned descriptor covers relative paths, symlinks and openat2 without reading user memory.
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, fd))
	if err == nil {
		for line := range strings.SplitSeq(string(data), "\n") {
			if val, ok := strings.CutPrefix(line, "flags:"); ok {
				flags, err := strconv.ParseUint(strings.TrimSpace(val), 8, 64)
				if err != nil {
					break
				}
				access := []string{"r", "w", "rw", ""}[flags&syscall.O_ACCMODE]
				if flags&0x200000 != 0 { // O_PATH
					access = "p"
				}
				b.path(pid, fmt.Sprintf("fd/%d", fd), access)
				return
			}
		}
	}
	b.Missed++
}

func (b *baseline) observe(pid int, name string, args [6]uint64, result int64, failed bool) {
	c := b.Calls[name]
	if c == nil {
		c = &call{}
		b.Calls[name] = c
	}
	if failed {
		errno := syscall.Errno(-result)
		key := errno.Error()
		switch errno {
		case syscall.EPERM:
			key = "EPERM"
		case syscall.EACCES:
			key = "EACCES"
		case syscall.ENOSYS:
			key = "ENOSYS"
		case syscall.ENOENT:
			key = "ENOENT"
		case syscall.EINPROGRESS:
			key = "EINPROGRESS"
		}
		if c.Errors == nil {
			c.Errors = make(map[string]uint64)
		}
		c.Errors[key]++
		return
	}
	c.Success++
	switch name {
	case "open", "openat", "openat2", "creat":
		b.opened(pid, result)
	case "socket", "socketpair":
		family := familyName(uint32(args[0]))
		if c.Families == nil {
			c.Families = make(map[string]uint64)
		}
		c.Families[family]++
		if family == "AF_PACKET" || (family == "AF_INET" || family == "AF_INET6") && args[1]&15 == syscall.SOCK_RAW {
			b.Hints["CAP_NET_RAW"] = "packet or raw IP socket"
		}
	case "chroot":
		b.Hints["CAP_SYS_CHROOT"] = "chroot"
	case "setuid", "setreuid", "setresuid":
		b.Hints["CAP_SETUID"] = "user ID operation, check whether the change is privileged"
	case "setgid", "setregid", "setresgid", "setgroups":
		b.Hints["CAP_SETGID"] = "group ID operation, check whether the change is privileged"
	case "chown", "fchown", "lchown", "fchownat":
		b.Hints["CAP_CHOWN"] = "ownership operation, check the requested owner and group"
	case "mknod", "mknodat":
		mode := args[1]
		if name == "mknodat" {
			mode = args[2]
		}
		if kind := mode & syscall.S_IFMT; kind == syscall.S_IFCHR || kind == syscall.S_IFBLK {
			b.Hints["CAP_MKNOD"] = "device node creation"
		}
	case "sethostname", "setdomainname", "mount", "umount2", "pivot_root":
		b.Hints["CAP_SYS_ADMIN"] = "namespace administration, prefer moving setup outside the service"
	case "settimeofday", "clock_settime":
		b.Hints["CAP_SYS_TIME"] = "changing a clock"
	case "reboot":
		b.Hints["CAP_SYS_BOOT"] = "reboot"
	}
}
