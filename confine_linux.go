//go:build amd64 || arm64

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// Linux UAPI <linux/capability.h>, ordered by capability number.
var capabilities = strings.Fields(`CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID
CAP_KILL CAP_SETGID CAP_SETUID CAP_SETPCAP CAP_LINUX_IMMUTABLE CAP_NET_BIND_SERVICE CAP_NET_BROADCAST
CAP_NET_ADMIN CAP_NET_RAW CAP_IPC_LOCK CAP_IPC_OWNER CAP_SYS_MODULE CAP_SYS_RAWIO CAP_SYS_CHROOT
CAP_SYS_PTRACE CAP_SYS_PACCT CAP_SYS_ADMIN CAP_SYS_BOOT CAP_SYS_NICE CAP_SYS_RESOURCE CAP_SYS_TIME
CAP_SYS_TTY_CONFIG CAP_MKNOD CAP_LEASE CAP_AUDIT_WRITE CAP_AUDIT_CONTROL CAP_SETFCAP CAP_MAC_OVERRIDE
CAP_MAC_ADMIN CAP_SYSLOG CAP_WAKE_ALARM CAP_BLOCK_SUSPEND CAP_AUDIT_READ CAP_PERFMON CAP_BPF
CAP_CHECKPOINT_RESTORE`)

func capNames(mask uint64) []string {
	names := []string{}
	for i := 0; mask != 0; i++ {
		if mask&1 != 0 {
			if i < len(capabilities) {
				names = append(names, capabilities[i])
			} else {
				names = append(names, fmt.Sprintf("unknown_%d", i))
			}
		}
		mask >>= 1
	}
	return names
}

func parseCaps(names string) (uint64, error) {
	var mask uint64
	if names == "" {
		return 0, nil
	}
	for name := range strings.SplitSeq(names, ",") {
		i := slices.Index(capabilities, name)
		if i < 0 {
			return 0, fmt.Errorf("invalid capability %q", name)
		}
		mask |= 1 << i
	}
	return mask, nil
}

func prctl(option, arg uintptr) error {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, option, arg, 0, 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func restrict(keep uint64) error {
	const prSetNoNewPrivs = 38
	if err := prctl(prSetNoNewPrivs, 1); err != nil {
		return fmt.Errorf("no_new_privs: %w", err)
	}
	header := [2]uint32{0x20080522, 0} // _LINUX_CAPABILITY_VERSION_3, current thread
	type word struct{ effective, permitted, inheritable uint32 }
	var data [2]word
	_, _, errno := syscall.RawSyscall(syscall.SYS_CAPGET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)), 0)
	if errno != 0 {
		return errno
	}
	current := uint64(data[0].effective) | uint64(data[1].effective)<<32
	if keep&^current != 0 {
		return errors.New("cannot retain capabilities outside the effective set")
	}
	if keep != 0 && os.Geteuid() != 0 {
		s, err := status(os.Getpid())
		if err != nil {
			return err
		}
		ambient, err := parseCaps(strings.Join(s.Ambient, ","))
		if err != nil || keep&^ambient != 0 {
			return errors.New("non-root execution requires retained capabilities to be ambient already")
		}
	}
	if current&(1<<8) != 0 { // CAP_SETPCAP
		for i := 0; i < 64; i++ {
			if keep&(uint64(1)<<i) != 0 {
				continue
			}
			err := prctl(syscall.PR_CAPBSET_DROP, uintptr(i))
			if err == syscall.EINVAL {
				break
			}
			if err != nil {
				return fmt.Errorf("reduce capability bounding set: %w", err)
			}
		}
	}
	for i := range data {
		value := uint32(keep >> (32 * i))
		data[i] = word{value, value, data[i].inheritable & value}
	}
	// Clearing permitted or inheritable bits also clears the corresponding ambient bits.
	_, _, errno = syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)), 0)
	if errno != 0 {
		return fmt.Errorf("drop capabilities: %w", errno)
	}
	return nil
}

func (p policy) filter() []syscall.SockFilter {
	const (
		load        = 0x20 // BPF_LD | BPF_W | BPF_ABS
		equal       = 0x15 // BPF_JMP | BPF_JEQ | BPF_K
		ret         = 0x06
		killProcess = 0x80000000
		allow       = 0x7fff0000
		errno       = 0x00050000
	)
	deny := syscall.SockFilter{Code: ret, K: errno | uint32(syscall.EPERM)}
	accept := syscall.SockFilter{Code: ret, K: allow}
	code := []syscall.SockFilter{
		{Code: load, K: 4}, // seccomp_data.arch
		{Code: equal, K: nativeArch, Jt: 1},
		{Code: ret, K: killProcess},
		{Code: load, K: 0}, // seccomp_data.nr
	}
	for _, name := range p.allow {
		nr := uint32(slices.Index(syscallNames, name))
		domains := p.sockets[name]
		if len(domains) == 0 {
			code = append(code, syscall.SockFilter{Code: equal, K: nr, Jf: 1}, accept)
			continue
		}
		// Both supported ABIs are little endian. The kernel uses the low 32 bits of domain.
		code = append(code, syscall.SockFilter{Code: equal, K: nr, Jf: uint8(2 + 2*len(domains))}, syscall.SockFilter{Code: load, K: 16})
		for _, domain := range domains {
			code = append(code, syscall.SockFilter{Code: equal, K: uint32(domain), Jf: 1}, accept)
		}
		code = append(code, deny)
	}
	for _, name := range p.enosys {
		code = append(code, syscall.SockFilter{Code: equal, K: uint32(slices.Index(syscallNames, name)), Jf: 1},
			syscall.SockFilter{Code: ret, K: errno | uint32(syscall.ENOSYS)})
	}
	return append(code, deny)
}

func confine(p policy, keep uint64, command []string) error {
	file, err := exec.LookPath(command[0])
	if err != nil {
		return err
	}
	path, err := syscall.BytePtrFromString(file)
	if err != nil {
		return err
	}
	argv, err := syscall.SlicePtrFromStrings(command)
	if err != nil {
		return err
	}
	env, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		return err
	}
	code := p.filter()
	prog := syscall.SockFprog{Len: uint16(len(code)), Filter: &code[0]}
	// Only this thread enters the new image. Never return a restricted thread to Go's scheduler.
	runtime.LockOSThread()
	// Do not give the workload inherited handles to resources the filter would block.
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return err
	}
	for _, file := range fds {
		fd, err := strconv.Atoi(file.Name())
		if err != nil {
			return err
		}
		if fd > 2 {
			_, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd), syscall.F_SETFD, syscall.FD_CLOEXEC)
			if errno != 0 && errno != syscall.EBADF {
				return errno
			}
		}
	}
	if err = restrict(keep); err != nil {
		return err
	}
	return enter(&prog, path, &argv[0], &env[0])
}

// No library or scheduler calls between installing the workload filter and execve.
//
//go:nosplit
func enter(prog *syscall.SockFprog, path *byte, argv, env **byte) error {
	const seccompModeFilter = 2
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, syscall.PR_SET_SECCOMP, seccompModeFilter, uintptr(unsafe.Pointer(prog)), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(path)), uintptr(unsafe.Pointer(argv)), uintptr(unsafe.Pointer(env)))
	syscall.RawSyscall(syscall.SYS_EXIT_GROUP, 126, 0, 0)
	for {
	}
}
