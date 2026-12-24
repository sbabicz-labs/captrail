//go:build amd64 || arm64

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

// Linux UAPI, <linux/ptrace.h>. The last two fields overlay the exit result and is_error flag.
type syscallInfo struct {
	Op     uint8
	_      [3]byte
	Arch   uint32
	IP, SP uint64
	Number uint64
	Args   [6]uint64
}

const (
	ptraceSeize       = 0x4206
	ptraceInterrupt   = 0x4207
	ptraceListen      = 0x4208
	ptraceSyscallInfo = 0x420e
	eventStop         = 128
	exitKill          = 1 << 20
	traceOptions      = syscall.PTRACE_O_TRACESYSGOOD | syscall.PTRACE_O_TRACEFORK | syscall.PTRACE_O_TRACEVFORK | syscall.PTRACE_O_TRACECLONE | syscall.PTRACE_O_TRACEEXEC
)

func ptrace(request uintptr, tid int, addr, data uintptr) error {
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, request, uintptr(tid), addr, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func (b *baseline) syscallStop(tid int, pending map[int]syscallInfo) error {
	var info syscallInfo
	_, _, errno := syscall.Syscall6(syscall.SYS_PTRACE, ptraceSyscallInfo, uintptr(tid), unsafe.Sizeof(info), uintptr(unsafe.Pointer(&info)), 0, 0)
	if errno != 0 {
		return fmt.Errorf("PTRACE_GET_SYSCALL_INFO (requires Linux 5.3+): %w", errno)
	}
	if info.Arch != nativeArch || info.Op == 1 && runtime.GOARCH == "amd64" && info.Number&0x40000000 != 0 {
		return errors.New("foreign or x32 syscall ABI, refusing a mixed trace")
	}
	switch info.Op {
	case 1:
		pending[tid] = info
	case 2:
		entry, ok := pending[tid]
		if !ok { // Attached mid-call, or returning from exec.
			return nil
		}
		delete(pending, tid)
		var name string
		if entry.Number < uint64(len(syscallNames)) && syscallNames[entry.Number] != "-" {
			name = syscallNames[entry.Number]
		} else {
			name = "syscall_" + strconv.FormatUint(entry.Number, 10)
			if b.Calls[name] == nil && len(b.Calls) >= 1024 {
				return errors.New("too many unknown syscall numbers")
			}
		}
		b.observe(tid, name, entry.Args, int64(info.Number), byte(info.Args[0]) != 0)
	default:
		return errors.New("missing syscall stop information")
	}
	return nil
}

func launch(command []string) (int, error) {
	path, err := exec.LookPath(command[0])
	if err != nil {
		return 0, err
	}
	pid, err := syscall.ForkExec(path, command, &syscall.ProcAttr{
		Env: os.Environ(), Files: []uintptr{0, 1, 2}, Sys: &syscall.SysProcAttr{Ptrace: true},
	})
	if err != nil {
		return 0, fmt.Errorf("start traced command: %w", err)
	}
	var w syscall.WaitStatus
	for {
		_, err = syscall.Wait4(pid, &w, 0, nil)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil || !w.Stopped() || w.StopSignal() != syscall.SIGTRAP {
		return 0, errors.New("missing initial exec stop")
	}
	if err = syscall.PtraceSetOptions(pid, traceOptions|exitKill); err != nil {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		return 0, err
	}
	return pid, nil
}

func attach(pid int, tasks map[int]bool) error {
	if pid == os.Getpid() {
		return errors.New("cannot trace self")
	}
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		tid, err := strconv.Atoi(entry.Name())
		if err != nil {
			return err
		}
		if err = ptrace(ptraceSeize, tid, 0, traceOptions); err != nil {
			if err == syscall.ESRCH && tid != pid {
				continue
			}
			return fmt.Errorf("attach to thread %d: %w (check ownership, Yama and existing tracers)", tid, err)
		}
		tasks[tid] = false
		if err = ptrace(ptraceInterrupt, tid, 0, 0); err != nil && err != syscall.ESRCH {
			return err
		}
	}
	if _, ok := tasks[pid]; !ok {
		return errors.New("specify the process leader PID")
	}
	return nil
}

func (b *baseline) trace(pid int, duration time.Duration, command []string) error {
	// Linux assigns ptrace ownership to a single OS thread.
	done := make(chan error)
	go func() {
		runtime.LockOSThread()
		done <- b.follow(pid, duration, command)
	}()
	return <-done
}

func (b *baseline) follow(pid int, duration time.Duration, command []string) error {
	tasks := make(map[int]bool) // true until an auto-attached child's first stop
	pending := make(map[int]syscallInfo)
	var err error
	live := pid != 0
	flags := syscall.WALL
	if live {
		if err = attach(pid, tasks); err != nil {
			return err
		}
		flags |= syscall.WNOHANG
	} else {
		if pid, err = launch(command); err != nil {
			return err
		}
		tasks[pid] = false
		b.observe(pid, "execve", [6]uint64{}, 0, false)
	}
	b.Tasks = len(tasks)
	if b.Initial, err = status(pid); err != nil {
		return err
	}
	b.path(pid, "exe", "x")
	if !live {
		if err = syscall.PtraceSyscall(pid, 0); err != nil {
			return err
		}
	}
	end := time.Now().Add(duration)
	detaching := false
	for len(tasks) > 0 {
		if live && !detaching && time.Now().After(end) {
			detaching = true
			for tid := range tasks {
				if err = ptrace(ptraceInterrupt, tid, 0, 0); err != nil && err != syscall.ESRCH {
					return fmt.Errorf("interrupt thread %d for detach: %w", tid, err)
				}
			}
		}
		var w syscall.WaitStatus
		tid, err := syscall.Wait4(-1, &w, flags, nil)
		if err == syscall.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("wait for traced task: %w", err)
		}
		if tid == 0 {
			if detaching && time.Since(end) > 2*time.Second {
				return errors.New("timed out waiting for a thread to detach")
			}
			time.Sleep(100 * time.Microsecond)
			continue
		}
		if w.Exited() || w.Signaled() {
			delete(tasks, tid)
			delete(pending, tid)
			if tid == pid {
				code := w.ExitStatus()
				if w.Signaled() {
					code = 128 + int(w.Signal())
				}
				b.Exit = &code
			}
			continue
		}
		fresh, known := tasks[tid]
		if !known {
			b.Tasks++
		}
		tasks[tid] = false
		sig, event := w.StopSignal(), int(uint32(w)>>16)
		deliver := 0
		switch {
		case sig == syscall.SIGTRAP|0x80:
			if err = b.syscallStop(tid, pending); err != nil {
				return err
			}
		case event == syscall.PTRACE_EVENT_FORK || event == syscall.PTRACE_EVENT_VFORK || event == syscall.PTRACE_EVENT_CLONE:
			child, err := syscall.PtraceGetEventMsg(tid)
			if err != nil {
				return err
			}
			if _, ok := tasks[int(child)]; !ok {
				tasks[int(child)] = true
				b.Tasks++
			}
		case event == syscall.PTRACE_EVENT_EXEC:
			former, err := syscall.PtraceGetEventMsg(tid)
			if err != nil {
				return err
			}
			if int(former) != tid {
				delete(pending, tid)
				if entry, ok := pending[int(former)]; ok {
					pending[tid] = entry
				}
				delete(tasks, int(former))
				delete(pending, int(former))
			}
			b.path(tid, "exe", "x")
		case event == eventStop:
			if !detaching && sig != syscall.SIGTRAP && !fresh && known {
				if err = ptrace(ptraceListen, tid, 0, 0); err != nil && err != syscall.ESRCH {
					return err
				}
				continue
			}
		case (fresh || !known) && sig == syscall.SIGSTOP:
			// Synthetic first stop of a child followed with PTRACE_TRACEME.
		default:
			deliver = int(sig)
		}
		if detaching {
			if err = ptrace(syscall.PTRACE_DETACH, tid, 0, uintptr(deliver)); err != nil && err != syscall.ESRCH {
				return fmt.Errorf("detach from thread %d: %w", tid, err)
			}
			delete(tasks, tid)
			continue
		}
		if err = syscall.PtraceSyscall(tid, deliver); err != nil && err != syscall.ESRCH {
			return err
		}
	}
	return nil
}
