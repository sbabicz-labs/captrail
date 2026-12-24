//go:build amd64 || arm64

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

func reduce(available uint64, trial func(uint64) (bool, error)) (uint64, error) {
	if ok, err := trial(0); err != nil || ok {
		return 0, err
	}
	if available == 0 {
		return 0, errors.New("test failed with no capabilities available")
	}
	if ok, err := trial(available); err != nil {
		return 0, err
	} else if !ok {
		return 0, errors.New("test also failed with all available capabilities, check the baseline and test")
	}
	keep := available
	for i := 0; i < len(capabilities); i++ {
		bit := uint64(1) << i
		if keep&bit == 0 {
			continue
		}
		ok, err := trial(keep &^ bit)
		if err != nil {
			return 0, err
		}
		if ok {
			keep &^= bit
			// Recheck earlier successes and failures against the smaller set.
			i = -1
		}
	}
	return keep, nil
}

func minimize(files, command []string, timeout time.Duration) error {
	s, err := status(os.Getpid())
	if err != nil {
		return err
	}
	available, err := parseCaps(strings.Join(s.Effective, ","))
	if err != nil {
		return err
	}
	if s.UID != 0 {
		ambient, err := parseCaps(strings.Join(s.Ambient, ","))
		if err != nil {
			return err
		}
		available &= ambient
	}
	fmt.Fprintln(os.Stderr, "captrail: replaying the test under seccomp, starting with no capabilities")
	trials := 0
	keep, err := reduce(available, func(mask uint64) (bool, error) {
		trials++
		args := []string{"run", "-keep=" + strings.Join(capNames(mask), ",")}
		args = append(args, files...)
		args = append(args, "--")
		args = append(args, command...)
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/proc/self/exe", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		err := cmd.Run()
		if ctx.Err() != nil {
			return false, fmt.Errorf("trial %d timed out", trials)
		}
		if err == nil {
			return true, nil
		}
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() < 0 || exit.ExitCode() >= 125 {
			return false, fmt.Errorf("trial %d aborted: %w", trials, err)
		}
		return false, nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "captrail: %d trials, %d retained capabilities. Confirm with an independent test.\n", trials, len(capNames(keep)))
	fmt.Println("-keep=" + strings.Join(capNames(keep), ","))
	return nil
}
