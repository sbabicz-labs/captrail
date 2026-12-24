//go:build amd64 || arm64

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

const version = "0.1.0"

const usage = `captrail — profile and confine a Linux workload

  captrail trace [-paths] -o FILE -- COMMAND [ARGS...]
  captrail trace [-paths] -o FILE -pid PID [-duration 10s]
  captrail seccomp [-runtime NAME,NAME] FILE...
  captrail systemd [-keep CAP_A,CAP_B] FILE...
  captrail run [-keep CAP_A,CAP_B] FILE... -- COMMAND [ARGS...]
  captrail minimize [-timeout 10s] FILE... -- TEST [ARGS...]

Trace runs a trusted command without a sandbox. Paths are opt-in.
Policies combine successful calls from one or more traces. Review before use.
Run applies seccomp and drops capabilities unless explicitly retained.
Minimize repeatedly executes a disposable test under the filter. Exit 0 must
mean all required behavior worked. Never replay a production command.`

func main() {
	code, err := cli(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, "captrail:", err)
		os.Exit(125)
	}
	os.Exit(code)
}

func cli(args []string) (int, error) {
	if len(args) == 0 {
		return 0, errors.New(usage)
	}
	if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
		fmt.Println(usage)
		return 0, nil
	}
	action, args := args[0], args[1:]
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprintln(os.Stderr, usage); fs.PrintDefaults() }
	var keep, extra string
	var timeout time.Duration
	switch action {
	case "version", "-version", "--version":
		fmt.Println("captrail", version)
		return 0, nil
	case "help", "-h", "--help":
		fmt.Println(usage)
		return 0, nil
	case "trace":
		out := fs.String("o", "", "new private JSON file")
		paths := fs.Bool("paths", false, "record resolved file names and access modes")
		pid := fs.Int("pid", 0, "observe a running process and its threads")
		duration := fs.Duration("duration", 10*time.Second, "live observation window")
		if err := fs.Parse(args); err != nil {
			return 0, err
		}
		if *out == "" || *pid < 0 || *duration <= 0 || (*pid == 0 && fs.NArg() == 0) || (*pid != 0 && fs.NArg() != 0) {
			return 0, errors.New("specify -o FILE and either a command or a positive -pid")
		}
		return record(*out, *pid, *duration, *paths, fs.Args())
	case "systemd", "run":
		fs.StringVar(&keep, "keep", "", "comma-separated capabilities to retain")
	case "minimize":
		fs.DurationVar(&timeout, "timeout", 10*time.Second, "maximum duration of each test")
	case "seccomp":
		fs.StringVar(&extra, "runtime", "", "reviewed additional OCI runtime syscalls")
	default:
		return 0, errors.New(usage)
	}
	var command []string
	if action == "run" || action == "minimize" {
		i := slices.Index(args, "--")
		if i < 1 || i+1 >= len(args) {
			return 0, errors.New("expected FILE... -- COMMAND [ARGS...]")
		}
		command, args = args[i+1:], args[:i]
	}
	if err := fs.Parse(args); err != nil {
		return 0, err
	}
	caps, err := parseCaps(keep)
	if err != nil {
		return 0, err
	}
	p, err := readPolicy(fs.Args())
	if err != nil {
		return 0, err
	}
	switch action {
	case "run":
		return 0, confine(p, caps, command)
	case "minimize":
		if timeout <= 0 {
			return 0, errors.New("-timeout must be positive")
		}
		return 0, minimize(fs.Args(), command, timeout)
	case "systemd":
		_, err = fmt.Fprint(os.Stdout, p.systemd(strings.Join(capNames(caps), " ")))
	case "seccomp":
		if extra != "" {
			for name := range strings.SplitSeq(extra, ",") {
				if name == "-" || !slices.Contains(syscallNames, name) || name == "socket" || name == "socketpair" || slices.Contains(p.enosys, name) {
					return 0, fmt.Errorf("invalid or conflicting runtime syscall %q", name)
				}
				p.allow = append(p.allow, name)
			}
			slices.Sort(p.allow)
			p.allow = slices.Compact(p.allow)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		err = enc.Encode(p.oci())
	}
	return 0, err
}
