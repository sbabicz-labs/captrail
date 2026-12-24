//go:build amd64 || arm64

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"syscall"
)

var nativeArch = map[string]uint32{"amd64": 0xc000003e, "arm64": 0xc00000b7}[runtime.GOARCH]

var families = strings.Fields(`AF_UNSPEC AF_UNIX AF_INET AF_AX25 AF_IPX AF_APPLETALK AF_NETROM AF_BRIDGE
AF_ATMPVC AF_X25 AF_INET6 AF_ROSE AF_DECnet AF_NETBEUI AF_SECURITY AF_KEY AF_NETLINK AF_PACKET
AF_ASH AF_ECONET AF_ATMSVC AF_RDS AF_SNA AF_IRDA AF_PPPOX AF_WANPIPE AF_LLC AF_IB AF_MPLS
AF_CAN AF_TIPC AF_BLUETOOTH AF_IUCV AF_RXRPC AF_ISDN AF_PHONET AF_IEEE802154 AF_CAIF
AF_ALG AF_NFC AF_VSOCK AF_KCM AF_QIPCRTR AF_SMC AF_XDP AF_MCTP`)

func familyName(domain uint32) string {
	if uint64(domain) < uint64(len(families)) {
		return families[domain]
	}
	return fmt.Sprintf("unknown_%d", domain)
}

type policy struct {
	allow   []string
	enosys  []string
	sockets map[string][]int
}

func loadBaseline(path string) (baseline, error) {
	var b baseline
	f, err := os.Open(path)
	if err != nil {
		return b, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxProfile+1))
	if err != nil {
		return b, err
	}
	if len(data) > maxProfile {
		return b, errors.New("baseline exceeds 8 MiB")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF || b.Schema != schema || b.Arch != runtime.GOARCH ||
		(b.Mode != "launch" && b.Mode != "attach") || len(b.Calls) == 0 {
		return b, fmt.Errorf("expected a %s baseline for linux/%s", schema, runtime.GOARCH)
	}
	return b, nil
}

func readPolicy(paths []string) (policy, error) {
	p := policy{sockets: make(map[string][]int)}
	if len(paths) == 0 {
		return p, errors.New("supply at least one baseline file")
	}
	allowed := map[string]bool{"execve": true, "exit": true, "exit_group": true, "rt_sigreturn": true}
	fallback := map[string]bool{}
	launched := false
	for _, path := range paths {
		b, err := loadBaseline(path)
		if err != nil {
			return p, err
		}
		if b.Mode == "launch" {
			launched = true
			if b.Exit == nil || *b.Exit != 0 {
				fmt.Fprintln(os.Stderr, "captrail: warning: a traced command did not exit successfully")
			}
		}
		for name, c := range b.Calls {
			if c == nil {
				return p, errors.New("missing syscall record")
			}
			// A nonblocking connection can start successfully without returning zero.
			if c.Success == 0 && !(name == "connect" && c.Errors["EINPROGRESS"] > 0) {
				if c.Errors["ENOSYS"] > 0 && len(c.Errors) == 1 {
					fallback[name] = true
				}
				continue
			}
			if name == "-" || !slices.Contains(syscallNames, name) {
				return p, fmt.Errorf("unknown successful syscall %q, update the native table", name)
			}
			allowed[name] = true
			if name == "socket" || name == "socketpair" {
				if len(c.Families) == 0 {
					return p, fmt.Errorf("missing %s domains", name)
				}
				for family, n := range c.Families {
					id := slices.Index(families, family)
					if id <= 0 || n == 0 {
						return p, fmt.Errorf("invalid socket family %q", family)
					}
					if !slices.Contains(p.sockets[name], id) {
						p.sockets[name] = append(p.sockets[name], id)
					}
				}
				slices.Sort(p.sockets[name])
			}
		}
	}
	if !launched {
		fmt.Fprintln(os.Stderr, "captrail: warning: live observations omit startup, include a launch trace before deployment")
	}
	for name := range fallback {
		if !allowed[name] && name != "-" && slices.Contains(syscallNames, name) {
			p.enosys = append(p.enosys, name)
		}
	}
	slices.Sort(p.enosys)
	p.allow = slices.Sorted(maps.Keys(allowed))
	return p, nil
}

func (p policy) systemd(keep string) string {
	var s strings.Builder
	s.WriteString("[Service]\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nAmbientCapabilities=\n")
	if keep != "" {
		fmt.Fprintf(&s, "CapabilityBoundingSet=%s\nAmbientCapabilities=%s\n", keep, keep)
	}
	s.WriteString("SystemCallArchitectures=native\nSystemCallErrorNumber=EPERM\nSystemCallFilter=")
	s.WriteString(strings.Join(p.allow, " ") + "\n")
	if len(p.enosys) > 0 {
		fmt.Fprintf(&s, "SystemCallFilter=~%s:ENOSYS\n", strings.Join(p.enosys, ":ENOSYS "))
	}
	domains := map[string]bool{}
	for _, ids := range p.sockets {
		for _, id := range ids {
			domains[families[id]] = true
		}
	}
	if len(domains) > 0 {
		fmt.Fprintf(&s, "RestrictAddressFamilies=%s\n", strings.Join(slices.Sorted(maps.Keys(domains)), " "))
	}
	return s.String()
}

func (p policy) oci() map[string]any {
	arch := map[string]string{"amd64": "SCMP_ARCH_X86_64", "arm64": "SCMP_ARCH_AARCH64"}[runtime.GOARCH]
	var simple []string
	var rules []map[string]any
	for _, name := range p.allow {
		if len(p.sockets[name]) == 0 {
			simple = append(simple, name)
			continue
		}
		for _, id := range p.sockets[name] {
			rules = append(rules, map[string]any{
				"names": []string{name}, "action": "SCMP_ACT_ALLOW",
				"args": []map[string]any{{"index": 0, "value": id, "op": "SCMP_CMP_EQ"}},
			})
		}
	}
	rules = append(rules, map[string]any{"names": simple, "action": "SCMP_ACT_ALLOW"})
	if len(p.enosys) > 0 {
		rules = append(rules, map[string]any{"names": p.enosys, "action": "SCMP_ACT_ERRNO", "errnoRet": int(syscall.ENOSYS)})
	}
	return map[string]any{
		"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": int(syscall.EPERM),
		"architectures": []string{arch}, "syscalls": rules,
	}
}
