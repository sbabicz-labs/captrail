# From a trace to a policy

The useful question is whether the service can still do its job when a privilege is removed. Use a test with a meaningful pass condition. For a worker, verify the output, permissions and error handling. For a server, exercise requests over real connections, reload configuration and check shutdown. A process that starts and silently skips work has failed the test.

## 1. Choose the observation window

Launch captures the initial exec, loader, library startup and descendants. A running PID is useful for a busy phase that is expensive to reproduce. Attach to the process leader in the same PID namespace. captrail enumerates its existing threads and follows new forks and clones. Existing, separate child processes need their own observation. After attaching, check the target remains healthy. A quiet window can yield no completed calls.

```sh
umask 077
captrail trace -o startup.json -- ./worker --self-test
captrail trace -o active.json -pid "$pid" -duration 30s
captrail systemd startup.json active.json > worker.conf
```

An attach failure can be a deliberate [Yama policy](https://docs.kernel.org/admin-guide/LSM/Yama.html). Prefer launching an owned test process. Don't lower the host's ptrace protections. Tracing uses [PTRACE_GET_SYSCALL_INFO](https://man7.org/linux/man-pages/man2/ptrace.2.html) and pairs entry and exit stops by thread. Only completed calls contribute normal results. An in-flight call at detach may be missing. [Tracing can suppress privilege transitions during exec](https://man7.org/linux/man-pages/man2/execve.2.html).

## 2. Understand each piece of evidence

| Evidence | Policy decision |
| --- | --- |
| `initial_security` | Snapshot of effective UID, five capability sets, seccomp mode and `no_new_privs` for the leader. Use as context. It is never copied into the allowlist. |
| `syscalls.NAME.succeeded` | Include successful calls from any input trace. Only the native ABI is supported. Unknown successful numbers block generation. |
| `syscalls.NAME.errors` | Keep failures visible. Deny failure-only calls. A [nonblocking connect returning EINPROGRESS](https://man7.org/linux/man-pages/man2/connect.2.html) counts as a started connection. Known calls seen only returning ENOSYS receive an ENOSYS rule for library fallback. |
| `socket_families` | Restrict the first argument of `socket` and `socketpair` separately in the native and OCI filters. No addresses or port numbers are recorded. |
| `capabilities_to_test` | Successful operations such as a raw IP socket or an ownership change suggest tests. They never add capabilities automatically. |
| `opened_paths` | Optional observations from procfs, including resolved descriptors and access flags. A writable open may never lead to a write. |

The native and OCI filters also include `execve`, `exit`, `exit_group` and `rt_sigreturn` for launch, termination and signal return. Successful exit calls do not return to the tracer. Unlisted calls return EPERM. Changing an error code may change application behavior. Exercise missing files, retries, timeouts and optional features under the final policy.

A successful call can involve many permission checks. An unprivileged user can make some ownership or UID changes. Binding a low port depends on the network namespace's configuration. File modes, ACLs and LSMs can be decisive. See [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html) and [proc_pid_status(5)](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html).

## 3. Minimize capabilities on disposable state

`minimize` runs the test with the generated filter and no capabilities first. If it fails, captrail requires a passing run with the capabilities available for exec. It tries dropping one bit at a time in Linux capability-number order, starting over after each successful removal. At the end, no single remaining capability could be removed in the last pass. Another combination may also work. A flaky test or state left by a previous trial invalidates the result.

- Exit zero means success. Exit 1 through 124 means the trial failed. Signals, timeouts and higher statuses abort the search. The default per-trial timeout is ten seconds. A timeout targets the trial process group. A detached daemon can escape the group, so test only foreground commands.
- Each trial uses the current directory and environment, with standard streams connected to `/dev/null`. The test must check its own effects and clean up after itself. Never put real credentials in a test.
- The output is a candidate argument. Review it, run the command again with `run`, then test the deployed service. A successful zero-capability test still has the caller's Unix identity and filesystem rights.

For example, in an isolated test container whose root process already had only `CAP_CHOWN` and `CAP_SYS_CHROOT`, this experiment retained just `CAP_SYS_CHROOT`. It changes the test process's root to its current root. Don't add privileges to a real service to repeat the example.

```sh
captrail trace -o root.json -- python3 -I -c 'import os; os.chroot("/")'
captrail minimize root.json -- python3 -I -c 'import os; os.chroot("/")'
captrail run -keep=CAP_SYS_CHROOT root.json -- python3 -I -c 'import os; os.chroot("/")'
```

The launcher sets [no_new_privs](https://docs.kernel.org/userspace-api/no_new_privs.html) before reducing the thread's permissions. Dropping the bounding set additionally needs [CAP_SETPCAP](https://man7.org/linux/man-pages/man2/PR_CAPBSET_DROP.2const.html). Read [the remaining limits](../SECURITY.md).

## 4. Test the target deployment

### A native command

Use `captrail run FILE... -- COMMAND` in staging. It installs a classic BPF seccomp filter immediately before exec. The filter checks the audit architecture first, kills a mismatched ABI and never allows x32 syscall numbers. Other threads of the launcher disappear at exec. Descendants inherit the filter. Training on another libc, kernel, CPU, container image or service configuration may miss calls. The [kernel seccomp guide](https://docs.kernel.org/userspace-api/seccomp_filter.html) explains the architecture check, vDSO and the limits of inspecting pointers.

### A systemd service

Read `captrail systemd FILE...` alongside `systemctl cat example.service`. Use a dedicated `User=` and review every existing drop-in. Merge the candidate manually. Repeated syscall and address-family directives can combine, while the empty capability assignments clear previous sets. A nonempty `-keep` outputs both a bounding set and ambient grants. Some calls are implicitly allowed by systemd, and its family restriction applies to socket creation differently from the native filter. Commands prefixed with `+` can bypass unit settings. Check [systemd.exec](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) for your installed version.

For filesystem access, compare the `-paths` report with the directories the application owns. Prefer `StateDirectory=` and `RuntimeDirectory=` for service data. Consider `ProtectSystem=strict` with narrow `ReadWritePaths=` after checking rotations, temporary files and atomic replacements. Never turn arbitrary captured paths into unit text. Access via inherited descriptors, metadata changes, deletes and renames can be absent from this report. Use a suitable LSM such as [Landlock](https://docs.kernel.org/userspace-api/landlock.html) for additional filesystem controls.

Test a **copy** of the complete unit with `systemd-analyze verify /path/to/example.service`. Check the merged settings and journal on a staging host, then exercise the workload. A syntax check can't prove the unit works. Keep the prior configuration. To roll back, restore only the changed drop-in, reload the manager, restart the staging unit and check its health.

### An OCI container

The [OCI specification](https://github.com/opencontainers/runtime-spec/blob/main/config-linux.md#seccomp) separates seccomp from capabilities. A custom profile can replace the runtime's defaults. Compare it with your [existing runtime policy](https://docs.docker.com/engine/security/seccomp/) and keep stricter controls. Use the exact image, architecture, account and runtime version being deployed.

A trace inside a container misses runtime calls **before** the program starts. On Linux arm64 with Docker 29.5.3 and runc 1.3.5, a minimal `/bin/echo` trace required six additional calls for runtime file descriptor setup. Review any additions on your platform. They also become available to the workload.

```sh
captrail seccomp -runtime fstatfs,fstat,fcntl,statx,readlinkat,getdents64 echo.json > reviewed.json
docker run --rm --network=none --cap-drop=ALL --security-opt no-new-privileges \
  --security-opt "seccomp=$PWD/reviewed.json" "$PINNED_IMAGE" /bin/echo confined
```

The `-runtime` option only affects OCI export. It rejects unknown names and unrestricted socket creation. In the same test, the profile let echo run and blocked a separate sleep command. Repeat the check after a runtime or image upgrade.

## When to use another collector

For service-oriented hardening, [Systemd Hardening Helper](https://github.com/desbma/shh) profiles services with strace and proposes a broader set of systemd directives. For container lifecycle recording, [oci-seccomp-bpf-hook](https://github.com/containers/oci-seccomp-bpf-hook) observes workloads through eBPF and can respect a base profile. For cluster deployment, review [Kubernetes seccomp profiles](https://kubernetes.io/docs/reference/node/seccomp/). captrail focuses on one program at a time, with no agent, privileged kernel probe or persistent service.
