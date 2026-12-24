# Security and limitations

Use captrail with software you own or are authorized to inspect. Public issues are the feedback channel. Describe problems with a minimal, synthetic example. Keep private traces, personal data, credentials and exploitable details out of issues and logs.

## Trust boundaries

- **Training executes the command with the caller's access.** Use a disposable environment and a dedicated unprivileged account. A hostile workload can deliberately train a permissive policy. Tracing changes timing and can suppress set-ID and file capability transitions. Avoid privileged executables.
- Attaching stops threads briefly and can perturb deadlines. Use a short window in staging. A process can exit, start another thread or change credentials during collection. The kernel may reject tracing under Yama, another tracer, container policy or an LSM. Leave those protections in place.
- No network requests, telemetry or updates come from captrail. The command you run still has its own environment and access. Standard streams go to the command. Its output may contain secrets. Baselines omit arguments, environment values, buffer contents and network addresses. Opt-in file names and even the syscall mix can identify a workload.
- Keep baselines in a directory you control. The writer uses exclusive creation with mode 0600. Use a private umask for redirected policy output. Read and review reports from trusted sources only. Reports are bounded at 8 MiB and file lists at 4,096 entries. Unresolved paths are counted.
- The live observer uses `PTRACE_SEIZE` and never sets `PTRACE_O_EXITKILL` on an existing service. A command launched by the tracer and its traced descendants **are killed if their tracer dies**. A launch waits for traced descendants, including background children.

## What the filter leaves open

Seccomp checks the syscall number and, for socket creation in the native and OCI filters, the requested address family. An allowed call generally works with **all** its arguments. `openat` permits attempts on other paths, `execve` can start other programs and a socket family does not restrict peers or ports. Review powerful interfaces such as `ioctl`, `io_uring_setup`, `clone`, `unshare`, `ptrace`, `bpf` and `mount` individually. Operations delegated to another process or submitted through a ring may be invisible as individual syscalls.

The launcher preserves the caller's UID, groups, environment, working directory and standard streams. It marks other descriptors close-on-exec. It sets `no_new_privs` and reduces capability sets on the thread that calls exec. When it has `CAP_SETPCAP` it also reduces the bounding set. Without that privilege the bounding mask may remain larger than the effective set. Non-root callers can retain only effective capabilities that are already ambient. A systemd unit with an explicit nonempty `-keep` can **grant** those ambient capabilities via the service manager. Review that choice separately.

None of these filters isolate the filesystem, user IDs, IPC, network destinations or resource use. Combine them with ordinary access controls, namespaces, cgroups and a suitable LSM. Never use a generated profile as the sole boundary for untrusted code. Read the [policy guide](docs/policies.md) before deployment.

## Releases

Use the latest reviewed version. Fixes ship as new releases. Validate downloaded assets using [the release checks](RELEASE.md) before executing them.
