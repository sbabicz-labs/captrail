# captrail

Find out what a Linux program does, then run it with fewer privileges. captrail follows system calls across threads and child processes, records a private JSON baseline and turns it into a **seccomp allowlist** or a **systemd service policy**. It can also test which capabilities a repeatable workload can give up.

The baseline records evidence from the runs you choose. A capability in `CapEff` may never be needed. A recovery path you never exercised may need a syscall you didn't see. Start with a trusted workload in staging.

## Install

Linux x86-64 or arm64, kernel 5.3 or newer, procfs and seccomp filter support. Use the native ABI.

[Download v0.1.0](https://github.com/sbabicz-labs/captrail/releases/tag/v0.1.0), built from [commit `c7f0b621`](https://github.com/sbabicz-labs/captrail/commit/c7f0b621307abe8bddadccfb9b508263a9295b32). [Verify the release and executable](RELEASE.md#verify-a-published-binary) before running it. The examples below assume the verified executable is named `./captrail`.

| Linux binary | SHA-256 |
| --- | --- |
| [x86-64](https://github.com/sbabicz-labs/captrail/releases/download/v0.1.0/captrail-linux-amd64) | `a86c71a260c0632b6d77bf98f1d0f08e6feda2004db8444dffbb4c110f23e5b0` |
| [arm64](https://github.com/sbabicz-labs/captrail/releases/download/v0.1.0/captrail-linux-arm64) | `af5c5baefdbf235148bb7e5dfba98b6fbd2bf3e6670508dabee99d2edfb05c7d` |

### Build from source

Use Go 1.27.5. The [CycloneDX inventory](sbom.cdx.json) contains the SHA-256 pins for the Linux Go archives. The executable has no third-party Go modules, cgo requirement or runtime dependency on strace.

```sh
git clone --branch v0.1.0 --depth 1 https://github.com/sbabicz-labs/captrail.git
cd captrail
CGO_ENABLED=0 GOWORK=off GOPROXY=off GOTOOLCHAIN=local go build -trimpath -o captrail .
./captrail --version
```

## Try it without root

```sh
umask 077
work=$(mktemp -d)
./captrail trace -o "$work/echo.json" -- /bin/echo hello
./captrail systemd "$work/echo.json"
./captrail seccomp "$work/echo.json" > "$work/seccomp.json"
./captrail run "$work/echo.json" -- /bin/echo confined
```

The last command should print `confined`. It runs with no effective, permitted, inheritable or ambient capabilities, sets `no_new_privs` and returns `EPERM` for unlisted calls. It keeps standard input, output and error. The original training command runs **without** these new restrictions.

## Build a representative baseline

| Command | What it does |
| --- | --- |
| `trace -o FILE -- COMMAND [ARGS...]` | Runs the program once and follows new children until they exit. Refuses to overwrite a file. |
| `trace -pid PID -duration 30s -o FILE` | Attaches to a running process and its threads, then detaches. The default window is 10 seconds. |
| `trace -paths -o FILE -- COMMAND` | Also records resolved executables and successful file opens. File names can be sensitive. |
| `seccomp FILE...` | Writes an OCI seccomp object for the native architecture. The optional `-runtime` list is for reviewed container setup calls. |
| `systemd [-keep CAP_A,CAP_B] FILE...` | Writes a `[Service]` section for review. The default capability set is empty. |
| `run [-keep CAP_A,CAP_B] FILE... -- COMMAND` | Installs the filter and executes the command. Only currently held capabilities can be retained. |
| `minimize [-timeout 10s] FILE... -- TEST` | Runs a disposable test repeatedly under the filter. Prints the candidate `-keep=` argument. |

Use the service account, working directory, libraries and environment you intend to deploy. Exercise startup, normal traffic, configuration reload, failure recovery and shutdown. Combine the files from those runs in one command. Include a launch trace when working from a live sample.

```sh
./captrail systemd startup.json requests.json recovery.json > candidate.conf
./captrail run startup.json requests.json recovery.json -- ./check-service
```

The JSON separates successful calls from errors, records the initial thread's capability masks by name, and lists operations worth retesting without specific capabilities. With `-paths`, the letters `r`, `w`, `x` and `p` mean opened for reading, opened for writing, executed and opened with `O_PATH`. File names never become policy directives.

## Test which capabilities matter

Use a fresh, deterministic test that exits zero only after it checks the result. **Every trial is a real execution.** Avoid production data, daemons, migrations and commands with persistent effects.

```sh
./captrail minimize "$work/echo.json" -- /bin/echo hello
```

An empty `-keep=` means the test passed without capabilities. Otherwise, review each retained capability and check the result independently. For example, a test that successfully performs a required `chroot` may produce `-keep=CAP_SYS_CHROOT`. Never grant a capability just because it appears in the initial snapshot.

[Writing and testing policies](docs/policies.md) covers error handling, Docker, systemd, path permissions, capability reduction and rollback. [Security and limitations](SECURITY.md) explains what remains accessible.

## Project

- [CI](https://github.com/sbabicz-labs/captrail/actions/workflows/ci.yml) tests native Linux amd64 and arm64 builds on Namespace. [Releases](RELEASE.md) start as drafts with checksums and per-binary inventories.
- Use [public issues](https://github.com/sbabicz-labs/captrail/issues/new/choose) for feedback. Share synthetic examples only. This project accepts no pull requests.
- [MIT license](LICENSE) and [Go notices](THIRD_PARTY_NOTICES.txt).
