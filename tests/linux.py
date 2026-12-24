"""Exercise the shipping binary on real Linux processes, using only disposable files."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile


binary = str(Path(sys.argv[1]).resolve())
python = sys.executable
command = [python, "-I", "-c", """
import os, socket, sys
with open("result", "w") as f:
    f.write("synthetic")
socket.socket(socket.AF_UNIX, socket.SOCK_STREAM).close()
status = dict(line.strip().split(":", 1) for line in open("/proc/self/status"))
if sys.argv[1] == "confined":
    assert int(status["NoNewPrivs"]) == 1 and int(status["Seccomp"]) == 2
    assert not any(int(status[k],16) for k in ("CapEff", "CapPrm", "CapAmb", "CapInh"))
    try:
        socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    except PermissionError:
        pass
    else:
        raise AssertionError("unexpected AF_INET access")
print("ok")
"""]


def run(*args, code=0):
    p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=20)
    assert p.returncode == code, (p.returncode, p.stderr)
    return p.stdout


with tempfile.TemporaryDirectory() as d:
    os.chdir(d)
    assert run("trace", "-o", "base", "--", *command, "private-argument") == "ok\n"
    base = Path("base").read_text()
    assert "private-argument" not in base and "opened_paths" not in base
    assert Path("base").stat().st_mode & 0o777 == 0o600
    run("trace", "-o", "base", "--", "/usr/bin/touch", "unexpected", code=125)
    assert not Path("unexpected").exists() and Path("base").read_text() == base
    run("trace", "-o", "bad", "--", "/no-such-command", code=125)
    assert not Path("bad").exists()
    run("trace", "-o", "files", "-paths", "--", *command, "private-argument")
    paths = json.loads(Path("files").read_text())["opened_paths"]
    assert paths[str(Path("result").resolve())] == "w"
    assert "private-argument" not in Path("files").read_text()
    assert run("run", "base", "files", "--", *command, "confined") == "ok\n"
    assert run("minimize", "base", "files", "--", *command, "confined") == "-keep=\n"
    profile = json.loads(run("seccomp", "base"))
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    sockets = [r for r in profile["syscalls"] if "socket" in r["names"]]
    assert len(sockets) == 1 and sockets[0]["args"][0]["value"] == socket.AF_UNIX
    assert "RestrictAddressFamilies=AF_UNIX" in run("systemd", "base")
    extras = json.loads(run("seccomp", "-runtime", "fstatfs,statx", "base"))
    assert any("fstatfs" in r["names"] for r in extras["syscalls"])
    for name in ("socket", "socketpair", "unknown", "read\nmount", "-"):
        run("seccomp", "-runtime", name, "base", code=125)

    run("trace", "-o", "fork", "--", "/bin/sh", "-c", "/bin/true & wait; exit 7", code=7)
    fork = json.loads(Path("fork").read_text())
    assert fork["tasks_seen"] >= 2 and fork["exit_code"] == 7
    assert fork["syscalls"]["execve"]["succeeded"] >= 2
    run("trace", "-o", "signal", "--", "/bin/sh", "-c", "kill -TERM $$", code=143)
    run("trace", "-o", "invalid", "-pid", "-1", code=125)
    run("run", "-keep=ALL", "base", "--", "/bin/true", code=125)
    run("trace", "-o", "sleep", "--", "/bin/sleep", "0.01")
    run("minimize", "-timeout", "100ms", "sleep", "--", "/bin/sleep", "5", code=125)
    print("Launch, privacy, forks, signals, policy, seccomp and timeout verified")
