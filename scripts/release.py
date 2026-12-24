"""Build static Linux executables and bind the CycloneDX inventories to the actual bytes."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


os.environ.update(GOENV="off", GOWORK="off", GOPROXY="off", GOTOOLCHAIN="local", CGO_ENABLED="0", GOOS="linux")
commit = output("git", "rev-parse", "HEAD")
if not re.fullmatch("[0-9a-f]{40}", commit) or output("git", "status", "--porcelain"):
    raise SystemExit("build from a clean, committed checkout")
dist = Path("dist")
dist.mkdir()
for arch in ("amd64", "arm64"):
    binary = dist / f"captrail-linux-{arch}"
    os.environ["GOARCH"] = arch
    subprocess.run(["go", "build", "-mod=readonly", "-buildvcs=false", "-trimpath",
                    "-ldflags=-s -w -buildid=", "-o", binary, "."], check=True)
    info = json.loads(output("go", "version", "-m", "-json", binary))
    settings = {s["Key"]: s["Value"] for s in info["Settings"]}
    bom = json.loads(Path("sbom.cdx.json").read_text())
    root = bom["metadata"]["component"]
    lib, = bom["components"]
    if (info["Path"] != "github.com/sbabicz-labs/captrail" or info.get("Deps")
            or info["GoVersion"] != lib["version"] or lib["purl"] != "pkg:golang/stdlib@" + info["GoVersion"]
            or settings["GOARCH"] != arch or settings["GOOS"] != "linux" or settings["CGO_ENABLED"] != "0"
            or bom["specVersion"] != "1.6" or root["name"] != "captrail"
            or not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", root["version"])):
        raise SystemExit("review the binary, toolchain and inventory before releasing")
    if output("go", "env", "GOHOSTOS", "GOHOSTARCH") == f"linux\n{arch}":
        if output(binary, "--version") != "captrail " + root["version"][1:]:
            raise SystemExit("version mismatch between the binary and the SBOM")
    root["hashes"] = [{"alg": "SHA-256", "content": digest(binary)}]
    root["properties"] = [{"name": "git:commit", "value": commit}, {"name": "go:GOARCH", "value": arch},
                          {"name": "go:GOOS", "value": "linux"}]
    root["externalReferences"] = [{"type": "vcs", "url": f"https://github.com/sbabicz-labs/captrail/commit/{commit}"}]
    binary.with_suffix(".cdx.json").write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n")
for name in ("LICENSE", "THIRD_PARTY_NOTICES.txt"):
    shutil.copyfile(name, dist / name)
sums = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(dist.iterdir()))
(dist / "SHA256SUMS").write_text(sums)
