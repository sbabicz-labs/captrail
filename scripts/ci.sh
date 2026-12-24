#!/usr/bin/env bash
# The public runner supplies git, curl, jq, Python and the native race-test compiler.
set -euo pipefail
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64) arch=arm64 ;;
  *) exit 1 ;;
esac
version=$(awk '$1 == "go" {print $2}' go.mod)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
url="https://dl.google.com/go/go$version.linux-$arch.tar.gz"
hash=$(jq -er --arg url "$url" '.components[].externalReferences[] | select(.url == $url)
  | .hashes[] | select(.alg == "SHA-256") | .content' sbom.cdx.json)
[[ "$hash" =~ ^[0-9a-f]{64}$ ]]
curl --disable --fail --show-error --silent --retry 4 --proto '=https' --max-time 240 \
  --remote-time --output "$work/go.tar.gz" "$url"
echo "$hash  $work/go.tar.gz" | sha256sum -c -

# A missing Last-Modified leaves a fresh file. Reject it before extracting anything.
cutoff=$(( $(date +%s) - 7*24*60*60 ))
published=$(stat -c %Y "$work/go.tar.gz")
test "$published" -gt 0 && test "$published" -le "$cutoff" || { echo "Go archive inside cooldown or undated" >&2; exit 1; }
# This exact generator pins the four Syft v1.58.0 archives published by Anchore.
echo '255af398df7bbd36d4780825b2a32674b21cd3fe050b352229e2f94c113fb320  .agents/skills/secure-changes/scripts/sbom.py' | sha256sum -c -
test "$(date -d 2026-12-16T19:39:57Z +%s)" -le "$cutoff"

tar -xzf "$work/go.tar.gz" -C "$work"
export PATH="$work/go/bin:$PATH"
export GOENV=off GOWORK=off GOPROXY=off GOTOOLCHAIN=local
test "$(go env GOVERSION)" = "go$version"
test "$(go list -m all)" = github.com/sbabicz-labs/captrail
go mod verify
go mod tidy -diff
test -z "$(gofmt -l .)"
python3 -I scripts/syscalls.py
git diff --exit-code -- names_linux_amd64.go names_linux_arm64.go
go vet ./...
go test -race -count=1 ./...
python3 -I scripts/release.py
bin="dist/captrail-linux-$arch"
python3 -I tests/linux.py "$bin"
"$bin" trace -o "$work/service.json" -- /bin/true
{
  printf '[Unit]\nDescription=captrail test\n[Service]\nExecStart=/bin/true\n'
  "$bin" systemd "$work/service.json"
} > "$work/example.service"
systemd-analyze verify --man=no "$work/example.service"
(cd dist && sha256sum -c SHA256SUMS && cat SHA256SUMS)
