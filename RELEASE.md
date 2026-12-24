# Releasing captrail

Use a patch for fixes, a minor version for additions and a major version for an incompatible stable interface. Review baseline schema changes explicitly. Releases are maintainer initiated. A push runs tests, never publication.

## Verify a published binary

In an empty directory on the target Linux system, set the published tag and architecture. The commands below assume amd64. Use `arm64` on AArch64.

```sh
repo=sbabicz-labs/captrail
tag=v0.1.0
arch=amd64
gh release verify "$tag" -R "$repo"
gh release download "$tag" -R "$repo"
gh release verify-asset "$tag" SHA256SUMS -R "$repo"
sha256sum -c SHA256SUMS
gh release verify-asset "$tag" source.cdx.json -R "$repo"
gh release verify-asset "$tag" "captrail-linux-$arch" -R "$repo"
chmod 755 "captrail-linux-$arch"
"./captrail-linux-$arch" --version
```

Stop on any error. A draft does not have a published release attestation. GitHub [locks the tag and assets at publication](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases).

## Prepare a version

1. Update `version` in `main_linux.go` and the application version in [sbom.cdx.json](sbom.cdx.json). Review the Go license and the two archive hashes against [Go downloads](https://go.dev/dl/) and [release dates](https://go.dev/doc/devel/release). Regenerate the syscall tables with `python3 -I scripts/syscalls.py` using the pinned Go distribution.
2. Keep the module graph empty apart from captrail. The build rejects extra modules and checks the compiled dependency metadata. No third-party actions run. Linux [Namespace runners](https://namespace.so/docs/solutions/github-actions) fetch the exact public commit without credentials. Only the final draft step receives a write token.
3. Wait at least seven full days from publication for every new dependency and tool, including transitive dependencies. Unknown provenance or age blocks adoption. CI checks the SHA-256 and upstream modification time of the Go archive before extraction. It checks the pinned generator digest and the [Syft release timestamp](https://github.com/anchore/syft/releases/tag/v1.58.0). Review both together on upgrades. The host supplies the OS, standard utilities and native compiler for race tests. Neither release executable uses cgo.
4. The [Dependabot cooldown](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#cooldown) is seven days. Routine version PRs are disabled, as are all repository PRs. Alerts require maintainer review. Security updates do not inherit Dependabot's cooldown. Enforce the age and hash checks before adopting changes.
5. From a clean Linux checkout with no `dist/` directory, run `bash scripts/ci.sh`. It verifies pins, tests the native architecture and builds both targets. To rebuild offline with the verified Go toolchain already on PATH, use `python3 -I scripts/release.py`. Compare both executable hashes against both native CI jobs.
6. Push the reviewed commit to main. Require successful [CI](https://github.com/sbabicz-labs/captrail/actions/workflows/ci.yml) on that SHA. Check the managed agent policy and inspect the dependency and secret scanning results.

## Stage and review

```sh
repo=sbabicz-labs/captrail
tag=v0.1.0
commit=$(git rev-parse HEAD)
test "$(gh api "repos/$repo/commits/main" --jq .sha)" = "$commit" &&
  gh api "repos/$repo/immutable-releases" | jq -e '.enabled and .enforced_by_owner' &&
  gh workflow run draft.yml -R "$repo" --ref main -f reviewed_commit="$commit"
```

The [immutability endpoint](https://docs.github.com/en/rest/repos/repos#check-if-immutable-releases-are-enabled-for-a-repository) requires repository administration access. Run this preflight as a maintainer and require `true`. Keep administrative credentials off the runner. The [Draft release](https://github.com/sbabicz-labs/captrail/actions/workflows/draft.yml) workflow checks the reviewed SHA against main, verifies CI and version availability, rebuilds and compares all seven stored digests. Wait for success, then generate the source inventory for that same commit.

```sh
draft=$(gh release view "$tag" -R "$repo" --json databaseId --jq .databaseId)
gh workflow run release-sbom.yml -R "$repo" --ref main -f draft_id="$draft"
```

Wait for **Release SBOM** to finish. Inspect all eight files in a fresh directory. The source inventory is attached separately and verified against its own GitHub digest.

```sh
mkdir review && cd review
gh release download "$tag" -R "$repo"
sha256sum -c SHA256SUMS
gh api "repos/$repo/releases/$draft" | jq -e --arg sha "$commit" --arg tag "$tag" \
  '.draft and .target_commitish == $sha and .tag_name == $tag and (.assets | length == 8)'
gh api "repos/$repo/releases/$draft" --jq '.assets[] | (.digest | ltrimstr("sha256:")) + "  " + .name' | sort > stored
sha256sum captrail-linux-* source.cdx.json LICENSE THIRD_PARTY_NOTICES.txt SHA256SUMS | sort | diff -u stored -
```

Check each CycloneDX 1.6 JSON document against the schema. Verify its VCS reference, `git:commit`, version and components, and match each application hash to its executable. Read the notes. Confirm that the tag is still unused. If verification fails, leave the draft unpublished.

## Publish once

After explicit approval and a final review of the same draft, use `gh release edit "$tag" -R "$repo" --draft=false --latest`. Confirm the tag resolves to the reviewed SHA, the release reports `immutable: true` and the publication check passed. Repeat the download checks above in a fresh directory. Record the version, commit and installation hashes in the README. Correct mistakes with a new version.
