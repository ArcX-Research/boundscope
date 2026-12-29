# Release Boundscope

The [release workflow](../.github/workflows/release.yml) uses the
[verification jobs](../.github/workflows/verify.yml) from CI. A pull request
to `main` or from a `release/` branch rehearses all four builds and the
Windows installation. Only a
new stable tag on the current commit of `main` can publish from
`ArcX-Research/boundscope`.

## Verify a download

Select a published version on [GitHub Releases](https://github.com/ArcX-Research/boundscope/releases).
Use an empty directory and the [GitHub CLI](https://cli.github.com/).
For example, to verify the Linux x86-64 CLI for v0.2.0 after publication, run

```sh
repo=ArcX-Research/boundscope
tag=v0.2.0
file=boundscope-linux-x86_64
gh release download "$tag" --repo "$repo" --pattern "$file"
gh attestation verify "$file" --repo "$repo" \
  --signer-workflow "$repo/.github/workflows/release.yml" \
  --source-ref "refs/tags/$tag"
```

Expect successful verification for that repository, workflow and tag.
Stop on any failure. Repeat with the [matching MCP server](install.md#release-downloads),
installer or bundle before use. The same command with
`--predicate-type https://spdx.dev/Document/v2.3` verifies the SBOM attestation
for a CLI or server binary.

`SHA256SUMS` checks downloads against a manifest from the same release.
The GitHub attestation binds each listed asset to the build. These attestations
are separate from [signatures on saved reports](signing.md).

## Rehearse

1. Update the version in [Cargo.toml](../Cargo.toml) and its entry in
   [Cargo.lock](../Cargo.lock) together. Check the [development guide](development.md)
   and confirm the CLI and MCP server print the same version.
2. Open the integration pull request into `main`. For an earlier rehearsal,
   use the Actions tab or run the following on your branch.

   ```sh
   gh workflow run ci.yml --ref frontier -f rehearse=true
   ```

3. Check the exact run and commit. Require passing dependency audit, Rust
   1.85 check, documentation and installer tests, native suites, package
   assembly and Windows smoke test. Download the `packages` artifact within
   seven days. In its directory, run `sha256sum --strict --check SHA256SUMS`
   on Linux or `shasum -a 256 -c SHA256SUMS` on macOS. Expect 20 matching files.

A manual run of **Release** or a tag such as `v0.2.0-rc.1` also rehearses
the stable version. Rehearsals create workflow artifacts only. The installer
and registry links inside them point at the future stable release.

| Output | What to check |
| --- | --- |
| Eight executables | Both programs for Linux x86-64 and ARM64, macOS Intel and Apple silicon |
| Four MCP bundles and four registry descriptors | The bundled server matches its executable and each descriptor pins the bundle digest and URL |
| `install.sh` and `boundscope.rb` | Pinned downloads for Linux including WSL, and macOS respectively |
| `boundscope.spdx.json` and `LICENSE` | The full Cargo lockfile dependency graph, including build and target-specific crates, and the project license |

Native runners check the optimized CLI with `doctor` and launch the
server extracted from the MCP bundle. Windows runs the Linux
x86-64 installer against local copies of the assembled downloads on
Ubuntu 24.04 in WSL 2 and runs both programs. This smoke test covers
installation and startup. It does not run the sanitizer suite inside WSL.
The workflow generates MCP registry descriptors without registering servers.

## Publish after merge

After the owner merges the reviewed change, wait for CI on `main`. Confirm
the exact commit, version and release notes before creating a tag. For
v0.2.0, the maintainer publishes with

```sh
git fetch origin main --tags
git log -1 --oneline origin/main
git show origin/main:Cargo.toml
```

Only after confirming the output, run

```sh
git tag -a v0.2.0 origin/main -m 'Boundscope 0.2.0'
git push origin refs/tags/v0.2.0
```

The workflow checks the tag against the package version and checks both
the tag and `main` before the build, before attestation and before
publication. It adds
`boundscope-provenance.sigstore.json` and `boundscope-sbom.sigstore.json`
to the verified packages. Check the published assets, [verify a download](#verify-a-download)
and follow the [installation guide](install.md).

To enable automatic Homebrew updates, configure the repository secret
`HOMEBREW_TAP_TOKEN` with contents write access to `asheux/homebrew-tap`
only. Without it, the release still includes the verified formula. A tap
maintainer can copy that file to `Formula/boundscope.rb`. Check the result
with `brew test asheux/tap/boundscope`.

## Recover a failed run

Inspect the first failed job. If a hosted runner never started, rerun
the failed jobs on the same commit. For a code or packaging failure, fix
it through a reviewed change and repeat the rehearsal. If publication
stops, check GitHub Releases for a draft or an already published release
before retrying. Keep published tags and files immutable. A tap update
failure can be retried independently using the published formula.

[Installation](install.md) · [Development](development.md) · [All guides](README.md)
