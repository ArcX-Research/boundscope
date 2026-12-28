# Install Boundscope

Boundscope runs on macOS and Linux. On Windows, use Ubuntu 24.04 in
WSL 2 and run both Clang and Boundscope inside Ubuntu. Keep your project
and private evidence store on the Linux filesystem.

## Prepare the compiler

Install Clang with the AddressSanitizer (ASan) and UndefinedBehaviorSanitizer
(UBSan) runtimes, even if you use a prebuilt Boundscope binary. On Ubuntu,
the CI checks use `clang`, `llvm` and `libclang-rt-dev`. On macOS, the
Xcode command line tools provide Apple Clang.

```sh
/usr/bin/clang --version
```

The examples use `/usr/bin/clang`. If your installation is elsewhere, set
`compiler` to its absolute path in the copies you make in the
[first check](start.md). Run `doctor` there to check that both sanitizers
work with that compiler.

## Build from source

Use Rust and Cargo 1.85 or newer. From the root of your checkout, run

```sh
cargo build --locked
target/debug/boundscope --version
target/debug/boundscope-mcp --help
```

Expect the CLI version and the MCP server options. The guides use the
debug binaries and assume the repository root as the working directory.
For an optimized build, use `cargo build --locked --release` and replace
`target/debug/` with `target/release/` in the commands.

## Release downloads

Check [GitHub Releases](https://github.com/ArcX-Research/boundscope/releases)
for a pair of binaries for your system. If no release is listed yet,
[build from source](#build-from-source).
The release builds target macOS 12 or later and Linux with glibc on
Ubuntu 24.04. For a different Linux environment, build from source.

| System | CLI | MCP server |
| --- | --- | --- |
| Linux or WSL, x86-64 | `boundscope-linux-x86_64` | `boundscope-mcp-linux-x86_64` |
| Linux or WSL, ARM64 | `boundscope-linux-aarch64` | `boundscope-mcp-linux-aarch64` |
| macOS, Apple silicon | `boundscope-macos-arm64` | `boundscope-mcp-macos-arm64` |
| macOS, Intel | `boundscope-macos-x86_64` | `boundscope-mcp-macos-x86_64` |

[Verify each download](release.md#verify-a-download). To install both
binaries in a directory you own, run the following from the download
directory. Replace `linux-x86_64` with the suffix from your row above.
These commands replace existing files of the same name.

```sh
platform=linux-x86_64
mkdir -p "$HOME/.local/bin"
install -m 755 "boundscope-$platform" "$HOME/.local/bin/boundscope"
install -m 755 "boundscope-mcp-$platform" "$HOME/.local/bin/boundscope-mcp"
export PATH="$HOME/.local/bin:$PATH"
boundscope --version
boundscope-mcp --version
```

Check that the two versions match. Omit `target/debug/` in the examples
when you run the installed commands. If upgrading from 0.1, see
[how to keep existing reports and retest a fix](evidence.md#upgrade-from-01).

### Linux and WSL

For automatic installation, use `install.sh` from a published release.
You need curl, awk, timeout, cmp and either sha256sum or shasum. Each published
installer selects one version, checks both binaries against that release's
`SHA256SUMS` and installs them in `$HOME/.local/bin` by default. The
[source template](../install.sh) has no version assigned.

In an empty directory, download the installer and use the GitHub CLI to
verify its build attestation.

```sh
curl -fsSL https://github.com/ArcX-Research/boundscope/releases/latest/download/install.sh \
  -o boundscope-install.sh
gh attestation verify boundscope-install.sh --repo ArcX-Research/boundscope
```

Continue only if [verification succeeds](release.md#verify-a-download).
Review the downloaded script before running it.

```sh
sh boundscope-install.sh
export PATH="$HOME/.local/bin:$PATH"
boundscope --version
```

To choose a different prefix, run
`BOUNDSCOPE_PREFIX="$HOME/tools" sh boundscope-install.sh`.
Use an absolute path and add its `bin` subdirectory to `PATH`.

### macOS

The release process generates a Homebrew formula named `boundscope.rb`.
Publishing it to `asheux/tap` is a separate, optional step. Only after
the formula is available there, use

```sh
brew install asheux/tap/boundscope
boundscope --version
```

For an app that supports MCP bundles, see [Connect an AI agent](connect.md).

[Run your first check](start.md) · [Release process](release.md) · [All guides](README.md)
