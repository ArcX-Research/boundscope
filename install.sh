#!/bin/sh
# The release workflow pins this Linux and Ubuntu WSL 2 installer to one version.
set -eu
export LC_ALL=C

fail() {
    printf 'boundscope: %s\n' "$1" >&2
    exit 1
}

fetch() {
    curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        --connect-timeout 10 --max-time 120 --max-filesize "$2" \
        -o "$stage/$1" "$base/$1" </dev/null || fail "Could not download $1."
    [ "$(wc -c < "$stage/$1")" -le "$2" ] || fail "$1 exceeded the download limit."
}

verify() {
    # Read only the selected file, never a path supplied by the manifest.
    expected=$(awk -v asset="$1" '
        length($1) != 64 || $0 !~ /^[0-9a-f]+ [ *][A-Za-z0-9][A-Za-z0-9_.+-]*$/ { exit 1 }
        { name = substr($0, 67); if (seen[name]++) exit 1 }
        name == asset { digest = $1 }
        END { if (length(digest) != 64) exit 1; print digest }
    ' "$stage/SHA256SUMS") || fail "Missing, ambiguous or invalid checksum for $1."
    if command -v sha256sum >/dev/null; then
        actual=$(sha256sum < "$stage/$1")
    else
        actual=$(shasum -a 256 < "$stage/$1")
    fi
    [ "${actual%% *}" = "$expected" ] || fail "Checksum mismatch for $1."
}

cleanup() {
    status=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [ "$publishing" = yes ]; then
        # A same-directory rename removes its source only if it succeeded.
        for name in boundscope boundscope-mcp; do
            [ -f "$stage/$name-linux-$arch" ] && continue
            if [ -f "$stage/$name.saved" ]; then
                mv -f "$stage/$name.saved" "$bin/$name" ||
                    fail "Restore $name from $stage before trying again."
            else
                rm -f "$bin/$name" || fail "Could not undo installation of $name."
            fi
        done
    fi
    rm -f "$stage/SHA256SUMS" "$stage/$cli" "$stage/$mcp" "$stage/version" \
        "$stage/boundscope.saved" "$stage/boundscope-mcp.saved"
    rmdir "$stage"
    exit "$status"
}

# Parse the whole function before any download when the script is piped to sh.
install_boundscope() {
    version='@VERSION@'
    case "$version" in
        *[!0-9.]*) fail 'Use install.sh from a published release.' ;;
    esac
    printf '%s\n' "$version" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' ||
        fail 'Use install.sh from a published release.'
    case "$(uname -s)" in
        Linux) ;;
        Darwin) fail 'On macOS, use Homebrew to install Boundscope.' ;;
        *) fail 'Use Linux or Ubuntu in WSL 2 on Windows.' ;;
    esac
    case "$(uname -m)" in
        x86_64|amd64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) fail 'This installer supports x86-64 and ARM64 Linux.' ;;
    esac
    for tool in curl awk timeout cmp; do
        command -v "$tool" >/dev/null || fail "Install $tool first."
    done
    command -v sha256sum >/dev/null || command -v shasum >/dev/null || fail 'Install sha256sum first.'

    base="https://github.com/ArcX-Research/boundscope/releases/download/v$version"
    cli="boundscope-linux-$arch"
    mcp="boundscope-mcp-linux-$arch"
    prefix=${BOUNDSCOPE_PREFIX:-"${HOME:?}/.local"}
    case "$prefix" in
        /*) ;;
        *) fail 'BOUNDSCOPE_PREFIX must be an absolute path.' ;;
    esac
    bin="$prefix/bin"
    mkdir -p "$bin"
    # Private staging on the destination filesystem also serializes installers.
    stage="$bin/.boundscope-install"
    publishing=no
    mkdir -m 700 "$stage" || fail "Cannot stage this install. Check $stage before retrying."
    trap cleanup EXIT
    trap 'exit 1' HUP INT TERM
    for name in boundscope boundscope-mcp; do
        if [ -L "$bin/$name" ] || { [ -e "$bin/$name" ] && [ ! -f "$bin/$name" ]; }; then
            fail "Refusing to replace a link or non-regular file at $bin/$name."
        fi
    done
    fetch SHA256SUMS 65536
    fetch "$cli" 67108864
    fetch "$mcp" 67108864
    verify "$cli"
    verify "$mcp"
    for asset in "$cli" "$mcp"; do
        chmod 755 "$stage/$asset"
        (ulimit -f 1 && exec timeout -k 2 10 "$stage/$asset" --version) \
            </dev/null > "$stage/version" 2>/dev/null ||
            fail "Cannot run $asset. Check your Linux distribution and architecture."
        printf 'boundscope %s\n' "$version" | cmp -s - "$stage/version" ||
            fail "Wrong version for $asset."
    done

    # Keep both previous executables available until both renames succeed.
    for name in boundscope boundscope-mcp; do
        if [ -f "$bin/$name" ]; then
            ln "$bin/$name" "$stage/$name.saved"
        fi
    done
    publishing=yes
    mv -f "$stage/$cli" "$bin/boundscope"
    mv -f "$stage/$mcp" "$bin/boundscope-mcp"
    publishing=no
    printf 'Installed boundscope and boundscope-mcp %s in %s\n' "$version" "$bin"
    case ":${PATH:-}:" in
        *":$bin:"*) ;;
        *) printf 'Add %s to your PATH.\n' "$bin" ;;
    esac
}

install_boundscope
