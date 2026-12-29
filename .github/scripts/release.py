"""Stage native artifacts and assemble exactly the expected release inventory."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile

import sbom


REPO = "ArcX-Research/boundscope"
TARGETS = {
    "linux-x86_64": "ubuntu-24.04",
    "linux-aarch64": "ubuntu-24.04-arm",
    "macos-arm64": "macos-26",
    "macos-x86_64": "macos-15-intel",
}
PROGRAMS = ("boundscope", "boundscope-mcp")
VERSION = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", VERSION):
    raise ValueError("expected a stable Cargo package version")
TAG = f"v{VERSION}"


def publishable(event, ref, repository):
    if event != "push" or not ref.startswith("refs/tags/"):
        return False
    if re.fullmatch(rf"refs/tags/{re.escape(TAG)}-rc\.(0|[1-9][0-9]*)", ref):
        return False
    if ref != f"refs/tags/{TAG}" or repository != REPO:
        raise ValueError(f"expected {TAG} on {REPO} or {TAG}-rc.N")
    return True


def plan(full, mac_arch):
    native = [{"target": target, "runner": runner} for target, runner in TARGETS.items()
              if full or target in ("linux-x86_64", f"macos-{mac_arch}")]
    publish = publishable(os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"],
                          os.environ["GITHUB_REPOSITORY"])
    print(f"tag={TAG}")
    print(f"publish={str(publish).lower()}")
    print("matrix=" + json.dumps({"include": native}, separators=(",", ":")))


def names(target):
    bundle = target.replace("macos-", "darwin-").replace("aarch64", "arm64")
    stem = f"boundscope-{VERSION}-{bundle}"
    return [*(f"{name}-{target}" for name in PROGRAMS), stem + ".mcpb", stem + ".server.json"]


def inventory(directory, expected):
    if {path.name for path in directory.iterdir()} != set(expected):
        raise ValueError(f"unexpected inventory in {directory}")
    for name in expected:
        path = directory / name
        # The Linux installer refuses binaries over 64 MiB on either CPU.
        limit = 64 if name.startswith(("boundscope-linux-", "boundscope-mcp-linux-")) else 512
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size <= limit * 1024 * 1024:
            raise ValueError(f"invalid release file {name}")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checksums(directory, files):
    return "".join(f"{digest(directory / name)}  {name}\n" for name in files)


def stage(target, output):
    host = {"darwin": "macos", "linux": "linux"}[sys.platform]
    if f"{host}-{platform.machine()}" != target:
        raise ValueError("runner does not match the planned architecture")
    output.mkdir(parents=True)
    files = names(target)
    for program, name in zip(PROGRAMS, files[:2], strict=True):
        binary = Path("target/release") / program
        if subprocess.check_output([binary, "--version"], timeout=10) != f"boundscope {VERSION}\n".encode():
            raise ValueError(f"unexpected {program} version")
        if os.fsencode(Path.home()) in binary.read_bytes():
            raise ValueError("build leaked an absolute home directory")
        shutil.copyfile(binary, output / name)
    subprocess.run([sys.executable, "scripts/python/package.py", "--binary", "target/release/boundscope-mcp",
                    "--output", output, "--release-tag", TAG, "--repository", REPO], check=True, timeout=60)
    inventory(output, files)
    (output / "SHA256SUMS").write_text(checksums(output, files))


def collect(incoming, output):
    if {p.name for p in incoming.iterdir()} != {f"binary-{t}" for t in TARGETS}:
        raise ValueError("expected one artifact directory per target")
    for target in TARGETS:
        source = incoming / f"binary-{target}"
        files = names(target)
        inventory(source, [*files, "SHA256SUMS"])
        if (source / "SHA256SUMS").read_bytes() != checksums(source, files).encode():
            raise ValueError(f"checksum mismatch for {target}")
        _, mcp, bundle, metadata = files
        entry, = json.loads((source / metadata).read_text())["packages"]
        url = f"https://github.com/{REPO}/releases/download/{TAG}/{bundle}"
        if entry["fileSha256"] != digest(source / bundle) or entry["identifier"] != url:
            raise ValueError(f"registry metadata mismatch for {target}")
        with zipfile.ZipFile(source / bundle) as archive:
            with archive.open("server/boundscope-mcp") as server:
                if hashlib.file_digest(server, "sha256").hexdigest() != digest(source / mcp):
                    raise ValueError(f"MCP executable mismatch for {target}")
        for file in files:
            shutil.copyfile(source / file, output / file)


def assemble(incoming, output, commit, created):
    output.mkdir(parents=True)
    collect(incoming, output)
    files = [name for target in TARGETS for name in names(target)]
    installer = Path("install.sh").read_text()
    if installer.count("@VERSION@") != 1:
        raise ValueError("expected exactly one installer version placeholder")
    (output / "install.sh").write_text(installer.replace("@VERSION@", VERSION))
    shutil.copyfile("LICENSE", output / "LICENSE")
    (output / "boundscope.spdx.json").write_text(json.dumps(sbom.document(REPO, commit, created), indent=2) + "\n")
    files.extend(["LICENSE", "install.sh", "boundscope.spdx.json"])
    manifest = output / "SHA256SUMS"
    manifest.write_text(checksums(output, files))
    with (output / "boundscope.rb").open("xb") as formula:
        subprocess.run([sys.executable, "scripts/python/homebrew.py", "--tag", TAG, "--checksums", manifest],
                       check=True, timeout=15, stdout=formula)
    files.append("boundscope.rb")
    manifest.write_text(checksums(output, files))
    inventory(output, [*files, "SHA256SUMS"])
    return digest(manifest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    layout = commands.add_parser("plan")
    layout.add_argument("--full", action="store_true")
    layout.add_argument("--mac-arch", choices=["arm64", "x86_64"], default="arm64")
    native = commands.add_parser("stage")
    native.add_argument("target", choices=TARGETS)
    native.add_argument("output", type=Path)
    packages = commands.add_parser("assemble")
    packages.add_argument("incoming", type=Path)
    packages.add_argument("output", type=Path)
    options = parser.parse_args()
    if options.command == "plan":
        plan(options.full, options.mac_arch)
    elif options.command == "stage":
        stage(options.target, options.output)
    else:
        sha = os.environ["GITHUB_SHA"]
        timestamp = subprocess.check_output(["git", "show", "-s", "--format=%ct", "HEAD"], timeout=10)
        created = datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(assemble(options.incoming, options.output, sha, created))
