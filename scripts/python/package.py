#!/usr/bin/env python3
"""Package a trusted native Boundscope MCP server and its registry metadata offline."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import platform
import re
import stat
import subprocess
import sys
import tempfile
import tomllib
import zipfile


ROOT = Path(__file__).resolve().parents[2]
ENTRY = "server/boundscope-mcp"
SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"


def native_target(header):
    """Require a single native 64-bit executable, even on hosts with emulation."""
    arch = None
    if sys.platform == "darwin" and header[:4] == b"\xcf\xfa\xed\xfe":
        # Little-endian Mach-O 64: cputype and filetype (MH_EXECUTE).
        if int.from_bytes(header[12:16], "little") == 2:
            arch = {0x01000007: "x86_64", 0x0100000C: "arm64"}.get(int.from_bytes(header[4:8], "little"))
    elif sys.platform == "linux" and header[:7] == b"\x7fELF\x02\x01\x01":
        # Little-endian ELF64: ET_EXEC or position-independent ET_DYN, then e_machine.
        if int.from_bytes(header[16:18], "little") in (2, 3):
            arch = {62: "x86_64", 183: "arm64"}.get(int.from_bytes(header[18:20], "little"))
    machine = platform.machine().lower()
    if not arch or arch != ("arm64" if machine == "aarch64" else machine):
        raise ValueError("expected a native macOS or Linux executable matching this host's architecture")
    return f"{sys.platform}-{arch}"


def describe(binary, version):
    # The MCP server requires a catalog and private store even for tools/list.
    # Discovery sends no tools/call. Keep the dummy compiler and project disposable.
    target = ROOT / "target"
    target.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=target, prefix="package-") as tmp:
        project = Path(tmp)
        (project / "main.c").write_text("int main(void) { return 0; }\n")
        compiler = project / "compiler"
        compiler.write_text("#!/bin/sh\nexit 1\n")
        compiler.chmod(0o700)
        config = project / "targets.json"
        config.write_bytes(encoded({
            "schema": "boundscope.targets.v2", "compiler": str(compiler),
            "targets": [{"id": "probe", "root": ".", "language": "c", "sources": ["main.c"],
                         "cases": [{"id": "unused"}]}],
        }))
        request = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }}}
        with tempfile.TemporaryFile(dir=project) as response:
            subprocess.run([binary, "--config", config, "--store", project / "store"], cwd=project,
                           input=(json.dumps(request) + "\n").encode(), stdout=response,
                           stderr=subprocess.DEVNULL, timeout=15, check=True)
            response.seek(0)
            frame = response.read(256 * 1024 + 1)
        if len(frame) > 256 * 1024:
            raise ValueError("MCP discovery response exceeds the server frame limit")
        reply = json.loads(frame)
        result = reply["result"]
        info = result["_meta"]["io.modelcontextprotocol/serverInfo"]
        if reply["jsonrpc"] != "2.0" or reply["id"] != 1 or info["name"] != "boundscope":
            raise ValueError("expected a Boundscope MCP server")
        if info["version"] != version:
            raise ValueError("server version does not match Cargo.toml")
        tools = [{"name": tool["name"], "description": tool["description"]} for tool in result["tools"]]
        if not tools or len({tool["name"] for tool in tools}) != len(tools):
            raise ValueError("missing or duplicate MCP tools")
        return tools


def encoded(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def put(archive, name, data, mode=0o644):
    # Fixed ZIP metadata and stored bytes avoid filesystem timestamps and zlib variation.
    item = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
    item.create_system = 3
    item.external_attr = (stat.S_IFREG | mode) << 16
    archive.writestr(item, data)


def package(binary, output, repository, release_tag):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9._-]{0,99}", repository):
        raise ValueError("expected a GitHub OWNER/NAME repository")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or release_tag != f"v{version}":
        raise ValueError("release tag does not match the vMAJOR.MINOR.PATCH version in Cargo.toml")
    if not binary.is_file() or binary.stat().st_size > 512 * 1024 * 1024:
        raise ValueError("expected a regular MCP executable of at most 512 MiB")
    executable = binary.read_bytes()
    target = native_target(executable[:20])
    tools = describe(binary, version)
    if binary.read_bytes() != executable:
        raise ValueError("MCP executable changed during discovery")
    owner = repository.split("/")[0].lower()
    home = "https://github.com/" + repository
    description = f"Check trusted C and C++ programs for memory errors and retest fixes on {target}."
    manifest = {
        "manifest_version": "0.3", "name": "boundscope", "display_name": "Boundscope",
        "version": version, "description": description,
        "author": {"name": "ArcX Research"}, "license": "MIT", "homepage": home,
        "compatibility": {"platforms": [sys.platform]},
        "server": {"type": "binary", "entry_point": ENTRY, "mcp_config": {
            "command": "${__dirname}/" + ENTRY,
            "args": ["--config", "${user_config.config}", "--store", "${user_config.store}"],
        }},
        "user_config": {
            "config": {"type": "file", "title": "Target configuration", "required": True,
                       "description": "Choose a trusted targets.json. Checks run local code with your permissions."},
            "store": {"type": "directory", "title": "Evidence store", "required": True,
                      "description": "Choose a private directory you own (mode 0700) for source, inputs and reports."},
        },
        "tools": tools,
    }
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        bundle = Path(tmp) / f"boundscope-{version}-{target}.mcpb"
        with zipfile.ZipFile(bundle, "x") as archive:
            put(archive, "manifest.json", encoded(manifest))
            put(archive, ENTRY, executable, 0o755)
            put(archive, "LICENSE", (ROOT / "LICENSE").read_bytes())
        digest = sha256(bundle.read_bytes()).hexdigest()
        # Registry packages have no CPU selector. Give each target a distinct name.
        registry = {
            "$schema": SCHEMA, "name": f"io.github.{owner}/boundscope-{target}",
            "title": f"Boundscope ({target})", "description": description, "version": version,
            "repository": {"source": "github", "url": home},
            "packages": [{"registryType": "mcpb", "transport": {"type": "stdio"},
                          "identifier": f"{home}/releases/download/{release_tag}/{bundle.name}",
                          "fileSha256": digest}],
        }
        metadata = bundle.with_suffix(".server.json")
        metadata.write_bytes(encoded(registry))
        bundle.replace(output / bundle.name)
        metadata.replace(output / metadata.name)
        print(f"{digest}  {output / bundle.name}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="trusted native boundscope-mcp build")
    parser.add_argument("--output", type=Path, required=True, help="directory for the two release artifacts")
    parser.add_argument("--release-tag", required=True, help="GitHub release tag matching Cargo.toml")
    parser.add_argument("--repository", default="ArcX-Research/boundscope", help="GitHub OWNER/NAME")
    args = parser.parse_args()
    try:
        package(args.binary.resolve(), args.output.resolve(), args.repository, args.release_tag)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(1, f"Cannot package Boundscope: {error}\n")
