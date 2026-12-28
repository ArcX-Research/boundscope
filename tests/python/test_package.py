"""Exercise the native release bundle offline, including the extracted executable."""
from hashlib import sha256
import json
from pathlib import Path
import platform
import runpy
import stat
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch
import zipfile


ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "target/release/boundscope-mcp"
SCRIPT = ROOT / "scripts/python/package.py"
VERSION = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
REPO = "ArcX-Research/boundscope"


class Package(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "target", prefix="package test ")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.out = self.root / "release"
        self.out.mkdir()

    def build(self, binary=BINARY, tag=f"v{VERSION}", repository=REPO):
        return subprocess.run([sys.executable, SCRIPT, "--binary", binary, "--output", self.out,
                               "--release-tag", tag, "--repository", repository],
                              cwd=self.root, capture_output=True, text=True, timeout=30)

    def test_reproducible_bundle_and_registry_match_the_native_server(self):
        original = BINARY.read_bytes()
        arch = {"aarch64": "arm64", "arm64": "arm64", "x86_64": "x86_64"}[platform.machine().lower()]
        target = f"{sys.platform}-{arch}"
        bundle = self.out / f"boundscope-{VERSION}-{target}.mcpb"
        metadata = bundle.with_suffix(".server.json")
        first = self.build()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertCountEqual(self.out.iterdir(), [bundle, metadata])
        raw_bundle, raw_registry = bundle.read_bytes(), metadata.read_bytes()
        second = self.build()
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(sha256(bundle.read_bytes()).digest(), sha256(raw_bundle).digest())
        self.assertEqual(metadata.read_bytes(), raw_registry)
        self.assertTrue(BINARY.read_bytes() == original)

        registry = json.loads(raw_registry)
        home = f"https://github.com/{REPO}"
        self.assertEqual(registry["$schema"], "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json")
        self.assertEqual(registry["name"], f"io.github.arcx-research/boundscope-{target}")
        self.assertEqual(registry["version"], VERSION)
        self.assertEqual(registry["repository"], {"source": "github", "url": home})
        self.assertLessEqual(len(registry["description"]), 100)
        package, = registry["packages"]
        self.assertEqual(package["identifier"], f"{home}/releases/download/v{VERSION}/{bundle.name}")
        self.assertEqual(package["fileSha256"], sha256(raw_bundle).hexdigest())
        self.assertEqual(package["registryType"], "mcpb")
        self.assertEqual(package["transport"], {"type": "stdio"})

        with zipfile.ZipFile(bundle) as archive:
            self.assertCountEqual(archive.namelist(), ["manifest.json", "server/boundscope-mcp", "LICENSE"])
            self.assertEqual(archive.read("LICENSE"), (ROOT / "LICENSE").read_bytes())
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(manifest["manifest_version"], "0.3")
            self.assertEqual(manifest["name"], "boundscope")
            self.assertEqual(manifest["version"], VERSION)
            self.assertEqual(manifest["compatibility"]["platforms"], [sys.platform])
            self.assertNotIn(bytes(ROOT), archive.read("manifest.json"))
            server = manifest["server"]
            self.assertEqual(server["type"], "binary")
            entry = server["entry_point"]
            self.assertEqual(entry, "server/boundscope-mcp")
            self.assertTrue(archive.read(entry) == original)
            mode = archive.getinfo(entry).external_attr >> 16
            self.assertEqual(mode, stat.S_IFREG | 0o755)
            executable = Path(archive.extract(entry, self.root))
            executable.chmod(stat.S_IMODE(mode))

        settings = manifest["user_config"]
        self.assertEqual(set(settings), {"config", "store"})
        for name, kind in [("config", "file"), ("store", "directory")]:
            self.assertIs(settings[name]["required"], True)
            self.assertEqual(settings[name]["type"], kind)
            self.assertNotIn("default", settings[name])
        command = server["mcp_config"]
        self.assertEqual(command["command"], "${__dirname}/" + entry)
        self.assertEqual(command["args"], ["--config", "${user_config.config}", "--store", "${user_config.store}"])
        self.initialize(command, manifest["tools"])

    def initialize(self, command, tools):
        config = self.root / "operator config.json"
        store = self.root / "private store"
        store.mkdir(mode=0o700)
        compiler = self.root / "compiler"
        compiler.write_text('#!/bin/sh\n: > "$(dirname "$0")/compiler-ran"\nexit 1\n')
        compiler.chmod(0o700)
        (self.root / "example.c").write_text("int main(void) { return 0; }\n")
        config.write_text(json.dumps({
            "schema": "boundscope.targets.v2", "compiler": str(compiler),
            "targets": [{"id": "example", "root": ".", "language": "c", "sources": ["example.c"],
                         "cases": [{"id": "unused"}]}],
        }))
        values = {"${user_config.config}": str(config), "${user_config.store}": str(store)}
        executable = command["command"].replace("${__dirname}", str(self.root))
        args = [values.get(arg, arg) for arg in command["args"]]
        requests = [
            {"id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "bundle-test", "version": "1"}}},
            {"method": "notifications/initialized"},
            {"id": 2, "method": "tools/list"},
        ]
        messages = "".join(json.dumps({"jsonrpc": "2.0", **req}) + "\n" for req in requests)
        result = subprocess.run([executable, *args], input=messages, text=True, capture_output=True,
                                cwd=self.root, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        hello, methods = map(json.loads, result.stdout.splitlines())
        self.assertEqual((hello["id"], methods["id"]), (1, 2))
        info = hello["result"]["serverInfo"]
        self.assertEqual((info["name"], info["version"]), ("boundscope", VERSION))
        self.assertEqual(tools, [{"name": t["name"], "description": t["description"]}
                                 for t in methods["result"]["tools"]])
        self.assertIn("run_checks", {tool["name"] for tool in tools})
        self.assertEqual(list(store.iterdir()), [])
        self.assertFalse((self.root / "compiler-ran").exists())

    def test_wrong_version_architecture_and_repository_leave_no_assets(self):
        for args, expected in [
            ({"tag": "v999.0.0"}, "release tag"),
            ({"repository": "owner/../other"}, "repository"),
            ({"binary": ROOT / "LICENSE"}, "native"),
        ]:
            with self.subTest(expected=expected):
                result = self.build(**args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertEqual(list(self.out.iterdir()), [])
        describe = runpy.run_path(str(SCRIPT))["describe"]
        with self.assertRaisesRegex(ValueError, "server version"):
            describe(BINARY, "999.0.0")

    def test_native_headers_must_match_the_host(self):
        native_target = runpy.run_path(str(SCRIPT))["native_target"]
        for os_name, cpu, header in [
            ("darwin", "arm64", bytes.fromhex("cffaedfe 0c000001 00000000 02000000 00000000")),
            ("darwin", "x86_64", bytes.fromhex("cffaedfe 07000001 03000000 02000000 00000000")),
            ("linux", "arm64", bytes.fromhex("7f454c46 02010100 00000000 00000000 0300 b700")),
            ("linux", "x86_64", bytes.fromhex("7f454c46 02010100 00000000 00000000 0200 3e00")),
        ]:
            with self.subTest(target=(os_name, cpu)), patch.object(sys, "platform", os_name):
                machine = "aarch64" if (os_name, cpu) == ("linux", "arm64") else cpu
                with patch.object(platform, "machine", return_value=machine):
                    self.assertEqual(native_target(header), f"{os_name}-{cpu}")
                other = "arm64" if cpu == "x86_64" else "x86_64"
                with patch.object(platform, "machine", return_value=other):
                    with self.assertRaisesRegex(ValueError, "architecture"):
                        native_target(header)


if __name__ == "__main__":
    unittest.main()
