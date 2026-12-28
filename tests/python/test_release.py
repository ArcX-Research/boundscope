"""Check the release gate and assembly against a synthetic four-platform build."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / ".github/scripts"))
import release


class ReleaseGate(unittest.TestCase):
    def test_only_matching_stable_tag_push_can_request_publication(self):
        ref = f"refs/tags/{release.TAG}"
        self.assertTrue(release.publishable("push", ref, release.REPO))
        for event in ("pull_request", "workflow_dispatch"):
            self.assertFalse(release.publishable(event, ref, release.REPO))
        for other in ("refs/heads/main", "refs/heads/" + release.TAG, ref + "-rc.1"):
            self.assertFalse(release.publishable("push", other, release.REPO))
        for invalid in (ref + "-rc.", ref + "-rc.01", ref + "-rc.1-extra",
                        ref + "-beta", ref + ".0", ref + "0-rc.1", ref + "0"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                release.publishable("push", invalid, release.REPO)
        with self.assertRaises(ValueError):
            release.publishable("push", ref, "another/repository")


class ReleaseInventory(unittest.TestCase):
    def setUp(self):
        build = ROOT / "build"
        build.mkdir(exist_ok=True)
        scratch = tempfile.TemporaryDirectory(dir=build, prefix="release-test-")
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name)
        self.incoming = root / "incoming"
        self.dist = root / "dist"
        for target in release.TARGETS:
            directory = self.incoming / f"binary-{target}"
            directory.mkdir(parents=True)
            cli, server, bundle, registry = release.names(target)
            (directory / cli).write_text(cli)
            (directory / server).write_text(server)
            with zipfile.ZipFile(directory / bundle, "x") as archive:
                archive.writestr("server/boundscope-mcp", server)
            url = f"https://github.com/{release.REPO}/releases/download/{release.TAG}/{bundle}"
            data = {"packages": [{"fileSha256": release.digest(directory / bundle), "identifier": url}]}
            (directory / registry).write_text(json.dumps(data))
            (directory / "SHA256SUMS").write_text(release.checksums(directory, release.names(target)))
        self.sample = self.incoming / "binary-linux-x86_64"
        self.files = release.names("linux-x86_64")

    def assemble(self):
        return release.assemble(self.incoming, self.dist, "a" * 40, "2026-01-01T00:00:00Z")

    def test_complete_release_binds_all_assets_and_locked_crates(self):
        digest = self.assemble()
        manifest = (self.dist / "SHA256SUMS").read_bytes()
        self.assertEqual(sha256(manifest).hexdigest(), digest)
        lines = manifest.decode().splitlines()
        self.assertEqual(len(lines), 20)
        files = set()
        for line in lines:
            expected, name = line.split("  ")
            self.assertEqual(expected, sha256((self.dist / name).read_bytes()).hexdigest())
            files.add(name)
        self.assertEqual(files, {p.name for p in self.dist.iterdir()} - {"SHA256SUMS"})
        self.assertEqual(len(files), 20)
        self.assertIn(f"version='{release.VERSION}'", (self.dist / "install.sh").read_text())
        formula = (self.dist / "boundscope.rb").read_text()
        for name in files:
            if "-macos-" in name:
                self.assertIn(f"{release.TAG}/{name}", formula)
                self.assertIn(release.digest(self.dist / name), formula)
        document = json.loads((self.dist / "boundscope.spdx.json").read_text())
        self.assertEqual(document["spdxVersion"], "SPDX-2.3")
        lock = tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
        expected = {(p["name"], p["version"]): p["checksum"] for p in lock if "source" in p}
        actual = {(p["name"], p["versionInfo"]): p["checksums"][0]["checksumValue"]
                  for p in document["packages"] if "checksums" in p}
        self.assertEqual(expected, actual)
        ids = {p["SPDXID"] for p in document["packages"]}
        self.assertEqual(len(ids), len(lock))
        self.assertEqual(len(document["relationships"]), 1 + sum(len(p.get("dependencies", [])) for p in lock))
        for edge in document["relationships"]:
            self.assertIn(edge["spdxElementId"], ids | {"SPDXRef-DOCUMENT"})
            self.assertIn(edge["relatedSpdxElement"], ids)

    def test_missing_target(self):
        self.sample.rename(self.incoming / "wrong-platform")
        with self.assertRaisesRegex(ValueError, "per target"):
            self.assemble()

    def test_unexpected_artifact(self):
        (self.sample / "unlisted").write_bytes(b"data")
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.assemble()

    def test_arm_linux_binary_must_fit_the_installer_limit(self):
        binary = self.incoming / "binary-linux-aarch64/boundscope-mcp-linux-aarch64"
        with binary.open("wb") as stream:
            stream.truncate(64 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "invalid release file"):
            self.assemble()

    def test_modified_binary(self):
        (self.sample / self.files[0]).write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            self.assemble()

    def test_different_bundled_server_even_if_manifest_is_updated(self):
        (self.sample / self.files[1]).write_bytes(b"other server")
        (self.sample / "SHA256SUMS").write_text(release.checksums(self.sample, self.files))
        with self.assertRaisesRegex(ValueError, "MCP executable mismatch"):
            self.assemble()

    def test_stale_registry_metadata_with_valid_checksums(self):
        registry = self.sample / self.files[3]
        registry.write_text(registry.read_text().replace(release.TAG, "wrong-release"))
        (self.sample / "SHA256SUMS").write_text(release.checksums(self.sample, self.files))
        with self.assertRaisesRegex(ValueError, "registry metadata mismatch"):
            self.assemble()


if __name__ == "__main__":
    unittest.main()
