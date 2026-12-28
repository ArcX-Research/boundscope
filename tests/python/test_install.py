"""Exercise the release installer and formula with an offline, disposable release."""
from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = (ROOT / "install.sh").read_text()
VERSION = "0.2.0"
SCRIPT = TEMPLATE.replace("@VERSION@", VERSION)
BASE = f"https://github.com/ArcX-Research/boundscope/releases/download/v{VERSION}"
BINS = ("boundscope", "boundscope-mcp")


class Release(unittest.TestCase):
    def setUp(self):
        build = ROOT / "target"
        build.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(prefix="installer test ", dir=build)
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.assets = self.home / "release"
        self.assets.mkdir()
        self.manifest = self.assets / "SHA256SUMS"
        self.bin = self.home / ".local/bin"
        self.tools = self.home / "tools"
        self.tools.mkdir()
        self.stub("uname", 'case "$1" in -s) echo "$SYSTEM";; -m) echo "$ARCH";; esac')
        self.stub("curl", """
            while [ "$1" != -o ]; do shift; done
            [ "$#" = 3 ]
            printf '%s\\n' "$3" >> "$HOME/requests"
            cp "$HOME/release/${3##*/}" "$2"
        """)
        if not shutil.which("timeout"):
            # Linux coreutils is not required to run these tests on macOS.
            self.stub("timeout", 'shift 3; exec "$@"')

    def stub(self, name, body):
        tool = self.tools / name
        tool.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
        tool.chmod(0o755)

    def stage(self, arch="x86_64"):
        for name in BINS:
            (self.assets / f"{name}-linux-{arch}").write_text(
                f'#!/bin/sh\n[ "$1" = --version ] || exit 2\necho {name} >> "$HOME/probes"\n'
                f'echo "boundscope {VERSION}"\n')
        self.checksums()

    def checksums(self):
        self.manifest.write_text("".join(
            f"{sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in sorted(self.assets.iterdir()) if path != self.manifest
        ))

    def install(self, script=SCRIPT, **overrides):
        env = dict(os.environ, HOME=str(self.home), PATH=f"{self.tools}:{os.environ['PATH']}",
                   SYSTEM="Linux", ARCH="x86_64")
        env.pop("BOUNDSCOPE_PREFIX", None)
        env.update(overrides)
        return subprocess.run(["/bin/sh"], input=script, cwd=self.home, env=env,
                              text=True, capture_output=True, timeout=15)

    def test_installs_only_the_selected_pair_and_checks_both_versions(self):
        for machine, arch in [("x86_64", "x86_64"), ("arm64", "aarch64")]:
            with self.subTest(machine=machine):
                self.stage(arch)
                options = {} if machine == "x86_64" else {"BOUNDSCOPE_PREFIX": str(self.home / "user's prefix")}
                result = self.install(ARCH=machine, **options)
                self.assertEqual(result.returncode, 0, result.stderr)
                bin_dir = Path(options["BOUNDSCOPE_PREFIX"]) / "bin" if options else self.bin
                self.assertCountEqual([p.name for p in bin_dir.iterdir()], BINS)
                for name in BINS:
                    binary = bin_dir / name
                    self.assertEqual(binary.read_bytes(), (self.assets / f"{name}-linux-{arch}").read_bytes())
                    self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
                self.assertEqual((self.home / "probes").read_text().splitlines(), list(BINS))
                requested = (self.home / "requests").read_text().splitlines()
                self.assertEqual(requested, [f"{BASE}/SHA256SUMS"] +
                                 [f"{BASE}/{name}-linux-{arch}" for name in BINS])
                for log in ("requests", "probes"):
                    (self.home / log).unlink()

    def test_rejects_invalid_environment_and_incomplete_script_before_download(self):
        for invalid in (dict(ARCH="i686"), dict(SYSTEM="Darwin"), dict(SYSTEM="Windows_NT"),
                        dict(BOUNDSCOPE_PREFIX="relative"), dict(script=TEMPLATE),
                        dict(script=TEMPLATE.replace("@VERSION@", "0.2.0-rc.1")),
                        dict(script=SCRIPT.split('    verify "$cli"')[0])):
            with self.subTest(invalid=list(invalid)):
                self.assertNotEqual(self.install(**invalid).returncode, 0)
                self.assertFalse((self.home / "requests").exists())
                self.assertFalse(self.bin.exists())

    def test_neither_binary_runs_until_both_downloads_match_unique_checksums(self):
        for problem in ("missing", "changed", "duplicate", "truncated", "malformed", "oversize", "bad path"):
            with self.subTest(problem=problem):
                self.stage()
                asset = self.assets / "boundscope-mcp-linux-x86_64"
                if problem == "missing":
                    asset.unlink()
                elif problem == "changed":
                    asset.write_text("#!/bin/sh\ntouch ran\n")
                elif problem == "duplicate":
                    self.manifest.write_text(self.manifest.read_text() * 2)
                elif problem == "truncated":
                    self.manifest.write_text(self.manifest.read_text().splitlines()[0] + "\n")
                elif problem == "malformed":
                    self.manifest.write_text(self.manifest.read_text()[1:])
                elif problem == "oversize":
                    self.manifest.write_text(self.manifest.read_text() + "a" * 64 + "  " + "x" * 65_536)
                else:
                    self.manifest.write_text(self.manifest.read_text() + "a" * 64 + "  ../unsafe\n")
                self.assertNotEqual(self.install().returncode, 0)
                self.assertFalse((self.home / "probes").exists())
                self.assertFalse((self.home / "ran").exists())
                self.assertEqual(list(self.bin.iterdir()), [])

    def test_failed_version_probes_leave_both_old_files_intact(self):
        self.bin.mkdir(parents=True)
        for name in BINS:
            (self.bin / name).write_text("previous " + name)
        for name in BINS:
            for probe in ("echo 'boundscope 9.0.0'", f"echo 'boundscope {VERSION}'; exit 1",
                          f"echo 'boundscope {VERSION}'; echo"):
                with self.subTest(name=name, probe=probe):
                    self.stage()
                    (self.assets / f"{name}-linux-x86_64").write_text(f"#!/bin/sh\n{probe}\n")
                    self.checksums()
                    self.assertNotEqual(self.install().returncode, 0)
                    self.assertEqual({p.name: p.read_text() for p in self.bin.iterdir()},
                                     {n: "previous " + n for n in BINS})

    def test_second_rename_failure_rolls_back_new_and_existing_installs(self):
        self.stage()
        self.stub("mv", """
            case "$2" in */boundscope-mcp-linux-*) exit 17;; esac
            exec /bin/mv "$@"
        """)
        self.bin.mkdir(parents=True)
        for old in ((), BINS[:1], BINS):
            with self.subTest(old=old):
                for name in old:
                    (self.bin / name).write_text("previous " + name)
                self.assertNotEqual(self.install().returncode, 0)
                self.assertEqual({p.name: p.read_text() for p in self.bin.iterdir()},
                                 {n: "previous " + n for n in old})
        (self.tools / "mv").unlink()
        self.assertEqual(self.install().returncode, 0)
        for name in BINS:
            self.assertEqual((self.bin / name).read_bytes(), (self.assets / f"{name}-linux-x86_64").read_bytes())

    def test_refuses_non_regular_destinations_and_does_not_clear_another_install(self):
        self.stage()
        self.bin.mkdir(parents=True)
        target = self.bin / "boundscope-mcp"
        target.symlink_to(self.manifest)
        self.assertNotEqual(self.install().returncode, 0)
        self.assertTrue(target.is_symlink())
        target.unlink()
        target.mkdir()
        self.assertNotEqual(self.install().returncode, 0)
        target.rmdir()
        lock = self.bin / ".boundscope-install"
        lock.mkdir()
        self.assertNotEqual(self.install().returncode, 0)
        self.assertEqual(list(self.bin.iterdir()), [lock])
        self.assertFalse((self.home / "requests").exists())

    def generate(self, entries, tag=f"v{VERSION}", *extra):
        self.manifest.write_text("\n".join(entries) + "\n")
        return subprocess.run([sys.executable, ROOT / "scripts/python/homebrew.py",
                               "--tag", tag, "--checksums", self.manifest, *extra],
                              text=True, capture_output=True, timeout=10)

    def test_formula_pins_each_macos_binary_to_its_own_digest(self):
        entries = {f"{name}-macos-{arch}": sha256(f"{name} {arch}".encode()).hexdigest()
                   for arch in ("arm64", "x86_64") for name in BINS}
        result = self.generate([f"{digest} *{name}" for name, digest in entries.items()] +
                               ["b" * 64 + "  boundscope-linux-aarch64"])
        self.assertEqual(result.returncode, 0, result.stderr)
        text = result.stdout
        self.assertIn("class Boundscope < Formula", text)
        self.assertIn(f'version "{VERSION}"', text)
        self.assertNotIn("linux", text)
        for selector, arch in (("on_arm", "arm64"), ("on_intel", "x86_64")):
            section = text.split(f"{selector} do\n")[1].split("\n  end")[0]
            for name in BINS:
                asset = f"{name}-macos-{arch}"
                after = section.split(f'url "{BASE}/{asset}", using: :nounzip\n')[1]
                self.assertEqual(after.splitlines()[0].strip(), f'sha256 "{entries[asset]}"')
        for name in BINS:
            self.assertIn(f'=> "{name}"', text)
            self.assertIn(f'(bin/"{name}").chmod 0755', text)
            self.assertIn(f'assert_equal "boundscope #{{version}}", shell_output("#{{bin}}/{name} --version")', text)

    def test_formula_rejects_ambiguous_incomplete_or_malformed_release_metadata(self):
        lines = ["a" * 64 + f"  {name}-macos-{arch}" for name in BINS for arch in ("arm64", "x86_64")]
        for invalid in (lines[:-1], lines[1:], lines * 2, lines + ["malformed"],
                        lines + ["b" * 64 + "  ../file"], lines + ["c" * 64 + "  " + "x" * 65_536]):
            result = self.generate(invalid)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        for tag in ("v0.2.0-rc.1", "v0.02.0", "0.2.0", 'v0.2.0"'):
            result = self.generate(lines, tag)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")
        result = self.generate(lines, "v0.2.0", "--repository", "other/owner/repo")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
