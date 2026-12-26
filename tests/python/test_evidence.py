"""Offline CLI evidence checks against the unmodified OASIS SARIF 2.1.0 schema."""
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from jsonschema import Draft4Validator, ValidationError


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/debug/boundscope"
FIXTURES = ROOT / "tests/fixtures"
SCHEMA_URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
SCHEMA_SHA256 = "c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e"
MARKER = "PRIVATE_TEST_CONTENT"


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        raw = (FIXTURES / "evidence/sarif-schema-2.1.0.json").read_bytes()
        if sha256(raw).hexdigest() != SCHEMA_SHA256:
            raise AssertionError("Unexpected SARIF schema digest")
        schema = json.loads(raw)
        Draft4Validator.check_schema(schema)
        cls.validator = Draft4Validator(schema)

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.store = self.root / "store"
        self.config = self.root / "targets.json"
        self.source = self.root / "main.c"

    def cli(self, *args, code=0):
        process = subprocess.run(
            [CLI, "--store", self.store, "--config", self.config, *args],
            capture_output=True, timeout=180,
        )
        self.assertEqual(process.returncode, code, process.stderr)
        self.assertNotIn(MARKER.encode(), process.stderr)
        self.assertNotIn(MARKER.encode(), process.stdout)
        return process

    def check(self, names, code):
        self.config.write_text(json.dumps({
            "schema": "boundscope.targets.v2",
            "compiler": os.environ.get("BOUNDSCOPE_TEST_CLANG", "/usr/bin/clang"),
            "targets": [{
                "id": "demo", "language": "c", "root": ".", "sources": ["main.c"],
                "limits": {"test_timeout_ms": 30000, "build_timeout_ms": 120000},
                "cases": [{"id": name, "args": [name], "stdin": MARKER} for name in names],
            }],
        }))
        return json.loads(self.cli("check", "demo", code=code).stdout)

    def export(self, report_id, complete):
        process = self.cli("export", report_id, "--format", "sarif", code=0 if complete else 2)
        self.assertNotIn(bytes(self.root), process.stdout)
        doc = json.loads(process.stdout)
        self.validator.validate(doc)
        self.assertEqual(doc["$schema"], SCHEMA_URL)
        (run,) = doc["runs"]
        (invocation,) = run["invocations"]
        self.assertEqual(invocation["executionSuccessful"], complete)
        if not complete:
            (notice,) = invocation["toolExecutionNotifications"]
            self.assertEqual(notice["level"], "error")
            self.assertEqual(notice["descriptor"]["id"], "boundscope/incomplete")
        return run

    def test_legacy_diagnostics_never_export_program_text(self):
        shutil.copytree(FIXTURES / "store-v1", self.store)
        self.store.chmod(0o700)
        for path in self.store.rglob("*"):
            path.chmod(0o700 if path.is_dir() else 0o600)
        report_id = "7db2bd171aaf8ec68493eb21eb989bfc"
        path = self.store / report_id / "report.json"
        report = json.loads(path.read_bytes())
        finding = report["cases"][1]["findings"][0]
        for key in finding:
            finding[key] = MARKER
        path.write_text(json.dumps(report))
        # The frozen v1 reader checks listed evidence only.
        path.with_name(MARKER).write_bytes(b"")
        self.assertTrue(json.loads(self.cli("verify", report_id).stdout)["legacy"])
        run = self.export(report_id, True)
        self.assertTrue(run["properties"]["boundscope.legacy"])
        self.assertEqual(run["results"][0]["kind"], "review")
        self.assertEqual(run["results"][0]["ruleId"], "boundscope/legacy-diagnostic")
        del run["tool"]["driver"]["name"]
        with self.assertRaises(ValidationError):
            self.validator.validate({"version": "2.1.0", "runs": [run]})

    def test_verify_and_export_reject_modified_evidence(self):
        shutil.copy(FIXTURES / "c/cases.c", self.source)
        summary = self.check(["safe", "oob", "uaf", "overflow"], 1)
        report_id = summary["id"]
        saved = self.store / report_id
        path = saved / "report.json"
        raw = path.read_bytes()
        pin = sha256(raw).hexdigest()
        result = json.loads(self.cli("verify", report_id).stdout)
        self.assertEqual(result["anchor"], "unanchored")
        self.assertEqual(result["report_sha256"], pin)
        self.assertEqual(result["protected_files"], "none_declared")
        self.assertEqual(result["protected_count"], 0)
        self.assertEqual(result["outcome"], "findings_observed")
        pinned = ("verify", report_id, "--expected-sha256", pin)
        self.assertEqual(json.loads(self.cli(*pinned).stdout)["anchor"], "digest_matched")
        run = self.export(report_id, True)
        self.assertEqual(run["properties"]["boundscope.reportSha256"], pin)
        (source,) = run["artifacts"]
        self.assertEqual(source["hashes"]["sha-256"], sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(source["location"]["uri"], "main.c")
        self.assertEqual(len(run["results"]), 3)
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 3)
        fault = run["results"][0]
        case = json.loads(raw)["evidence"]["profiles"][0]["cases"][1]
        finding = case["findings"][0]
        self.assertEqual(fault["partialFingerprints"]["boundscope/stack/v1"], finding["fingerprint"])
        self.assertEqual(fault["ruleId"], "AddressSanitizer/heap-buffer-overflow")
        self.assertEqual(fault["taxa"][0]["id"], "CWE-122")
        self.assertEqual(fault["properties"]["boundscope.sanitizerLogSha256"],
                         case["streams"]["sanitizer_log"]["sha256"])
        location = fault["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "main.c")
        self.assertEqual(location["region"]["startLine"], finding["location"]["line"])
        self.assertGreater(len(fault["stacks"]), 1)
        self.assertIn("UndefinedBehaviorSanitizer", run["results"][2]["ruleId"])

        # A metadata-only rewrite still agrees with the manifest. Only a
        # separately retained digest distinguishes it from the original.
        path.write_bytes(raw + b"\n")
        self.assertIn(b"report_digest_mismatch", self.cli(*pinned, code=2).stderr)
        path.write_bytes(raw)
        for relative in ("project/main.c", "inputs/safe.stdin",
                         "streams/asan-ubsan/cases/oob.sanitizer_log", "report.json"):
            file = saved / relative
            previous = file.read_bytes()
            file.write_bytes(bytes([previous[0] ^ 1]) + previous[1:])
            self.assertEqual(self.cli("verify", report_id, code=2).stdout, b"")
            self.assertEqual(self.cli("export", report_id, "--format", "sarif", code=2).stdout, b"")
            file.write_bytes(previous)
        self.assertEqual(path.read_bytes(), raw)

    def test_offline_commands_reject_unlisted_v2_entries_even_with_a_matching_digest(self):
        self.source.write_text("int main(void) { return 0; }\n")
        report_id = self.check(["safe"], 0)["id"]
        saved = self.store / report_id
        pin = sha256((saved / "report.json").read_bytes()).hexdigest()
        verify = ("verify", report_id, "--expected-sha256", pin)
        self.source.unlink()
        self.config.unlink()
        # Verification covers this report directory, not its siblings.
        (self.store / MARKER).write_bytes(b"")
        self.assertEqual(json.loads(self.cli(*verify).stdout)["anchor"], "digest_matched")

        def rejected():
            for args in (verify, ("export", report_id, "--format", "sarif")):
                result = self.cli(*args, code=2)
                self.assertEqual(result.stdout, b"")
                self.assertIn(b"directory entries differ from the manifest", result.stderr)

        extra = saved / MARKER
        extra.touch()
        rejected()
        extra.unlink()
        directory = saved / "project" / MARKER
        directory.mkdir()
        rejected()
        directory.rmdir()
        link = saved / "inputs" / MARKER
        link.symlink_to(self.store / MARKER)
        rejected()
        link.unlink()
        pipe = saved / "streams" / "asan-ubsan" / "controls" / MARKER
        os.mkfifo(pipe)
        rejected()
        pipe.unlink()

        self.assertEqual(json.loads(self.cli(*verify).stdout)["anchor"], "digest_matched")
        self.assertEqual(self.export(report_id, True)["results"], [])

    def test_incomplete_with_findings_stays_incomplete(self):
        shutil.copy(FIXTURES / "c/cases.c", self.source)
        summary = self.check(["oob", "flood"], 1)
        run = self.export(summary["id"], False)
        self.assertEqual(run["properties"]["boundscope.outcome"], "findings_observed")
        self.assertEqual(len(run["results"]), 1)
        cases = run["properties"]["boundscope.profiles"][0]["cases"]
        self.assertEqual(cases[-1]["status"], "output_limit")

    def test_failed_build_clean_retest_and_missing_baseline(self):
        self.source.write_text(f"#error {MARKER}\n")
        baseline = self.check(["safe"], 2)["id"]
        run = self.export(baseline, False)
        self.assertEqual(run["results"], [])
        self.assertEqual(run["properties"]["boundscope.outcome"], "incomplete")
        self.assertEqual(json.loads(self.cli("verify", baseline).stdout)["execution"], "incomplete")
        self.source.write_text("int main(void) { return 0; }\n")
        current = json.loads(self.cli("retest", baseline).stdout)["id"]
        self.source.unlink()
        self.config.unlink()
        run = self.export(current, True)
        self.assertEqual(run["results"], [])
        self.assertEqual(run["properties"]["boundscope.outcome"], "no_errors_observed")
        self.assertEqual(run["properties"]["boundscope.baselineReportId"], baseline)
        self.assertEqual(json.loads(self.cli("verify", current).stdout)["baseline_checked"], baseline)
        extra = self.store / baseline / MARKER
        extra.write_bytes(b"")
        self.assertIn(b"baseline_unreadable", self.cli("verify", current, code=2).stderr)
        self.assertEqual(self.cli("export", current, "--format", "sarif", code=2).stdout, b"")
        extra.unlink()
        (self.store / baseline).rename(self.root / "set-aside")
        self.assertIn(b"baseline_absent", self.cli("verify", current, code=2).stderr)
        self.assertEqual(self.cli("export", current, "--format", "sarif", code=2).stdout, b"")
        (self.store / baseline).mkdir(mode=0o700)
        self.assertIn(b"baseline_unreadable", self.cli("verify", current, code=2).stderr)


if __name__ == "__main__":
    unittest.main()
