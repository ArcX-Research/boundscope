"""Check offline CLI attestations with independent Ed25519 verification."""
from base64 import b64decode, b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jsonschema import Draft202012Validator, ValidationError


ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "target/debug/boundscope"
MARKER = "PRIVATE_ATTESTATION_INPUT"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
PREDICATE = "https://github.com/ArcX-Research/boundscope/spec/memory-check/v1"


def pae(media_type, body):
    """DSSE v1 authenticates the original payload bytes, including whitespace."""
    kind = media_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(body), body)


class Attest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        schema = json.loads((ROOT / "schemas/statement-v1.json").read_bytes())
        Draft202012Validator.check_schema(schema)
        cls.validator = Draft202012Validator(schema)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(dir=ROOT / "target")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.store = self.root / "store"
        self.source = self.root / "main.c"
        self.config = self.root / "targets.json"
        self.envelope = self.root / "evidence.json"
        self.generated = json.loads(self.cli("keygen", "--out", "keys"))
        self.private = self.root / "keys/private.pem"
        self.public = self.root / "keys/public.pem"

    def cli(self, *args, code=0, error=None):
        result = subprocess.run([CLI, *args], cwd=self.root, capture_output=True, timeout=180)
        self.assertNotIn(MARKER.encode(), result.stdout + result.stderr)
        self.assertNotIn(b"BEGIN PRIVATE KEY", result.stdout + result.stderr)
        self.assertEqual(result.returncode, 2 if error else code, result.stderr)
        if error:
            self.assertEqual(result.stdout, b"")
            self.assertIn(error.encode(), result.stderr)
        return result.stdout

    def check(self, cases, code):
        self.config.write_text(json.dumps({
            "schema": "boundscope.targets.v2",
            "compiler": os.environ.get("BOUNDSCOPE_TEST_CLANG", "/usr/bin/clang"),
            "targets": [{
                "id": "demo", "language": "c", "root": ".", "sources": ["main.c"],
                "cases": [{"id": name, "args": [name], "stdin": MARKER} for name in cases],
                "limits": {"build_timeout_ms": 120000, "test_timeout_ms": 30000},
            }],
        }))
        return json.loads(self.cli("--store", "store", "check", "demo", code=code))["id"]

    def sign(self, report_id, key="keys/private.pem", error=None):
        return self.cli("--store", "store", "attest", report_id, "--key", key, error=error)

    def verify(self, report_id, key="keys/public.pem", error=None):
        return self.cli("--store", "store", "verify-attestation", report_id,
                        "--envelope", self.envelope, "--public-key", key, error=error)

    def round_trip(self, report_id, outcome, execution):
        saved = self.store / report_id
        raw = (saved / "report.json").read_bytes()
        report = json.loads(raw)
        self.envelope.write_bytes(self.sign(report_id))
        envelope = json.loads(self.envelope.read_bytes())
        self.assertEqual(envelope["payloadType"], PAYLOAD_TYPE)
        body = b64decode(envelope["payload"], validate=True)
        self.assertNotIn(MARKER.encode(), body)
        self.assertNotIn(bytes(self.root), body)
        signature, = envelope["signatures"]
        key = serialization.load_pem_public_key(self.public.read_bytes())
        self.assertIsInstance(key, Ed25519PublicKey)
        spki = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        key_id = sha256(spki).hexdigest()
        self.assertEqual(self.generated, {"algorithm": "Ed25519", "keyid": key_id})
        self.assertEqual(signature["keyid"], key_id)
        key.verify(b64decode(signature["sig"], validate=True), pae(PAYLOAD_TYPE, body))

        statement = json.loads(body)
        self.validator.validate(statement)
        self.assertEqual(statement["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(statement["predicateType"], PREDICATE)
        predicate = statement["predicate"]
        self.assertEqual(predicate["report_id"], report_id)
        self.assertEqual(predicate["definition_sha256"], report["definition_sha256"])
        self.assertEqual(predicate["baseline_report_id"], (report["comparison"] or {}).get("baseline_report_id"))
        self.assertEqual((predicate["outcome"], predicate["execution"]), (outcome, execution))
        self.assertEqual(predicate["isolation"], report["isolation"])
        self.assertEqual(predicate["limitations"], report["limitations"])
        compiler = report["definition"]["toolchain"]["compiler"]
        self.assertEqual(predicate["compiler"]["driver_sha256"], compiler["resolved_sha256"])
        self.assertEqual(predicate["profiles"][0]["controls"], "verified")
        for profile in predicate["profiles"]:
            self.assertEqual(profile["cases_planned"], len(report["definition"]["target"]["cases"]))
        # Derive every subject digest from the original, on-disk bytes.
        names = ["report.json"] + [item["path"] for item in report["files"]]
        expected = [{"name": name, "digest": {"sha256": sha256((saved / name).read_bytes()).hexdigest()}}
                    for name in names]
        self.assertCountEqual(statement["subject"], expected)
        result = json.loads(self.verify(report_id))
        self.assertEqual(result["id"], report_id)
        self.assertEqual(result["report_sha256"], sha256(raw).hexdigest())
        self.assertEqual(result["keyid"], key_id)
        self.assertEqual((result["integrity"], result["signature"]), ("consistent", "verified"))
        self.assertEqual((result["outcome"], result["execution"]), (outcome, execution))
        self.assertEqual((saved / "report.json").read_bytes(), raw)
        return envelope

    def test_keygen_is_exclusive_and_signing_requires_a_private_file(self):
        self.assertEqual(stat.S_IMODE(self.private.stat().st_mode), 0o600)
        original = self.private.read_bytes()
        self.assertTrue(original.startswith(b"-----BEGIN PRIVATE KEY-----"))
        self.cli("keygen", "--out", "keys", error="key_directory_not_published")
        self.assertTrue(self.private.read_bytes() == original)

        self.source.write_text("int main(void) { return 0; }\n")
        report_id = self.check(["safe"], 0)
        for permissions in (0o640, 0o604):
            self.private.chmod(permissions)
            self.sign(report_id, error="private_key_permissions")
        self.private.chmod(0o600)
        link = self.root / "link.pem"
        link.symlink_to(self.private)
        self.sign(report_id, link, error="private_key_unavailable")
        alias = self.root / "alias"
        alias.symlink_to(self.private.parent)
        self.sign(report_id, alias / "private.pem", error="private_key_unavailable")
        self.cli("keygen", "--out", "alias/pair", error="key_directory_invalid")
        self.assertFalse((self.root / "keys/pair").exists())
        self.cli("keygen", "--out", "keys/../pair", error="key_directory_invalid")
        self.assertFalse((self.root / "pair").exists())
        self.round_trip(report_id, "no_errors_observed", "complete")

    def test_findings_bind_the_exact_report_and_evidence(self):
        shutil.copy(ROOT / "tests/fixtures/c/cases.c", self.source)
        report_id = self.check(["safe", "oob"], 1)
        self.source.unlink()
        self.config.unlink()
        self.round_trip(report_id, "findings_observed", "complete")
        saved = self.store / report_id
        path = saved / "report.json"
        original = path.read_bytes()
        # A trailing newline changes the signed digest of a still-consistent report.
        path.write_bytes(original + b"\n")
        self.cli("--store", "store", "verify", report_id)
        self.verify(report_id, error="statement_mismatch")
        path.write_bytes(original)
        for name in ("project/main.c", "inputs/safe.stdin", "streams/asan-ubsan/cases/safe.stdout",
                     "streams/asan-ubsan/cases/oob.sanitizer_log"):
            path = saved / name
            data = path.read_bytes()
            path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            self.verify(report_id, error="saved evidence fingerprint mismatch")
            self.sign(report_id, error="saved evidence fingerprint mismatch")
            path.write_bytes(data)
        self.verify(report_id)

    def test_incomplete_execution_and_invalid_envelopes(self):
        self.source.write_text(f"#error {MARKER}\n")
        report_id = self.check(["safe"], 2)
        envelope = self.round_trip(report_id, "incomplete", "incomplete")
        self.cli("keygen", "--out", "other")
        self.verify(report_id, "other/public.pem", error="signature_invalid")
        body = b64decode(envelope["payload"])
        statement = json.loads(body)
        profile = statement["predicate"]["profiles"][0]
        self.assertEqual(profile["cases_executed"], 0)
        for count in (0, 65):
            profile["cases_planned"] = count
            with self.assertRaises(ValidationError):
                self.validator.validate(statement)
        del profile["cases_planned"]
        with self.assertRaises(ValidationError):
            self.validator.validate(statement)
        signature, = envelope["signatures"]
        sig = b64decode(signature["sig"])
        changed = bytes([sig[0] ^ 1]) + sig[1:]
        for edit, error in [
            ({"payloadType": "application/json"}, "payload_type_invalid"),
            ({"payload": b64encode(body + b" ").decode()}, "signature_invalid"),
            ({"signatures": [dict(signature, sig=b64encode(changed).decode())]}, "signature_invalid"),
            ({"signatures": [dict(signature, keyid="0" * 64)]}, "key_identifier_mismatch"),
            ({"signatures": []}, "envelope_invalid"),
        ]:
            self.envelope.write_text(json.dumps(envelope | edit))
            self.verify(report_id, error=error)
        self.envelope.write_text(json.dumps(envelope))
        self.verify(report_id)

        # Even the same definition and signing key cannot make two reports interchangeable.
        self.source.write_text("int main(void) { return 0; }\n")
        retest = json.loads(self.cli("--store", "store", "retest", report_id))["id"]
        self.verify(retest, error="statement_mismatch")
        self.round_trip(retest, "no_errors_observed", "complete")
        (self.store / report_id).rename(self.root / "aside")
        self.verify(retest, error="baseline_absent")
        self.sign(retest, error="baseline_absent")


if __name__ == "__main__":
    unittest.main()
