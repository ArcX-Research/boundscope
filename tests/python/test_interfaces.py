"""CLI and raw stdio lifecycle regressions; requires only the Python standard library."""
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import pty
import queue
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest

REPO = Path(__file__).resolve().parents[2]
CLI = REPO / "target/debug/boundscope"
MCP = REPO / "target/debug/boundscope-mcp"


class Session:
    def __init__(self, config, store):
        self.process = subprocess.Popen([str(MCP), "--config", str(config), "--store", str(store)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.received = queue.Queue()
        self.reader = threading.Thread(target=self._read, daemon=True)
        self.reader.start()

    def _read(self):
        for line in self.process.stdout:
            try:
                self.received.put(json.loads(line))
            except ValueError as error:
                self.received.put(error)

    def send(self, method, params=None, request_id=None):
        message = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            message["params"] = params
        if request_id is not None:
            message["id"] = request_id
        self.raw(json.dumps(message) + "\n")

    def raw(self, text):
        self.process.stdin.write(text)
        self.process.stdin.flush()

    def receive(self, request_id, timeout=30):
        result = self.received.get(timeout=timeout)
        if isinstance(result, Exception):
            raise result
        assert result.get("id") == request_id, result
        return result

    def initialize(self):
        self.send("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}, 1)
        assert self.receive(1)["result"]["serverInfo"]["name"] == "boundscope"
        self.send("notifications/initialized")

    def close(self):
        if not self.process.stdin.closed:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            raise
        self.reader.join(timeout=2)
        errors = self.process.stderr.read()
        self.process.stdout.close()
        self.process.stderr.close()
        assert self.process.returncode == 0, errors


class Interfaces(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix="boundscope interfaces ")
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        (self.root / "cases.c").write_text((REPO / "tests/fixtures/c/cases.c").read_text())
        self.config = self.root / "targets.json"
        self.store = self.root / "reports"
        self.document = {"schema": "boundscope.targets.v1", "compiler": os.environ.get("BOUNDSCOPE_TEST_CLANG", "/usr/bin/clang"), "targets": [{"id": "fixture", "root": ".", "language": "c", "sources": ["cases.c"], "cases": [{"id": "safe", "args": ["safe"], "stdin": "hello\n"}], "limits": {"build_timeout_ms": 120000, "test_timeout_ms": 30000}}]}
        self.save_config()

    def save_config(self):
        self.config.write_text(json.dumps(self.document))

    def session(self):
        session = Session(self.config, self.store)
        self.addCleanup(session.close)
        return session

    def cli(self, *args, env=None):
        # A bare relative config filename exercises default working-directory resolution.
        return subprocess.run([str(CLI), "--config", "targets.json", "--store", str(self.store), *args], cwd=self.root, env=env, text=True, capture_output=True, timeout=60)

    def stream(self, report_id, *args):
        return subprocess.run([str(CLI), "--store", str(self.store), "stream", report_id, *args], cwd=self.root, capture_output=True, timeout=60)

    def test_cli_trace_notice_uses_new_files_and_precedes_execution(self):
        path = self.root / "active.id"
        first = self.cli("--compact", "check", "fixture", "--trace-id-file", path.name)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(len(first.stdout.splitlines()), 1)
        baseline = json.loads(first.stdout)["id"]
        self.assertEqual(first.stderr.splitlines()[0], "boundscope: trace " + baseline)
        self.assertEqual(path.read_text(), baseline + "\n")
        self.assertEqual(path.stat().st_mode & 0o077, 0)
        second = self.cli("retest", baseline, "--trace-id-file", "second.id", "--compact")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(len(second.stdout.splitlines()), 1)
        retest = json.loads(second.stdout)
        self.assertEqual(retest["comparison"]["baseline_report_id"], baseline)
        self.assertEqual((self.root / "second.id").read_text(), retest["id"] + "\n")
        self.assertEqual(second.stderr.splitlines()[0], "boundscope: trace " + retest["id"])

        marker = self.root / "compiler-ran"
        wrapper = self.root / "compiler"
        wrapper.write_text("#!/bin/sh\ntouch " + shlex.quote(str(marker)) + "\nexit 1\n")
        wrapper.chmod(0o700)
        self.document["compiler"] = str(wrapper)
        self.save_config()
        link = self.root / "alias"
        link.symlink_to(path)
        store_alias = self.root / "store-alias"
        store_alias.symlink_to(self.store, target_is_directory=True)
        for refused in (path, link, store_alias / baseline / "extra", self.root / "absent" / "id",
                        "directory/", "directory/."):
            out = self.cli("check", "fixture", "--trace-id-file", refused)
            self.assertEqual((out.returncode, out.stdout), (2, ""))
            failed = out.stderr.splitlines()[0].removeprefix("boundscope: trace ")
            self.assertRegex(failed, r"^[a-f0-9]{32}$")
            trace = self.cli("trace", failed, "--compact")
            self.assertEqual(len(trace.stdout.splitlines()), 1)
            self.assertEqual(json.loads(trace.stdout)["state"], "failed")
            self.assertFalse(marker.exists())
        self.assertFalse((self.root / "directory").exists())
        self.assertTrue(link.is_symlink())
        self.assertEqual(path.read_text(), baseline + "\n")
        self.assertEqual(self.cli("verify", baseline).returncode, 0)

    def test_cli_exit_codes_and_real_diagnostics(self):
        clean = self.cli("check", "fixture")
        self.assertEqual(clean.returncode, 0, clean.stderr)
        self.assertEqual(json.loads(clean.stdout)["outcome"], "no_errors_observed")
        self.document["targets"][0]["cases"] = [{"id": "oob", "args": ["oob"]}]
        self.save_config()
        fault = self.cli("check", "fixture")
        self.assertEqual(fault.returncode, 1, fault.stderr)
        report_id = json.loads(fault.stdout)["id"]
        report = self.cli("report", report_id)
        self.assertEqual(report.returncode, 0, report.stderr)
        self.assertIn("heap-buffer-overflow", report.stdout)
        (self.root / "cases.c").write_text("bad C source")
        incomplete = self.cli("check", "fixture")
        self.assertEqual(incomplete.returncode, 2)
        self.assertEqual(json.loads(incomplete.stdout)["outcome"], "incomplete")
        missing = self.cli("check", "unregistered")
        self.assertEqual(missing.returncode, 2)
        self.assertIn("unknown registered target", missing.stderr)
        # A reserved operation says that it does not exist yet, and saves nothing.
        reports = len(json.loads(self.cli("list-reports").stdout)["reports"])
        reserved = self.cli("analyze", "fixture")
        self.assertEqual((reserved.returncode, reserved.stdout), (2, ""))
        self.assertIn("analyze is not available in this build", reserved.stderr)
        self.assertEqual(len(json.loads(self.cli("list-reports").stdout)["reports"]), reports)
        version = subprocess.run([str(CLI), "--version"], text=True, capture_output=True, timeout=60)
        self.assertEqual(version.stdout.strip(), "boundscope 0.2.0")

    def test_expected_output_presence_and_failure_are_visible_without_printed_bytes(self):
        self.document["schema"] = "boundscope.targets.v2"
        cases = self.document["targets"][0]["cases"]
        expected = sha256(b"received: hello\n").hexdigest()
        cases[0]["expect"] = {"stdout_sha256": expected}
        cases.append({"id": "unchecked", "args": ["safe"], "stdin": "hello\n"})
        self.save_config()
        checked = self.cli("check", "fixture")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        original = json.loads(checked.stdout)
        session = self.session()
        session.initialize()
        session.send("tools/call", {"name": "list_targets", "arguments": {}}, 2)
        listed = session.receive(2)["result"]["structuredContent"]["targets"][0]
        self.assertEqual([case["expects_stdout"] for case in listed["cases"]], [True, False])
        self.assertNotIn(expected, json.dumps(listed))

        marker = "PRIVATE_STDOUT_CANARY"
        (self.root / "cases.c").write_text(
            '#include <stdio.h>\nint main(void) { puts("' + marker + '"); return 0; }\n'
        )
        session.send("tools/call", {"name": "retest", "arguments": {"report_id": original["id"]}}, 3)
        retested = session.receive(3, timeout=60)["result"]
        self.assertFalse(retested.get("isError"), retested)
        self.assertNotIn(marker, json.dumps(retested))
        summary = retested["structuredContent"]
        self.assertEqual((summary["outcome_class"], summary["execution"]), ("incomplete", "incomplete"))
        failed, unchecked = summary["profiles"][0]["cases"]
        self.assertEqual((failed["status"], failed["reason"]), ("execution_failed", "stdout_mismatch"))
        self.assertEqual(unchecked["status"], "no_error_observed")
        self.assertEqual(summary["comparison"]["detail"]["profiles"][0]["cases"][0]["observation"],
                         "incomplete_evidence")
        checked = self.cli("check", "fixture")
        self.assertEqual(checked.returncode, 2, checked.stderr)
        self.assertEqual(json.loads(checked.stdout)["profiles"][0]["cases"][0]["reason"], "stdout_mismatch")

    def test_cli_and_mcp_agree_on_protected_source_status(self):
        session = self.session()
        session.initialize()

        ids = iter(range(2, 100))

        def call(name, **arguments):
            request_id = next(ids)
            session.send("tools/call", {"name": name, "arguments": arguments}, request_id)
            result = session.receive(request_id, timeout=60)["result"]
            self.assertFalse(result.get("isError"), result)
            return result["structuredContent"]

        def protection(value, status):
            self.assertEqual(value["protected_count"], 2)
            self.assertEqual(value["protected_files"], status)

        self.assertEqual(call("list_targets")["targets"][0]["protected_count"], 0)
        self.document["schema"] = "boundscope.targets.v2"
        target = self.document["targets"][0]
        header = "private-harness.h"
        (self.root / header).write_text("#define VALUE 42\n")
        target["headers"] = [header]
        target["protected"] = ["cases.c", header]
        self.save_config()
        listed = call("list_targets")["targets"][0]
        self.assertEqual(listed["protected_count"], 2)
        self.assertNotIn(header, json.dumps(listed))
        first = call("run_checks", target="fixture")
        second = call("retest", report_id=first["id"])
        for summary, status in [(first, "recorded"), (second, "unchanged")]:
            protection(summary, status)
            report_id = summary["id"]
            checked = self.cli("verify", report_id)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            protection(json.loads(checked.stdout), status)
            for detail in ["summary", "findings", "full"]:
                protection(call("get_report", report_id=report_id, detail=detail), status)
        entries = call("list_reports")["reports"]
        self.assertEqual(len(entries), 2)
        for entry in entries:
            self.assertNotIn("protected_files", entry)
            self.assertNotIn("protected_count", entry)

        # A new read cannot keep claiming an unchanged harness after the
        # baseline disappears. Offline verification requires the baseline.
        (self.store / first["id"]).rename(self.root / "aside")
        protection(call("get_report", report_id=second["id"]), "unverified")
        protection(call("get_report", report_id=second["id"], detail="full", case="safe"), "unverified")
        self.assertEqual(self.cli("verify", second["id"]).returncode, 2)

    def test_probe_errors_are_process_facts_and_never_echo_a_tool(self):
        tool = self.root / "compiler"
        tool.write_text("#!/bin/sh\nprintf '\\033]0;CANARY\\007' >&2\nexit 42\n")
        tool.chmod(0o700)
        self.document["compiler"] = str(tool)
        self.save_config()
        session = self.session()
        session.initialize()
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"}}, 2)
        result = session.receive(2)["result"]
        self.assertTrue(result["isError"], result)
        cli = self.cli("check", "fixture")
        self.assertEqual(cli.returncode, 2, cli.stderr)
        for output in (json.dumps(result), cli.stdout + cli.stderr):
            self.assertNotIn("CANARY", output)
            self.assertIn("(exited) exit code 42", output)

    def test_compiler_path_answers_must_be_printable_bounded_and_real(self):
        tool = self.root / "compiler"
        self.document["compiler"] = str(tool)
        self.save_config()
        for probe, path in [
            ("-print-resource-dir", "/CANARY" + "a" * 1024),
            ("-print-resource-dir", str(self.root / "CANARY")),
            ("-print-resource-dir", str(tool)),
            ("-print-prog-name=clang", str(self.root)),
            ("-print-prog-name=clang", str(tool) + "\\t"),
            ("-print-resource-dir", str(self.root) + "\\033]0;CANARY\\007"),
        ]:
            with self.subTest(probe=probe, path=path):
                tool.write_text(
                    "#!/bin/sh\n"
                    'if [ "$1" = "' + probe + '" ]; then printf \'%b\\n\' ' + shlex.quote(path) + "; exit; fi\n"
                    'case "$1" in\n'
                    '--version) echo clang;;\n-print-prog-name=clang) echo "$0";;\n'
                    '-dumpmachine) echo arm64-test;;\n*) exit 1;;\nesac\n'
                )
                tool.chmod(0o700)
                result = self.cli("check", "fixture")
                self.assertEqual(result.returncode, 2)
                self.assertIn("compiler did not answer " + probe, result.stderr)
                self.assertNotIn("CANARY", result.stderr + result.stdout)
        self.assertFalse(list(self.store.glob("*/report.json")))

    def test_errors_shown_on_a_terminal_escape_control_characters(self):
        controller, terminal = pty.openpty()
        try:
            result = subprocess.run([str(CLI), "--config", "missing\x1b[2J", "list-targets"],
                                    cwd=self.root, stderr=terminal, timeout=10)
            self.assertEqual(result.returncode, 2)
            self.assertTrue(select.select([controller], [], [], 10)[0])
            received = os.read(controller, 4096)
            self.assertIn(b"missing\\x1b[2J", received)
            self.assertNotIn(b"\x1b", received)
        finally:
            os.close(controller)
            os.close(terminal)

    def test_a_read_command_requires_a_successful_write(self):
        # No race with the writer. The read end is already closed at spawn.
        reader, writer = os.pipe()
        os.close(reader)
        try:
            result = subprocess.run([str(CLI), "list-targets"], cwd=self.root, stdout=writer,
                                    stderr=subprocess.PIPE, timeout=10)
        finally:
            os.close(writer)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"could not write the result to standard output", result.stderr)

    def test_agent_mode_handles_closed_stdout_for_results_and_errors(self):
        for args in (["list-targets"], ["check"], ["check", "fixture"]):
            with self.subTest(args=args):
                reader, writer = os.pipe()
                os.close(reader)
                try:
                    result = subprocess.run([str(CLI), "--agent", "--store", str(self.store), *args], cwd=self.root, stdout=writer,
                                            stderr=subprocess.PIPE, timeout=60)
                finally:
                    os.close(writer)
                self.assertEqual(result.returncode, 2)
                self.assertNotIn(b"panicked", result.stderr)
        # The write failed, but the quiet observation was published.
        report_id = re.search(rb"boundscope: trace ([a-f0-9]{32})", result.stderr)[1].decode()
        saved = self.cli("--agent", "report", report_id)
        self.assertEqual(saved.returncode, 0, saved.stderr)
        self.assertEqual(json.loads(saved.stdout)["outcome"], "no_errors_observed")

    def test_a_blocked_read_command_keeps_default_signal_actions(self):
        # Write more than fits in a pipe. Readiness tells us the CLI
        # reached the write, after any signal handlers were installed.
        self.document["targets"][0]["cases"] = [
            {"id": f"large{i}", "stdin": "a" * 65_536} for i in range(15)
        ]
        self.save_config()
        for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(signal=sig), subprocess.Popen(
                    [str(CLI), "list-targets"], cwd=self.root, stdout=subprocess.PIPE) as process:
                try:
                    self.assertTrue(select.select([process.stdout], [], [], 10)[0])
                    self.assertIsNone(process.poll())
                    process.send_signal(sig)
                    self.assertEqual(process.wait(timeout=3), -sig)
                finally:
                    if process.poll() is None:
                        process.kill()

    def test_a_truncated_capture_warns_without_changing_the_bytes(self):
        self.document["targets"][0]["cases"] = [{"id": "large", "args": ["flood"]}]
        self.document["targets"][0]["limits"]["output_bytes"] = 1024
        self.save_config()
        checked = self.cli("check", "fixture")
        self.assertEqual(checked.returncode, 2, checked.stderr)
        capture = self.stream(json.loads(checked.stdout)["id"], "--case", "large", "--name", "stdout")
        self.assertEqual((capture.returncode, capture.stdout), (0, b"x" * 1024))
        self.assertEqual(capture.stderr, b"boundscope: this capture was cut at its limit\n")
        session = self.session()
        session.initialize()
        offset = 0
        observed = b""
        while offset is not None:
            params = {"report_id": json.loads(checked.stdout)["id"], "case": "large",
                      "stream": {"of": "case", "name": "stdout", "offset": offset, "max_bytes": 255}}
            session.send("tools/call", {"name":"get_report", "arguments":params}, 2)
            response = session.receive(2)["result"]
            self.assertFalse(response["isError"])
            self.assertEqual(json.loads(response["content"][0]["text"]), response["structuredContent"])
            page = response["structuredContent"]["untrusted"]
            self.assertEqual((page["total_bytes"], page["offset"]), (1024, len(observed)))
            self.assertTrue(page["capture_truncated"])
            observed += page["text"].encode()
            offset = page["next_offset"]
        self.assertEqual(observed, capture.stdout)
        for size in [0, 16385]:
            params["stream"]["max_bytes"] = size
            session.send("tools/call", {"name":"get_report", "arguments":params}, 3)
            self.assertTrue(session.receive(3)["result"]["isError"])

    def test_inherited_descriptors_do_not_reach_tools_or_cases(self):
        with tempfile.TemporaryFile() as file:
            fd = fcntl.fcntl(file, fcntl.F_DUPFD, 64)
        self.addCleanup(os.close, fd)
        tool = self.root / "compiler"
        tool.write_text(
            f"#!/bin/sh\n[ ! -e /dev/fd/{fd} ] || exit 23\n"
            f'exec {shlex.quote(self.document["compiler"])} "$@"\n'
        )
        tool.chmod(0o700)
        self.document["compiler"] = str(tool)
        self.save_config()
        (self.root / "cases.c").write_text(
            "#include <fcntl.h>\n"
            f"int main(void) {{ return fcntl({fd}, F_GETFD) == -1 ? 0 : 5; }}\n"
        )
        checked = subprocess.run([str(CLI), "--store", str(self.store), "check", "fixture"],
                                 cwd=self.root, capture_output=True, pass_fds=(fd,), timeout=60)
        self.assertEqual(checked.returncode, 0, checked)
        self.assertEqual(json.loads(checked.stdout)["outcome"], "no_errors_observed")

    def test_read_commands_never_create_a_store(self):
        for command in (["list-reports"], ["list-traces"], ["report", "0" * 32], ["trace", "0" * 32]):
            result = self.cli(*command)
            self.assertEqual(result.returncode, 2, command)
            self.assertIn("report store does not exist", result.stderr)
            self.assertFalse(self.store.exists(), command)
        listed = self.cli("list-targets")
        self.assertEqual(listed.returncode, 0, listed.stderr)
        self.assertEqual(json.loads(listed.stdout)["targets"][0]["id"], "fixture")
        self.assertFalse(self.store.exists())

    def test_a_reader_that_went_away_does_not_change_the_exit_code(self):
        self.document["targets"][0]["cases"] = [{"id": "oob", "args": ["oob"]}]
        self.save_config()
        process = subprocess.Popen([str(CLI), "--config", "targets.json", "--store", str(self.store), "check", "fixture"],
                                   cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        process.stdout.close()
        errors = process.stderr.read()
        process.stderr.close()
        self.assertEqual(process.wait(timeout=60), 1, errors)
        self.assertIn("could not write the result to standard output", errors)
        self.assertNotIn("panicked", errors)
        listed = json.loads(self.cli("list-reports").stdout)["reports"]
        self.assertEqual([entry["outcome"] for entry in listed], ["findings_observed"])

    def test_corrupt_store_text_never_reaches_cli_or_mcp(self):
        result = self.cli("check", "fixture")
        self.assertEqual(result.returncode, 0, result.stderr)
        report_id = json.loads(result.stdout)["id"]
        session = self.session()
        session.initialize()
        marker = "UNTRUSTED\x1b[2J\n"
        report = self.store / report_id / "report.json"
        trace = self.store / "traces" / f"{report_id}.jsonl"
        original_report = report.read_text()
        original_trace = trace.read_text().splitlines()
        for edit_key in [False, True]:
            document = json.loads(original_report)
            document[marker if edit_key else "outcome"] = marker
            report.write_text(json.dumps(document))
            event = json.loads(original_trace[1])
            event["detail"][marker if edit_key else "phase"] = marker
            trace.write_text("\n".join([original_trace[0], json.dumps(event)]) + "\n")
            for command in ["report", "trace"]:
                read = self.cli(command, report_id)
                self.assertEqual(read.returncode, 2)
                self.assertNotIn("UNTRUSTED", read.stderr + read.stdout)
                listing = self.cli(f"list-{command}s")
                self.assertEqual(listing.returncode, 0)
                self.assertIn("error", json.loads(listing.stdout)[command + "s"][0])
                self.assertNotIn("UNTRUSTED", listing.stderr + listing.stdout)
                for call in ["list_" + command + "s", "get_" + command]:
                    listing = call.startswith("list_")
                    args = {} if listing else {command + "_id": report_id}
                    session.send("tools/call", {"name": call, "arguments": args}, 2)
                    reply = session.receive(2)["result"]
                    self.assertEqual(reply["isError"], not listing)
                    self.assertNotIn("UNTRUSTED", json.dumps(reply))

    def test_mcp_returns_only_summary_for_legacy_reports(self):
        import shutil

        shutil.copytree(REPO / "tests/fixtures/store-v1", self.store)
        self.store.chmod(0o700)
        session = self.session()
        session.initialize()
        report_id = "7db2bd171aaf8ec68493eb21eb989bfc"
        session.send("tools/call", {"name": "get_report", "arguments": {"report_id": report_id}}, 2)
        reply = session.receive(2)["result"]
        self.assertFalse(reply["isError"])
        summary = reply["structuredContent"]
        self.assertEqual(summary["finding_count"], 1)
        self.assertNotIn("process", summary["cases"][0])
        self.assertNotIn("case finished", json.dumps(reply))
        self.assertNotIn("AddressSanitizer", json.dumps(reply))
        original = self.cli("report", report_id)
        self.assertEqual(original.returncode, 0)
        self.assertIn("AddressSanitizer", original.stdout)
        agent = self.cli("report", report_id, "--agent")
        self.assertEqual(agent.returncode, 0)
        self.assertEqual(json.loads(agent.stdout)["finding_count"], 1)
        self.assertNotIn("AddressSanitizer", agent.stdout)

    def test_malformed_protocol_and_initialization(self):
        session = self.session()
        session.raw("{\n")
        self.assertEqual(session.receive(None)["error"]["code"], -32700)
        session.raw("[]\n")
        self.assertEqual(session.receive(None)["error"]["code"], -32600)
        session.send("tools/list", {}, 2)
        self.assertEqual(session.receive(2)["error"]["code"], -32600)
        session.initialize()
        session.send("tools/list", {}, 3)
        tools = session.receive(3)["result"]["tools"]
        self.assertEqual(len(tools), 7)
        self.assertTrue(all(tool["outputSchema"]["type"] == "object" for tool in tools))
        session.raw('{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"run_checks","arguments":{"target":"fixture","target":"other"}}}\n')
        self.assertEqual(session.receive(None)["error"]["code"], -32700)
        self.assertFalse(list(self.store.glob("traces/*.jsonl")))
        session.raw(" " * (1024 * 1024 + 1) + "\n")
        self.assertEqual(session.receive(None)["error"]["code"], -32700)
        session.send("tools/call", {"name": "unknown", "arguments": {}}, 4)
        self.assertEqual(session.receive(4)["error"]["code"], -32602)
        session.send("ping", {}, 5)
        self.assertEqual(session.receive(5)["result"], {})

    def test_request_errors_preserve_readable_ids_and_never_echo_json(self):
        session = self.session()
        session.send("initialize", {"protocolVersion": "2025-03-26"}, 1)
        self.assertEqual(session.receive(1)["result"]["protocolVersion"], "2025-11-25")
        session.send("notifications/initialized")
        for request in [{"method": "ping"}, {"jsonrpc": "2.0", "method": False}]:
            session.raw(json.dumps({**request, "id": "known"}) + "\n")
            self.assertEqual(session.receive("known")["error"]["code"], -32600)
        for invalid in [[], None, "CANARY", 123]:
            session.raw(json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": invalid}) + "\n")
            self.assertEqual(session.receive(2)["error"]["code"], -32602)
        session.raw('{"jsonrpc":"2.0","CANARY":0,"CANARY":1}\n')
        self.assertNotIn("CANARY", json.dumps(session.receive(None)))

    def test_stalled_reader_cannot_keep_a_check_running(self):
        # Do not start the session reader. Keep both pipes open, including
        # the unread pipe, until the server itself exits.
        self.document["targets"][0]["cases"] = [{"id": "child", "args": ["child"]}]
        self.save_config()
        with subprocess.Popen([str(MCP), "--config", str(self.config), "--store", str(self.store)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True) as process:
            def send(method, params, request_id=None):
                request = {"jsonrpc": "2.0", "method": method, "params": params}
                if request_id is not None:
                    request["id"] = request_id
                process.stdin.write(json.dumps(request) + "\n")
                process.stdin.flush()

            try:
                send("initialize", {"protocolVersion": "2025-11-25"}, 1)
                self.assertTrue(select.select([process.stdout], [], [], 10)[0])
                self.assertEqual(json.loads(process.stdout.readline())["id"], 1)
                send("notifications/initialized", {})
                send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"}}, 2)
                until = time.monotonic() + 30
                while not list(self.store.glob(".work-*/asan-ubsan/case-child-*/descendant.pid")):
                    self.assertLess(time.monotonic(), until)
                    time.sleep(0.02)
                try:
                    for i in range(3, 65):
                        send("tools/list", {}, i)
                except BrokenPipeError:
                    pass
                self.assertEqual(process.wait(timeout=5), 2)
                self.assert_cancelled_report()
            finally:
                if process.poll() is None:
                    process.terminate()
                    process.wait(timeout=5)

    @staticmethod
    def modern_request(session, method, params, *, tasks=False):
        extensions = {"io.modelcontextprotocol/tasks": {}} if tasks else {}
        meta = {"io.modelcontextprotocol/protocolVersion": "2026-07-28",
                "io.modelcontextprotocol/clientCapabilities": {"extensions": extensions}}
        session.send(method, {"_meta": meta, **params}, 51)
        reply = session.receive(51)
        if "result" in reply:
            assert reply["result"]["resultType"] in ("task", "complete")
            assert reply["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "boundscope"
        return reply

    def test_modern_negotiation_and_era_lock(self):
        session = self.session()
        for meta in [{}, {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
                     {"io.modelcontextprotocol/protocolVersion": 2, "io.modelcontextprotocol/clientCapabilities": {}}]:
            response = self.modern_request(session, "server/discover", {"_meta": meta})
            self.assertEqual(response["error"]["code"], -32602)
        response = self.modern_request(session, "server/discover", {"_meta":{
            "io.modelcontextprotocol/protocolVersion":"unknown", "io.modelcontextprotocol/clientCapabilities":{}}})
        self.assertEqual(response["error"]["code"], -32022)
        for method in ["server/discover", "tools/list"]:
            info = self.modern_request(session, method, {})["result"]
            self.assertEqual(info["cacheScope"], "private")
            self.assertGreaterEqual(info["ttlMs"], 0)
        self.assertEqual(self.modern_request(session,"ping",{})["error"]["code"], -32601)
        self.assertEqual(self.modern_request(session,"tasks/get",{})["error"]["code"], -32021)
        self.assertEqual(self.modern_request(session,"tasks/get",{"taskId":"0"*32},tasks=True)["error"]["code"], -32602)
        session.send("tools/list", {}, 3)
        self.assertEqual(session.receive(3)["error"]["code"], -32602)
        session.send("initialize", {"protocolVersion":"2025-11-25"}, 4)
        self.assertEqual(session.receive(4)["error"]["code"], -32022)
        legacy = self.session()
        legacy.initialize()
        self.assertEqual(self.modern_request(legacy, "tools/list", {})["error"]["code"], -32600)

    def test_tasks_share_durable_status_but_only_owner_can_cancel(self):
        self.document["targets"][0]["cases"] = [{"id":"child","args":["child"]}]
        self.save_config()
        owner, watcher = self.session(), self.session()
        task = self.modern_request(owner,"tools/call",{"name":"run_checks","arguments":{"target":"fixture"}}, tasks=True)["result"]
        self.assertEqual(task["resultType"], "task")
        task_id = {"taskId": task["taskId"]}
        self.assertTrue((self.store / "traces" / (task["taskId"] + ".jsonl")).is_file())
        owner.send("notifications/cancelled", {"requestId":51})
        self.assertEqual(self.modern_request(watcher,"tasks/get",task_id,tasks=True)["result"]["status"], "working")
        self.assertEqual(self.modern_request(watcher,"tasks/cancel",task_id,tasks=True)["error"]["code"], -32602)
        until = time.monotonic() + 40
        while not list(self.store.glob(".work-*/asan-ubsan/case-child-*/descendant.pid")):
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)
        self.assertEqual(self.modern_request(owner,"tasks/cancel",task_id,tasks=True)["result"]["resultType"],"complete")
        self.assert_cancelled_report()
        owner.process.stdin.close()
        owner.process.wait(timeout=5)
        later = self.session()
        self.assertEqual(self.modern_request(later,"tasks/get",task_id,tasks=True)["result"]["status"], "cancelled")
        # A durable start with neither a final event nor a held lock cannot
        # be mistaken for a live process, even if a report file exists.
        path = self.store / "traces" / (task["taskId"] + ".jsonl")
        path.write_text(path.read_text().splitlines()[0]+"\n")
        self.assertEqual(self.modern_request(later,"tasks/get",task_id,tasks=True)["result"]["status"],"failed")

    def test_execution_error_correlates_only_to_its_own_trace(self):
        session = self.session()
        session.initialize()
        request_id = "client-id-must-stay-out-of-traces"
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "unknown"}}, request_id)
        result = session.receive(request_id)["result"]
        self.assertTrue(result["isError"])
        error = json.loads(result["content"][0]["text"])["error"]
        self.assertEqual(error["code"], "unknown_target")
        self.assertRegex(error["trace_id"], r"^[0-9a-f]{32}$")
        session.send("tools/call", {"name": "get_trace", "arguments": {"trace_id": error["trace_id"]}}, 3)
        trace = session.receive(3)["result"]["structuredContent"]
        self.assertEqual(trace["state"], "failed")
        self.assertNotIn(request_id, json.dumps(trace))
        # A rejected invocation has no trace, even when its request ID looks like one.
        session.send("tools/call", {"name": "retest", "arguments": {}}, error["trace_id"])
        rejected = session.receive(error["trace_id"])["result"]
        self.assertTrue(rejected["isError"])
        self.assertNotIn("trace_id", json.loads(rejected["content"][0]["text"])["error"])

    def test_task_completion_and_missing_evidence(self):
        owner = self.session()
        for target in ["unknown", "fixture"]:
            task = self.modern_request(owner, "tools/call", {"name":"run_checks","arguments":{"target":target}}, tasks=True)["result"]
            self.assertEqual(task["resultType"], "task")
            task_id = {"taskId":task["taskId"]}
            until = time.monotonic()+60
            while True:
                status = self.modern_request(owner, "tasks/get",task_id,tasks=True)["result"]
                if status["status"] != "working":
                    break
                self.assertLess(time.monotonic(), until)
                time.sleep(0.1)
            self.assertEqual(status["status"],"completed")
            self.assertEqual(status["result"]["isError"],target=="unknown")
            if target == "unknown":
                error = json.loads(status["result"]["content"][0]["text"])["error"]
                self.assertEqual(error["trace_id"], task["taskId"])
                self.assertEqual(error["code"], "operation_failed")
                watcher = self.session()
                self.assertEqual(self.modern_request(watcher,"tasks/get",task_id,tasks=True)["result"],status)
        self.assertEqual(status["result"]["structuredContent"]["outcome_class"],"clean")
        owner.process.stdin.close()
        owner.process.wait(timeout=5)
        later = self.session()
        self.assertEqual(self.modern_request(later,"tasks/get",task_id,tasks=True)["result"],status)
        (self.store / task["taskId"] / "report.json").write_text("{}")
        self.assertEqual(self.modern_request(later,"tasks/get",task_id,tasks=True)["result"]["status"],"failed")

    @unittest.skipUnless(sys.platform == "linux", "requires Linux subreaper")
    def test_idle_mcp_collects_a_late_helper_without_another_request(self):
        release = self.root / "release"
        self.document["targets"][0]["cases"][0]["args"] = [str(release)]
        self.save_config()
        (self.root / "cases.c").write_text("""#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int ready[2];
    if (pipe(ready)) return 1;
    pid_t child = fork();
    if (child < 0) return 2;
    if (!child) {
        if (setsid() < 0 || write(ready[1], "x", 1) != 1) _exit(3);
        for (int i = 0; i < 15 && access(argv[1], F_OK); i++) sleep(1);
        _exit(0);
    }
    close(ready[1]);
    char ack;
    if (read(ready[0], &ack, 1) != 1) return 4;
    printf("%ld\\n", (long)child);
    return 0;
}
""")
        session = self.session()
        session.initialize()
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"}}, 2)
        summary = session.receive(2, timeout=60)["result"]["structuredContent"]
        self.assertEqual(summary["outcome"], "incomplete", summary)
        self.assertEqual(summary["profiles"][0]["cases"][0]["status"], "descendants_escaped")
        path = self.store / summary["id"] / "streams/asan-ubsan/cases/safe.stdout"
        child = int(path.read_text().strip())
        self.assertTrue(Path(f"/proc/{child}").exists())
        release.touch()
        until = time.monotonic() + 10
        while Path(f"/proc/{child}").exists():
            self.assertIsNone(session.process.poll())
            self.assertLess(time.monotonic(), until, "exited helper was never reaped")
            time.sleep(0.05)
        self.assertIsNone(session.process.poll())

    def test_trace_progress_correlates_cancelled_work_and_rejects_bad_tokens(self):
        session = self.session()
        session.initialize()
        for i, token in enumerate([True, None, {}, [], "x" * 129]):
            session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"},
                         "_meta": {"progressToken": token}}, 30 + i)
            self.assertEqual(session.receive(30 + i)["error"]["code"], -32602)
        self.assertFalse(list(self.store.glob("traces/*.jsonl")))
        self.document["targets"][0]["cases"] = [{"id": "child", "args": ["child"]}]
        self.document["targets"][0]["limits"]["test_timeout_ms"] = 30000
        self.save_config()
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"},
                     "_meta": {"progressToken": "trace-review"}}, 40)
        progress = session.received.get(timeout=10)
        self.assertEqual(progress["method"], "notifications/progress")
        self.assertEqual(progress["params"]["progressToken"], "trace-review")
        trace_id = progress["params"]["_meta"]["boundscope/trace_id"]
        self.assertRegex(trace_id, r"^[a-f0-9]{32}$")
        self.assertTrue((self.store / "traces" / f"{trace_id}.jsonl").is_file())
        self.assertNotIn(str(self.root), json.dumps(progress))
        until = time.monotonic() + 60
        while not list(self.store.glob(".work-*/asan-ubsan/case-child-*/descendant.pid")):
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)
        session.send("notifications/cancelled", {"requestId": 40})
        self.assert_cancelled_report()
        session.send("tools/call", {"name": "get_trace", "arguments": {"trace_id": trace_id}}, 41)
        trace = session.receive(41)["result"]["structuredContent"]
        self.assertEqual(trace["report_id"], trace_id)
        report = json.loads((self.store / trace_id / "report.json").read_text())
        self.assertEqual(report["execution"], "cancelled")

    def start_long_case(self, session):
        self.document["targets"][0]["cases"] = [{"id": "child", "args": ["child"]}]
        self.document["targets"][0]["limits"]["test_timeout_ms"] = 30000
        self.save_config()
        session.initialize()
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"}}, 10)
        until = time.monotonic() + 60
        while not list(self.store.glob(".work-*/asan-ubsan/case-child-*/descendant.pid")):
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)

    def assert_cancelled_report(self):
        until = time.monotonic() + 10
        reports = []
        while not reports:
            # A staging report exists briefly before its atomic publication.
            # Only a final report ID is evidence the run has been published.
            reports = [p for p in self.store.glob("*/report.json") if re.fullmatch(r"[0-9a-f]{32}", p.parent.name)]
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)
        # Publication comes before the final trace event and workspace
        # teardown. The lock name is removed only after both complete.
        lock = self.store / "locks" / (reports[0].parent.name + ".lock")
        while lock.exists():
            self.assertLess(time.monotonic(), until, "cancelled run did not finish cleanup")
            time.sleep(0.02)
        self.assertEqual(len(reports), 1)
        report = json.loads(reports[0].read_text())
        self.assertEqual(report["execution"], "cancelled")
        self.assertEqual(report["outcome"], "incomplete")
        trace = self.cli("trace", report["trace_id"])
        self.assertEqual(trace.returncode, 0, trace.stderr)
        self.assertEqual(json.loads(trace.stdout)["state"], "report_saved")
        self.assertFalse(list(self.store.glob(".work-*")))
        cases = report["evidence"]["profiles"][0]["cases"]
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["status"], "cancelled")
        # Output is evidence beside the report, never text inside it.
        self.assertNotIn("stdout", cases[0]["process"])
        child_pid = int((reports[0].parent / "streams/asan-ubsan/cases/child.stdout").read_text().strip())
        # A killed orphan can briefly remain a zombie until the OS reaps it.
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(child_pid)], capture_output=True, text=True).stdout.strip()
        self.assertTrue(not state or state.startswith("Z"), f"descendant still running: {state}")

    def test_cancellation_and_read_tools_during_execution(self):
        session = self.session()
        self.start_long_case(session)
        session.send("tools/call", {"name": "list_targets", "arguments": {}}, 11)
        self.assertFalse(session.receive(11)["result"]["isError"])
        session.send("tools/call", {"name": "list_traces", "arguments": {}}, 14)
        trace = session.receive(14)["result"]["structuredContent"]["traces"][0]
        self.assertEqual(trace["state"], "unfinished")
        session.send("tools/call", {"name": "get_trace", "arguments": {"trace_id": trace["trace_id"]}}, 15)
        live_trace = session.receive(15)["result"]["structuredContent"]
        self.assertEqual(live_trace["events"][-1]["detail"]["phase"], "case")
        session.send("tools/call", {"name": "run_checks", "arguments": {"target": "fixture"}}, 12)
        busy = session.receive(12)["result"]
        self.assertTrue(busy["isError"])
        error = json.loads(busy["content"][0]["text"])["error"]
        self.assertEqual(error["code"], "check_already_active")
        self.assertEqual(error["active_trace_id"], trace["trace_id"])
        self.assertNotIn("trace_id", error)
        session.send("notifications/cancelled", {"requestId": 10, "reason": "test cancellation"})
        self.assert_cancelled_report()
        session.send("ping", {}, 13)
        self.assertEqual(session.receive(13)["result"], {})

    def test_sigquit_cancels_the_active_group(self):
        session = self.session()
        self.start_long_case(session)
        session.process.send_signal(signal.SIGQUIT)
        self.assertEqual(session.process.wait(timeout=10), 0)
        self.assert_cancelled_report()

    @unittest.skipUnless(sys.platform == "linux", "requires PR_SET_PDEATHSIG")
    def test_direct_child_dies_if_the_supervisor_is_killed(self):
        marker = self.root / "started.pid"
        tool = self.root / "compiler"
        tool.write_text(f'#!/bin/sh\necho $$ > {shlex.quote(str(marker))}\nexec /bin/sleep 8\n')
        tool.chmod(0o700)
        self.document["compiler"] = str(tool)
        self.save_config()
        with subprocess.Popen([str(CLI), "--store", str(self.store), "check", "fixture"],
                              cwd=self.root, stderr=subprocess.DEVNULL) as process:
            try:
                until = time.monotonic() + 10
                while not marker.exists() or not marker.read_text().strip():
                    self.assertLess(time.monotonic(), until)
                    time.sleep(0.02)
            finally:
                process.kill()
        pid = int(marker.read_text())
        until = time.monotonic() + 3
        while True:
            state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
            if not state or state.startswith("Z"):
                break
            self.assertLess(time.monotonic(), until)
            time.sleep(0.02)
        self.assertFalse(list(self.store.glob("*/report.json")))
        self.assertTrue(list(self.store.glob(".work-*")))
        self.assertTrue(list(self.store.glob("locks/*.lock")))
        # Read commands leave interrupted work in place. A new writer
        # recovers it under the stale lock and preserves the trace.
        self.assertEqual(self.cli("list-reports").returncode, 0)
        self.assertTrue(list(self.store.glob(".work-*")))
        self.assertEqual(self.cli("check", "unregistered").returncode, 2)
        self.assertFalse(list(self.store.glob(".work-*")))
        self.assertFalse(list(self.store.glob("locks/*.lock")))
        self.assertEqual(len(list(self.store.glob("traces/*.jsonl"))), 2)

    def test_disconnect_cancels_process_group(self):
        session = self.session()
        self.start_long_case(session)
        session.process.stdin.close()
        session.process.wait(timeout=10)
        self.assert_cancelled_report()

    def test_environment_isolation_and_trace_privacy(self):
        (self.root / "cases.c").write_text('''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    const char *asan = getenv("ASAN_OPTIONS");
    if (getenv("BOUNDSCOPE_TEST_CREDENTIAL") || !asan || !strstr(asan, "halt_on_error=1")) return 9;
    if (argc > 1) puts(argv[1]);
    char line[100];
    if (fgets(line, sizeof(line), stdin)) fputs(line, stderr);
    puts("source-canary-456");
    return 0;
}
''')
        self.document["targets"][0]["cases"] = [{"id": "private-case", "args": ["argument-canary-123"], "stdin": "input-canary-789\n"}]
        self.save_config()
        environment = dict(os.environ, BOUNDSCOPE_TEST_CREDENTIAL="environment-canary-000", ASAN_OPTIONS="halt_on_error=0")
        completed = self.cli("check", "fixture", env=environment)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        saved = (self.store / report["id"] / "report.json").read_text()
        # The definition records the arguments; what the program printed is
        # kept in stream files and never inside the report.
        self.assertIn("argument-canary-123", saved)
        self.assertNotIn("source-canary-456", saved)
        self.assertNotIn("source-canary-456", completed.stdout)
        printed = self.stream(report["id"], "--case", "private-case", "--name", "stdout")
        self.assertEqual(printed.stdout, b"argument-canary-123\nsource-canary-456\n")
        echoed = self.stream(report["id"], "--case", "private-case", "--name", "stderr", "--profile", "asan-ubsan")
        self.assertEqual(echoed.stdout, b"input-canary-789\n")
        quiet = self.stream(report["id"], "--build", "--name", "stderr")
        self.assertEqual((quiet.returncode, quiet.stdout), (0, b""))
        for arguments in (["--case", "absent", "--name", "stdout"], ["--case", "../../targets", "--name", "stdout"],
                          ["--case", "private-case", "--name", "stdout", "--profile", "tsan"],
                          ["--case", "private-case", "--build", "--name", "stdout"], ["--name", "stdout"],
                          ["--case", "private-case"], ["--case", "private-case", "--name", "stdin"]):
            refused = self.stream(report["id"], *arguments)
            self.assertEqual((refused.returncode, refused.stdout), (2, b""), arguments)
        trace_result = self.cli("trace", report["trace_id"])
        self.assertEqual(trace_result.returncode, 0, trace_result.stderr)
        trace_text = trace_result.stdout
        self.assertEqual(json.loads(trace_text)["state"], "report_saved")
        for secret in ["argument-canary-123", "source-canary-456", "input-canary-789", "environment-canary-000", "private-case", str(self.root)]:
            self.assertNotIn(secret, trace_text)
        self.assertNotIn("environment-canary-000", saved)
        self.assertEqual(len(json.loads(self.cli("list-traces").stdout)["traces"]), 1)
        self.assertEqual(self.cli("trace", "../targets.json").returncode, 2)

    def test_text_from_a_program_or_its_source_reaches_only_stream_output(self):
        marker = "BOUNDSCOPE-CANARY-7f3a9c41"
        (self.root / "cases.c").write_text((REPO / "tests/fixtures/c/canary.c").read_text())
        self.document["targets"][0]["cases"] = [{"id": "quiet", "args": ["quiet"]}]
        self.save_config()
        # No memory error, a compiler message with the marker, and a complete
        # forged sanitizer report with the marker on both streams.
        # The text is no finding, and a run that printed it is not a clean one.
        checked = self.cli("check", "fixture")
        self.assertEqual(checked.returncode, 2, checked.stderr)
        summary = json.loads(checked.stdout)
        self.assertEqual((summary["outcome"], summary["finding_count"], summary["findings"]), ("incomplete", 0, []))
        quiet = summary["profiles"][0]["cases"][0]
        self.assertEqual((quiet["status"], quiet["reason"]), ("execution_failed", "report_outside_channel"))
        report_id, trace_id = summary["id"], summary["trace_id"]
        printed = [checked.stdout, checked.stderr]
        for arguments in (["report", report_id], ["list-reports"], ["trace", trace_id], ["list-traces"], ["list-targets"]):
            result = self.cli(*arguments)
            self.assertEqual(result.returncode, 0, result.stderr)
            printed += [result.stdout, result.stderr]
        session = self.session()
        session.initialize()
        calls = [("run_checks", {"target": "fixture"}), ("get_report", {"report_id": report_id}), ("list_reports", {}),
                 ("get_trace", {"trace_id": trace_id}), ("list_traces", {}), ("list_targets", {})]
        for number, (name, arguments) in enumerate(calls):
            session.send("tools/call", {"name": name, "arguments": arguments}, 70 + number)
            response = session.receive(70 + number, timeout=60)
            self.assertFalse(response["result"].get("isError"), response)
            printed.append(json.dumps(response))
        self.assertEqual(len(printed), 18)
        for text in printed:
            self.assertNotIn("CANARY", text)
        session.send("tools/call", {"name":"get_report","arguments":{"report_id":report_id,"detail":"full"}}, 79)
        detail = session.receive(79)["result"]["structuredContent"]
        self.assertNotIn("CANARY",json.dumps(detail))
        self.assertNotIn(str(self.root),json.dumps(detail))
        profile = detail["evidence"]["profiles"][0]
        for build in [profile["build"], profile["controls"]["build"]]:
            self.assertNotIn("arguments", build)
            self.assertIn("process", build)
        # The only MCP view containing the marker is the explicit stream.
        session.send("tools/call", {"name":"get_report","arguments":{"report_id":report_id,
                     "stream":{"of":"case","name":"stdout"},"case":"quiet"}}, 80)
        result = session.receive(80)["result"]
        self.assertEqual(json.loads(result["content"][0]["text"]),result["structuredContent"])
        payload = result["structuredContent"]
        self.assertIn(marker,payload["untrusted"].pop("text"))
        self.assertNotIn(marker,json.dumps(payload))
        session.send("tools/call", {"name":"get_report","arguments":{"report_id":report_id,marker:marker}}, 81)
        rejected = session.receive(81)["result"]
        self.assertTrue(rejected["isError"])
        self.assertNotIn(marker,json.dumps(rejected))
        self.assertEqual(json.loads(rejected["content"][0]["text"])["error"]["code"], "invalid_arguments")
        # The text is where output belongs: in the stream files, on request.
        for name in ("stdout", "stderr"):
            captured = self.stream(report_id, "--case", "quiet", "--name", name)
            self.assertEqual(captured.stdout.count(marker.encode()), 6)
        self.assertIn(marker.encode(), self.stream(report_id, "--build", "--name", "stderr").stdout)
        quiet = self.stream(report_id, "--case", "quiet", "--name", "sanitizer_log")
        self.assertEqual((quiet.returncode, quiet.stdout), (0, b""))
        # The same program with a real overflow: exactly one finding, taken
        # from the sanitizer's own report and not from the forged text.
        self.document["targets"][0]["cases"] = [{"id": "bug", "args": ["bug"]}]
        self.save_config()
        fault = self.cli("check", "fixture")
        self.assertEqual(fault.returncode, 1, fault.stderr)
        found = json.loads(fault.stdout)
        self.assertEqual((found["finding_count"], found["findings"][0]["kind"]), (1, "heap-buffer-overflow"))
        self.assertEqual(found["profiles"][0]["cases"][0]["reported_by"], "process")
        self.assertNotIn("CANARY", fault.stdout + self.cli("report", found["id"]).stdout)
        log = self.stream(found["id"], "--case", "bug", "--name", "sanitizer_log").stdout
        self.assertIn(b"AddressSanitizer: heap-buffer-overflow", log)
        self.assertNotIn(b"CANARY", log)

    def test_a_stream_reaches_a_pipe_exactly_and_a_terminal_only_as_visible_text(self):
        # Prints a window-title sequence, text with a backslash, and a clear-screen sequence.
        (self.root / "cases.c").write_text('#include <stdio.h>\nint main(void) { fputs("\\033]0;title\\007plain \\\\ text\\n\\033[2J", stdout); return 0; }\n')
        checked = self.cli("check", "fixture")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        self.assertNotIn("title", checked.stdout)
        report_id = json.loads(checked.stdout)["id"]
        arguments = ["--case", "safe", "--name", "stdout"]
        self.assertEqual(self.stream(report_id, *arguments).stdout, b"\x1b]0;title\x07plain \\ text\n\x1b[2J")
        controller, terminal = pty.openpty()
        try:
            shown = subprocess.run([str(CLI), "--store", str(self.store), "stream", report_id, *arguments], cwd=self.root, stdin=subprocess.DEVNULL, stdout=terminal, stderr=subprocess.PIPE, timeout=60)
            self.assertEqual(shown.returncode, 0, shown.stderr)
            # Read while this side still holds the terminal open: output
            # that nobody read is discarded when its last holder closes it.
            self.assertTrue(select.select([controller], [], [], 10)[0])
            received = os.read(controller, 4096)
        finally:
            os.close(controller)
            os.close(terminal)
        self.assertEqual(received.replace(b"\r\n", b"\n"), b"\\x1b]0;title\\x07plain \\\\ text\n\\x1b[2J")


if __name__ == "__main__":
    unittest.main(verbosity=2)
