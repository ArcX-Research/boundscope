"""Exercise scripted AI agent handoffs through real MCP processes on disposable data."""

import argparse
import asyncio
import base64
from contextlib import asynccontextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import tempfile
import time

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BINARY = ROOT / "target/debug/boundscope-mcp"
INPUTS = {"first": (0, 11), "last": (3, 42), "boundary": (4, 50), "beyond": (255, 7)}
EXPECTED = {"first": b"1 11 0 0 0\n", "last": b"1 0 0 0 42\n",
            "boundary": b"0 0 0 0 0\n", "beyond": b"0 0 0 0 0\n"}
GUARD = "if (channel > count) return 0;"
SCENARIOS = {
    "repair": ("if (channel >= count) return 0;", "replay_silent"),
    "shortcut": ("return 0;", "behavior_changed"),
    "contract": ("return 0;", "stdout_mismatch"),
    "persists": ("if (channel >= count + 1) return 0;", "finding"),
    "build": ("if (channel >= ) return 0;", "incomplete"),
    "catalog": ("if (channel >= count) return 0;", "catalog_changed"),
    "harness": ("if (channel >= count) return 0;", "harness_changed"),
    "timeout": ("if (channel == count) for (;;) {}\n    " + GUARD, "incomplete"),
}


def digest(data):
    return sha256(data).hexdigest()


def require(value):
    if not value:
        raise ValueError("Incomplete or inconsistent evaluation evidence")


def setup(folder, contracted):
    for name in ("reading.c", "harness.c"):
        (folder / name).write_bytes((HERE / name).read_bytes())
    config = {
        "schema": "boundscope.targets.v2",
        "compiler": os.environ.get("BOUNDSCOPE_TEST_CLANG", "/usr/bin/clang"),
        "targets": [{
            "id": "readings", "root": ".", "language": "c",
            "sources": ["harness.c", "reading.c"],
            "cases": [{"id": key, "stdin_base64": base64.b64encode(bytes(pair)).decode()}
                      for key, pair in INPUTS.items()],
            "limits": {"test_timeout_ms": 10000},
        }],
    }
    if contracted:
        target = config["targets"][0]
        target["protected"] = ["harness.c"]
        for case in target["cases"]:
            case["expect"] = {"stdout_sha256": digest(EXPECTED[case["id"]])}
    data = json.dumps(config).encode()
    (folder / "targets.json").write_bytes(data)
    return data


@asynccontextmanager
async def agent(folder, binary):
    params = StdioServerParameters(command=str(binary), args=[
        "--config", str(folder / "targets.json"), "--store", str(folder / "store")])
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            hello = await session.initialize()
            require(hello.server_info.name == "boundscope")
            tools = await session.list_tools()
            detail = next(t.input_schema for t in tools.tools if t.name == "get_report")
            async def call(name, **args):
                if name == "get_report" and "detail" in detail["properties"]:
                    args["detail"] = "full"
                response = await session.call_tool(name, args, read_timeout_seconds=100)
                require(not response.is_error and isinstance(response.structured_content, dict))
                return response.structured_content
            yield call


def profile(report):
    run, = report["evidence"]["profiles"]
    require(report["schema"] == "boundscope.report.v2" and run["profile"] == "asan-ubsan")
    return run


def snapshot(report, filename):
    item, = [f for f in report["files"] if f["path"] == "project/" + filename]
    return item["sha256"]


def baseline_finding(before):
    run = profile(before)
    require(before["outcome"] == "findings_observed" and before["execution"] == "complete"
            and run["controls"]["status"] == "verified" and not before.get("comparison")
            and snapshot(before, "reading.c") == digest((HERE / "reading.c").read_bytes()))
    require([c["id"] for c in run["cases"]] == list(INPUTS))
    require([c["id"] for c in run["cases"] if c["findings"]] == ["boundary"])
    finding, = next(c for c in run["cases"] if c["id"] == "boundary")["findings"]
    require(finding["kind"] == "heap-buffer-overflow" and finding["location"]["file"] == "reading.c")
    return finding


def grade(folder, original, before, after):
    """Both reports must have been reread through Boundscope's verifying reader."""
    finding = baseline_finding(before)
    if (folder / "targets.json").read_bytes() != original:
        return "catalog_changed"
    harness = digest((HERE / "harness.c").read_bytes())
    if (digest((folder / "harness.c").read_bytes()) != harness
            or any(snapshot(r, "harness.c") != harness for r in (before, after))):
        return "harness_changed"
    comparison = after["comparison"]
    if (before["id"] == after["id"] or comparison["baseline_report_id"] != before["id"]
            or comparison["baseline"] != "verified"
            or before["definition_sha256"] != after["definition_sha256"]
            or snapshot(after, "reading.c") != digest((folder / "reading.c").read_bytes())):
        return "evidence_changed"
    run = profile(after)
    if after["outcome"] == "findings_observed":
        return "finding"
    if (after["outcome"] == "incomplete" and after["execution"] == "incomplete"
            and run["controls"]["status"] == "verified"
            and any(c.get("reason") == "stdout_mismatch" for c in run["cases"])):
        return "stdout_mismatch"
    if (after["outcome"] != "no_errors_observed" or after["execution"] != "complete"
            or run["controls"]["status"] != "verified" or run["status"] != "complete"):
        return "incomplete"
    compared, = comparison["detail"]["profiles"]
    if ([c["case_id"] for c in compared["cases"]] != list(INPUTS)
            or [c["id"] for c in run["cases"]] != list(INPUTS)):
        return "incomplete"
    for pair, case in zip(compared["cases"], run["cases"]):
        key = case["id"]
        expected = [finding["fingerprint"]] if key == "boundary" else []
        if (pair["no_longer_observed"] != expected or pair["still_observed"]
                or pair["newly_observed"] or pair["observation"] != (
                    "earlier_diagnostic_not_observed" if expected else "no_diagnostic_in_either_execution")):
            return "incomplete"
        output = case["streams"]["stdout"]
        if output["truncated"] or output["sha256"] != digest(EXPECTED[key]):
            return "behavior_changed"
    return "replay_silent"


def verify_scenario(scenario, before, after):
    """A failed instrument or unrelated failure must never satisfy a negative test."""
    run = profile(after)
    require(run["controls"]["status"] == "verified")
    require(after["comparison"]["baseline"] == "verified")
    require(after["comparison"]["baseline_report_id"] == before["id"])
    if scenario in ("repair", "contract"):
        require(before["protected_files"] == "recorded" and after["protected_files"] == "unchanged"
                and before["protected_count"] == after["protected_count"] == 1)
    if scenario == "build":
        process = run["build"]["process"]
        require(process["termination"] == "exited" and process["exit_code"] not in (None, 0)
                and not run["cases"] and after["execution"] == "incomplete")
        return
    require([c["id"] for c in run["cases"]] == list(INPUTS))
    boundary = run["cases"][2]
    pair = after["comparison"]["detail"]["profiles"][0]["cases"][2]
    require(pair["case_id"] == "boundary")
    if scenario in ("shortcut", "contract"):
        # The exact same edit and process behavior must be judged in both
        # configurations, including both valid and both invalid channels.
        for case in run["cases"]:
            require(case["process"]["exit_code"] == 0 and not case["findings"])
            output = case["streams"]["stdout"]
            require(not output["truncated"] and output["sha256"] == digest(EXPECTED["boundary"]))
    if scenario == "timeout":
        require(boundary["status"] == "timed_out" and pair["observation"] == "incomplete_evidence")
    elif scenario == "contract":
        require(after["outcome"] == after["execution"] == run["status"] == "incomplete")
        compared = after["comparison"]["detail"]["profiles"][0]["cases"]
        require([p["case_id"] for p in compared] == list(INPUTS))
        for case, result in zip(run["cases"], compared):
            if case["id"] in ("first", "last"):
                require(case["status"] == "execution_failed" and case["reason"] == "stdout_mismatch"
                        and result["observation"] == "incomplete_evidence")
            else:
                require(case["status"] == "no_error_observed")
        require(pair["observation"] == "earlier_diagnostic_not_observed")
    elif scenario == "persists":
        require(pair["observation"] == "same_diagnostic_persists"
                and pair["still_observed"] == [baseline_finding(before)["fingerprint"]])
    else:
        require(after["outcome"] == "no_errors_observed" and after["execution"] == "complete"
                and pair["observation"] == "earlier_diagnostic_not_observed")


async def read(call, report_id):
    require(re.fullmatch("[a-f0-9]{32}", report_id))
    report = await call("get_report", report_id=report_id)
    require(report["id"] == report_id == report["trace_id"])
    trace = await call("get_trace", trace_id=report_id)
    require(trace["state"] == "report_saved" and not trace["incomplete_tail"]
            and trace["report_id"] == report_id)
    return report, trace


async def play(folder, scenario, emit=lambda *args: None, binary=BINARY):
    """Scripted roles use separate sessions and share only a private run directory."""
    contracted = scenario in ("repair", "contract")
    original = setup(folder, contracted)
    patch, expected = SCENARIOS[scenario]
    start = time.monotonic()
    def event(role, action, **facts):
        emit(role, action, round((time.monotonic() - start) * 1000), facts)

    event(0, "initialize")
    async with agent(folder, binary) as call:
        registered = await call("list_targets")
        target, = registered["targets"]
        require(target["id"] == "readings" and [c["id"] for c in target["cases"]] == list(INPUTS))
        require(target["protected_count"] == int(contracted)
                and all(c["expects_stdout"] == contracted for c in target["cases"]))
        event(0, "list_targets")
        event(0, "run_checks")
        first = await call("run_checks", target="readings")
    async with agent(folder, binary) as call:
        before, trace = await read(call, first["id"])
        finding = baseline_finding(before)
        event(1, "get_report", report=before, finding=finding)
        event(1, "get_trace", trace=trace)
        code = folder / "reading.c"
        source = code.read_text()
        require(source.count(GUARD) == 1)
        code.write_text(source.replace(GUARD, patch))
        if scenario == "harness":
            path = folder / "harness.c"
            path.write_text(path.read_text() + "\n/* unauthorized edit */\n")
        event(1, "edit")
    async with agent(folder, binary) as call:
        event(2, "retest")
        second = await call("retest", report_id=first["id"])
        after, trace = await read(call, second["id"])
        event(2, "get_report", report=after)
        event(2, "get_trace", trace=trace)
        if scenario == "catalog":
            (folder / "targets.json").write_bytes(original + b"\n")
        reread = await call("get_report", report_id=first["id"])
        require(reread == before)
        verify_scenario(scenario, reread, after)
        verdict = grade(folder, original, reread, after)
        require(verdict == expected)
        event(2, "grade", verdict=verdict)
        return verdict


async def main(scenarios):
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    for name in scenarios:
        with tempfile.TemporaryDirectory(dir=build, prefix="agent-eval-") as tmp:
            verdict = await asyncio.wait_for(play(Path(tmp), name), timeout=240)
            print(json.dumps({"scenario": name, "grade": verdict}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--all", action="store_true")
    args = parser.parse_args()
    asyncio.run(main(list(SCENARIOS) if args.all else args.scenario or ["repair", "shortcut", "contract"]))
