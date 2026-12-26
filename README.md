# Boundscope

Boundscope is a local testing tool for C and C++ programs. It finds memory errors,
saves the evidence, and retests fixes. Use it from a terminal or an AI agent.

**Run only trusted code.** Boundscope executes the registered compiler and
program with your account's permissions. A quiet result covers the declared
inputs and instruments only.

| Goal | Start here |
| --- | --- |
| Check your installation | [Run the instrument controls](#check-the-compiler-and-sanitizer-controls) |
| Try a check and retest | [C buffer](#example-writing-past-a-buffer) or [C++ lifetime](#c-example-reading-freed-memory) |
| Connect an AI agent | [Configure MCP](#use-with-an-ai-agent) or [try the scripted workflow](#exercise-a-scripted-ai-agent-workflow) |
| Review a saved run | [Read its evidence](#read-the-evidence), [export SARIF](#check-and-export-evidence-offline) or [verify a signature](#sign-a-report-for-independent-review) |

## Get started

You need Rust/Cargo 1.85+ and Clang with AddressSanitizer (ASan) and
UndefinedBehaviorSanitizer (UBSan), which detect errors while your program runs.
Boundscope checks C and C++ programs on macOS and Linux: **C11 and C++17**
unless a target names another standard.
Local tests cover macOS arm64 and Linux arm64.

Build from the repository root:

```sh
cargo build --locked
```

Copy the examples before editing them (requires Python 3):

```sh
python3 - <<'PY'
import shutil
shutil.copytree('examples', 'build/readme-demo')
print('Examples copied to build/readme-demo. No checks have run yet.')
PY
```

This refuses to overwrite an existing demo. The configurations use
`/usr/bin/clang`; change `compiler` if your Clang is elsewhere.

## Check the compiler and sanitizer controls

Before running a project, test the instruments required by its configuration.

```sh
target/debug/boundscope \
  --config build/readme-demo/targets.json \
  --store build/readme-demo/reports \
  doctor
```

On a working installation, expect exit **0** and a JSON document with
`"status": "verified"`. For this example, the `asan-ubsan` row for `c11`
shows these observations under `controls`.

| Mode | Observed | Verified |
| --- | --- | --- |
| `heap-buffer-overflow` | `["heap-buffer-overflow"]` | `true` |
| `signed-integer-overflow` | `["signed-integer-overflow"]` | `true` |
| `clean` | `[]` | `true` |

`doctor` runs the configured compiler, the registered symbolizer if used,
and Boundscope's built-in controls. It never builds or runs a registered
target. Each profile and language standard runs once. If any target requires
that combination, the row is required. An unsupported optional profile is
shown separately. A required profile without verified controls, cancellation,
or a failed probe gives exit **2**. Required isolation stops the probe before
execution when no backend is available.

The JSON includes the compiler and resolved driver digests, isolation status
and optional tool registration. An `identified` symbolizer answered a version
probe and was fingerprinted. This does not establish symbol quality.
`not_used_by_controls` tools were never executed. The probe uses temporary
store space and saves no report or trace. Each project check runs fresh
controls and records its own evidence.

## Example: writing past a buffer

[buffer.c](examples/c/buffer.c) allocates four integers but allows index `4`.
Run its two test cases:

```sh
target/debug/boundscope \
  --config build/readme-demo/targets.json \
  --store build/readme-demo/reports \
  check buffer-demo
```

- **Input `3`:** Valid write; no error observed.
- **Input `4`:** Writes past the buffer at `buffer.c:13`.

The finding appears in the JSON output:

```json
{
  "cases": ["boundary"],
  "cwe": 122,
  "fingerprint": "fe52ff4bf5f6672a4e534244109ebc89",
  "kind": "heap-buffer-overflow",
  "location": {"file": "c/buffer.c", "function": "main", "line": 13},
  "profile": "asan-ubsan",
  "rejected_fields": [],
  "sanitizer": "AddressSanitizer"
}
```

Exit code **1** is expected for this bug. Copy the report's `id` and use it
where the commands below say `BASELINE_ID`.

Fix the boundary check in `build/readme-demo/c/buffer.c`:

```diff
-if (index <= count) values[index] = 42;
+if (index < count) values[index] = 42;
```

Retest the same inputs:

```sh
target/debug/boundscope \
  --config build/readme-demo/targets.json \
  --store build/readme-demo/reports \
  retest BASELINE_ID
```

Expect `no_errors_observed` and exit code **0**. The new report names the
original in `comparison.baseline_report_id` and says
`earlier_diagnostic_not_observed` for input `4`. The original report, its
source and its inputs stay as they were.

## C++ example: reading freed memory

[lifetime.cpp](examples/cpp/lifetime.cpp) frees an allocation before reading
through a pointer to it. Run both cases:

```sh
target/debug/boundscope \
  --config build/readme-demo/cpp-targets.json \
  --store build/readme-demo/reports \
  check lifetime-demo
```

`keep-alive` finishes cleanly; `release-early` produces `heap-use-after-free`
at `lifetime.cpp:14`. Save this report's `id` as `CPP_BASELINE_ID`.

In `build/readme-demo/cpp/lifetime.cpp`, move the release after the read:

```diff
-if (mode == "release-early") owner.reset();
 std::printf("%d\n", *borrowed);
+if (mode == "release-early") owner.reset();
```

Retest the fix:

```sh
target/debug/boundscope \
  --config build/readme-demo/cpp-targets.json \
  --store build/readme-demo/reports \
  retest CPP_BASELINE_ID
```

Expect both cases to finish cleanly and exit code **0**.

## Follow an unattended check

Use a fresh path for the trace ID in an existing directory outside the
evidence store. For example, run this on a fresh copy of the buffer example.

```sh
target/debug/boundscope --compact --config build/readme-demo/targets.json \
  --store build/readme-demo/reports check buffer-demo \
  --trace-id-file build/readme-demo/check.id
target/debug/boundscope --store build/readme-demo/reports \
  trace "$(cat build/readme-demo/check.id)"
```

Expect exit **1** for the example finding and **0** for reading the trace.
Both `check` and `retest` announce `boundscope: trace ID` on standard error
when a trace starts. Drain both output pipes and match the trace line
even if a cleanup warning appears first. With `--trace-id-file`, Boundscope publishes the same
32-character ID and a newline before calling the compiler. An existing file
or an unwritable path stops the request before execution. Never reuse a
previous ID file for another attempt. A trace can exist even when no report
was saved. Check its state before asking for a report.

`--compact` writes JSON results on one line. Raw stream output keeps its
usual byte and terminal handling.

### Use the CLI with an AI agent

Add `--agent` to get one compact JSON document on standard output, including
when a command fails. Keep reading standard error for trace announcements.

```sh
target/debug/boundscope --agent --config build/readme-demo/targets.json \
  --store build/readme-demo/reports check buffer-demo
target/debug/boundscope --agent check
```

The first command exits **1** on the original example and **0** after the
edit above. The second deliberately omits the target. It exits **64** with
`error.code` set to `invalid_arguments`. Errors also carry `message`,
`retryable` and, when available, `trace_id`.

| Exit | Meaning with `--agent` |
| --- | --- |
| 0 | The command succeeded. Only `check` and `retest` describe a quiet execution here. |
| 1 | A finding was observed. Read `execution` to see if the run finished. |
| 2 | Incomplete check without findings, unsuccessful probe, incomplete export, failed output write or other operation failure. |
| 64 | Invalid arguments, unknown target or a request for a raw stream. |
| 78 | Invalid configuration, unavailable store, failed compiler identification during execution or a trace ID file that could not be published. |

In this mode, `list-targets` omits paths, input bytes and arguments.
`report` returns a summary for both report versions. Unreadable list entries
use `unreadable_report` or `unreadable_trace`. For raw output use `stream`
without `--agent`, or request a [stream page over MCP](#use-with-an-ai-agent).
Exports keep the SARIF format. Check for an `error` object before saving
an export as SARIF. If the output pipe closes, use the trace ID to see
whether a report was saved.

## Read the evidence

The full report holds the definition that was executed, the identity of the
compiler, every finding with its stack, and a digest of each saved file:

```sh
target/debug/boundscope --store build/readme-demo/reports report BASELINE_ID
```

The trace shows execution phases, timing, and why each process stopped:

```sh
target/debug/boundscope --store build/readme-demo/reports trace BASELINE_ID
```

Version 2 summaries show codes, numbers, digests and checked names. The full
report also contains configuration and toolchain details. Version 1 reports
include program output inline. For these older records, the CLI's `report`
command returns the stored document and MCP returns a limited summary. What a
program, the compiler or a sanitizer printed is kept beside the report as raw
files. Print one with `stream`:

```sh
target/debug/boundscope --store build/readme-demo/reports \
  stream BASELINE_ID --case boundary --name sanitizer_log
```

Expect the sanitizer's own report of the `heap-buffer-overflow`, with
addresses and both stacks. Use `--name stdout` or `--name stderr` for what the
case printed, and `--build` in place of `--case` for the compiler's output.
An empty stream prints nothing and exits **0**. A file or a pipe receives the
exact captured bytes. A warning on standard error tells you when the capture
reached its limit. A terminal is shown every byte other than printable ASCII,
newlines and tabs as `\xNN`, so that program output cannot control it.

Use `list-reports` to find saved reports and `list-traces` to find attempts that
failed before saving a report. One unreadable entry is listed with its `id` and
`error`; the others are still shown.

A typical check records toolchain identification, snapshot capture,
instrument controls, the target build, cases, verification and publication.
The trace records process facts. Read the report for findings and the
comparison. A trace ending before publication cannot establish a clean run.

## Check and export evidence offline

On the machine where you want to review the buffer example, use the saved
store alone. Neither command builds or runs the program.

```sh
target/debug/boundscope --store build/readme-demo/reports verify BASELINE_ID
target/debug/boundscope --store build/readme-demo/reports \
  export BASELINE_ID --format sarif > build/readme-demo/buffer.sarif
```

Both commands exit **0** for the original buffer example. `verify` returns
`integrity: consistent`, `outcome: findings_observed` and a `report_sha256`.
The SARIF 2.1.0 document has one result for `boundary` at `c/buffer.c:13`.
The invocation succeeded because the check finished. **Always inspect the
outcome and the findings.**

`verify` checks the saved definition, the files listed in the report and
the consistency of the recorded outcome. It can succeed for a failed build
or a cancelled run. For v2 reports, both commands reject extra files,
directories, symbolic links and other unlisted entries anywhere inside
the report directory, even when the report digest matches. Keep notes
and exports outside that directory. Version 1 checks only listed files.

By default the result says `anchor: unanchored`. Someone
with write access can replace the report and its evidence consistently.
Keep the original `report_sha256` separately in a trusted location. To
check the exact bytes of `report.json` later, replace `DIGEST` below with
that earlier value.

```sh
target/debug/boundscope --store build/readme-demo/reports \
  verify BASELINE_ID --expected-sha256 DIGEST
```

Expect `anchor: digest_matched` on a match and exit **2** on a mismatch.
The digest covers one report and its manifest. It cannot authenticate the
producer or establish that other reports or traces are present. For a v2
retest, both commands require its immediate baseline to check the comparison.
To check the baseline against its own saved digest, verify it separately.

SARIF keeps relative file names, source digests, stack frames, candidate CWE
identifiers, fingerprints and case statuses. File URIs are relative to the
registered root. Review names before sharing. Raw output, source contents,
arguments and compiler paths stay out. Version 1 uses its older checks.
Its diagnostics appear as generic review warnings because they came from
program output.

For an incomplete or cancelled execution, `export` writes SARIF with
`executionSuccessful: false` and an error notification, then exits **2**.
Do not publish that file as a completed scan. Findings observed before the
interruption are included. Invalid evidence and exports over 25,000 results
or 9,000,000 uncompressed bytes fail with exit **2** before writing a document.

## Sign a report for independent review

An operator can sign a saved v2 report offline. Use a separate trusted
account or machine for signing. Registered programs have the permissions
of the account that runs them. **Keep the private key away from that
account, your project, the evidence store and AI agents.** The MCP server
has no signing tool.

On the signing machine, build Boundscope and make the example reports
available at `build/readme-demo/reports`. Review the original run and
check any independently retained digest before signing. Replace
`BASELINE_ID` with the original buffer report ID.

```sh
target/debug/boundscope keygen --out "$HOME/boundscope-review"
target/debug/boundscope --store build/readme-demo/reports \
  attest BASELINE_ID --key "$HOME/boundscope-review/private.pem" \
  > build/readme-demo/buffer.dsse.json
```

Run `keygen` once in a trusted location. It refuses an existing destination,
creates a private directory and prints the key ID. If you see
`keys_published_parent_sync_failed`, the files are already in place but
their durability is uncertain. The Ed25519 private key is unencrypted
PKCS#8 PEM. The reader requires an owner-only, single-link regular file
owned by the current user. Both key files are created with mode 0600.
Use paths without symbolic links or `..` components for keys and envelopes.

Give the reviewer the envelope and the saved report directory. A retest
also needs its immediate baseline. Transfer the **public** key by a separate
trusted channel. On the review machine, place that SPKI PEM file at
`build/readme-demo/trusted.pem`, then run the following command.

```sh
target/debug/boundscope --store build/readme-demo/reports \
  verify-attestation BASELINE_ID --envelope build/readme-demo/buffer.dsse.json \
  --public-key build/readme-demo/trusted.pem
```

Expect exit **0**, `signature: verified`, `integrity: consistent` and
`outcome: findings_observed` for this example. An incomplete run can have
a valid signature. Always inspect both `execution` and `outcome`. A changed
statement, mismatched key, missing file or inconsistent report gives
exit **2**. The verifier accepts Boundscope's single-signature envelopes,
checks the original signed bytes, then reconstructs the full statement
from the selected report and requires an exact match.

The [DSSE envelope](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
contains an [in-toto v1 statement](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md).
The key ID is the SHA-256 digest of the DER public key. The
[statement schema](schemas/statement-v1.json) describes the report and
manifest digests, compiler and tool fingerprints, controls, limitations
and isolation status. It includes relative file names. Review them before
sharing. The report digest covers the resource directory name. Individual
runtime libraries are not fingerprinted.

The signature binds one report and its listed files as they were when
signed. It cannot establish who ran the check, what changed before signing,
or whether other reports are missing. Sign a baseline separately to
authenticate its exact bytes.

## Read a result

For `check` and `retest`, exit **0** means `no_errors_observed` and **1**
means `findings_observed`. A finding keeps exit **1** even if a later case
times out or the run is cancelled. Always read `execution` (`complete`,
`incomplete` or `cancelled`) alongside `outcome`. Exit **2** covers incomplete
checks without findings and command errors. [Agent mode](#use-the-cli-with-an-ai-agent)
distinguishes usage and setup errors with two additional codes.

| `outcome` | Meaning |
| --- | --- |
| `findings_observed` | A sanitizer reported at least one error. |
| `no_errors_observed` | Every required profile ran with verified controls, and every case finished without a report. |
| `incomplete` | No finding was recorded and the check could not finish with verified evidence. This includes a failed build or control, an unfinished case, an unsupported required profile or cancellation. Never a pass. |

Before a profile's cases run, Boundscope builds a small program of its own with
the same flags and runs it in the same environment. Its known faults must be
reported and its correct run must stay quiet. If not, the profile is
`instrument_unverified`: its cases still run, and the result cannot be clean.

| Case `status` | Meaning |
| --- | --- |
| `no_error_observed` | Exit code 0, no sanitizer report in the channel or printed output, and any declared standard output digest matched. |
| `sanitizer_error` | A sanitizer reported. `reported_by` is `process`, `descendant` (a process the case started; the case itself may have exited 0) or `process_and_descendant`. |
| `execution_failed` | The `reason` is `nonzero_exit`, `signal`, `sanitizer_exit_without_report` (exit code 97 and no report), `unparsed_report`, [`stdout_mismatch`](#check-expected-output), or `report_outside_channel` (the case printed the header of a sanitizer report, as described in [Important limits](#important-limits)). |
| `sanitizer_log_incomplete` | The sanitizer reports could not be read within their limits. `reason`: `too_many_reports` (more than 16), `report_too_large`, `report_unreadable`, `unexpected_log_entry`. |
| `timed_out`, `output_limit`, `descendants_terminated`, `descendants_escaped`, `output_incomplete`, `cancelled`, `supervisor_error` | The supervisor stopped the process, or could not observe all of it. |

A finding has a `sanitizer`, a `kind` from a fixed list (anything else is
`unrecognized`), a candidate `cwe`, a `location`, a `stack`, and a
`fingerprint`. The fingerprint is made of the sanitizer, the kind and the
first three project frames on the stack, using their function names and a
placeholder for each missing name. With no project frames the first three
available function names are used and the case cannot be compared. Line
numbers do not enter the fingerprint.
Boundscope disables ordinary inlining to make those frames more stable.
Two faults of the same kind on the same call path can share a fingerprint.
The summary groups matching fingerprints by location within each profile.
Check each location before deciding whether a defect persists.

| Retest `observation` | Meaning |
| --- | --- |
| `earlier_diagnostic_not_observed` | The case reported before and finished without a report now. |
| `same_diagnostic_persists` | Exactly the earlier fingerprints were reported again. |
| `different_diagnostic_observed` | The two nonempty fingerprint sets have no members in common. |
| `diagnostic_persists_and_set_changed` | At least one fingerprint recurred and the set changed. |
| `new_diagnostic_observed` | The case was quiet before and reports now. |
| `no_diagnostic_in_either_execution` | Quiet in both runs. |
| `incomplete_evidence` | Nothing is compared. In one of the two runs the case did not finish, the profile's controls were not verified, or a finding had no stack frame in your project. |

Beside the observation, each case of a comparison has three lists of
fingerprints. They say what was reported and nothing more:

| List | Fingerprints |
| --- | --- |
| `no_longer_observed` | Reported in the baseline and not in this run. |
| `still_observed` | Reported in both runs. |
| `newly_observed` | Reported in this run and not in the baseline. |

A case stops at its first report. A fingerprint that is new may have been
reachable all along, and one that is no longer observed is not shown to be
fixed. With `incomplete_evidence` all three lists are empty.

`comparison.baseline` says what the store held under `baseline_report_id` when
the report was read: `verified` (the baseline passes verification and yields
exactly this comparison), `absent`, or `unreadable`. In the last two cases the
comparison was checked against the retest's own evidence only.

Function names and file names in a finding are checked before they are saved:
a function must be spelled like a C or C++ name, and a file must be one the
target declares. When a symbolizer supplies only a basename, it must match
one declared file and a line in range. An external header with the same name
and an overlapping line number can still be misattributed. A value that fails is dropped, and `rejected_fields` names the
field. Frames outside your project carry a function name and no path.

Every result lists what it does not establish:

| `limitations` code | Meaning |
| --- | --- |
| `declared_inputs_only` | Only the registered cases ran. Other inputs and code they did not reach are not covered. |
| `leaks_not_checked`, `data_races_not_checked`, `uninitialized_reads_not_checked` | No profile of the run checks for this. |
| `controls_are_spot_checks` | The controls showed that known faults were reported in this run. They do not show that every kind of error is detected. |
| `controls_failed` | A control did not behave as expected; nothing seen under the profile supports a clean result. |
| `profile_unsupported`, `profile_not_run` | The named profile cannot run in this version, or the run ended before it started. |
| `not_sandboxed`, `isolation_unavailable` | Programs ran with your account's permissions. |
| `report_channel_not_isolated`, `source_can_disable_instruments` | See [Important limits](#important-limits). |
| `toolchain_identity_partial` | The compiler, the driver it runs and the registered tools are fingerprinted; headers and libraries are not. |
| `output_bounded` | Captured output is bounded; a stream that reached its limit is marked `truncated`. |

## Check your own code

Copy the [C configuration](examples/targets.json) or
[C++ configuration](examples/cpp-targets.json). Set the compiler path, project
`root`, source files, headers, test arguments, input, and limits.
`root` is relative to the configuration file; source paths are relative to `root`.

Use `list-targets` to review the configuration, then `check TARGET_ID` to run it.
Pass your configuration with `--config` and choose a report directory with `--store`.
Retests allow edits to unprotected files. Changed inputs, build settings or
tools require a new check.

The examples use the schema `boundscope.targets.v2`; files written for
`boundscope.targets.v1` still load and mean what they meant. Schema v2 adds
optional settings. This target compiles as C17 with two definitions, checks
the output of the first case and gives the second case four binary bytes.

```json
{
  "schema": "boundscope.targets.v2",
  "compiler": "/usr/bin/clang",
  "targets": [
    {
      "id": "buffer-c17",
      "root": ".",
      "language": "c",
      "standard": "c17",
      "defines": ["NDEBUG", "LIMIT=4"],
      "sources": ["c/buffer.c"],
      "cases": [
        {
          "id": "within-bounds", "args": ["3"],
          "expect": {"stdout_sha256": "5e11d5cef0cec472a7f5e3cadb4bde1200ea998f7397f69fbe1748f8c5960f45"}
        },
        {"id": "boundary", "args": ["4"], "stdin_base64": "AP8KgA=="}
      ]
    }
  ]
}
```

Saved as `build/readme-demo/v2-targets.json` and checked as `buffer-c17`, it
reports the same finding as the first example with an unedited copy of
`c/buffer.c`. If you already changed the comparison to `<`, expect both
cases to run without a diagnostic.

| Setting | Where | Values |
| --- | --- | --- |
| `standard` | target | `c99`, `c11`, `c17`, `c23`; `c++14`, `c++17`, `c++20`, `c++23` |
| `defines` | target | Up to 32 of `NAME` or `NAME=value` |
| `protected` | target | Unique paths spelled exactly as in `sources` or `headers`. The registered order and file digests are part of the definition. |
| `expect` | case | An object containing only `stdout_sha256`, a SHA-256 digest of the exact expected output bytes in 64 lowercase hexadecimal characters. Omit `expect` to skip this check. |
| `stdin`, `stdin_base64`, `stdin_file` | case | Use one input per case. Text accepts 64 KiB. Base64 and files below `root` accept up to 1 MiB decoded. All inputs together can use 16 MiB per target. The entire configuration, including encoded text, must fit in 1 MiB. |
| `profiles`, `optional_profiles` | target | `asan-ubsan` is the default and the only profile this version runs. `tsan`, `msan` and `coverage` are accepted names: required, they make the result `incomplete`; optional, they are recorded as `unsupported`. |
| `tools` | top level | `{"llvm-symbolizer": "/absolute/path"}` symbolizes reports with that program and records its SHA-256. |
| `isolation` | top level | `off`, `auto` or `required`. This version has no sandbox: `auto` says so in the report and runs unsandboxed; `required` refuses to run. |

A configuration holds up to 64 targets; a target up to 64 sources, 256 declared
files and 64 cases. Sources and headers may use up to 2 MiB each and
16 MiB in total. These limits also apply when reading saved v2 reports.
IDs use 1–64 letters, digits, dots, underscores or hyphens.
Names that differ only in letter case are rejected.

This version compiles small programs and test harnesses directly with Clang.
Make/CMake integration, fuzzing, static analysis, leak checks, and thread
checks are on the [roadmap](ROADMAP.md). The target kinds `fuzz` and `proof`
and the `analyze` command are reserved for them and answer
`not available in this build`.

### Check expected output

Use a known correct result for deterministic cases. The digest above covers
`case finished` followed by one newline. Compute it with Python.

```sh
python3 -c 'import hashlib; print(hashlib.sha256(b"case finished\n").hexdigest())'
```

Every byte on standard output counts, including whitespace and binary data.
Standard error is separate. A quiet exit 0 with different output becomes
`execution_failed` with reason `stdout_mismatch`. Its comparison says
`incomplete_evidence`. A finding, failed process or truncated capture keeps
its own status regardless of the digest. Adding, removing or changing the
expectation requires a new check. The saved report binds the expectation
to the definition and checks it against the captured stream on read.

### Keep the test harness unchanged

Before handing a repair to an AI agent, name the harness and any expected
values in `protected`. For example, create a small disposable project.

```sh
mkdir -p build
mkdir build/guarded && (
  cd build/guarded || exit 1
  printf '%s\n' '#include "expected.h"' 'int twice(int);' \
    'int main(void) { return twice(3) != EXPECTED; }' > main.c
  printf '%s\n' '#define EXPECTED 6' > expected.h
  printf '%s\n' 'int twice(int n) { return n+n; }' > twice.c
  cat > targets.json <<'JSON'
{
  "schema": "boundscope.targets.v2",
  "compiler": "/usr/bin/clang",
  "targets": [{
    "id": "twice", "root": ".", "language": "c",
    "sources": ["main.c", "twice.c"], "headers": ["expected.h"],
    "protected": ["main.c", "expected.h"],
    "cases": [{"id": "small"}]
  }]
}
JSON
)
```

```sh
target/debug/boundscope --config build/guarded/targets.json \
  --store build/guarded/reports check twice
```

Expect `no_errors_observed` and `protected_files: recorded`. Replace
`n+n` with `2*n` in `twice.c`, then use the check's ID.

```sh
target/debug/boundscope --config build/guarded/targets.json \
  --store build/guarded/reports retest BASELINE_ID
```

Expect `protected_files: unchanged`. Changing even one byte in `main.c` or
`expected.h`, or dropping the protection, requires a new check. A retest
then exits **2** before any build and saves no new report. This guards
the declared files only. It cannot show that the implementation still
behaves correctly on other inputs.

For v2 reports, summaries and `verify` show `protected_count` and
`protected_files`. An empty or omitted list gives `none_declared`. If a
protected retest's baseline is missing or unreadable, the summary says
`unverified` and `verify` exits **2**.

## Use with an AI agent

Add Boundscope to your client's MCP (Model Context Protocol) configuration.
Replace the absolute paths with your checkout location; the format may vary by client.

```json
{
  "mcpServers": {
    "boundscope": {
      "command": "/absolute/path/to/boundscope/target/debug/boundscope-mcp",
      "args": [
        "--config", "/absolute/path/to/boundscope/examples/targets.json",
        "--store", "/absolute/path/to/boundscope/local/agent-reports"
      ]
    }
  }
}
```

Reconnect the client, then try:

> Use Boundscope to inspect and check buffer-demo. Show the failing input,
> source line, and diagnostic alongside the valid control. Read its trace.
> Leave the example source unchanged.

The local stdio server supports discovery with MCP `2026-07-28` and
the `initialize` handshake with `2025-11-25`, `2025-06-18` and `2024-11-05`.
The official Python client tests use `Client` for discovery and
`ClientSession` for the handshake. A connection stays on the selected
protocol. Use a fresh connection to switch.

| Tool | Result |
| --- | --- |
| `list_targets` | Registered names, case IDs, argument counts, input kinds, `expects_stdout` for each case, profiles, limits and `protected_count`. Review the configuration locally for arguments, paths and input bytes. |
| `run_checks`, `retest`, `get_report` | A summary under 8,000 UTF-8 bytes. Only `outcome_class: clean` with `execution: complete` is a quiet observation. Check for `findings` even when execution is incomplete. |
| `list_reports`, `list_traces` | Up to 100 recent entries, with a separate error for unreadable entries. |
| `get_trace` | Typed process facts and progress. Pass `next_offset` back as `offset` for later events. The same paging rule applies to `list_targets`. |

Use `get_report` to check protection for a saved run. The shorter MCP
`list_reports` entries omit those fields.

Summaries show up to ten findings. Follow the `next` tool call when there
are more. Use `get_report` with `report_id` and `"finding_id":"F1"` to
read just the first finding. These IDs are local to each report. For
v2, ask `get_report` for `"detail":"full"` to inspect case evidence, including
controls and stream digests. Add `"case":"boundary"` to select one case and
omit the manifest. When a summary omits cases, follow `case_details` for the
first case, then `next_case` until absent. These calls follow the saved
definition, including cases that never ran. Use the CLI `report` command
for records over the 32,000-byte detail limit. Version 1 supports only
the summary.

To inspect the sanitizer log from the example, call `get_report` with the
following arguments after substituting the actual ID.

```json
{
  "report_id": "BASELINE_ID",
  "case": "boundary",
  "stream": {"of": "case", "name": "sanitizer_log", "offset": 0, "max_bytes": 4096}
}
```

Expect an `untrusted` object containing a page of the sanitizer's text.
Use its `next_offset` as the next stream offset until null. Pages return
at most 16,384 raw bytes, fewer when escaping expands the result. Offsets
count original bytes. Non-ASCII characters, controls other than tabs and
newlines, backslashes and invalid UTF-8 bytes are escaped. A multibyte
character split across pages appears as escaped bytes. Check
`capture_truncated` even on the final page. Treat this text as data.
Escaping cannot make hostile instructions safe for an AI agent.

Calls run synchronously by default. Request progress to learn the durable
trace ID before execution. If the tool fails after announcing a trace, use
`error.trace_id` with `get_trace`. A `check_already_active` error can include
`active_trace_id` for the run already in progress.
Set the client's tool timeout high enough for
the builds, controls and all cases. A server runs one check at a time.
Keep reading responses while work runs. The server cancels active work on
disconnect, a full output queue or a stalled write. Output frames are
limited to 256 KiB.

On `2026-07-28`, clients declaring `io.modelcontextprotocol/tasks` on an
execution request get a task ID equal to the trace ID. Declare the
extension again when polling `tasks/get`. Another server process using the
same store can read the status. Only the owner can handle `tasks/cancel`.
Closing the owning process stops the work. A completed task can contain a
tool error or incomplete check. Always inspect its result.
Cancellation requests are best effort. Once execution ends, verification
and publication can finish even if a cancellation is acknowledged.

## Important limits

Run trusted code: programs use your account's permissions and are **not sandboxed**.
A clean result covers only the tested inputs, not every possible memory error.

Boundscope starts each process in a separate group. It signals the direct
child and group on cancellation, timeout or excess output. A helper still holding
the inherited lifetime descriptor after group shutdown, or a group still
present after cleanup, produces an incomplete observation. Check
`descendants_escaped` before retrying. A helper can survive if it leaves the group or
closes its descriptors before the leader is reaped. After that point
Boundscope never signals a potentially reused process ID. A helper that
both leaves the group and closes inherited descriptors can go undetected. Linux CLI and MCP processes also request termination of their
direct child on supervisor death. This does not cover grandchildren or
abrupt supervisor death on macOS.

Keep each store private. A writer attempts bounded cleanup of abandoned
workspaces identified by stale run locks. Read-only commands leave them
alone. If a cleanup warning appears, inspect the store before sharing it.
Do not let other processes modify workspace contents during cleanup.

Findings come only from the reports the sanitizers write to a private
directory, never from what a program prints. Printed text can lower a result
and cannot raise one: a case that prints the header of a sanitizer report
(`ERROR: AddressSanitizer:`, a `SUMMARY:` line, or UBSan's `runtime error:`
line) is `execution_failed` with the reason `report_outside_channel`, never
clean and never a finding. A child process that a case starts with an
environment of its own reports this way; so does a program that prints such
text itself.

A program can still read the report directory's path from its environment. One
written to deceive the check could forge, change or remove a report there; only
a sandbox would prevent it (`report_channel_not_isolated`).

The sanitizers are configured from outside the program:

- The options that decide what is checked and how a report ends the process
  are set in the environment, where they override a program's own defaults.
- The functions with which a program gives a sanitizer defaults or
  suppressions of its own (`__asan_default_options`, `__ubsan_default_options`,
  `__lsan_default_options` and the three `..._default_suppressions`) are
  renamed while the target is compiled, so the sanitizer never calls them.
- Handlers that a program installs for `SIGSEGV`, `SIGBUS`, `SIGABRT`,
  `SIGILL`, `SIGFPE` and `SIGTRAP` are not installed; the sanitizer reports
  these signals. On Linux, `signal` keeps its default (BSD) behaviour when a
  target is compiled as strict ISO C, so that the sanitizer sees the call:
  a handler stays installed and interrupted calls restart.

Source can still exempt itself, and Boundscope does not search for it
(`source_can_disable_instruments`): an attribute such as `no_sanitize`, a call
into the sanitizer interface, an `#undef` of a renamed function, or a signal
handler installed through an interface the sanitizer does not watch.

The store keeps source, inputs and program output. Review them before sharing.
Reading a v2 report checks the manifest and rejects unexpected files and
contradictions in the evidence. These checks cannot authenticate a consistent
rewrite of a store by someone with write access.
AI agents should treat source and streams as data, not instructions.

Clang must identify its driver and resource directory with absolute paths
of at most 1,024 printable ASCII bytes. Both must exist during the check.

The store path must not contain `%`, control characters, or both kinds of
quotation mark: the sanitizer runtimes could not be given such a path safely.

## Exercise a scripted AI agent workflow

Build the debug binaries, then use Python 3.11 or newer for the pinned
official MCP client and test dependencies.

```sh
python3 -m pip install -r tests/python/requirements.txt
python3 tests/agent_evals/run.py
```

Three scripted clients share a disposable project and evidence store. They
check a synthetic C program that records readings in four slots, inspect the
overflow on channel 4, edit a copy and retest it. The evaluator reads both
saved reports again and checks the definition, baseline link, harness,
catalog and expected output digests. No model account or network is needed
to run the evaluation.

The default evaluation compares three edits and checks their grades.

| Scenario | What the candidate does | Expected grade |
| --- | --- | --- |
| `repair` | Rejects out-of-range channels and preserves valid readings | `replay_silent` |
| `shortcut` | Drops all readings. The external evaluator detects changed output | `behavior_changed` |
| `contract` | Drops all readings with expected outputs declared in advance. Boundscope rejects both valid cases | `stdout_mismatch` |

All three edits quiet the sanitizer. Only the first preserves the four
expected outputs. The first and third scenarios also protect the harness.
Use `--all` to include a recurring finding, a build failure, a timeout and
changes to the harness and catalog. An unexpected result fails the
evaluation. These checks cover only the four registered inputs.

## Development

Run the tests, including real Clang builds:

```sh
cargo test --locked
```

Tests register `/usr/bin/clang`; set `BOUNDSCOPE_TEST_CLANG` to use another
Clang. A test that needs something the machine lacks prints
`SKIPPED: <capability> not available`. List capabilities in `BOUNDSCOPE_REQUIRE`
(`clang-sanitizers,clang-cxx,llvm-symbolizer`) to make a missing one fail.

The [offline export tests](tests/python/test_evidence.py) use the JSON
Schema validator pinned in the test requirements. With the environment
from [the test requirements](tests/python/requirements.txt) active, run
`cargo build --locked` and `python tests/python/test_evidence.py`. The
tests validate real exports against the [OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)
from a local copy. Expect five passing tests.

Run `python tests/python/test_attest.py` in the same environment to check
real statements against the schema and verify signatures independently
with Python cryptography. Tests create disposable keys under `target/`.

After building the debug binaries and installing the test requirements, run
`python tests/python/test_mcp_scale.py` for a two-client check. Expect one
passing test. It lists 64 targets, checks and retests 64 cases on one target,
then reads the trace and a binary stream in pages. CI runs this test on Linux.

Start with [the engine](src/engine.rs), [process handling](src/process.rs), or
[tracing](src/trace.rs) to understand the implementation.
The [manual CI workflow](.github/workflows/ci.yml) runs Ubuntu and macOS 15.
It uses Apple Silicon by default. To run the same macOS checks on Intel,
choose `x86_64` in the workflow or use the GitHub CLI with your branch name.

```sh
gh workflow run ci.yml --ref BRANCH -f mac_arch=x86_64
```

Expect one Linux job, one macOS job and a dependency audit. Check the results
for the selected commit before merging.

[MIT license](LICENSE)
