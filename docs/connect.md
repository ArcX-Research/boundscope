# Connect an AI agent over MCP

Boundscope runs a local Model Context Protocol (MCP) server over standard
input and output. An AI agent can run checks on registered targets and
retest edits. Use a [trusted configuration](limits.md) and a private store.
Registered tools and programs run with the server account's permissions.
Keep signing keys away from that account.

## Prepare a disposable project

From the repository root, copy the examples into a new directory. Adjust
`compiler` in the copied `targets.json` if Clang is outside `/usr/bin/clang`.

```sh
python3 -c 'import shutil; shutil.copytree("examples", "build/mcp-demo")'
```

## Choose a connection

### MCP bundle

If your app supports native MCP bundles, look for a `.mcpb` in
[GitHub Releases](install.md#release-downloads) matching the machine that
will run the server. The platform suffix is `darwin-arm64` or
`darwin-x86_64` for macOS and `linux-arm64` or `linux-x86_64` for Linux.
[Verify the bundle](release.md#verify-a-download) before opening it.
The host still needs Clang and the sanitizer runtimes.

For the example, create a private directory with
`mkdir -m 700 build/mcp-demo/reports`. Provide both required settings.

| Setting | Select |
| --- | --- |
| Target configuration | `build/mcp-demo/targets.json` |
| Evidence store | `build/mcp-demo/reports` |

### Manual setup

For a manual connection, [build from source](install.md#build-from-source)
or install the server binary. Choose **stdio** and adjust the three absolute
paths below. The exact configuration format depends on your client.

```json
{
  "mcpServers": {
    "boundscope": {
      "command": "/absolute/path/to/boundscope/target/debug/boundscope-mcp",
      "args": [
        "--config", "/absolute/path/to/boundscope/build/mcp-demo/targets.json",
        "--store", "/absolute/path/to/boundscope/build/mcp-demo/reports"
      ]
    }
  }
}
```

## Try the connection

Reconnect your client. With the original [buffer example](../examples/c/buffer.c),
try this request.

> Use Boundscope to inspect and check buffer-demo. Show the failing case,
> source line, and diagnostic alongside the valid case. Read its trace.
> Leave the example source unchanged.

Expect a `heap-buffer-overflow` for `boundary` at index `4` and no
diagnostic for `within-bounds` at index `3`. The source may be edited
separately. Use `retest` with the baseline report ID after an edit.

## Review a run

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

## Inspect a stream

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

## Protocol and task status

The local stdio server supports discovery with MCP `2026-07-28` and
the `initialize` handshake with `2025-11-25`, `2025-06-18` and `2024-11-05`.
The official Python client tests use `Client` for discovery and
`ClientSession` for the handshake. A connection stays on the selected
protocol. Use a fresh connection to switch.

Calls run synchronously by default. Request progress to learn the durable
trace ID before execution. If the tool fails after announcing a trace, use
`error.trace_id` with `get_trace`. A `check_already_active` error can include
`active_trace_id` for the run already in progress.

Set the client's tool timeout high enough for the builds, controls and
all cases. A server runs one check at a time.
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

## Exercise a scripted AI agent workflow

From the repository root, build the debug binaries and install the pinned
official MCP client in a Python 3.11 or newer virtual environment.

```sh
cargo build --locked
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tests/python/requirements.txt
python3 tests/agent_evals/run.py
```

Three scripted clients share a disposable project and evidence store. They
check a synthetic C program that records readings in four slots, inspect the
overflow on channel 4, edit a copy and retest it. The evaluator reads both
saved reports again and checks the definition, baseline link, harness,
catalog and expected output digests. No model account or network is needed
to run the evaluation.

The default evaluation checks three scenarios. The last two use the same edit.

| Scenario | What the candidate does | Expected grade |
| --- | --- | --- |
| `repair` | Rejects out-of-range channels and preserves valid readings | `replay_silent` |
| `shortcut` | Drops all readings. The external evaluator detects changed output | `behavior_changed` |
| `contract` | Drops all readings with expected outputs declared in advance. Boundscope rejects both valid cases | `stdout_mismatch` |

All three edits quiet the sanitizer. Only the first preserves the four
expected outputs. The first and third scenarios also protect the harness.
Use `python3 tests/agent_evals/run.py --all` to include a recurring
finding, a build failure, a timeout and changes to the harness and
catalog. Expect exit **0** when every scenario earns its expected grade.
An unexpected result fails the evaluation. The checks cover only the four
registered inputs.

[Use the CLI with an AI agent](agents.md) · [Protect a harness](targets.md#keep-the-test-harness-unchanged) · [All guides](README.md)
