# Follow an unattended check

Start with an unedited [copy of the buffer example](start.md#copy-the-examples)
and run the commands below from the repository root. Use a fresh path for
the trace ID in an existing directory outside the evidence store.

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
even if a cleanup warning appears first. With `--trace-id-file`, Boundscope
publishes the same 32-character ID and a newline before calling the compiler. An existing file
or an unwritable path stops the request before execution. Never reuse a
previous ID file for another attempt. A trace can exist even when no report
was saved. Check its state before asking for a report.

`--compact` writes JSON results on one line. Raw stream output keeps its
usual byte and terminal handling.

## Use the CLI with an AI agent

Add `--agent` to get one compact JSON document on standard output, including
when a command fails. Keep reading standard error for trace announcements.

```sh
target/debug/boundscope --agent --config build/readme-demo/targets.json \
  --store build/readme-demo/reports check buffer-demo
target/debug/boundscope --agent check
```

The first command exits **1** on the original example and **0** after
[fixing the boundary check](start.md#writing-past-a-buffer). The second
deliberately omits the target. It exits **64** with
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
without `--agent`, or request a [stream page over MCP](connect.md#inspect-a-stream).
Exports keep the SARIF format. Check for an `error` object before saving
an export as SARIF. If the output pipe closes, use the trace ID to see
whether a report was saved.

[Read the evidence](evidence.md) · [Connect over MCP](connect.md) · [All guides](README.md)
