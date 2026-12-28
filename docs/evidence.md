# Read the evidence

Run the commands below from the repository root. Replace `BASELINE_ID`
with the `id` from the [original buffer check](start.md#writing-past-a-buffer).
Keep the store private. It contains copies of source, inputs and raw output.

The full report holds the definition that was executed, the identity of the
compiler, every finding with its stack, and a digest of each saved file.

```sh
target/debug/boundscope --store build/readme-demo/reports report BASELINE_ID
```

The trace shows execution phases, timing, and why each process stopped.

```sh
target/debug/boundscope --store build/readme-demo/reports trace BASELINE_ID
```

Version 2 summaries show codes, numbers, digests and checked names. The full
report also contains configuration and toolchain details. Version 1 reports
include program output inline. For these older records, the CLI's `report`
command returns the stored document and MCP returns a limited summary. What a
program, the compiler or a sanitizer printed is kept beside the report as raw
files. Print one with `stream`.

```sh
target/debug/boundscope --store build/readme-demo/reports \
  stream BASELINE_ID --case boundary --name sanitizer_log
```

Expect the sanitizer's own report of the `heap-buffer-overflow`, with
addresses and both stacks. Use `--name stdout` or `--name stderr` for what the
case printed, and `--build` in place of `--case` for the compiler's output.
An empty stream prints nothing and exits **0**. A file or a pipe receives the
exact captured bytes. A warning on standard error tells you when the capture
reached its limit. On a terminal, Boundscope retains printable ASCII, newlines
and tabs, doubles backslashes and shows other bytes as `\xNN`.

Use `list-reports` to find saved reports and `list-traces` to find attempts that
failed before saving a report. One unreadable entry is listed with its `id` and
`error`. The other entries are still shown.

A typical check records toolchain identification, snapshot capture,
instrument controls, the target build, cases, verification and publication.
The trace records process facts. Read the report for findings and the
comparison. A trace ending before publication cannot establish a clean run.

## Upgrade from 0.1

Keep your private store and [target configuration](targets.md#configure-a-target).
Boundscope 0.2 reads saved v1 reports and traces alongside new runs without
rewriting them. To compare a fix, run a fresh `check` on the original source
before editing it. Use that v2 report ID for `retest`. A v1 report cannot
serve as a retest baseline.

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

[Interpret outcomes](results.md) · [Sign a report](signing.md) · [All guides](README.md)
