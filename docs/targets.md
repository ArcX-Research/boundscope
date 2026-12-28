# Check your own code

Use a [trusted project](limits.md) with a compiler you have checked
using [`doctor`](start.md#check-the-compiler-and-sanitizer-controls).
Run the examples below from the repository root.

Copy the [C configuration](../examples/targets.json) or
[C++ configuration](../examples/cpp-targets.json). Set the compiler path, project
`root`, source files, headers, test arguments, input, and limits.
Resolve `root` relative to the configuration file and source paths relative
to `root`. The default language standards are C11 and C++17.

Use `list-targets` to review the configuration, then `check TARGET_ID` to run it.
Pass your configuration with `--config` and choose a report directory with `--store`.
Retests allow edits to unprotected files. Changed inputs, build settings or
tools require a new check.

## Configure a target

The examples use the schema `boundscope.targets.v2`. Configurations written
for `boundscope.targets.v1` still work. Schema v2 adds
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

Save this as `build/readme-demo/v2-targets.json` beside the
[copied examples](start.md#copy-the-examples). Run

```sh
target/debug/boundscope --config build/readme-demo/v2-targets.json \
  --store build/readme-demo/reports check buffer-c17
```

With the original `c/buffer.c`, expect the same heap buffer overflow on input `4`
and exit code **1**. If you already changed the comparison to `<`, expect both
cases to run without a diagnostic.

| Setting | Where | Values |
| --- | --- | --- |
| `standard` | target | `c99`, `c11`, `c17`, `c23`, `c++14`, `c++17`, `c++20`, `c++23` |
| `defines` | target | Up to 32 of `NAME` or `NAME=value` |
| `protected` | target | Unique paths spelled exactly as in `sources` or `headers`. The registered order and file digests are part of the definition. |
| `expect` | case | An object containing only `stdout_sha256`, a SHA-256 digest of the exact expected output bytes in 64 lowercase hexadecimal characters. Omit `expect` to skip this check. |
| `stdin`, `stdin_base64`, `stdin_file` | case | Use one input per case. Text accepts 64 KiB. Base64 and files below `root` accept up to 1 MiB decoded. All inputs together can use 16 MiB per target. The entire configuration, including encoded text, must fit in 1 MiB. |
| `profiles`, `optional_profiles` | target | `asan-ubsan` is the default and the only profile this version runs. Requiring `tsan`, `msan` or `coverage` makes execution `incomplete`. Optional profiles that cannot run are recorded as `unsupported`. |
| `tools` | top level | `{"llvm-symbolizer": "/absolute/path"}` symbolizes reports with that program and records its SHA-256. |
| `isolation` | top level | `off`, `auto` or `required`. This version has no sandbox. With `auto` it reports this and runs unsandboxed. With `required` it refuses to run. |

A configuration holds up to 64 targets. A target can have up to 64 sources,
256 declared files and 64 cases. Sources and headers may use up to 2 MiB each and
16 MiB in total. These limits also apply when reading saved v2 reports.
IDs use 1–64 letters, digits, dots, underscores or hyphens.
Names that differ only in letter case are rejected.

This version compiles small programs and test harnesses directly with Clang.
Make/CMake integration, fuzzing, static analysis, leak checks, and thread
checks are on the [roadmap](../ROADMAP.md). The target kinds `fuzz` and `proof`
and the `analyze` command are reserved for them and answer
`not available in this build`.

## Check expected output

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

## Keep the test harness unchanged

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

[Interpret a result](results.md) · [Use the CLI with an AI agent](agents.md) · [All guides](README.md)
