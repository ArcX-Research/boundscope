# Check a program and retest a fix

[Build Boundscope](install.md#build-from-source) and run these examples
from the repository root. Boundscope compiles and runs **trusted code only**
with your account's permissions. Read the [limits](limits.md) before
checking another project.

## Copy the examples

Keep the deliberate faults in the repository intact. Use Python 3 to make
a disposable copy and reserve a separate evidence store for it.

```sh
python3 -c 'import shutil; shutil.copytree("examples", "build/readme-demo")'
```

This refuses to overwrite an existing copy. If you already followed the
[quick start](../README.md), reuse that copy and its original report ID.
If Clang is installed outside `/usr/bin/clang`, set `compiler` in both
copied configurations to its absolute path.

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

## Writing past a buffer

[buffer.c](../examples/c/buffer.c) allocates four integers but allows index `4`.
Run its two test cases if you haven't already saved a baseline.

```sh
target/debug/boundscope \
  --config build/readme-demo/targets.json \
  --store build/readme-demo/reports \
  check buffer-demo
```

- Input `3` writes to the last valid slot. Expect no error.
- Input `4` writes past the buffer at `buffer.c:13`.

Look for this finding in the JSON output.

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

Fix the boundary check in `build/readme-demo/c/buffer.c`.

```diff
-if (index <= count) values[index] = 42;
+if (index < count) values[index] = 42;
```

Retest the same inputs with the original report ID.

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

## Reading freed memory in C++

[lifetime.cpp](../examples/cpp/lifetime.cpp) frees an allocation before reading
through a pointer to it. Run both cases on the disposable copy.

```sh
target/debug/boundscope \
  --config build/readme-demo/cpp-targets.json \
  --store build/readme-demo/reports \
  check lifetime-demo
```

The `live-owner` case uses `keep-alive` and finishes cleanly. The
`released-owner` case uses `release-early` and produces `heap-use-after-free`
at `lifetime.cpp:14`. Expect exit **1**. Save the report's `id` as
`CPP_BASELINE_ID`.

In `build/readme-demo/cpp/lifetime.cpp`, move the release after the read.

```diff
-if (mode == "release-early") owner.reset();
 std::printf("%d\n", *borrowed);
+if (mode == "release-early") owner.reset();
```

Retest with the original C++ report ID.

```sh
target/debug/boundscope \
  --config build/readme-demo/cpp-targets.json \
  --store build/readme-demo/reports \
  retest CPP_BASELINE_ID
```

Expect both cases to finish cleanly and exit code **0**.

[Register your own program](targets.md) · [Interpret a result](results.md) · [All guides](README.md)
