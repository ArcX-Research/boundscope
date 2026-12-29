# Boundscope

Boundscope checks C and C++ programs for memory errors on your machine.
Start a check in the terminal and let [an AI agent over MCP](docs/connect.md)
review the same run by ID. After an edit, retest with the original inputs
to [see which diagnostics changed](docs/results.md#retest-comparisons).

[Install on macOS, Linux or WSL](docs/install.md) · [Guides](docs/README.md) · [Releases](https://github.com/ArcX-Research/boundscope/releases) · [CI](https://github.com/ArcX-Research/boundscope/actions/workflows/ci.yml)

![Recorded Boundscope check and retest. After the sanitizer controls passed, index 3 stayed in bounds and index 4 triggered a heap buffer overflow at buffer.c line 13. After the edit, neither input produced a diagnostic.](assets/buffer-execution-v2.svg)

The [trace](docs/agents.md) records how the check ran. The original report
and source snapshot stay intact after the retest. A reviewer can
[verify the evidence offline or export SARIF](docs/evidence.md#check-and-export-evidence-offline)
and [sign a report](docs/signing.md).

**Use trusted code only.** Boundscope runs the compiler and program with
your account's permissions. A quiet result covers only the tested inputs
and instruments. [See the limits](docs/limits.md).

## Try the buffer example

Build from source on macOS or Linux with Rust 1.85+, Clang and the
AddressSanitizer and UndefinedBehaviorSanitizer runtimes. The example
uses `/usr/bin/clang`. Python 3 makes a disposable copy and refuses to
overwrite an existing one.

From the repository root, run

```sh
cargo build --locked &&
python3 -c 'import shutil; shutil.copytree("examples", "build/readme-demo")' &&
target/debug/boundscope --config build/readme-demo/targets.json \
  --store build/readme-demo/reports check buffer-demo
```

**Expect exit 1.** The example deliberately writes past the buffer at
[`buffer.c:13`](examples/c/buffer.c#L13). Look for `findings_observed`
and `heap-buffer-overflow` in the JSON. Save its `id` to
[fix the copy and retest](docs/start.md#writing-past-a-buffer).

[Check your code](docs/targets.md) · [Read a result](docs/results.md) · [Development](docs/development.md) · [MIT license](LICENSE)
