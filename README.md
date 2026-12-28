# Boundscope

Find memory errors in C and C++ programs, save the evidence and retest
a fix on the same inputs. Run Boundscope locally from a terminal or
[connect an AI agent](docs/connect.md).

[Install on macOS, Linux or WSL](docs/install.md) · [Guides](docs/README.md) · [Releases](https://github.com/ArcX-Research/boundscope/releases) · [CI](https://github.com/ArcX-Research/boundscope/actions/workflows/ci.yml)

```mermaid
sequenceDiagram
    actor You
    participant B as Boundscope
    You->>B: Check a four-element buffer
    B-->>You: Index 3 succeeds. Index 4 overflows.
    Note over You: Fix the boundary check
    You->>B: Retest the original report
    B-->>You: Both inputs finish without a diagnostic
```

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
