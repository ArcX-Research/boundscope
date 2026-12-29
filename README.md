# Boundscope

Boundscope is a local testing tool for C and C++ programs. It finds memory errors,
saves the evidence, and retests fixes. Use it from a terminal or an [AI agent](docs/connect.md).

![Recorded check of a four-element buffer. Index 4 triggers an overflow at buffer.c line 13. The linked retest shows both inputs finishing without a diagnostic.](assets/buffer-execution-v2.svg)

## Get started

You need Rust 1.85+ and Clang with AddressSanitizer and UndefinedBehaviorSanitizer.
See the [installation guide](docs/install.md) for macOS, Linux and Windows with WSL.

From the repository root, build Boundscope and copy the examples with Python 3.

```sh
cargo build --locked
python3 -c 'import shutil; shutil.copytree("examples", "build/readme-demo")'
```

The examples use `/usr/bin/clang`. If needed, change `compiler` in the copied `targets.json`.
Only check trusted code. Boundscope runs programs with your account's permissions.

## Writing past a buffer

[buffer.c](examples/c/buffer.c) allocates four integers but allows index `4`.
Run its two test cases on the copy.

```sh
target/debug/boundscope \
  --config build/readme-demo/targets.json \
  --store build/readme-demo/reports \
  check buffer-demo
```

- Input `3` writes to the last valid slot.
- Input `4` triggers a `heap-buffer-overflow` at [buffer.c:13](examples/c/buffer.c#L13).

Expect exit code **1**. Save the report's `id` to [fix the copy and retest](docs/start.md#writing-past-a-buffer).

The [guides](docs/README.md) cover checking your own code and verifying saved evidence.
