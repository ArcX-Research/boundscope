# Test a change

Check the [contributor instructions](../AGENTS.md) and the
[roadmap](../ROADMAP.md) before changing behavior. Start with the
[engine](../src/engine.rs), [process handling](../src/process.rs) or
[tracing](../src/trace.rs). Run the commands below from the repository root.

For a documentation change, try the examples on a disposable copy and
check local links, anchors and guide navigation with Python 3.11 or newer.

```sh
python3 tests/python/test_docs.py
```

## Rust and Clang

[Install the compiler and runtimes](install.md#prepare-the-compiler).
The tests compile and execute real C and C++ programs.

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
```

Tests register `/usr/bin/clang`. Set `BOUNDSCOPE_TEST_CLANG` to use another
Clang. A test that needs something the machine lacks prints
`SKIPPED: <capability> not available`. List capabilities in `BOUNDSCOPE_REQUIRE`
(`clang-sanitizers,clang-cxx,llvm-symbolizer`) to make a missing one fail.

## CLI, MCP and evidence

Use Python 3.11 or newer with the [pinned dependencies](../tests/python/requirements.txt).

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r tests/python/requirements.txt
python -m pip check
python tests/python/test_interfaces.py
python tests/python/test_mcp_client.py
python tests/agent_evals/run.py --all
python tests/python/test_evidence.py
python tests/python/test_attest.py
```

The [scripted evaluation](connect.md#exercise-a-scripted-ai-agent-workflow)
checks eight grades. The [offline export tests](../tests/python/test_evidence.py)
validate real exports against the checked-in
[OASIS SARIF 2.1.0 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).
Expect five passing export tests. The [attestation tests](../tests/python/test_attest.py)
generate disposable keys under `target/`, check the statement schema
and verify signatures independently with Python cryptography.

For the Linux [two-client test](../tests/python/test_mcp_scale.py), run

```sh
python tests/python/test_mcp_scale.py
```

Expect one passing test. It lists 64 targets, checks and retests 64 cases
on one target, then reads the trace and a binary stream in pages.

## CI and dependencies

The [CI workflow](../.github/workflows/ci.yml) runs on pull requests targeting
`main` or `frontier`, pushes to `main` and manual dispatches. A regular run
checks x86-64 Linux and Apple silicon. To select Intel macOS for a manual
run, choose `x86_64` in the workflow or use the GitHub CLI with your branch
name in place of `BRANCH`.

```sh
gh workflow run ci.yml --ref BRANCH -f mac_arch=x86_64
```

For pull requests to `main` or from a `release/` branch, the
[verification workflow](../.github/workflows/verify.yml) also exercises all four native packages and Ubuntu in WSL 2. Check the
results for the exact commit before merging. Report your local platform,
toolchain, results and skipped checks separately.

After changing dependencies, run `cargo audit --deny warnings` and record
the advisory database revision and date. Resolve advisories before release.

[Prepare a release](release.md) · [Roadmap](../ROADMAP.md) · [All guides](README.md)
