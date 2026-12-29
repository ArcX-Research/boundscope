# Working on Boundscope

Read the [overview](README.md), [roadmap](ROADMAP.md) and relevant
[guides](docs/README.md) before changing behavior. Use the source and tests
for implementation details.

- Keep the sanitizer engine shared between CLI and MCP.
- Treat registered programs as local executable code, not sandboxed data.
- Bound configuration, protocol messages, files, process time, and captured output.
- Never turn missing evidence, timeouts, failed builds, or cancellation into a pass.
- Preserve original evidence on retest. Compare only compatible definitions.
- Keep trace events free of source, paths, input, arguments, raw logs/errors,
  environment values and client request IDs. Use typed phases and process facts.
- Take findings only from the private sanitizer report channel, never from what
  a program prints: printed text may lower a result and never raises one. Set
  every runtime option a result relies on in the environment, and verify a new
  one on each supported toolchain.
- Keep text chosen by a program under test or its source out of reports,
  summaries and traces: closed codes, numbers, digests and validated names
  only. Raw text belongs in stream files; a tool's version is one bounded line
  of printable ASCII.
- Run a profile's controls before its cases. A profile whose controls failed
  never contributes a clean result.
- Preserve descriptor-relative file reads and exclusive report publication.
  Document ownership and validity at every unsafe OS call.
- Add meaningful regression tests for parser, execution, and protocol changes.
- Run `cargo fmt --check`, `cargo clippy --locked --all-targets -- -D warnings`,
  and `cargo test --locked`. After CLI or MCP changes, run
  `python3 tests/python/test_interfaces.py`. After MCP changes, also run
  `tests/python/test_mcp_client.py` with the official client from
  `tests/python/requirements.txt` installed.
- Run `cargo audit --deny warnings` after dependency changes; do not ignore an
  advisory to obtain a pass. Record the advisory database revision and date.
- Report the tested platform, toolchain, results, and untested behavior honestly.
  Local checks do not establish hosted CI status.
- Keep examples synthetic and preserve their deliberate faults. Use disposable
  copies and a dedicated store; do not inspect unrelated local reports.
- Keep generated run data in target/, build/, or local/.
- Keep the README focused on the first check. Put detailed instructions in
  [docs/](docs/README.md) and link each guide from the index. Include working
  examples and expected results. Use "AI agent". Check links and try changed
  examples on disposable copies. Avoid documentation that restates the code.
- Keep reviewed README images in assets/. Keep image-authoring tools out of the
  project and its setup requirements.

## Code entry points

| Area | Source | Checks |
| --- | --- | --- |
| Configuration and execution | [config.rs](src/config.rs), [engine.rs](src/engine.rs) | [engine tests](tests/engine.rs), [guarantee tests](tests/guarantees.rs) |
| Check kinds and their evidence | [checks/](src/checks/mod.rs), [model.rs](src/model.rs) | Unit, engine, and guarantee tests |
| Instrument profiles, controls and the report channel | [instrument.rs](src/instrument.rs), [controls/](src/controls) | Unit and [channel tests](tests/channel.rs) |
| Sanitizer report parsing and findings | [diagnostics.rs](src/diagnostics.rs) | Unit tests on [recorded reports](tests/fixtures/diagnostics) |
| Toolchain identity and isolation policy | [toolchain.rs](src/toolchain.rs), [isolation.rs](src/isolation.rs) | Unit and guarantee tests |
| File access and evidence | [files.rs](src/files.rs), [report.rs](src/report.rs), [stream.rs](src/stream.rs) | Unit, engine, and guarantee tests |
| Reports of schema v1 (frozen reader) | [report_v1.rs](src/report_v1.rs) | [v1 store tests](tests/store_v1.rs) |
| Process lifecycle | [process.rs](src/process.rs) | Engine and [interface tests](tests/python/test_interfaces.py) |
| MCP and JSON | [mcp.rs](src/mcp.rs), [json.rs](src/json.rs) | Unit, interface, and [official client tests](tests/python/test_mcp_client.py) |
| Trace schema and privacy | [trace.rs](src/trace.rs) | Unit, engine, and interface tests |
