# Boundscope roadmap

## 1. Reproducible sanitizer checks

- [x] Register a small C/C++ program, declared files, fixed inputs, and limits.
- [x] Compile with ASan and UBSan; separate observed findings from incomplete checks.
- [x] Save source/input snapshots, compiler identity, and bounded diagnostics.
- [x] Retest changed source with the same registered definition and link evidence.
- [x] Expose the shared engine through the CLI and MCP, with cancellation.
- [x] Announce a durable trace ID before each check or retest, optionally
  publish it in a new file, and offer compact JSON output for AI agents.
- [x] Provide an opt-in CLI mode with typed JSON errors and distinct exit
  codes for usage and setup failures.
- [x] Support MCP discovery and the legacy handshake, task status across
  processes, bounded structured results and explicit stream pages.
- [x] Verify fault/control pairs, limits, malformed inputs, and official MCP use.
- [x] Harden local file and protocol boundaries. Give agents and engineers bounded
  execution traces for saved runs and failures before report creation, without
  copying sensitive test payloads into the trace.
- [x] Verify the instruments in every run. Before a profile's cases, build a
  built-in control with the profile's flags and run it in the profile's
  environment. A profile whose control fails never supports a clean result.
- [x] Take findings only from a private sanitizer report channel. Set the
  runtime options that decide what is checked in the environment, rename the
  functions with which a program gives a runtime defaults of its own, and keep
  fatal signals with the runtime. A report printed outside the channel never
  leaves a case clean. Save findings as checked codes and names with a
  fingerprint and a candidate CWE. Keep what programs print in stream files
  outside the report.
- [x] Identify the compiler by the driver it runs. Publish nothing if the
  compiler, a registered tool, a snapshot or a built program changed during
  the run.
- [x] Version the formats. Targets v2 adds language standards, definitions,
  binary inputs, profiles, tools and an isolation policy. Report v2 carries a
  definition fingerprint over canonical JSON and is checked against its own
  evidence when read. Reports and traces of version 1 stay readable; a v1
  baseline needs a new check before a retest.

Locally verified on macOS arm64 (Apple Clang 21 and Homebrew LLVM 23) and Linux
arm64 (Clang 18). CLI, raw MCP, and the official MCP client cover execution,
traces, cancellation, and linked retests. C++ builds use Clang's C++ driver mode
so sanitizer runtimes are linked correctly. The [CI workflow](.github/workflows/ci.yml)
checks Ubuntu and macOS on pull requests to `main` or `frontier`, pushes to
`main` and manual runs. Consult the run for the exact revision under review.
See the [testing guide](docs/development.md) and [release process](docs/release.md).

## 2. Existing project builds

- [ ] Let a maintainer register a reviewed Make/CMake build recipe and test entry
  point. Record instrumentation and dependency provenance; reject unverifiable
  sanitizer coverage instead of implying a fully instrumented build.
- [x] Bind protected sources and headers to the test definition. Refuse
  retests with changed harness bytes and check saved snapshots on read.
- [x] Register binary inputs without requiring UTF-8 text, as base64 or as a
  file, and preserve the exact bytes.
- [x] Check the exact standard output of a fixed case against an optional
  expected digest and mark mismatched output as incomplete evidence.
- [ ] Offer a reproducible case export.

## 3. Static analysis

- [ ] Run a registered Clang Static Analyzer configuration using a compilation
  database. Save analyzer version, warnings, and source locations. Distinguish
  static warnings from errors reproduced by a test. The `analyze` command and
  its place in reports are reserved; the command answers that it is not
  available.

## 4. Fuzzing and reproductions

- [ ] Register a libFuzzer harness, initial corpus, and time/memory budgets. Save
  crashing inputs and rerun them as deterministic sanitizer cases. The target
  kind `fuzz` is reserved and answers that it is not available.
- [ ] Minimize a reproducing input while preserving the observed diagnostic;
  retain the original and minimized inputs for review.
- [ ] Check a registered harness within stated bounds with a model checker and
  save a counterexample as a case. The target kind `proof` is reserved.

## 5. Broader checks and team use

- [x] Verify the catalog's sanitizer controls with `doctor` before executing a
  target. Report each profile and language standard, isolation status and
  tool identification through a shared engine capability view.
- [ ] Add explicit platform capabilities for leak and thread checking. The
  profiles `tsan`, `msan` and `coverage` are named and cannot run yet: a result
  shows them as unsupported, separately from clean, and a required one makes
  the result incomplete.
- [x] Check one stored report offline, optionally against a separately kept
  SHA-256 digest. Export fixed-case reports as SARIF 2.1.0 with source
  digests, stack frames, fingerprints, baseline references and execution status.
- [x] Sign an individual v2 report and its manifest offline. Verify the
  signed statement against the report with an independently supplied key.
- [ ] Check a full store against independently retained signed checkpoints.
  Package input provenance and linked retest details for review.
- [ ] Add a supported isolation backend for running less trusted test programs.
  Verify filesystem, network, process, and resource restrictions independently.
  The policy exists: `required` refuses to run without a backend, and `auto`
  records that none was used. A backend must also keep a program away from the
  sanitizer report channel.
