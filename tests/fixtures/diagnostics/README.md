# Sanitizer report fixtures

Real standard error of instrumented synthetic programs. The parser tests in
`src/diagnostics.rs` read them. Do not edit a report by hand: regenerate it,
or add a new one next to it.

| Directory | Program | Toolchain | Symbolizer |
| --- | --- | --- | --- |
| `apple-clang-21-atos/` | [`faults.c`](faults.c) | Apple Clang 21.0.0, macOS arm64 | atos |
| `llvm-23-symbolizer/` | `faults.c` | Homebrew LLVM 23.1.3, macOS arm64 | llvm-symbolizer |
| `linux-clang-18/` | `faults.c` | Ubuntu Clang 18.1.3, Linux arm64 | llvm-symbolizer |
| `llvm-23-atos-failed/` | `src/controls/asan-ubsan.c` as C++ | Homebrew LLVM 23.1.3 | atos, which could not read the build |
| `canaries/apple-clang-21/`, `canaries/llvm-23/` | one small program per sanitizer check | the two macOS compilers | atos |
| `runtime/` | canaries run with deliberately wrong or unusual runtime options | Apple Clang 21, Homebrew LLVM 23 | atos or none |

`faults.c` was compiled with `-O1 -g -fno-omit-frame-pointer
-fno-optimize-sibling-calls -fsanitize=address,undefined
-fno-sanitize-recover=all -fno-common` and run with `halt_on_error=1`,
`abort_on_error=0` and UBSan `print_stacktrace=1:report_error_type=1`; the file
name is the mode passed as the only argument.

`canaries/expected.tsv` lists, for every canary report, the sanitizer and the
kind named on its `SUMMARY:` line. It was produced with `grep` and `sed`, not
with the parser under test. `canaries/sources.txt` lists the canary source
file names, which the reports refer to.

Paths of the machine that produced the reports were replaced: evidence and
work directories became `/fixture/...`. Process IDs and addresses are as
printed. Nothing else was changed.
