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
| `cxx/apple-clang-21-atos/` | [`cxx/names.cpp`](cxx/names.cpp) with [`cxx/function.h`](cxx/function.h) | Apple Clang 21.0.0, macOS arm64 | atos |
| `cxx/llvm-23-symbolizer/` | `cxx/names.cpp` | Homebrew LLVM 23.1.3, macOS arm64 | llvm-symbolizer |
| `cxx/llvm-23-atos/` | `cxx/names.cpp` | Homebrew LLVM 23.1.3, macOS arm64 | atos |
| `cxx/linux-clang-18/` | `cxx/names.cpp` | Ubuntu Clang 18.1.3, Linux arm64 | llvm-symbolizer |
| `canaries/apple-clang-21/`, `canaries/llvm-23/` | one small program per sanitizer check | the two macOS compilers | atos |
| `runtime/` | canaries run with deliberately wrong or unusual runtime options | Apple Clang 21, Homebrew LLVM 23 | atos or none |

`faults.c` was compiled with `-O1 -g -fno-omit-frame-pointer
-fno-optimize-sibling-calls -fsanitize=address,undefined
-fno-sanitize-recover=all -fno-common` and run with `halt_on_error=1`,
`abort_on_error=0` and UBSan `print_stacktrace=1:report_error_type=1`; the file
name is the mode passed as the only argument.

`cxx/names.cpp` produces what the C program cannot: thunks, template
arguments, function names of several hundred and of several thousand bytes,
frames in headers of the C++ library, a call through a null pointer and an
abort. `cxx/function.h` is its own header of five lines; the C++ library has a
header of the same file name and hundreds of lines. `names.cpp` was compiled
with

```
--driver-mode=g++ -x c++ -std=c++17 -O1 -g -gdwarf-4 -fno-omit-frame-pointer
-fno-optimize-sibling-calls -fsanitize=address,undefined,vptr
-fno-sanitize-recover=all -fsanitize-address-use-after-return=always
-fno-common -Wall -Wextra -Wpedantic
```

and run with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`, `LANG=C`, `LC_ALL=C` and

```
ASAN_OPTIONS=abort_on_error=0:halt_on_error=1:exitcode=97:detect_leaks=0:detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:strict_init_order=1:detect_container_overflow=1:alloc_dealloc_mismatch=1:detect_odr_violation=2:allocator_may_return_null=0:handle_abort=1:handle_sigtrap=1:handle_sigill=1:handle_segv=1:handle_sigbus=1:handle_sigfpe=1:symbolize=1:log_to_syslog=0:color=never
UBSAN_OPTIONS=abort_on_error=0:halt_on_error=1:exitcode=97:print_stacktrace=1:report_error_type=1:symbolize=1:log_to_syslog=0:color=never
```

each with a `log_path`. A report is the file the runtime wrote there; its name
is the mode passed as the only argument. For `llvm-symbolizer` on macOS,
`ASAN_SYMBOLIZER_PATH` and `UBSAN_SYMBOLIZER_PATH` named the one next to the
compiler; on Linux the runtime found it on that `PATH`.

`canaries/expected.tsv` lists, for every canary report, the sanitizer and the
kind named on its `SUMMARY:` line. It was produced with `grep` and `sed`, not
with the parser under test. `canaries/sources.tsv` lists the original canary
source file names and their physical line counts for resolving bare names.

Paths of the machine that produced the reports were replaced: evidence and
work directories became `/fixture/...`. Process IDs and addresses are as
printed. Nothing else was changed.
