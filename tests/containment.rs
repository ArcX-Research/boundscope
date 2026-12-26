//! Process supervisor regressions on disposable executables.
mod common;

use boundscope::{
    isolation::Isolation,
    process::{self, Invocation, Termination},
    toolchain::base_environment,
};
use std::{
    fs,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

#[test]
fn a_direct_child_that_changes_groups_is_still_stopped() {
    if !common::require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("regroup.c");
    let program = scratch.path().join("regroup");
    fs::write(
        &source,
        r#"#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (setpgid(0, getpgid(getppid()))) return 2;
    if (write(1, "ready", 5) != 5) return 3;
    if (argv[1][0] == 'c' && close(creat("cancel", 0600))) return 4;
    if (argv[1][0] == 'o') {
        char bytes[2048] = {0};
        write(1, bytes, sizeof(bytes));
    }
    sleep(6);
    return 0;
}
"#,
    )
    .unwrap();
    assert!(
        Command::new(common::compiler())
            .arg(&source)
            .arg("-o")
            .arg(&program)
            .status()
            .unwrap()
            .success()
    );
    for expected in [
        Termination::OutputLimit,
        Termination::Cancelled,
        Termination::TimedOut,
    ] {
        let cancel = AtomicBool::new(false);
        let marker = scratch.path().join("cancel");
        let finished = thread::scope(|scope| {
            if expected == Termination::Cancelled {
                scope.spawn(|| {
                    let start = Instant::now();
                    while !marker.exists() && start.elapsed() < Duration::from_secs(10) {
                        thread::sleep(Duration::from_millis(5));
                    }
                    cancel.store(true, Ordering::Release);
                });
            }
            process::execute(
                Invocation {
                    program: &program,
                    args: &[expected.to_string()],
                    cwd: scratch.path(),
                    stdin: None,
                    env: &base_environment(),
                    isolation: &Isolation::none(),
                    timeout_ms: if expected == Termination::TimedOut {
                        2000
                    } else {
                        30_000
                    },
                    output_bytes: 1024,
                },
                &cancel,
            )
        });
        // Assert the child actually changed groups and was killed rather
        // than relying on a short wall-clock assertion on a loaded runner.
        assert!(finished.stdout.starts_with(b"ready"), "{finished:?}");
        assert_eq!(finished.result.termination, expected);
        assert_eq!(finished.result.signal, Some(libc::SIGKILL), "{expected}");
    }
}

#[test]
fn leaving_the_group_and_redirecting_stdio_cannot_look_clean() {
    if !common::require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = common::Fixture::new(
        r#"#define _POSIX_C_SOURCE 200809L
#include <unistd.h>
int main(void) {
    int sync[2];
    if (pipe(sync)) return 2;
    int pid = fork();
    if (pid < 0) return 3;
    if (pid == 0) {
        if (setsid() < 0) _exit(4);
        close(0);
        close(1);
        close(2);
        write(sync[1], "x", 1);
        sleep(2);
        _exit(0);
    }
    close(sync[1]);
    char ack;
    return read(sync[0], &ack, 1) != 1;
}
"#,
        vec![common::case("detached")],
    );
    let report = fixture.check();
    let case = &common::cases(&report)[0];
    assert_eq!(
        case.process.exit_code,
        Some(0),
        "{case:?} {}",
        common::stderr(&fixture, &report, "detached")
    );
    assert_eq!(case.process.termination.as_str(), "descendants_escaped");
    assert_eq!(case.status.as_str(), "descendants_escaped");
    assert_eq!(report.outcome, boundscope::model::Outcome::Incomplete);
    assert_eq!(report.execution, boundscope::model::Execution::Incomplete);
    fixture.store().load(&report.id).unwrap();
}

#[test]
fn owner_inaccessible_directories_do_not_leave_working_files_behind() {
    if !common::require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = common::Fixture::new(
        r#"#define _POSIX_C_SOURCE 200809L
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
int main(void) {
    if (mkdir("cache", 0700) || mkdir("cache/locked", 0700)) return 2;
    if (close(creat("cache/locked/entry", 0600))) return 3;
    return chmod("cache/locked", 0000) || chmod("cache", 0555);
}
"#,
        vec![common::case("leave-cache")],
    );
    let report = fixture.check();
    assert_eq!(
        report.outcome,
        boundscope::model::Outcome::NoErrorsObserved,
        "{} {}",
        report.summary(),
        common::build_stderr(&fixture, &report)
    );
    let leftovers = fixture.leftovers();
    // Make this disposable project removable even if a regression left
    // the synthetic zero-permission directory behind.
    for name in &leftovers {
        use std::os::unix::fs::PermissionsExt;
        let profile = fixture.store().root.join(name).join("asan-ubsan");
        for entry in fs::read_dir(profile).unwrap().flatten() {
            let cache = entry.path().join("cache");
            if cache.exists() {
                for path in [cache.clone(), cache.join("locked")] {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
                }
            }
        }
    }
    assert!(leftovers.is_empty());
    fixture.store().load(&report.id).unwrap();
}

#[test]
fn an_earlier_case_cannot_prepopulate_the_next_cases_directory() {
    if !common::require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let fixture = common::Fixture::new(
        r#"#define _POSIX_C_SOURCE 200809L
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argv[1][0] == 's') {
        if (mkdir("../case-later", 0700)) return 2;
        return close(creat("../case-later/marker", 0600)) != 0;
    }
    return access("marker", F_OK) == 0;
}
"#,
        vec![common::case("seed"), common::case("later")],
    );
    let report = fixture.check();
    for case in common::cases(&report) {
        assert_eq!(case.process.exit_code, Some(0), "{case:?}");
    }
    assert_eq!(
        report.outcome,
        boundscope::model::Outcome::NoErrorsObserved,
        "{:?}",
        report.evidence
    );
    assert!(fixture.leftovers().is_empty());
}
