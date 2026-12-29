mod common;

use boundscope::capabilities::Status;
use common::{Fixture, case, compiler, require, shell_word};
use serde_json::{Value, json};
use std::{fs, process::Command, sync::atomic::AtomicBool};

fn doctor(f: &Fixture, exit: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_boundscope"))
        .arg("--config")
        .arg(&f.config)
        .arg("--store")
        .arg(&f.store().root)
        .arg("doctor")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(exit), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("PRIVATE_CANARY") && !text.contains(f.dir.path().to_str().unwrap()));
    assert!(f.leftovers().is_empty());
    assert!(f.store().list(1).unwrap().is_empty());
    assert!(!f.store().root.join("traces").exists());
    let document: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(document["schema"], "boundscope.capabilities.v1");
    document
}

#[test]
fn controls_only_are_deterministic_and_optional_profiles_do_not_gate_success() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let f = Fixture::v2("#error PRIVATE_CANARY", vec![case("PRIVATE_CANARY")]);
    fs::remove_file(f.dir.path().join("main.c")).unwrap();
    let unused = f.script("unused", "exit 1");
    f.edit_config(|d| {
        d["tools"] = json!({"cbmc": unused});
        d["isolation"] = json!("auto");
        let t = &mut d["targets"][0];
        t["defines"] = json!(["main=PRIVATE_CANARY"]);
        t["cases"] = json!([{"id":"PRIVATE_CANARY","stdin_file":"missing"}]);
        t["optional_profiles"] = json!(["tsan"]);
        let mut second = t.clone();
        second["id"] = json!("second");
        d["targets"].as_array_mut().unwrap().push(second);
    });
    let v = doctor(&f, 0);
    assert_eq!(v, doctor(&f, 0));
    assert_eq!(v["status"], "verified");
    assert_eq!(v["isolation"]["detail"], "no_backend");
    assert_eq!(v["compiler"]["resolved_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(v["tools"]["cbmc"]["status"], "not_used_by_controls");
    assert_eq!(v["profiles"].as_array().unwrap().len(), 2);
    let p = &v["profiles"][0];
    assert_eq!(p["profile"], "asan-ubsan");
    assert_eq!(p["standard"], "c11");
    assert_eq!(
        p["controls"][0]["observed"],
        json!(["heap-buffer-overflow"])
    );
    assert_eq!(
        p["controls"][1]["observed"],
        json!(["signed-integer-overflow"])
    );
    assert_eq!(p["controls"][2]["observed"], json!([]));
    assert_eq!(p["controls"][2]["verified"], true);
    assert_eq!(v["profiles"][1]["status"], "unsupported");
    assert_eq!(v["profiles"][1]["required"], false);
    f.edit_config(|d| {
        let second = &mut d["targets"][1];
        second["profiles"] = json!(["tsan"]);
        second["optional_profiles"] = json!([]);
    });
    let v = doctor(&f, 2);
    assert_eq!(v["status"], "incomplete");
    assert_eq!(v["profiles"][1]["required"], true);
    assert_eq!(v["profiles"][1]["reason"], "not_implemented");
}

#[test]
fn cancellation_and_required_isolation_stop_before_any_probe() {
    let f = Fixture::v2("", vec![case("one")]);
    let marker = f.dir.path().join("ran");
    let fake = f.script("clang", &format!("touch {}\nexit 1", shell_word(&marker)));
    f.use_compiler(&fake);
    let view = f.engine.capabilities(&AtomicBool::new(true)).unwrap();
    assert_eq!(view.status, Status::Cancelled);
    assert!(!view.verified());
    f.edit_config(|d| d["isolation"] = json!("required"));
    let v = doctor(&f, 2);
    assert_eq!(v["status"], "isolation_unavailable");
    assert_eq!(v["profiles"][0]["status"], "untested");
    assert!(!marker.exists());
    f.edit_config(|d| d["isolation"] = json!("off"));
    assert_eq!(doctor(&f, 2)["status"], "toolchain_unverified");
    assert!(marker.exists());
}

#[test]
fn failed_build_and_missing_runtime_are_separate_nonpasses() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let f = Fixture::v2("", vec![case("one")]);
    for (name, body) in [
        ("build_failed", "echo PRIVATE_CANARY >&2; exit 4"),
        (
            "controls_failed",
            "exec \"$cc\" -x c - -o \"$out\" <<'END'\nint main(void){return 0;}\nEND",
        ),
    ] {
        let fake = f.script(
            name,
            &format!(
                r#"cc={}
case "$1" in
--driver-mode=*) for out in "$@"; do :; done
{body}
;;
*) exec "$cc" "$@";;
esac"#,
                shell_word(&compiler())
            ),
        );
        f.use_compiler(&fake);
        let v = doctor(&f, 2);
        assert_eq!(v["status"], "incomplete");
        assert_eq!(v["profiles"][0]["status"], name);
    }
}

#[test]
fn distinct_language_standards_and_the_registered_symbolizer_are_identified() {
    if !require("clang-sanitizers", common::sanitizers())
        || !require("clang-cxx", common::cxx())
        || !require("llvm-symbolizer", common::symbolizer().is_some())
    {
        return;
    }
    let f = Fixture::v2("", vec![case("one")]);
    f.edit_config(|d| {
        d["tools"] = json!({"llvm-symbolizer":common::symbolizer().unwrap()});
        let mut t = d["targets"][0].clone();
        t["id"] = json!("cpp");
        t["language"] = json!("cpp");
        d["targets"].as_array_mut().unwrap().push(t);
    });
    let v = doctor(&f, 0);
    assert_eq!(v["profiles"][0]["standard"], "c++17");
    assert_eq!(v["profiles"][1]["standard"], "c11");
    assert_eq!(v["tools"]["llvm-symbolizer"]["status"], "identified");
}

#[test]
fn a_compiler_change_invalidates_successful_controls() {
    if !require("clang-sanitizers", common::sanitizers()) {
        return;
    }
    let f = Fixture::v2("", vec![case("one")]);
    let wrapper = f.script(
        "wrapper",
        &format!(
            "case \"$1\" in --driver-mode=*) echo '# changed' >> \"$0\" ;; esac\nexec {} \"$@\"\n",
            shell_word(&compiler())
        ),
    );
    f.use_compiler(&wrapper);
    let v = doctor(&f, 2);
    assert_eq!(v["status"], "toolchain_changed");
    assert!(v["compiler"].is_null());
    assert_eq!(v["profiles"][0]["status"], "unverified");
}

#[test]
fn cancelling_an_active_probe_stops_the_compiler_and_cleans_up() {
    use std::{
        sync::atomic::Ordering,
        thread,
        time::{Duration, Instant},
    };
    let f = Fixture::v2("", vec![case("one")]);
    let marker = f.dir.path().join("active");
    let fake = f.script(
        "clang",
        &format!("touch {}\nexec sleep 10", shell_word(&marker)),
    );
    f.use_compiler(&fake);
    let cancel = AtomicBool::new(false);
    let view = thread::scope(|scope| {
        scope.spawn(|| {
            let deadline = Instant::now() + Duration::from_secs(15);
            while !marker.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            cancel.store(true, Ordering::Release);
        });
        f.engine.capabilities(&cancel).unwrap()
    });
    assert!(marker.exists());
    assert_eq!(view.status, Status::Cancelled);
    assert!(f.leftovers().is_empty());
}
