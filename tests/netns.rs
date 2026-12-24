//! End-to-end: four nodes in separate network namespaces, ordinary tools over the mesh.
//!
//! The scenario lives in `tests/e2e/mesh.sh`. It needs unprivileged user namespaces, `/dev/net/tun`,
//! `ip`, `ping` and `python3`; if any is missing the test says so and returns.

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "example and test code: a failure should stop with a clear panic"
)]

use std::path::Path;
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok()
        || Command::new("which").arg(tool).output().is_ok_and(|o| o.status.success())
}

fn unavailable() -> Option<String> {
    for tool in ["unshare", "nsenter", "ip", "ping", "python3", "bash"] {
        if !have(tool) {
            return Some(format!("`{tool}` is not installed"));
        }
    }
    if !Path::new("/dev/net/tun").exists() {
        return Some("/dev/net/tun does not exist".into());
    }
    let probe = Command::new("unshare").args(["-Urnm", "ip", "link", "add", "probe0", "type", "bridge"]).output();
    match probe {
        Ok(o) if o.status.success() => None,
        Ok(o) => Some(format!(
            "unprivileged user and network namespaces are not allowed here: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => Some(format!("cannot run unshare: {e}")),
    }
}

#[test]
fn four_nodes_in_namespaces() {
    if let Some(why) = unavailable() {
        eprintln!("SKIPPED netns end-to-end test: {why}");
        return;
    }
    let work = std::env::temp_dir().join(format!("pleiades-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/e2e/mesh.sh");
    let out = Command::new("unshare")
        .args(["-Urnm", "bash"])
        .arg(&script)
        .arg(env!("CARGO_BIN_EXE_pleiades"))
        .arg(&work)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    eprintln!("{stdout}{stderr}");
    assert!(out.status.success(), "end-to-end scenario failed");
    let _ = std::fs::remove_dir_all(&work);
}
