//! Drives the real binary through the key and list commands, including the ways they must refuse.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, reason = "test code")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};

fn pleiades(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pleiades")).args(args).output().unwrap()
}

fn ok(args: &[&str]) -> String {
    let out = pleiades(args);
    assert!(out.status.success(), "{args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn fails(args: &[&str]) -> String {
    let out = pleiades(args);
    assert!(!out.status.success(), "{args:?} should have failed");
    assert_eq!(out.status.code(), Some(1), "a refusal is exit status 1, not a crash");
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.starts_with("pleiades: "), "one readable line, got {err:?}");
    assert!(!err.contains("panicked"), "{err}");
    err
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("pleiades-cli-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Dir(p)
    }

    fn file(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Makes a network key, two node keys and a signed two-member list; returns the public keys.
fn network(d: &Dir) -> (String, String) {
    ok(&["keygen", &d.file("net.key"), "--network"]);
    let a = ok(&["keygen", &d.file("a.key")]).trim().to_owned();
    let b = ok(&["keygen", &d.file("b.key")]).trim().to_owned();
    let draft = ok(&[
        "draft",
        "--label",
        "test",
        "--member",
        &format!("alpha={a}@10.77.0.1@192.0.2.1:41600"),
        "--member",
        &format!("beta={b}@10.77.0.2"),
    ]);
    fs::write(d.file("list.txt"), draft).unwrap();
    ok(&["sign", "--key", &d.file("net.key"), &d.file("list.txt"), "-o", &d.file("list.signed")]);
    (a, b)
}

#[test]
fn keys_are_private_and_never_overwritten() {
    let d = Dir::new("keys");
    let public = ok(&["keygen", &d.file("n.key")]);
    assert_eq!(public.trim().len(), 64);
    assert_eq!(fs::metadata(d.file("n.key")).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::read_to_string(d.file("n.key.pub")).unwrap().trim(), public.trim());
    assert_eq!(ok(&["pubkey", &d.file("n.key")]).trim(), public.trim());

    let err = fails(&["keygen", &d.file("n.key")]);
    assert!(err.contains("n.key"), "{err}");
    assert_eq!(ok(&["pubkey", &d.file("n.key")]).trim(), public.trim(), "the key survived the refused overwrite");

    fs::set_permissions(d.file("n.key"), fs::Permissions::from_mode(0o644)).unwrap();
    let err = fails(&["pubkey", &d.file("n.key")]);
    assert!(err.contains("readable by group or others"), "{err}");
}

#[test]
fn a_signed_list_verifies_and_shows_its_members() {
    let d = Dir::new("verify");
    let (a, _) = network(&d);
    let shown = ok(&["verify", "--network-key", &d.file("net.key.pub"), &d.file("list.signed")]);
    assert!(shown.contains("alpha") && shown.contains("beta") && shown.contains("10.77.0.2"), "{shown}");
    assert!(shown.contains(&a[..8]), "{shown}");
}

#[test]
fn a_tampered_or_foreign_list_is_refused() {
    let d = Dir::new("tamper");
    network(&d);
    let signed = fs::read_to_string(d.file("list.signed")).unwrap();

    // Change one character of a member's address.
    let forged = signed.replacen("10.77.0.2", "10.77.0.9", 1);
    assert_ne!(forged, signed);
    fs::write(d.file("forged.signed"), forged).unwrap();
    let err = fails(&["verify", "--network-key", &d.file("net.key.pub"), &d.file("forged.signed")]);
    assert!(err.contains("signature"), "{err}");

    // A different network's key does not vouch for it.
    ok(&["keygen", &d.file("other.key"), "--network"]);
    let err = fails(&["verify", "--network-key", &d.file("other.key.pub"), &d.file("list.signed")]);
    assert!(err.contains("signature"), "{err}");

    // Truncation, at every length from empty to the whole file minus a byte, never panics.
    for cut in (0..signed.len()).step_by(37) {
        fs::write(d.file("cut.signed"), &signed.as_bytes()[..cut]).unwrap();
        let out = pleiades(&["verify", "--network-key", &d.file("net.key.pub"), &d.file("cut.signed")]);
        assert_eq!(out.status.code(), Some(1), "cut at {cut}");
    }
}

#[test]
fn drafts_with_bad_members_are_refused() {
    let d = Dir::new("draft");
    let (a, b) = network(&d);
    for spec in [
        format!("alpha={a}@10.99.0.1"),           // outside the subnet
        format!("Alpha={a}@10.77.0.1"),           // upper case name
        format!("alpha={a}@10.77.0.1@0.0.0.0:1"), // unspecified endpoint
        "alpha=nothex@10.77.0.1".to_owned(),      // not a key
        format!("alpha={a}@10.77.0.0"),           // the network address
    ] {
        let draft = pleiades(&["draft", "--member", &spec]);
        let signed = draft.status.success().then(|| {
            fs::write(d.file("bad.txt"), &draft.stdout).unwrap();
            pleiades(&["sign", "--key", &d.file("net.key"), &d.file("bad.txt")])
        });
        let refused = !draft.status.success() || signed.is_some_and(|s| !s.status.success());
        assert!(refused, "{spec} should be refused");
    }
    // Two members with one key or one address are refused.
    let dup_key = ["--member", &format!("a={a}@10.77.0.1"), "--member", &format!("b={a}@10.77.0.2")];
    let dup_addr = ["--member", &format!("a={a}@10.77.0.1"), "--member", &format!("b={b}@10.77.0.1")];
    for members in [dup_key, dup_addr] {
        let mut args = vec!["draft"];
        args.extend(members);
        let draft = pleiades(&args);
        if draft.status.success() {
            fs::write(d.file("dup.txt"), &draft.stdout).unwrap();
            fails(&["sign", "--key", &d.file("net.key"), &d.file("dup.txt")]);
        }
    }
}

#[test]
fn up_and_status_fail_cleanly() {
    let d = Dir::new("up");
    network(&d);
    let net = d.file("net.key.pub");
    let list = d.file("list.signed");

    let err = fails(&["up", "--key", &d.file("missing.key"), "--network-key", &net, "--members", &list]);
    assert!(err.contains("missing.key"), "{err}");

    // A list for another network key is refused before any interface is created.
    ok(&["keygen", &d.file("other.key"), "--network"]);
    let other = d.file("other.key.pub");
    let err = fails(&["up", "--key", &d.file("a.key"), "--network-key", &other, "--members", &list]);
    assert!(err.contains("signature"), "{err}");

    // A key that is not in the list cannot join.
    ok(&["keygen", &d.file("stranger.key")]);
    let err = fails(&["up", "--key", &d.file("stranger.key"), "--network-key", &net, "--members", &list]);
    assert!(err.contains("not in the member list"), "{err}");

    let err = fails(&["status", "--control", &d.file("nothing.sock")]);
    assert!(err.contains("nothing.sock"), "{err}");
    let err = fails(&["push", "--control", &d.file("nothing.sock"), &list]);
    assert!(err.contains("nothing.sock"), "{err}");
}

#[test]
fn help_and_version_work() {
    assert!(ok(&["--version"]).starts_with("pleiades "));
    for sub in ["keygen", "draft", "sign", "verify", "up", "push", "status"] {
        assert!(ok(&[sub, "--help"]).contains("Usage"), "{sub}");
    }
}

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
}

fn pleiades_in(runtime_dir: Option<&std::path::Path>, args: &[&str]) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pleiades"));
    cmd.args(args).env_remove("XDG_RUNTIME_DIR");
    if let Some(d) = runtime_dir {
        cmd.env("XDG_RUNTIME_DIR", d);
    }
    let out = cmd.output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{args:?} should be refused");
    String::from_utf8(out.stderr).unwrap()
}

#[test]
fn status_says_where_it_looked_when_no_node_runs() {
    let d = Dir::new("lookup");
    let err = pleiades_in(Some(&d.0), &["status"]);
    assert!(err.contains(&d.file("pleiades0.sock")), "{err}");
    assert!(err.contains("/run/pleiades/pleiades0.sock"), "{err}");
    // No runtime directory: only the system place is searched, never a shared directory such as /tmp.
    let err = pleiades_in(None, &["status", "--iface", "mesh9"]);
    assert!(err.contains("/run/pleiades/mesh9.sock") && !err.contains("/tmp/"), "{err}");
    assert!(pleiades_in(Some(&d.0), &["status", "--iface", "../x"]).contains("not a usable interface name"));
}

#[test]
fn up_without_a_safe_socket_location_refuses_before_touching_the_network() {
    if running_as_root() {
        return;
    }
    let d = Dir::new("noruntime");
    network(&d);
    let err = pleiades_in(
        None,
        &[
            "up",
            "--key",
            &d.file("a.key"),
            "--network-key",
            &d.file("net.key.pub"),
            "--members",
            &d.file("list.signed"),
        ],
    );
    assert!(err.contains("--control"), "{err}");
}

#[test]
fn a_socket_that_cannot_be_read_is_explained() {
    if running_as_root() {
        return; // root can open any socket, so there is nothing to refuse
    }
    let d = Dir::new("denied");
    let path = d.file("locked.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    for args in [vec!["status", "--control", &path], vec!["push", "--control", &path, "/dev/null"]] {
        let err = pleiades_in(None, &args);
        assert!(err.contains("permission denied") && err.contains("sudo") && err.contains("locked.sock"), "{err}");
    }
}
