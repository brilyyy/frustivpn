//! The built binary: `-p` is hidden from `ps`, and non-UTF-8 credentials keep their bytes.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_openfortivpn");

fn ps_args(pid: u32) -> String {
    let out = Command::new("ps")
        .args(["-o", "args=", "-p", &pid.to_string()])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hidden(flag_args: &[&str], secret: &str) {
    // --cookie-on-stdin blocks on stdin after the password option was parsed.
    let mut child = Command::new(BIN)
        .args(flag_args)
        .args(["--cookie-on-stdin", "-c", ""])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let shown = loop {
        let a = ps_args(child.id());
        // The scrub happens right after exec, while the program parses its options.
        if (a.contains("--cookie-on-stdin") && !a.contains(secret))
            || start.elapsed() > Duration::from_secs(5)
        {
            break a;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(child.stdin.take());
    child.wait().unwrap();
    assert!(shown.contains("--cookie-on-stdin"), "ps said {shown:?}");
    assert!(!shown.contains(secret), "password visible in ps: {shown:?}");
    assert!(
        shown.contains(&"*".repeat(secret.len())),
        "ps said {shown:?}"
    );
}

#[test]
fn password_hidden_from_ps_separate_arg() {
    hidden(&["-u", "bob", "-p", "S3CRETpw"], "S3CRETpw");
}

#[test]
fn password_hidden_from_ps_attached_and_long() {
    hidden(&["-u", "bob", "-pATTACHED1"], "ATTACHED1");
    hidden(&["--password=LONGFORM2"], "LONGFORM2");
}

fn debug_output(args: &[&[u8]], config: Option<&[u8]>, tag: &str) -> Vec<u8> {
    let dir = std::env::temp_dir().join(format!("ofv-argv-{}-{tag}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("c.conf");
    if let Some(c) = config {
        std::fs::write(&cfg, c).unwrap();
    }
    let mut cmd = Command::new(BIN);
    cmd.arg("-vvvv").arg("-c").arg(&cfg);
    for a in args {
        cmd.arg(OsString::from_vec(a.to_vec()));
    }
    let out = cmd.stdin(Stdio::null()).output().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    out.stdout
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn latin1_password_in_argv_keeps_bytes() {
    let out = debug_output(&[b"-u", b"us\xe9r", b"-p", b"p\xe9ss", b"h"], None, "argv");
    let shown = String::from_utf8_lossy(&out).into_owned();
    assert!(
        has(&out, b"Configuration password = \"p\xe9ss\""),
        "{shown}"
    );
    assert!(
        has(&out, b"Configuration username = \"us\xe9r\""),
        "{shown}"
    );
    assert!(!has(&out, "\u{fffd}".as_bytes()), "{shown}");
}

#[test]
fn latin1_password_in_config_file_keeps_bytes() {
    let out = debug_output(&[b"h"], Some(b"username = u\npassword = p\xe9ss\n"), "file");
    let shown = String::from_utf8_lossy(&out).into_owned();
    assert!(
        has(&out, b"Configuration password = \"p\xe9ss\""),
        "{shown}"
    );
}
