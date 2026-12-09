//! Runs the real daemon on a temporary socket with a config whose gateway cannot be resolved:
//! no root needed. Checks the prompt round trip and the failed state.

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use frustivpn_ipc::{Message, Request, State, recv, send};

fn session(config: &str, expect_prompt: bool) {
    let dir = std::env::temp_dir().join(format!("ofvd-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("frustivpn")).unwrap();
    std::fs::write(dir.join("frustivpn/config.toml"), config).unwrap();
    let sock = dir.join("s.sock");
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_frustivpnd"))
        .env("FRUSTIVPN_SYSCONFDIR", &dir)
        .env("FRUSTIVPN_SOCKET", &sock)
        .stdout(Stdio::null())
        .spawn()
        .unwrap();

    let start = Instant::now();
    let stream = loop {
        match UnixStream::connect(&sock) {
            Ok(s) => break s,
            Err(_) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(e) => panic!("daemon did not start: {e}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut w = stream.try_clone().unwrap();
    let mut r = BufReader::new(stream);

    assert_eq!(
        recv::<Message>(&mut r).unwrap(),
        Some(Message::State(State::Disconnected))
    );
    send(&mut w, &Request::Connect).unwrap();
    let mut prompted = false;
    let end = loop {
        match recv::<Message>(&mut r)
            .unwrap()
            .expect("daemon closed the socket")
        {
            Message::Prompt { hidden, .. } => {
                assert!(hidden);
                prompted = true;
                send(&mut w, &Request::Answer("secret".into())).unwrap();
            }
            Message::State(State::Connecting(_)) => {}
            other => break other,
        }
    };
    assert_eq!(prompted, expect_prompt, "password prompt");
    assert!(matches!(end, Message::State(State::Failed(_))), "{end:?}");

    send(&mut w, &Request::Disconnect).unwrap();
    assert!(matches!(
        recv::<Message>(&mut r).unwrap(),
        Some(Message::Refused(_))
    ));

    daemon.kill().unwrap();
    daemon.wait().unwrap();
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn asks_for_the_password_only_when_the_config_has_none() {
    session("host = \"nonexistent.invalid\"\nusername = \"u\"\n", true);
    session(
        "host = \"nonexistent.invalid\"\nusername = \"u\"\npassword = \"p\"\n",
        false,
    );
}
