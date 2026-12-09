//! Newline-delimited JSON over a unix socket. The client never sends a config path or options:
//! the daemon reads its own root-owned config, so a user can only connect, disconnect and
//! answer prompts.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

const SOCKET: &str = "/var/run/frustivpn.sock";

/// Debug builds (tests) can move the socket; release builds cannot, since the daemon is root.
pub fn socket_path() -> String {
    if cfg!(debug_assertions)
        && let Ok(p) = std::env::var("FRUSTIVPN_SOCKET")
    {
        return p;
    }
    SOCKET.to_owned()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Request {
    Connect,
    Disconnect,
    /// The reply to a [`Message::Prompt`]; empty when the user cancelled.
    Answer(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum State {
    Disconnected,
    /// The gateway host, for display.
    Connecting(String),
    Connected(String),
    Failed(String),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum Message {
    State(State),
    /// The tunnel needs a secret (account password, OTP, ...); reply with [`Request::Answer`].
    Prompt {
        text: String,
        hidden: bool,
    },
    /// A request was refused (not allowed, busy, nothing to disconnect).
    Refused(String),
}

pub fn send<T: Serialize>(w: &mut impl Write, msg: &T) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()
}

/// The next message, `Ok(None)` at end of stream. A line that does not parse is an error.
pub fn recv<T: DeserializeOwned>(r: &mut impl BufRead) -> std::io::Result<Option<T>> {
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    serde_json::from_str(&line)
        .map(Some)
        .map_err(std::io::Error::other)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut buf = Vec::new();
        send(&mut buf, &Message::State(State::Failed("x\ny".into()))).unwrap();
        send(&mut buf, &Request::Answer("p\"w".into())).unwrap();
        let mut r = std::io::Cursor::new(buf);
        assert_eq!(
            recv::<Message>(&mut r).unwrap(),
            Some(Message::State(State::Failed("x\ny".into())))
        );
        assert_eq!(
            recv::<Request>(&mut r).unwrap(),
            Some(Request::Answer("p\"w".into()))
        );
        assert_eq!(recv::<Request>(&mut r).unwrap(), None);
    }
}
