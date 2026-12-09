//! The socket to frustivpnd: reconnects forever, forwards messages to the event loop.

use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use frustivpn_ipc::{Message, Request, recv, send, socket_path};

#[derive(Clone, Default)]
pub struct Client(Arc<Mutex<Option<UnixStream>>>);

impl Client {
    pub fn send(&self, req: &Request) {
        if let Some(s) = self.0.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            let _ = send(s, req);
        }
    }

    /// Calls `on_msg(Some(m))` per message and `on_msg(None)` whenever the daemon is gone.
    pub fn run(&self, on_msg: impl Fn(Option<Message>) + Send + 'static) {
        let me = self.clone();
        std::thread::spawn(move || {
            loop {
                if let Ok(s) = UnixStream::connect(socket_path()) {
                    if let Ok(w) = s.try_clone() {
                        *me.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(w);
                    }
                    let mut r = BufReader::new(s);
                    while let Ok(Some(m)) = recv::<Message>(&mut r) {
                        on_msg(Some(m));
                    }
                    *me.0.lock().unwrap_or_else(|e| e.into_inner()) = None;
                }
                on_msg(None);
                std::thread::sleep(Duration::from_secs(2));
            }
        });
    }
}
