//! frustivpnd: runs as root (launchd / systemd), owns the tunnel in-process through
//! `frustivpn-core`, and lets logged-in admins connect, disconnect and answer prompts over a
//! unix socket. The config is only ever read from the root-owned file, never from a client.

mod peer;

use std::io::BufReader;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use frustivpn_core::config::{Config, load_config};
use frustivpn_core::log::{init_logging, set_log_sink};
use frustivpn_core::tunnel::{Handle, run_tunnel};
use frustivpn_core::userinput::Ui;
use frustivpn_core::{log_error, log_info, log_warn};
use frustivpn_ipc::{Message, Request, State, recv, send, socket_path};

const SYSCONFDIR: &str = "/usr/local/etc";
const PROMPT_TIMEOUT: Duration = Duration::from_secs(120);

struct Shared {
    state: State,
    handle: Option<Handle>,
    clients: Vec<UnixStream>,
    last_error: String,
    host: String,
    /// Where the answer to the open prompt goes.
    prompt: Option<Sender<String>>,
}

static SHARED: Mutex<Shared> = Mutex::new(Shared {
    state: State::Disconnected,
    handle: None,
    clients: Vec::new(),
    last_error: String::new(),
    host: String::new(),
    prompt: None,
});
static STOP: AtomicBool = AtomicBool::new(false);

fn shared() -> MutexGuard<'static, Shared> {
    SHARED.lock().unwrap_or_else(|e| e.into_inner())
}

/// Sends to every client; one that cannot take it is dropped.
fn broadcast(s: &mut Shared, msg: &Message) {
    s.clients.retain_mut(|c| send(c, msg).is_ok());
}

fn set_state(state: State) {
    let mut s = shared();
    s.state = state.clone();
    broadcast(&mut s, &Message::State(state));
}

fn config_path() -> String {
    let dir = if cfg!(debug_assertions)
        && let Ok(d) = std::env::var("FRUSTIVPN_SYSCONFDIR")
    {
        d
    } else {
        SYSCONFDIR.to_owned()
    };
    format!("{dir}/frustivpn/config.toml")
}

fn load() -> Result<Config, String> {
    let path = config_path();
    let mut cfg = Config::with_defaults();
    load_config(&mut cfg, path.as_bytes()).map_err(|e| {
        format!(
            "cannot read {path}: {}",
            std::io::Error::from_raw_os_error(e)
        )
    })?;
    if cfg.user_agent.is_none() {
        cfg.user_agent = Some("Mozilla/5.0 SV1".into());
    }
    if cfg.gateway_host.is_empty() || cfg.gateway_port == 0 {
        return Err(format!("{path}: specify a valid host and port"));
    }
    if cfg.saml_port != 0 || cfg.cookie.is_some() {
        return Err("SAML and cookie logins are not supported by the daemon".into());
    }
    if cfg.username.is_empty() && cfg.user_cert.is_none() {
        return Err(format!("{path}: specify a username"));
    }
    Ok(cfg)
}

/// Asks the connected front end instead of a terminal.
struct RemoteUi;

impl Ui for RemoteUi {
    fn read_password(
        &self,
        _pinentry: Option<&[u8]>,
        _hint: Option<&[u8]>,
        prompt: &[u8],
        len: usize,
    ) -> Vec<u8> {
        let (tx, rx) = channel();
        {
            let mut s = shared();
            if s.clients.is_empty() {
                return Vec::new();
            }
            s.prompt = Some(tx);
            let text = String::from_utf8_lossy(prompt).trim().to_owned();
            broadcast(&mut s, &Message::Prompt { text, hidden: true });
        }
        let mut answer = rx
            .recv_timeout(PROMPT_TIMEOUT)
            .unwrap_or_default()
            .into_bytes();
        shared().prompt = None;
        answer.truncate(len);
        answer
    }
}

fn run_session(handle: Handle) {
    let result = load().and_then(|mut cfg| {
        let host = String::from_utf8_lossy(&cfg.gateway_host).into_owned();
        shared().host.clone_from(&host);
        set_state(State::Connecting(host));
        if !cfg.password_set && !cfg.username.is_empty() {
            cfg.password = RemoteUi.read_password(None, None, b"VPN account password:", 256);
            cfg.password_set = true;
        }
        run_tunnel(&mut cfg, &RemoteUi, handle.clone()).map_err(|e| e.to_string())
    });
    let end = match result {
        // A cancel we asked for is a normal disconnect, whatever the tunnel returned.
        Ok(()) => State::Disconnected,
        Err(_) if handle.sig_received() != 0 => State::Disconnected,
        Err(m) => {
            let last = std::mem::take(&mut shared().last_error);
            State::Failed(if last.is_empty() { m } else { last })
        }
    };
    shared().handle = None;
    set_state(end);
}

fn handle_request(req: Request, who: &mut UnixStream) {
    match req {
        Request::Connect => {
            let handle = {
                let mut s = shared();
                if s.handle.is_some() {
                    let _ = send(
                        who,
                        &Message::Refused("already connecting or connected".into()),
                    );
                    return;
                }
                let h = Handle::new();
                s.handle = Some(h.clone());
                s.last_error.clear();
                h
            };
            std::thread::spawn(move || run_session(handle));
        }
        Request::Disconnect => {
            let mut s = shared();
            match s.handle.clone() {
                Some(h) => {
                    h.cancel();
                    // A prompt that is still open must not keep the session alive.
                    if let Some(p) = s.prompt.take() {
                        let _ = p.send(String::new());
                    }
                }
                None => {
                    let _ = send(who, &Message::Refused("not connected".into()));
                }
            }
        }
        Request::Answer(a) => {
            if let Some(p) = shared().prompt.take() {
                let _ = p.send(a);
            }
        }
    }
}

fn serve(mut stream: UnixStream) {
    let Ok(reader) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(reader);
    while let Ok(Some(req)) = recv::<Request>(&mut reader) {
        handle_request(req, &mut stream);
    }
}

fn on_signal(_: libc::c_int) {
    STOP.store(true, Relaxed);
}

fn main() {
    init_logging();
    // SAFETY: geteuid has no preconditions.
    if !cfg!(debug_assertions) && unsafe { libc::geteuid() } != 0 {
        eprintln!("frustivpnd must run as root");
        std::process::exit(1);
    }
    set_log_sink(|level, msg| {
        if msg.contains("Tunnel is up and running.") {
            let host = shared().host.clone();
            set_state(State::Connected(host));
        } else if level == frustivpn_core::log::OFV_LOG_ERROR {
            shared().last_error = msg.trim().to_owned();
        }
    });

    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = match UnixListener::bind(&path) {
        Ok(l) => l,
        Err(e) => {
            log_error!("cannot bind {path}: {e}\n");
            std::process::exit(1);
        }
    };
    // Anyone may open the socket; `peer::allowed` decides who is served.
    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666));
    // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
    unsafe {
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
    }
    let sock = path.clone();
    std::thread::spawn(move || {
        while !STOP.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(100));
        }
        if let Some(h) = shared().handle.clone() {
            h.cancel();
        }
        // Give the tunnel time to restore routes and DNS.
        for _ in 0..100 {
            if shared().handle.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = std::fs::remove_file(&sock);
        std::process::exit(0);
    });

    log_info!("frustivpnd listening on {path}\n");
    for stream in listener.incoming().flatten() {
        if !peer::allowed(&stream) {
            log_warn!("Refused a connection from a user that is not an administrator.\n");
            continue;
        }
        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
        {
            let mut s = shared();
            if let Ok(c) = stream.try_clone() {
                s.clients.push(c);
            }
            let mut w = &stream;
            let _ = send(&mut w, &Message::State(s.state.clone()));
        }
        std::thread::spawn(move || serve(stream));
    }
}
