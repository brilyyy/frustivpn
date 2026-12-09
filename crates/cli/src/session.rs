//! main.c after the root check: the SAML wait and the (persistent) tunnel loop, with
//! SIGINT/SIGTERM turned into a cancel of the running tunnel.

use std::sync::atomic::{AtomicI32, Ordering::Relaxed};

use openfrustivpn_core::config::Config;
use openfrustivpn_core::saml::{self, Level};
use openfrustivpn_core::userinput::Ui;
use openfrustivpn_core::{log_debug, log_error, log_info, log_warn};

/// `sig_received` of io.c: the last SIGINT/SIGTERM.
static SIG: AtomicI32 = AtomicI32::new(0);

extern "C" fn on_signal(signo: libc::c_int) {
    SIG.store(signo, Relaxed);
}

struct Signalled;

impl saml::Cancel for Signalled {
    fn is_cancelled(&self) -> bool {
        SIG.load(Relaxed) != 0
    }
}

fn install_signal_handlers() {
    for signo in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler only stores to an atomic, which is async-signal-safe.
        unsafe { libc::signal(signo, on_signal as *const () as libc::sighandler_t) };
    }
}

/// Runs to the end of `main`; returns its exit status.
pub fn run(mut cfg: Config, ui: &dyn Ui) -> i32 {
    install_signal_handlers();

    if cfg.saml_port != 0 {
        // Wait for the SAML token from the HTTP GET request
        let mut sink = |level: Level, msg: &str| match level {
            Level::Error => log_error!("{msg}\n"),
            Level::Warn => log_warn!("{msg}\n"),
            Level::Info => log_info!("{msg}\n"),
            Level::Debug => log_debug!("{msg}\n"),
        };
        match saml::wait_for_http_request(&cfg, &Signalled, &mut sink) {
            Ok(id) => cfg.saml_session_id = id,
            Err(_) => {
                log_error!("Failed to retrieve SAML cookie from HTTP\n");
                return 1;
            }
        }
        if cfg.saml_session_id.is_empty() {
            log_error!("Failed to receive SAML session id\n");
            return 1;
        }
    }

    tunnel_loop(&mut cfg, ui)
}

fn tunnel_loop(cfg: &mut Config, ui: &dyn Ui) -> i32 {
    use openfrustivpn_core::tunnel::{Handle, run_tunnel};
    // io.c ignores SIGHUP.
    // SAFETY: SIG_IGN is a valid disposition.
    unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
    let handle = Handle::new();
    // The signal handler cannot reach the handle, so a watcher passes the real signal on.
    let watcher = handle.clone();
    std::thread::spawn(move || {
        let mut seen = 0;
        loop {
            // SIG stays set, so the persistent loop below also sees a signal that is in transit.
            let signo = SIG.load(Relaxed);
            if signo != 0 && signo != seen {
                watcher.signal(signo);
                seen = signo;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });
    loop {
        let res = run_tunnel(cfg, ui, handle.clone());
        if let Err(e) = res
            && e.cancelled
            && handle.sig_received() != 0
        {
            // The C dies from the signal before io_loop runs: do the same.
            let signo = handle.sig_received();
            // SAFETY: restoring the default action and re-raising ends the process like the C.
            unsafe {
                libc::signal(signo, libc::SIG_DFL);
                libc::raise(signo);
            }
        }
        let ret = i32::from(res.is_err());
        let signalled = handle.sig_received() != 0 || SIG.load(Relaxed) != 0;
        if cfg.persistent > 0 && !signalled {
            // SAFETY: sleep has no preconditions; a signal ends it early, as in the C.
            unsafe { libc::sleep(cfg.persistent) };
        }
        if signalled || cfg.persistent == 0 {
            return ret;
        }
    }
}
