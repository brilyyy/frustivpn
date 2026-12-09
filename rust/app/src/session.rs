//! main.c after the root check: the SAML wait and the (persistent) tunnel loop, with
//! SIGINT/SIGTERM turned into a cancel of the running tunnel.

use std::sync::atomic::{AtomicI32, Ordering::Relaxed};

use fortivpn_core::config::Config;
use fortivpn_core::saml::{self, Level};
use fortivpn_core::userinput::Ui;
use fortivpn_core::{log_debug, log_error, log_info, log_warn};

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
            Ok(id) => cfg.saml_session_id = id.into_bytes(),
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

    tunnel_loop(&cfg, ui)
}

#[cfg(feature = "tunnel")]
fn tunnel_loop(cfg: &Config, ui: &dyn Ui) -> i32 {
    use fortivpn_core::tunnel::{Handle, run_tunnel};
    let handle = Handle::new();
    // The signal handler cannot reach the handle, so a watcher passes the signal on.
    let watcher = handle.clone();
    std::thread::spawn(move || {
        while SIG.load(Relaxed) == 0 {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        watcher.cancel();
    });
    loop {
        let ret = i32::from(run_tunnel(cfg, ui, handle.clone()).is_err());
        if cfg.persistent > 0 && SIG.load(Relaxed) == 0 {
            // SAFETY: sleep has no preconditions; a signal ends it early, as in the C.
            unsafe { libc::sleep(cfg.persistent) };
        }
        if SIG.load(Relaxed) != 0 || cfg.persistent == 0 {
            return ret;
        }
    }
}

/// Until the tunnel module lands: no recorded case reaches past the root check.
#[cfg(not(feature = "tunnel"))]
fn tunnel_loop(_cfg: &Config, _ui: &dyn Ui) -> i32 {
    log_error!("The tunnel is not built into this binary.\n");
    1
}
