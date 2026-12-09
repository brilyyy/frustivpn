//! Windows has no pppd: PPP runs in-process (`frustivpn_ppp`) and IP packets go through a Wintun
//! adapter. `wintun.dll` is loaded from next to the executable (or the system search path).

use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};

use frustivpn_ppp::{Engine, Lease};

use crate::config::Config;

pub const ADAPTER_NAME: &str = "frustivpn";
const RING_BYTES: u32 = 0x40_0000;

pub struct WinPpp {
    // Fields drop in order: the session and adapter close before the DLL unloads.
    pub session: Arc<wintun::Session>,
    pub adapter: Arc<wintun::Adapter>,
    pub engine: Mutex<Engine>,
    /// The adapter has its address: IP packets may flow and routes may be set.
    pub up: AtomicBool,
    _dll: wintun::Wintun,
}

fn magic() -> u32 {
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    (t ^ std::process::id().rotate_left(16)).max(1)
}

impl WinPpp {
    /// Creates (or reuses) the adapter and starts the packet session. Needs Administrator.
    pub fn open(cfg: &Config) -> Result<Self, String> {
        let dll_path = std::env::current_exe()
            .ok()
            .and_then(|e| Some(e.parent()?.join("wintun.dll")))
            .filter(|p| p.exists());
        // SAFETY: loading a DLL runs its initialisers; wintun.dll is the documented one.
        let dll = unsafe {
            match &dll_path {
                Some(p) => wintun::load_from_path(p),
                None => wintun::load(),
            }
        }
        .map_err(|e| format!("cannot load wintun.dll: {e}"))?;
        let adapter = match wintun::Adapter::open(&dll, ADAPTER_NAME) {
            Ok(a) => a,
            Err(_) => {
                wintun::Adapter::create(&dll, ADAPTER_NAME, "frustivpn", None).map_err(|e| {
                    format!("cannot create the Wintun adapter (run as Administrator): {e}")
                })?
            }
        };
        let session = adapter
            .start_session(RING_BYTES)
            .map_err(|e| format!("cannot start the Wintun session: {e}"))?;
        Ok(WinPpp {
            session: Arc::new(session),
            adapter,
            engine: Mutex::new(Engine::new(magic(), 1354, cfg.pppd_use_peerdns != 0)),
            up: AtomicBool::new(false),
            _dll: dll,
        })
    }

    /// Gives the adapter the negotiated address (a /32; routes come later).
    pub fn configure(&self, lease: &Lease) -> Result<(), String> {
        self.adapter
            .set_network_addresses_tuple(
                IpAddr::V4(lease.ip),
                IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)),
                None,
            )
            .map_err(|e| format!("cannot set the adapter address: {e}"))?;
        self.up.store(true, Relaxed);
        Ok(())
    }

    /// Unblocks `receive_blocking` so the reader thread can end.
    pub fn shutdown(&self) {
        let _ = self.session.shutdown();
    }
}
