//! Who may talk to the daemon: root, the daemon's own user, or a member of the admin group.

use std::ffi::CStr;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;

#[cfg(target_os = "macos")]
const ADMIN_GROUPS: &[&CStr] = &[c"admin"];
#[cfg(not(target_os = "macos"))]
const ADMIN_GROUPS: &[&CStr] = &[c"sudo", c"wheel"];

fn peer_uid(s: &UnixStream) -> Option<libc::uid_t> {
    #[cfg(target_os = "macos")]
    {
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: both out-pointers are valid for the call; the fd is an open socket.
        (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut cred = libc::ucred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `cred` and `len` are valid for the call and `len` is its size.
        let r = unsafe {
            libc::getsockopt(
                s.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&raw mut cred).cast(),
                &mut len,
            )
        };
        (r == 0).then_some(cred.uid)
    }
}

/// Called from the accept loop only: `getpwuid` and `getgrnam` are not thread-safe.
fn in_admin_group(uid: libc::uid_t) -> bool {
    // SAFETY: the returned structs are read before the next call to either function.
    unsafe {
        let pw = libc::getpwuid(uid);
        if pw.is_null() {
            return false;
        }
        let (name, gid) = (CStr::from_ptr((*pw).pw_name).to_owned(), (*pw).pw_gid);
        for g in ADMIN_GROUPS {
            let gr = libc::getgrnam(g.as_ptr());
            if gr.is_null() {
                continue;
            }
            if (*gr).gr_gid == gid {
                return true;
            }
            let mut m = (*gr).gr_mem;
            while !m.is_null() && !(*m).is_null() {
                if CStr::from_ptr(*m) == name.as_c_str() {
                    return true;
                }
                m = m.add(1);
            }
        }
        false
    }
}

pub fn allowed(s: &UnixStream) -> bool {
    let Some(uid) = peer_uid(s) else { return false };
    // SAFETY: geteuid has no preconditions.
    uid == 0 || uid == unsafe { libc::geteuid() } || in_admin_group(uid)
}
