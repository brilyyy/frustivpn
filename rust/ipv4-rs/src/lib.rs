//! C ABI for `reference/src/shim_ipv4.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

use std::ffi::c_char;

mod __rust_anything_c_abi {
    use std::ffi::{CStr, c_char};

    /// A `const char *` argument as bytes; `None` for `NULL`.
    pub(super) fn c_str<'a>(ptr: *const c_char) -> Option<&'a [u8]> {
        if ptr.is_null() {
            return None;
        }

        // SAFETY: the C API takes NUL-terminated strings that stay valid for the call;
        // NULL is handled above.
        Some(unsafe { CStr::from_ptr(ptr) }.to_bytes())
    }

    /// A `const` byte pointer and its length as a slice; empty for `NULL` or a zero length.
    pub(super) fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return &[];
        }

        // SAFETY: the C API passes `len` readable bytes at `ptr` that stay valid for the call;
        // NULL and lengths above `isize::MAX` are handled above.
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }

    /// A writable byte pointer and its size as a slice; empty for `NULL` or a zero size.
    pub(super) fn bytes_mut<'a>(ptr: *mut u8, len: usize) -> &'a mut [u8] {
        if ptr.is_null() || len == 0 || len > isize::MAX as usize {
            return &mut [];
        }

        // SAFETY: the C API passes `len` writable bytes at `ptr`, used by nothing else during the
        // call; NULL and lengths above `isize::MAX` are handled above.
        unsafe { std::slice::from_raw_parts_mut(ptr, len) }
    }

    /// A pointer to one value as a reference; `None` for `NULL`.
    pub(super) fn out<'a, T>(ptr: *mut T) -> Option<&'a mut T> {
        // SAFETY: the C API passes NULL or a valid, aligned pointer used by nothing else
        // during the call.
        unsafe { ptr.as_mut() }
    }

    /// A C length as `usize`; a negative length is zero.
    pub(super) fn len<T: TryInto<usize>>(n: T) -> usize {
        n.try_into().unwrap_or(0)
    }
}

/// `int shim_err_ipv4_str(int code, unsigned char *out, size_t out_len)` (`reference/src/shim_ipv4.c:126`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_err_ipv4_str(
    code: std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_err_ipv4_str(
        code,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_err_ipv4_str` as `rust_anything_shim_err_ipv4_str`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_err_ipv4_str(
    code: std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_err_ipv4_str(
        code,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_show_route(unsigned int dest, unsigned int mask, unsigned int gtw, int has_gateway, const char *iface, unsigned char *out, size_t out_len)` (`reference/src/shim_ipv4.c:135`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_show_route(
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    has_gateway: std::ffi::c_int,
    iface: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_show_route(
        dest,
        mask,
        gtw,
        has_gateway,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_show_route` as `rust_anything_shim_show_route`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_show_route(
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    has_gateway: std::ffi::c_int,
    iface: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_show_route(
        dest,
        mask,
        gtw,
        has_gateway,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_get_route_netstat(const char *table, unsigned int dest, unsigned int mask, unsigned int gtw, int metric, const char *iface, unsigned int *odest, unsigned int *omask, unsigned int *ogtw, int *oflags, int *ometric, unsigned int *omtu, unsigned int *owindow, int *oirtt, unsigned char *out, size_t out_len, int *iface_len)` (`reference/src/shim_ipv4.c:183`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_get_route_netstat(
    table: *const c_char,
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    metric: std::ffi::c_int,
    iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    ometric: *mut std::ffi::c_int,
    omtu: *mut std::ffi::c_uint,
    owindow: *mut std::ffi::c_uint,
    oirtt: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_get_route_netstat(
        crate::__rust_anything_c_abi::c_str(table),
        dest,
        mask,
        gtw,
        metric,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(ometric),
        crate::__rust_anything_c_abi::out(omtu),
        crate::__rust_anything_c_abi::out(owindow),
        crate::__rust_anything_c_abi::out(oirtt),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `shim_get_route_netstat` as `rust_anything_shim_get_route_netstat`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_get_route_netstat(
    table: *const c_char,
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    metric: std::ffi::c_int,
    iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    ometric: *mut std::ffi::c_int,
    omtu: *mut std::ffi::c_uint,
    owindow: *mut std::ffi::c_uint,
    oirtt: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_get_route_netstat(
        crate::__rust_anything_c_abi::c_str(table),
        dest,
        mask,
        gtw,
        metric,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(ometric),
        crate::__rust_anything_c_abi::out(omtu),
        crate::__rust_anything_c_abi::out(owindow),
        crate::__rust_anything_c_abi::out(oirtt),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `int shim_get_route_proc(const char *table, unsigned int dest, unsigned int mask, unsigned int gtw, int metric, const char *iface, unsigned int *odest, unsigned int *omask, unsigned int *ogtw, int *oflags, int *ometric, unsigned int *omtu, unsigned int *owindow, int *oirtt, unsigned char *out, size_t out_len, int *iface_len)` (`reference/src/shim_ipv4.c:194`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_get_route_proc(
    table: *const c_char,
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    metric: std::ffi::c_int,
    iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    ometric: *mut std::ffi::c_int,
    omtu: *mut std::ffi::c_uint,
    owindow: *mut std::ffi::c_uint,
    oirtt: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_get_route_proc(
        crate::__rust_anything_c_abi::c_str(table),
        dest,
        mask,
        gtw,
        metric,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(ometric),
        crate::__rust_anything_c_abi::out(omtu),
        crate::__rust_anything_c_abi::out(owindow),
        crate::__rust_anything_c_abi::out(oirtt),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `shim_get_route_proc` as `rust_anything_shim_get_route_proc`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_get_route_proc(
    table: *const c_char,
    dest: std::ffi::c_uint,
    mask: std::ffi::c_uint,
    gtw: std::ffi::c_uint,
    metric: std::ffi::c_int,
    iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    ometric: *mut std::ffi::c_int,
    omtu: *mut std::ffi::c_uint,
    owindow: *mut std::ffi::c_uint,
    oirtt: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_get_route_proc(
        crate::__rust_anything_c_abi::c_str(table),
        dest,
        mask,
        gtw,
        metric,
        crate::__rust_anything_c_abi::c_str(iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(ometric),
        crate::__rust_anything_c_abi::out(omtu),
        crate::__rust_anything_c_abi::out(owindow),
        crate::__rust_anything_c_abi::out(oirtt),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `int shim_add_text_route(const char *ipparam, const char *dest, const char *mask, const char *gw, unsigned char *out, size_t out_len)` (`reference/src/shim_ipv4.c:206`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_add_text_route(
    ipparam: *const c_char,
    dest: *const c_char,
    mask: *const c_char,
    gw: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_add_text_route(
        crate::__rust_anything_c_abi::c_str(ipparam),
        crate::__rust_anything_c_abi::c_str(dest),
        crate::__rust_anything_c_abi::c_str(mask),
        crate::__rust_anything_c_abi::c_str(gw),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_add_text_route` as `rust_anything_shim_add_text_route`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_add_text_route(
    ipparam: *const c_char,
    dest: *const c_char,
    mask: *const c_char,
    gw: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_add_text_route(
        crate::__rust_anything_c_abi::c_str(ipparam),
        crate::__rust_anything_c_abi::c_str(dest),
        crate::__rust_anything_c_abi::c_str(mask),
        crate::__rust_anything_c_abi::c_str(gw),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_add_split_route(int count, const char *dest, const char *mask, const char *gateway, const char *ppp_iface, unsigned int *odest, unsigned int *omask, unsigned int *ogtw, int *oflags, int *new_count, unsigned char *out, size_t out_len, int *iface_len)` (`reference/src/shim_ipv4.c:225`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_add_split_route(
    count: std::ffi::c_int,
    dest: *const c_char,
    mask: *const c_char,
    gateway: *const c_char,
    ppp_iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    new_count: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_add_split_route(
        count,
        crate::__rust_anything_c_abi::c_str(dest),
        crate::__rust_anything_c_abi::c_str(mask),
        crate::__rust_anything_c_abi::c_str(gateway),
        crate::__rust_anything_c_abi::c_str(ppp_iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(new_count),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `shim_add_split_route` as `rust_anything_shim_add_split_route`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_add_split_route(
    count: std::ffi::c_int,
    dest: *const c_char,
    mask: *const c_char,
    gateway: *const c_char,
    ppp_iface: *const c_char,
    odest: *mut std::ffi::c_uint,
    omask: *mut std::ffi::c_uint,
    ogtw: *mut std::ffi::c_uint,
    oflags: *mut std::ffi::c_int,
    new_count: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    iface_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_add_split_route(
        count,
        crate::__rust_anything_c_abi::c_str(dest),
        crate::__rust_anything_c_abi::c_str(mask),
        crate::__rust_anything_c_abi::c_str(gateway),
        crate::__rust_anything_c_abi::c_str(ppp_iface),
        crate::__rust_anything_c_abi::out(odest),
        crate::__rust_anything_c_abi::out(omask),
        crate::__rust_anything_c_abi::out(ogtw),
        crate::__rust_anything_c_abi::out(oflags),
        crate::__rust_anything_c_abi::out(new_count),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(iface_len),
    )
}

/// `int shim_resolv_add(const unsigned char *content, size_t content_len, unsigned int ns1, unsigned int ns2, const char *dns_suffix, int *ns1_was, int *ns2_was, int *suffix_was, unsigned char *out, size_t out_len, int *out_n)` (`reference/src/shim_ipv4.c:305`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_resolv_add(
    content: *const std::ffi::c_uchar,
    content_len: usize,
    ns1: std::ffi::c_uint,
    ns2: std::ffi::c_uint,
    dns_suffix: *const c_char,
    ns1_was: *mut std::ffi::c_int,
    ns2_was: *mut std::ffi::c_int,
    suffix_was: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    out_n: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_resolv_add(
        crate::__rust_anything_c_abi::bytes(
            content.cast::<u8>(),
            crate::__rust_anything_c_abi::len(content_len),
        ),
        ns1,
        ns2,
        crate::__rust_anything_c_abi::c_str(dns_suffix),
        crate::__rust_anything_c_abi::out(ns1_was),
        crate::__rust_anything_c_abi::out(ns2_was),
        crate::__rust_anything_c_abi::out(suffix_was),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(out_n),
    )
}

/// `shim_resolv_add` as `rust_anything_shim_resolv_add`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_resolv_add(
    content: *const std::ffi::c_uchar,
    content_len: usize,
    ns1: std::ffi::c_uint,
    ns2: std::ffi::c_uint,
    dns_suffix: *const c_char,
    ns1_was: *mut std::ffi::c_int,
    ns2_was: *mut std::ffi::c_int,
    suffix_was: *mut std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    out_n: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_resolv_add(
        crate::__rust_anything_c_abi::bytes(
            content.cast::<u8>(),
            crate::__rust_anything_c_abi::len(content_len),
        ),
        ns1,
        ns2,
        crate::__rust_anything_c_abi::c_str(dns_suffix),
        crate::__rust_anything_c_abi::out(ns1_was),
        crate::__rust_anything_c_abi::out(ns2_was),
        crate::__rust_anything_c_abi::out(suffix_was),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(out_n),
    )
}

/// `int shim_resolv_del(const unsigned char *content, size_t content_len, unsigned int ns1, unsigned int ns2, const char *dns_suffix, int ns1_was, int ns2_was, int suffix_was, unsigned char *out, size_t out_len, int *out_n)` (`reference/src/shim_ipv4.c:332`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_resolv_del(
    content: *const std::ffi::c_uchar,
    content_len: usize,
    ns1: std::ffi::c_uint,
    ns2: std::ffi::c_uint,
    dns_suffix: *const c_char,
    ns1_was: std::ffi::c_int,
    ns2_was: std::ffi::c_int,
    suffix_was: std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    out_n: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_resolv_del(
        crate::__rust_anything_c_abi::bytes(
            content.cast::<u8>(),
            crate::__rust_anything_c_abi::len(content_len),
        ),
        ns1,
        ns2,
        crate::__rust_anything_c_abi::c_str(dns_suffix),
        ns1_was,
        ns2_was,
        suffix_was,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(out_n),
    )
}

/// `shim_resolv_del` as `rust_anything_shim_resolv_del`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_resolv_del(
    content: *const std::ffi::c_uchar,
    content_len: usize,
    ns1: std::ffi::c_uint,
    ns2: std::ffi::c_uint,
    dns_suffix: *const c_char,
    ns1_was: std::ffi::c_int,
    ns2_was: std::ffi::c_int,
    suffix_was: std::ffi::c_int,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    out_n: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_resolv_del(
        crate::__rust_anything_c_abi::bytes(
            content.cast::<u8>(),
            crate::__rust_anything_c_abi::len(content_len),
        ),
        ns1,
        ns2,
        crate::__rust_anything_c_abi::c_str(dns_suffix),
        ns1_was,
        ns2_was,
        suffix_was,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(out_n),
    )
}
