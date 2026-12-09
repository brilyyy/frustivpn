//! C ABI for `reference/src/shim_http.c`: drop-in replacements with the original names and signatures, generated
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

/// `int shim_url_encode(const char *s, unsigned char *out, size_t out_len)` (`reference/src/shim_http.c:127`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_url_encode(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_url_encode(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_url_encode` as `rust_anything_shim_url_encode`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_url_encode(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_url_encode(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_find_header(const unsigned char *res, size_t res_len, const char *header)` (`reference/src/shim_http.c:141`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_find_header(
    res: *const std::ffi::c_uchar,
    res_len: usize,
    header: *const c_char,
) -> std::ffi::c_int {
    port::shim_find_header(
        crate::__rust_anything_c_abi::bytes(
            res.cast::<u8>(),
            crate::__rust_anything_c_abi::len(res_len),
        ),
        crate::__rust_anything_c_abi::c_str(header),
    )
}

/// `shim_find_header` as `rust_anything_shim_find_header`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_find_header(
    res: *const std::ffi::c_uchar,
    res_len: usize,
    header: *const c_char,
) -> std::ffi::c_int {
    port::shim_find_header(
        crate::__rust_anything_c_abi::bytes(
            res.cast::<u8>(),
            crate::__rust_anything_c_abi::len(res_len),
        ),
        crate::__rust_anything_c_abi::c_str(header),
    )
}

/// `int shim_get_value_from_response(const char *buf, const char *key, unsigned char *out, size_t out_len)` (`reference/src/shim_http.c:155`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_get_value_from_response(
    buf: *const c_char,
    key: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_get_value_from_response(
        crate::__rust_anything_c_abi::c_str(buf),
        crate::__rust_anything_c_abi::c_str(key),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_get_value_from_response` as `rust_anything_shim_get_value_from_response`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_get_value_from_response(
    buf: *const c_char,
    key: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_get_value_from_response(
        crate::__rust_anything_c_abi::c_str(buf),
        crate::__rust_anything_c_abi::c_str(key),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_get_action_url(const char *buf, const char *key, unsigned char *out, size_t out_len)` (`reference/src/shim_http.c:166`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_get_action_url(
    buf: *const c_char,
    key: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_get_action_url(
        crate::__rust_anything_c_abi::c_str(buf),
        crate::__rust_anything_c_abi::c_str(key),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_get_action_url` as `rust_anything_shim_get_action_url`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_get_action_url(
    buf: *const c_char,
    key: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_get_action_url(
        crate::__rust_anything_c_abi::c_str(buf),
        crate::__rust_anything_c_abi::c_str(key),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_auth_set_cookie(const char *line, unsigned char *out, size_t out_len)` (`reference/src/shim_http.c:178`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_auth_set_cookie(
    line: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_auth_set_cookie(
        crate::__rust_anything_c_abi::c_str(line),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_auth_set_cookie` as `rust_anything_shim_auth_set_cookie`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_auth_set_cookie(
    line: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_auth_set_cookie(
        crate::__rust_anything_c_abi::c_str(line),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_http_receive(const unsigned char *data, size_t data_len, size_t chunk, unsigned char *out, size_t out_len, int *resp_size)` (`reference/src/shim_http.c:191`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_http_receive(
    data: *const std::ffi::c_uchar,
    data_len: usize,
    chunk: usize,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    resp_size: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_http_receive(
        crate::__rust_anything_c_abi::bytes(
            data.cast::<u8>(),
            crate::__rust_anything_c_abi::len(data_len),
        ),
        chunk,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(resp_size),
    )
}

/// `shim_http_receive` as `rust_anything_shim_http_receive`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_http_receive(
    data: *const std::ffi::c_uchar,
    data_len: usize,
    chunk: usize,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    resp_size: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_http_receive(
        crate::__rust_anything_c_abi::bytes(
            data.cast::<u8>(),
            crate::__rust_anything_c_abi::len(data_len),
        ),
        chunk,
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(resp_size),
    )
}

/// `int shim_auth_log_in(const char *username, const char *password, const char *realm, const char *otp, const char *otp_prompt, const char *saml_id, const char *hostcheck, const char *check_vd, int no_ftm_push, const char *otp_reply, const unsigned char *responses, size_t responses_len, unsigned char *out_req, size_t out_req_len, unsigned char *out_prompt, size_t out_prompt_len, unsigned char *out_cookie, size_t out_cookie_len)` (`reference/src/shim_http.c:213`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_auth_log_in(
    username: *const c_char,
    password: *const c_char,
    realm: *const c_char,
    otp: *const c_char,
    otp_prompt: *const c_char,
    saml_id: *const c_char,
    hostcheck: *const c_char,
    check_vd: *const c_char,
    no_ftm_push: std::ffi::c_int,
    otp_reply: *const c_char,
    responses: *const std::ffi::c_uchar,
    responses_len: usize,
    out_req: *mut std::ffi::c_uchar,
    out_req_len: usize,
    out_prompt: *mut std::ffi::c_uchar,
    out_prompt_len: usize,
    out_cookie: *mut std::ffi::c_uchar,
    out_cookie_len: usize,
) -> std::ffi::c_int {
    port::shim_auth_log_in(
        crate::__rust_anything_c_abi::c_str(username),
        crate::__rust_anything_c_abi::c_str(password),
        crate::__rust_anything_c_abi::c_str(realm),
        crate::__rust_anything_c_abi::c_str(otp),
        crate::__rust_anything_c_abi::c_str(otp_prompt),
        crate::__rust_anything_c_abi::c_str(saml_id),
        crate::__rust_anything_c_abi::c_str(hostcheck),
        crate::__rust_anything_c_abi::c_str(check_vd),
        no_ftm_push,
        crate::__rust_anything_c_abi::c_str(otp_reply),
        crate::__rust_anything_c_abi::bytes(
            responses.cast::<u8>(),
            crate::__rust_anything_c_abi::len(responses_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_req.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_req_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_prompt.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_prompt_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_cookie.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_cookie_len),
        ),
    )
}

/// `shim_auth_log_in` as `rust_anything_shim_auth_log_in`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_auth_log_in(
    username: *const c_char,
    password: *const c_char,
    realm: *const c_char,
    otp: *const c_char,
    otp_prompt: *const c_char,
    saml_id: *const c_char,
    hostcheck: *const c_char,
    check_vd: *const c_char,
    no_ftm_push: std::ffi::c_int,
    otp_reply: *const c_char,
    responses: *const std::ffi::c_uchar,
    responses_len: usize,
    out_req: *mut std::ffi::c_uchar,
    out_req_len: usize,
    out_prompt: *mut std::ffi::c_uchar,
    out_prompt_len: usize,
    out_cookie: *mut std::ffi::c_uchar,
    out_cookie_len: usize,
) -> std::ffi::c_int {
    port::shim_auth_log_in(
        crate::__rust_anything_c_abi::c_str(username),
        crate::__rust_anything_c_abi::c_str(password),
        crate::__rust_anything_c_abi::c_str(realm),
        crate::__rust_anything_c_abi::c_str(otp),
        crate::__rust_anything_c_abi::c_str(otp_prompt),
        crate::__rust_anything_c_abi::c_str(saml_id),
        crate::__rust_anything_c_abi::c_str(hostcheck),
        crate::__rust_anything_c_abi::c_str(check_vd),
        no_ftm_push,
        crate::__rust_anything_c_abi::c_str(otp_reply),
        crate::__rust_anything_c_abi::bytes(
            responses.cast::<u8>(),
            crate::__rust_anything_c_abi::len(responses_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_req.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_req_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_prompt.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_prompt_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out_cookie.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_cookie_len),
        ),
    )
}

/// `int shim_parse_xml_config(const char *buffer, unsigned char *out, size_t out_len)` (`reference/src/shim_http.c:253`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_parse_xml_config(
    buffer: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_parse_xml_config(
        crate::__rust_anything_c_abi::c_str(buffer),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_parse_xml_config` as `rust_anything_shim_parse_xml_config`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_parse_xml_config(
    buffer: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_parse_xml_config(
        crate::__rust_anything_c_abi::c_str(buffer),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}
