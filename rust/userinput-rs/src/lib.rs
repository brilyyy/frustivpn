//! C ABI for `reference/src/shim_userinput.c`: drop-in replacements with the original names and signatures, generated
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

/// `int shim_uri_escape(const char *s, unsigned char *out, size_t out_len)` (`reference/src/shim_userinput.c:6`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_uri_escape(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_uri_escape(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_uri_escape` as `rust_anything_shim_uri_escape`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_uri_escape(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_uri_escape(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_uri_unescape(const char *s, unsigned char *out, size_t out_len)` (`reference/src/shim_userinput.c:23`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_uri_unescape(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_uri_unescape(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `shim_uri_unescape` as `rust_anything_shim_uri_unescape`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_uri_unescape(
    s: *const c_char,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
) -> std::ffi::c_int {
    port::shim_uri_unescape(
        crate::__rust_anything_c_abi::c_str(s),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
    )
}

/// `int shim_pinentry_parse(const unsigned char *line, size_t line_len, unsigned char *out, size_t out_len, int *str_len)` (`reference/src/shim_userinput.c:41`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn shim_pinentry_parse(
    line: *const std::ffi::c_uchar,
    line_len: usize,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    str_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_pinentry_parse(
        crate::__rust_anything_c_abi::bytes(
            line.cast::<u8>(),
            crate::__rust_anything_c_abi::len(line_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(str_len),
    )
}

/// `shim_pinentry_parse` as `rust_anything_shim_pinentry_parse`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_shim_pinentry_parse(
    line: *const std::ffi::c_uchar,
    line_len: usize,
    out: *mut std::ffi::c_uchar,
    out_len: usize,
    str_len: *mut std::ffi::c_int,
) -> std::ffi::c_int {
    port::shim_pinentry_parse(
        crate::__rust_anything_c_abi::bytes(
            line.cast::<u8>(),
            crate::__rust_anything_c_abi::len(line_len),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            out.cast::<u8>(),
            crate::__rust_anything_c_abi::len(out_len),
        ),
        crate::__rust_anything_c_abi::out(str_len),
    )
}
