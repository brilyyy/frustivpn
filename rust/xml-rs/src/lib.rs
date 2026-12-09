//! C ABI for `reference/src/xml.c`: drop-in replacements with the original names and signatures, generated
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
}

/// `const char *xml_find(char t, const char *needle, const char *buf, int nest)` (`reference/src/xml.c:39`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn xml_find(
    t: std::ffi::c_char,
    needle: *const c_char,
    buf: *const c_char,
    nest: std::ffi::c_int,
) -> *mut std::ffi::c_char {
    match port::xml_find(
        t,
        crate::__rust_anything_c_abi::c_str(needle),
        crate::__rust_anything_c_abi::c_str(buf),
        nest,
    ) {
        Some(offset) => needle.cast_mut().cast::<u8>().wrapping_add(offset).cast(),
        None => std::ptr::null_mut::<std::ffi::c_char>(),
    }
}

/// `xml_find` as `rust_anything_xml_find`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_xml_find(
    t: std::ffi::c_char,
    needle: *const c_char,
    buf: *const c_char,
    nest: std::ffi::c_int,
) -> *mut std::ffi::c_char {
    match port::xml_find(
        t,
        crate::__rust_anything_c_abi::c_str(needle),
        crate::__rust_anything_c_abi::c_str(buf),
        nest,
    ) {
        Some(offset) => needle.cast_mut().cast::<u8>().wrapping_add(offset).cast(),
        None => std::ptr::null_mut::<std::ffi::c_char>(),
    }
}
