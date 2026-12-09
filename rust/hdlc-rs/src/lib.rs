//! C ABI for `reference/src/hdlc.c`: drop-in replacements with the original names and signatures, generated
//! by rust-anything from `rust-anything.json`. All of the crate's `unsafe` code lives in this file.

pub mod port;

mod __rust_anything_c_abi {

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

    /// A C length as `usize`; a negative length is zero.
    pub(super) fn len<T: TryInto<usize>>(n: T) -> usize {
        n.try_into().unwrap_or(0)
    }
}

/// `ssize_t hdlc_encode(uint8_t *frame, size_t frmsize, const uint8_t *packet, size_t pktsize)` (`reference/src/hdlc.c:123`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn hdlc_encode(
    frame: *mut u8,
    frmsize: usize,
    packet: *const u8,
    pktsize: usize,
) -> isize {
    port::hdlc_encode(
        crate::__rust_anything_c_abi::bytes_mut(
            frame.cast::<u8>(),
            crate::__rust_anything_c_abi::len(frmsize),
        ),
        crate::__rust_anything_c_abi::bytes(
            packet.cast::<u8>(),
            crate::__rust_anything_c_abi::len(pktsize),
        ),
    )
}

/// `hdlc_encode` as `rust_anything_hdlc_encode`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_hdlc_encode(
    frame: *mut u8,
    frmsize: usize,
    packet: *const u8,
    pktsize: usize,
) -> isize {
    port::hdlc_encode(
        crate::__rust_anything_c_abi::bytes_mut(
            frame.cast::<u8>(),
            crate::__rust_anything_c_abi::len(frmsize),
        ),
        crate::__rust_anything_c_abi::bytes(
            packet.cast::<u8>(),
            crate::__rust_anything_c_abi::len(pktsize),
        ),
    )
}

/// `ssize_t hdlc_decode(const uint8_t *frame, size_t frmsize, uint8_t *packet, size_t pktsize)` (`reference/src/hdlc.c:241`).
#[cfg(not(feature = "shadow"))]
// SAFETY: exported under the C name it replaces: link it instead of the original object.
#[unsafe(no_mangle)]
pub extern "C" fn hdlc_decode(
    frame: *const u8,
    frmsize: usize,
    packet: *mut u8,
    pktsize: usize,
) -> isize {
    port::hdlc_decode(
        crate::__rust_anything_c_abi::bytes(
            frame.cast::<u8>(),
            crate::__rust_anything_c_abi::len(frmsize),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            packet.cast::<u8>(),
            crate::__rust_anything_c_abi::len(pktsize),
        ),
    )
}

/// `hdlc_decode` as `rust_anything_hdlc_decode`, for shadow builds beside the original.
// SAFETY: a name no C code defines.
#[unsafe(no_mangle)]
pub extern "C" fn rust_anything_hdlc_decode(
    frame: *const u8,
    frmsize: usize,
    packet: *mut u8,
    pktsize: usize,
) -> isize {
    port::hdlc_decode(
        crate::__rust_anything_c_abi::bytes(
            frame.cast::<u8>(),
            crate::__rust_anything_c_abi::len(frmsize),
        ),
        crate::__rust_anything_c_abi::bytes_mut(
            packet.cast::<u8>(),
            crate::__rust_anything_c_abi::len(pktsize),
        ),
    )
}
