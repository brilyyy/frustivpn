//! The Rust port of `reference/src/shim_http_server.c`: safe Rust; `lib.rs` exports each function under its C name.
//!
//! Replace each `unimplemented!` with the port of the C function. C has no error channel:
//! return what the C code returns, and never panic (a panic aborts at the C boundary).

#![forbid(unsafe_code)]

const MAX_SAML_SESSION_ID_LENGTH: usize = 1024;
const BAD_REDIRECT: &str =
    "Invalid redirect response from Fortinet server. VPN could not be established.";
const BAD_FORMAT: &str =
    "Invalid formatting of Fortinet server redirect response. VPN could not be established.";
const BAD_ID: &str =
    "Invalid SAML session id received from Fortinet server. VPN could not be established.";
const OK_MSG: &str = "SAML session id received from Fortinet server. VPN will be established...<br>\r\n\
You may close this browser tab now.<br>\r\n\
<script>\r\n\
window.setTimeout(() => { window.close(); }, 5000);\r\n\
document.write(\"<br>This window will close automatically in 5 seconds.\");\r\n\
</script>\r\n";

/// What `process_request` decided: its return value (0 ok, -1 rejected), the `log_error` line it
/// printed (if any), the bytes left in the session-id array (written even for a rejected id), and
/// the HTTP response for the browser.
#[derive(Debug, PartialEq, Eq)]
pub struct Processed {
    pub result: i32,
    pub error: Option<&'static str>,
    pub id: Vec<u8>,
    pub response: Vec<u8>,
}

/// `send_status_response`: header and body as the C writes them.
pub fn status_response(user_message: &str) -> Vec<u8> {
    let body = format!("<!DOCTYPE html>\r\n<html><body>\r\n{user_message}</body></html>\r\n");
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), body.as_bytes()].concat()
}

/// `process_request` after the read: `req` is what `read` returned (the C buffer holds 1023 bytes).
pub fn process_request(req: &[u8]) -> Processed {
    // The C string ends at the first NUL (strncmp/strsep/strlen), or at the end of what was read.
    let req = &req[..req.len().min(1023)];
    let req = &req[..req.iter().position(|&c| c == 0).unwrap_or(req.len())];
    let rej = |error: &'static str, msg: &str, id: Vec<u8>| Processed {
        result: -1,
        error: Some(error),
        id,
        response: status_response(msg),
    };
    let Some(rest) = req.strip_prefix(b"GET /?id=") else {
        return rej("Bad request", BAD_REDIRECT, vec![]);
    };
    // strsep: no delimiter before the end of the string leaves next_token NULL.
    let Some(end) = rest.iter().position(|c| b" &\r\n".contains(c)) else {
        return rej("Bad request format", BAD_FORMAT, vec![]);
    };
    let id = &rest[..end];
    if id.is_empty() || id.len() >= MAX_SAML_SESSION_ID_LENGTH {
        return rej("Bad request id", BAD_ID, vec![]);
    }
    // The C copies the id before validating it, so a rejected id stays in the array.
    if !id.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-') {
        return rej("Invalid id format", BAD_ID, id.to_vec());
    }
    Processed {
        result: 0,
        error: None,
        id: id.to_vec(),
        response: status_response(OK_MSG),
    }
}

/// Port of `int shim_process_request(const unsigned char *req, size_t req_len, unsigned char *id_out, size_t id_len, unsigned char *resp_out, size_t resp_len)` (`reference/src/shim_http_server.c:13`).
///
/// `req`: the bytes the C code reads, as long as its length parameter says.
///
/// `id_out`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
///
/// `resp_out`: the buffer the C code writes, as long as its size parameter says (a negative size is empty).
pub fn shim_process_request(req: &[u8], id_out: &mut [u8], resp_out: &mut [u8]) -> std::ffi::c_int {
    let p = process_request(req);
    id_out.fill(0);
    resp_out.fill(0);
    // The C shim's response buffer is 4096 bytes; ours are far smaller.
    let n = p.id.len().min(id_out.len());
    id_out[..n].copy_from_slice(&p.id[..n]);
    let n = p.response.len().min(resp_out.len());
    resp_out[..n].copy_from_slice(&p.response[..n]);
    p.result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ok_and_rejects() {
        let p = process_request(b"GET /?id=ab-1 HTTP/1.1\r\n");
        assert_eq!((p.result, p.id.as_slice()), (0, &b"ab-1"[..]));
        assert_eq!(
            process_request(b"GET /?id=abc").error,
            Some("Bad request format")
        );
        assert_eq!(
            process_request(b"GET /?id= x").error,
            Some("Bad request id")
        );
        let p = process_request(b"GET /?id=a_b&x HTTP");
        assert_eq!(
            (p.error, p.id.as_slice()),
            (Some("Invalid id format"), &b"a_b"[..])
        );
        assert_eq!(process_request(b"").error, Some("Bad request"));
    }
}
