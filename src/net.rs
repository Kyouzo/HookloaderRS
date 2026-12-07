//! WinHTTP downloads and the two-stage file-shelf fetch.
//!
//! The JSON is read with a targeted scan rather than a full parser: the only
//! values that matter are `ok` and `download_url`.

use std::ffi::{CStr, c_void};
use std::fmt;
use std::fs::File;
use std::io::Write;
use std::path::Path;

type Session = *mut c_void;

const WINHTTP_ACCESS_TYPE_DEFAULT_PROXY: u32 = 0;
const WINHTTP_FLAG_SECURE: u32 = 0x0080_0000;
const WINHTTP_QUERY_STATUS_CODE: u32 = 19;
const WINHTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;
const HTTP_STATUS_OK: u32 = 200;
const HTTP_STATUS_PARTIAL: u32 = 206;

#[link(name = "winhttp")]
unsafe extern "system" {
    fn WinHttpOpen(
        agent: *const u16,
        access_type: u32,
        proxy: *const u16,
        proxy_bypass: *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpConnect(
        session: *mut c_void,
        server: *const u16,
        port: u16,
        reserved: u32,
    ) -> *mut c_void;
    fn WinHttpOpenRequest(
        connect: *mut c_void,
        verb: *const u16,
        object: *const u16,
        version: *const u16,
        referrer: *const u16,
        accept_types: *const *const u16,
        flags: u32,
    ) -> *mut c_void;
    fn WinHttpSendRequest(
        request: *mut c_void,
        headers: *const u16,
        headers_length: u32,
        optional: *const c_void,
        optional_length: u32,
        total_length: u32,
        context: usize,
    ) -> i32;
    fn WinHttpReceiveResponse(request: *mut c_void, reserved: *mut c_void) -> i32;
    fn WinHttpQueryHeaders(
        request: *mut c_void,
        info_level: u32,
        name: *const u16,
        buffer: *mut c_void,
        buffer_length: *mut u32,
        index: *mut u32,
    ) -> i32;
    fn WinHttpReadData(
        request: *mut c_void,
        buffer: *mut c_void,
        bytes_to_read: u32,
        bytes_read: *mut u32,
    ) -> i32;
    fn WinHttpSetTimeouts(
        session: *mut c_void,
        resolve: i32,
        connect: i32,
        send: i32,
        receive: i32,
    ) -> i32;
    fn WinHttpCloseHandle(handle: *mut c_void) -> i32;
}

#[derive(Debug)]
pub enum NetError {
    Url(String),
    WinHttp(&'static str, u32),
    HttpStatus(u32),
    Io(std::io::Error),
    Api(&'static str),
    /// The server answered but the payload had no usable download URL.
    MissingUrl,
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Url(url) => write!(f, "unsupported URL: {url}"),
            NetError::WinHttp(call, code) => write!(f, "{call} failed (error {code})"),
            NetError::HttpStatus(code) => write!(f, "server returned HTTP {code}"),
            NetError::Io(error) => write!(f, "I/O error: {error}"),
            NetError::Api(reason) => write!(f, "file shelf rejected the request: {reason}"),
            NetError::MissingUrl => f.write_str("response carried no download_url"),
        }
    }
}

impl std::error::Error for NetError {}

impl From<std::io::Error> for NetError {
    fn from(error: std::io::Error) -> Self {
        NetError::Io(error)
    }
}

/// RAII wrapper so every WinHTTP handle is closed on each error path.
struct Http(Session);

impl Drop for Http {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle came from WinHTTP and is closed exactly once.
            unsafe {
                WinHttpCloseHandle(self.0);
            }
        }
    }
}

struct UrlParts<'a> {
    secure: bool,
    host: &'a str,
    port: u16,
    path: &'a str,
}

fn split_url(url: &str) -> Result<UrlParts<'_>, NetError> {
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(NetError::Url(url.to_string()));
    };

    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(NetError::Url(url.to_string()));
    }

    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => {
            let port = port
                .parse::<u16>()
                .map_err(|_| NetError::Url(url.to_string()))?;
            (host, port)
        }
        None => (authority, if secure { 443 } else { 80 }),
    };

    Ok(UrlParts {
        secure,
        host,
        port,
        path,
    })
}

fn last_error() -> u32 {
    // SAFETY: no preconditions.
    unsafe { crate::sys::GetLastError() }
}

fn response_status(request: Session) -> Result<u32, NetError> {
    let mut code: u32 = 0;
    let mut length = std::mem::size_of::<u32>() as u32;
    // SAFETY: buffer and length describe the same u32.
    let ok = unsafe {
        WinHttpQueryHeaders(
            request,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            &mut code as *mut u32 as *mut c_void,
            &mut length,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return Err(NetError::WinHttp("WinHttpQueryHeaders", last_error()));
    }
    Ok(code)
}

/// Performs a GET and streams the body into `sink`.
fn get(url: &str, sink: &mut dyn FnMut(&[u8]) -> Result<(), NetError>) -> Result<(), NetError> {
    let parts = split_url(url)?;

    let agent = crate::sys::wide("zynxlc/1.0");
    // SAFETY: every handle is owned by an `Http` guard and NUL-terminated strings live long enough.
    unsafe {
        let session = Http(WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            std::ptr::null(),
            std::ptr::null(),
            0,
        ));
        if session.0.is_null() {
            return Err(NetError::WinHttp("WinHttpOpen", last_error()));
        }
        WinHttpSetTimeouts(session.0, 30_000, 30_000, 60_000, 300_000);

        let host = crate::sys::wide(parts.host);
        let connect = Http(WinHttpConnect(session.0, host.as_ptr(), parts.port, 0));
        if connect.0.is_null() {
            return Err(NetError::WinHttp("WinHttpConnect", last_error()));
        }

        let verb = crate::sys::wide("GET");
        let path = crate::sys::wide(parts.path);
        let flags = if parts.secure { WINHTTP_FLAG_SECURE } else { 0 };
        let request = Http(WinHttpOpenRequest(
            connect.0,
            verb.as_ptr(),
            path.as_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            flags,
        ));
        if request.0.is_null() {
            return Err(NetError::WinHttp("WinHttpOpenRequest", last_error()));
        }

        if WinHttpSendRequest(
            request.0,
            std::ptr::null(),
            u32::MAX,
            std::ptr::null(),
            0,
            0,
            0,
        ) == 0
        {
            return Err(NetError::WinHttp("WinHttpSendRequest", last_error()));
        }
        if WinHttpReceiveResponse(request.0, std::ptr::null_mut()) == 0 {
            return Err(NetError::WinHttp("WinHttpReceiveResponse", last_error()));
        }

        let status = response_status(request.0)?;
        if status != HTTP_STATUS_OK && status != HTTP_STATUS_PARTIAL {
            return Err(NetError::HttpStatus(status));
        }

        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let mut read: u32 = 0;
            let ok = WinHttpReadData(
                request.0,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut read,
            );
            if ok == 0 {
                return Err(NetError::WinHttp("WinHttpReadData", last_error()));
            }
            if read == 0 {
                return Ok(());
            }
            sink(&buffer[..read as usize])?;
        }
    }
}

fn get_bytes(url: &str) -> Result<Vec<u8>, NetError> {
    let mut body = Vec::new();
    get(url, &mut |chunk| {
        body.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(body)
}

/// Downloads `url` to `output`. A partial or failed transfer removes the file
/// so a stale payload can never be mapped.
pub fn download_to(url: &str, output: &Path) -> Result<(), NetError> {
    let mut file = File::create(output)?;
    let result = get(url, &mut |chunk| {
        file.write_all(chunk)?;
        Ok(())
    });

    match result {
        Ok(()) => Ok(()),
        Err(error) => {
            drop(file);
            let _ = std::fs::remove_file(output);
            Err(error)
        }
    }
}

/// Fetches `filename` from the file-shelf API, then downloads the signed URL it returns.
pub fn download_release(api_base: &str, filename: &str, output: &Path) -> Result<(), NetError> {
    let api_url = format!(
        "{}/api/files/by-name/{}",
        api_base.trim_end_matches('/'),
        percent_encode(filename)
    );

    let body = get_bytes(&api_url)?;
    let text = String::from_utf8_lossy(&body);

    match json_bool(&text, "ok") {
        Some(true) => {}
        Some(false) => return Err(NetError::Api("ok=false")),
        None => return Err(NetError::Api("no ok field")),
    }

    let download_url = json_string(&text, "download_url").ok_or(NetError::MissingUrl)?;
    download_to(&download_url, output)
}

fn percent_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

fn json_bool(document: &str, key: &str) -> Option<bool> {
    let pattern = format!("\"{key}\"");
    let start = document.find(&pattern)? + pattern.len();
    let rest = document[start..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_string(document: &str, key: &str) -> Option<String> {
    let pattern = format!("\"{key}\"");
    let start = document.find(&pattern)? + pattern.len();
    let rest = document[start..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    let rest = rest.strip_prefix('"')?;

    let mut value = String::new();
    let mut chars = rest.chars();
    while let Some(character) = chars.next() {
        match character {
            '"' => return Some(value),
            '\\' => match chars.next()? {
                '"' => value.push('"'),
                '\\' => value.push('\\'),
                '/' => value.push('/'),
                'b' => value.push('\u{8}'),
                'f' => value.push('\u{c}'),
                'n' => value.push('\n'),
                'r' => value.push('\r'),
                't' => value.push('\t'),
                'u' => value.push(decode_u_escape(&mut chars)?),
                _ => return None,
            },
            other => value.push(other),
        }
    }
    None
}

/// Decodes a `\uXXXX` escape (with surrogate pairs) starting after the `u`.
fn decode_u_escape(chars: &mut std::str::Chars<'_>) -> Option<char> {
    let first = read_hex4(chars)?;
    if (0xD800..0xDC00).contains(&first) {
        if chars.next()? != '\\' || chars.next()? != 'u' {
            return None;
        }
        let second = read_hex4(chars)?;
        if !(0xDC00..0xE000).contains(&second) {
            return None;
        }
        let code = 0x1_0000 + ((first as u32 - 0xD800) << 10) + (second as u32 - 0xDC00);
        char::from_u32(code)
    } else {
        char::from_u32(first as u32)
    }
}

fn read_hex4(chars: &mut std::str::Chars<'_>) -> Option<u16> {
    let mut value: u16 = 0;
    for _ in 0..4 {
        value = value * 16 + chars.next()?.to_digit(16)? as u16;
    }
    Some(value)
}

/// Kept so the compiler does not warn about the unused C string import on some
/// feature combinations; also handy when debugging a URL by hand.
#[allow(dead_code)]
fn debug_cstr(value: &CStr) -> String {
    value.to_string_lossy().into_owned()
}
