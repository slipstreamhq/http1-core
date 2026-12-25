//! Pure sans-IO HTTP/1.1 wire codec, streaming response decoder, incremental
//! RFC 9112 chunked body decoder, server request-head parser, and header/query
//! helpers.

use alloc::{
    borrow::ToOwned,
    collections::BTreeMap,
    format,
    string::String,
    vec::Vec,
};
use core::fmt;

use crate::url::ParsedUrl;

/// Default maximum HTTP header block size (`64 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;

/// Maximum consecutive `1xx` interim responses skipped before failing.
pub const MAX_INTERIM_RESPONSES: usize = 4;

/// Maximum length of a single RFC 9112 chunk-size line (`4 KiB`).
pub const MAX_CHUNK_LINE_BYTES: usize = 4096;

/// Errors returned by HTTP/1.1 URL parsing, wire encoding, or wire decoding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Http1Error {
    /// Target URL was malformed or used an unsupported scheme.
    InvalidUrl(String),
    /// Outbound HTTP method, header name, or header value was invalid (for example CR/LF/NUL injection).
    InvalidRequest(String),
    /// Header or trailer section exceeded its configured byte limit.
    HeaderTooLarge {
        /// Configured ceiling in bytes.
        limit: usize,
    },
    /// Message body exceeded its configured byte limit.
    BodyTooLarge {
        /// Configured ceiling in bytes.
        limit: usize,
    },
    /// Wire framing violated RFC 9110 / RFC 9112 syntax or smuggling checks.
    Malformed(String),
    /// Input ended before a complete HTTP message was decoded.
    Incomplete,
}

impl fmt::Display for Http1Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(msg) => write!(f, "invalid HTTP URL: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid HTTP request: {msg}"),
            Self::HeaderTooLarge { limit } => {
                write!(f, "HTTP headers exceeded {limit} byte limit")
            }
            Self::BodyTooLarge { limit } => {
                write!(f, "HTTP body exceeded {limit} byte limit")
            }
            Self::Malformed(msg) => write!(f, "malformed HTTP/1.1 message: {msg}"),
            Self::Incomplete => f.write_str("incomplete HTTP/1.1 message"),
        }
    }
}

impl core::error::Error for Http1Error {}

/// Decoded wire HTTP/1.1 response produced by [`Http1ResponseDecoder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireHttpResponse {
    /// Numeric HTTP status code (for example `200`, `204`, `404`, `503`).
    pub status: u16,
    /// Lowercase response headers (duplicate headers joined with `", "`).
    pub headers: BTreeMap<String, String>,
    /// Decoded response payload bytes (always empty for `HEAD`, `204`, `304`, `101`).
    pub body: Vec<u8>,
}

impl WireHttpResponse {
    /// Case-insensitive header lookup against [`Self::headers`].
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        let lower = name.to_ascii_lowercase();
        self.headers.get(&lower).map(String::as_str)
    }

    /// Returns [`Self::body`] decoded as UTF-8 if valid UTF-8.
    #[inline]
    #[must_use]
    pub fn body_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.body).ok()
    }
}

/// Zero-copy parsed HTTP/1.1 server request head returned by [`parse_request_head`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpRequestHead<'a> {
    /// HTTP method (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, ...).
    pub method: &'a str,
    /// Raw origin-form request target including optional query string.
    pub raw_path: &'a str,
    /// Path component before `?`.
    pub path: &'a str,
    /// HTTP version string (`"HTTP/1.1"` or `"HTTP/1.0"`).
    pub version: &'a str,
    /// Full UTF-8 request header block (including request line, without trailing `\r\n\r\n`).
    pub headers_raw: &'a str,
    /// Parsed `Content-Length` (`0` when absent).
    pub content_length: usize,
    /// Whether persistent keep-alive applies according to HTTP version and `Connection` header.
    pub keep_alive: bool,
    /// `true` if `Transfer-Encoding` includes `chunked`.
    pub is_chunked: bool,
}

// ---------------------------------------------------------------------------
// Formatting & Lookup Helpers
// ---------------------------------------------------------------------------

/// Formats `n` into `out` as decimal ASCII without invoking `core::fmt`.
#[inline]
pub fn push_u64_ascii(out: &mut String, mut n: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    if let Ok(digits) = core::str::from_utf8(&tmp[i..]) {
        out.push_str(digits);
    }
}

/// Formats `n` into `out` as decimal ASCII bytes without invoking `core::fmt`.
#[inline]
pub fn push_usize_ascii_bytes(out: &mut Vec<u8>, mut n: usize) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

/// Finds the byte offset of the `\r\n\r\n` header terminator inside `buf`.
///
/// When `Some(pos)` is returned, `&buf[..pos]` is the header block and
/// `&buf[pos + 4..]` begins the message body.
#[inline]
#[must_use]
pub fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[inline]
fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Looks up the first header matching `name` (ASCII case-insensitive) inside a
/// raw `\r\n`-delimited HTTP header block (skipping the start line).
#[must_use]
pub fn header_value<'a>(headers_raw: &'a str, name: &str) -> Option<&'a str> {
    for line in headers_raw.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case(name)
        {
            return Some(v.trim());
        }
    }
    None
}

/// Returns `true` if header `name` exists in `headers_raw` with a truthy value
/// (`"1"`, `"true"`, or `"yes"`, ASCII case-insensitive).
#[must_use]
pub fn has_header_truthy(headers_raw: &str, name: &str) -> bool {
    header_value(headers_raw, name).is_some_and(|v| {
        v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes")
    })
}

/// Looks up query parameter `key` in `raw_path` (for example `"/items?limit=10"`).
#[must_use]
pub fn parse_query_param<'a>(raw_path: &'a str, key: &str) -> Option<&'a str> {
    let (_, qs) = raw_path.split_once('?')?;
    for pair in qs.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v);
        }
    }
    None
}

/// Parses an unsigned integer query parameter `key=N` from `raw_path`,
/// returning `default` if absent or non-numeric.
#[must_use]
pub fn parse_query_usize(raw_path: &str, key: &str, default: usize) -> usize {
    parse_query_param(raw_path, key)
        .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(default)
}

// ---------------------------------------------------------------------------
// Strict RFC 9110 Validation & Request / Response Wire Encoding
// ---------------------------------------------------------------------------

#[inline]
const fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// Validates an outbound HTTP method token (uppercase ASCII letters, `-`, or `_`).
pub fn validate_method(method: &str) -> Result<(), Http1Error> {
    if method.is_empty()
        || !method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-' || b == b'_')
    {
        return Err(Http1Error::InvalidRequest(format!(
            "invalid HTTP method `{method}`"
        )));
    }
    Ok(())
}

/// Validates an HTTP header field name against RFC 9110 token syntax.
pub fn validate_header_name(name: &str) -> Result<(), Http1Error> {
    if name.is_empty() || !name.bytes().all(is_http_tchar) {
        return Err(Http1Error::InvalidRequest(format!(
            "invalid HTTP header name `{name}`"
        )));
    }
    Ok(())
}

/// Validates an HTTP header field value, rejecting CR, LF, and NUL injection.
pub fn validate_header_value(name: &str, value: &str) -> Result<(), Http1Error> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(Http1Error::InvalidRequest(format!(
            "HTTP header `{name}` value contains forbidden CR/LF/NUL bytes"
        )));
    }
    Ok(())
}

/// Validates all `(name, value)` outbound HTTP request headers.
pub fn validate_headers(headers: &[(String, String)]) -> Result<(), Http1Error> {
    for (name, value) in headers {
        validate_header_name(name)?;
        validate_header_value(name, value)?;
    }
    Ok(())
}

/// Serializes an outbound HTTP/1.1 request header block (up to and including
/// `\r\n\r\n`) without copying the request body.
///
/// Automatically inserts `host`, `connection: close`, and `content-length`
/// (when `body_len > 0` or `method` is `PUT`/`POST`) unless already supplied in
/// `headers`.
pub fn encode_request_head(
    method: &str,
    parsed: &ParsedUrl,
    headers: &[(String, String)],
    body_len: usize,
) -> Result<Vec<u8>, Http1Error> {
    validate_method(method)?;
    validate_headers(headers)?;

    let mut has_host = false;
    let mut has_connection = false;
    let mut has_content_length = false;
    for (name, _) in headers {
        if name.eq_ignore_ascii_case("host") {
            has_host = true;
        } else if name.eq_ignore_ascii_case("connection") {
            has_connection = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(parsed.target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");

    if !has_host {
        out.extend_from_slice(b"host: ");
        out.extend_from_slice(parsed.host_header.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    for (name, val) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has_connection {
        out.extend_from_slice(b"connection: close\r\n");
    }
    let needs_content_length = body_len > 0 || matches!(method, "PUT" | "POST");
    if !has_content_length && needs_content_length {
        out.extend_from_slice(b"content-length: ");
        push_usize_ascii_bytes(&mut out, body_len);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    Ok(out)
}

/// Serializes an outbound HTTP/1.1 request (header block + body) into one wire buffer.
pub fn encode_request(
    method: &str,
    parsed: &ParsedUrl,
    headers: &[(String, String)],
    body: &[u8],
) -> Result<Vec<u8>, Http1Error> {
    let mut out = encode_request_head(method, parsed, headers, body.len())?;
    out.extend_from_slice(body);
    Ok(out)
}

/// Appends an HTTP/1.1 response header block (up to and including `\r\n\r\n`)
/// into `out` without invoking `core::fmt`.
pub fn encode_response_head(
    status: &str,
    content_type: &str,
    body_len: usize,
    keep_alive: bool,
    cache_control: Option<&str>,
    out: &mut Vec<u8>,
) {
    out.reserve(128);
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: ");
    push_usize_ascii_bytes(out, body_len);
    if let Some(cc) = cache_control {
        out.extend_from_slice(b"\r\nCache-Control: ");
        out.extend_from_slice(cc.as_bytes());
    }
    if keep_alive {
        out.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    } else {
        out.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    }
}

/// Appends an HTTP/1.1 response header block with optional extra headers into `out`.
///
/// Framing headers (`Content-Length`, `Content-Type`, `Connection`, `Transfer-Encoding`)
/// and any entries containing invalid header syntax are skipped to preserve wire framing safety.
pub fn encode_response_head_with_headers(
    status: &str,
    content_type: &str,
    body_len: usize,
    keep_alive: bool,
    cache_control: Option<&str>,
    extra_headers: &[(String, String)],
    out: &mut Vec<u8>,
) {
    out.reserve(128 + extra_headers.len() * 32);
    out.extend_from_slice(b"HTTP/1.1 ");
    out.extend_from_slice(status.as_bytes());
    out.extend_from_slice(b"\r\nContent-Type: ");
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(b"\r\nContent-Length: ");
    push_usize_ascii_bytes(out, body_len);
    let has_custom_cc = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
    if !has_custom_cc
        && let Some(cc) = cache_control
    {
        out.extend_from_slice(b"\r\nCache-Control: ");
        out.extend_from_slice(cc.as_bytes());
    }
    for (name, val) in extra_headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("content-type")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if validate_header_name(name).is_ok() && validate_header_value(name, val).is_ok() {
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
        }
    }
    if keep_alive {
        out.extend_from_slice(b"\r\nConnection: keep-alive\r\n\r\n");
    } else {
        out.extend_from_slice(b"\r\nConnection: close\r\n\r\n");
    }
}

/// Appends a complete HTTP/1.1 response with optional extra headers into `out`.
pub fn encode_response_with_headers(
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    cache_control: Option<&str>,
    extra_headers: &[(String, String)],
    out: &mut Vec<u8>,
) {
    out.reserve(128 + body.len() + extra_headers.len() * 32);
    encode_response_head_with_headers(
        status,
        content_type,
        body.len(),
        keep_alive,
        cache_control,
        extra_headers,
        out,
    );
    out.extend_from_slice(body);
}

/// Appends a complete HTTP/1.1 response (header block + body) into `out`.
pub fn encode_response(
    status: &str,
    content_type: &str,
    body: &[u8],
    keep_alive: bool,
    cache_control: Option<&str>,
    out: &mut Vec<u8>,
) {
    out.reserve(128 + body.len());
    encode_response_head(status, content_type, body.len(), keep_alive, cache_control, out);
    out.extend_from_slice(body);
}

// ---------------------------------------------------------------------------
// Server Request-Head Parsing
// ---------------------------------------------------------------------------

/// Determines HTTP/1.x connection persistence from `req_head` and `version`.
#[must_use]
pub fn should_keep_alive(req_head: &str, version: &str) -> bool {
    let mut explicit_keep_alive = false;
    for line in req_head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("connection")
        {
            for token in v.split(',') {
                let tok = token.trim();
                if tok.eq_ignore_ascii_case("close") {
                    return false;
                }
                if tok.eq_ignore_ascii_case("keep-alive") {
                    explicit_keep_alive = true;
                }
            }
        }
    }
    if explicit_keep_alive {
        true
    } else {
        !version.eq_ignore_ascii_case("HTTP/1.0")
    }
}

fn parse_strict_content_length_value(raw: &str) -> Result<usize, Http1Error> {
    let mut parsed: Option<usize> = None;
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Http1Error::Malformed(format!(
                "invalid Content-Length `{raw}`"
            )));
        }
        let val = trimmed
            .parse::<usize>()
            .map_err(|_| Http1Error::Malformed(format!("Content-Length overflow `{trimmed}`")))?;
        if let Some(prev) = parsed
            && prev != val
        {
            return Err(Http1Error::Malformed(String::from(
                "conflicting duplicate Content-Length values",
            )));
        }
        parsed = Some(val);
    }
    parsed.ok_or_else(|| Http1Error::Malformed(String::from("empty Content-Length")))
}

/// Strictly parses `Content-Length` from a raw HTTP header block.
///
/// Returns `Ok(None)` when absent, `Ok(Some(len))` when valid (and identical
/// across any duplicate headers), or `Err(Http1Error::Malformed(_))` if
/// non-numeric, negative, signed, or conflicting across duplicate headers.
pub fn parse_content_length(req_head: &str) -> Result<Option<usize>, Http1Error> {
    let mut found: Option<usize> = None;
    for line in req_head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            let val = parse_strict_content_length_value(v.trim())?;
            if let Some(prev) = found
                && prev != val
            {
                return Err(Http1Error::Malformed(String::from(
                    "conflicting duplicate Content-Length headers",
                )));
            }
            found = Some(val);
        }
    }
    Ok(found)
}

/// Parses and validates an HTTP/1.1 server request header block (`&buf[..hdr_end]`,
/// without the trailing `\r\n\r\n`).
///
/// Enforces RFC 9112 smuggling rules: rejects malformed request lines, invalid
/// header syntax, conflicting or non-numeric `Content-Length`, and requests
/// carrying both `Transfer-Encoding` and `Content-Length`.
pub fn parse_request_head(head_bytes: &[u8]) -> Result<HttpRequestHead<'_>, Http1Error> {
    let headers_raw = core::str::from_utf8(head_bytes)
        .map_err(|_| Http1Error::Malformed(String::from("HTTP request headers are not valid UTF-8")))?;
    let mut lines = headers_raw.split("\r\n");
    let req_line = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| Http1Error::Malformed(String::from("empty HTTP request line")))?;

    if req_line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(Http1Error::Malformed(String::from(
            "HTTP request line contains forbidden control bytes",
        )));
    }
    let mut parts = req_line.split(' ');
    let method = parts
        .next()
        .filter(|m| !m.is_empty() && m.bytes().all(is_http_tchar))
        .ok_or_else(|| Http1Error::Malformed(String::from("invalid HTTP request method")))?;
    let raw_path = parts
        .next()
        .filter(|p| !p.is_empty() && !p.bytes().any(|b| b <= 0x20 || b == 0x7f))
        .ok_or_else(|| Http1Error::Malformed(String::from("invalid HTTP request target")))?;
    let version = parts
        .next()
        .filter(|v| *v == "HTTP/1.1" || *v == "HTTP/1.0")
        .ok_or_else(|| Http1Error::Malformed(String::from("unsupported HTTP request version")))?;
    if parts.next().is_some() {
        return Err(Http1Error::Malformed(String::from(
            "unexpected trailing tokens in HTTP request line",
        )));
    }

    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
            return Err(Http1Error::Malformed(String::from(
                "HTTP request header contains bare CR/LF/NUL",
            )));
        }
        let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
            Http1Error::Malformed(String::from("malformed HTTP request header line"))
        })?;
        // RFC 9112 §5.1: no whitespace between field name and colon.
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_tchar) {
            return Err(Http1Error::Malformed(String::from(
                "invalid HTTP request header name",
            )));
        }
        let val = raw_val.trim();
        if raw_name.eq_ignore_ascii_case("content-length") {
            let parsed = parse_strict_content_length_value(val)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(Http1Error::Malformed(String::from(
                    "conflicting duplicate Content-Length headers",
                )));
            }
            content_length = Some(parsed);
        } else if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
            for coding in val.split(',').map(str::trim) {
                if coding.eq_ignore_ascii_case("chunked") {
                    is_chunked = true;
                }
            }
        }
    }

    if has_transfer_encoding && content_length.is_some() {
        return Err(Http1Error::Malformed(String::from(
            "request contains both Transfer-Encoding and Content-Length",
        )));
    }

    let path = raw_path.split('?').next().unwrap_or(raw_path);
    let keep_alive = should_keep_alive(headers_raw, version);

    Ok(HttpRequestHead {
        method,
        raw_path,
        path,
        version,
        headers_raw,
        content_length: content_length.unwrap_or(0),
        keep_alive,
        is_chunked,
    })
}

// ---------------------------------------------------------------------------
// Incremental Streaming RFC 9112 Chunked Decoder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkStep {
    SizeLine,
    Data(usize),
    DataCrLf,
    Trailers,
    Done,
}

/// Incremental, bounded RFC 9112 `Transfer-Encoding: chunked` body decoder.
///
/// Returns `Ok(true)` immediately once the terminating `0\r\n` chunk and
/// trailing CRLF / trailer block have been consumed, without waiting for EOF.
#[derive(Debug)]
pub struct ChunkedBodyDecoder {
    step: ChunkStep,
    max_body_bytes: usize,
    max_trailer_bytes: usize,
    decoded_len: usize,
}

impl ChunkedBodyDecoder {
    /// Creates a new chunked decoder capped at `max_body_bytes` output payload
    /// and [`DEFAULT_MAX_HEADER_BYTES`] trailer bytes.
    #[inline]
    #[must_use]
    pub const fn new(max_body_bytes: usize) -> Self {
        Self {
            step: ChunkStep::SizeLine,
            max_body_bytes,
            max_trailer_bytes: DEFAULT_MAX_HEADER_BYTES,
            decoded_len: 0,
        }
    }

    /// Overrides the maximum trailer section size in bytes.
    #[inline]
    #[must_use]
    pub const fn with_max_trailer_bytes(mut self, limit: usize) -> Self {
        self.max_trailer_bytes = limit;
        self
    }

    /// Returns `true` once the complete chunked body has been decoded.
    #[inline]
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        matches!(self.step, ChunkStep::Done)
    }

    /// Returns total decoded payload bytes emitted so far.
    #[inline]
    #[must_use]
    pub const fn decoded_len(&self) -> usize {
        self.decoded_len
    }

    /// Consumes available bytes from `raw`, appending decoded payload bytes
    /// into `out` and draining consumed wire bytes from the front of `raw`.
    ///
    /// Returns `Ok(true)` once the terminating chunk and trailers are complete.
    pub fn advance(&mut self, raw: &mut Vec<u8>, out: &mut Vec<u8>) -> Result<bool, Http1Error> {
        let mut ignored_trailers = None;
        self.advance_with_trailers(raw, out, &mut ignored_trailers)
    }

    /// Same as [`Self::advance`], additionally capturing any raw trailer block
    /// into `trailers_out` when the terminating chunk includes HTTP trailers.
    pub(crate) fn advance_with_trailers(
        &mut self,
        raw: &mut Vec<u8>,
        out: &mut Vec<u8>,
        trailers_out: &mut Option<String>,
    ) -> Result<bool, Http1Error> {
        if matches!(self.step, ChunkStep::Done) {
            return Ok(true);
        }
        let mut pos = 0usize;
        let res = loop {
            match self.step {
                ChunkStep::Done => break Ok(true),
                ChunkStep::SizeLine => {
                    let Some(line_end) = find_crlf(&raw[pos..]) else {
                        if raw.len().saturating_sub(pos) > MAX_CHUNK_LINE_BYTES {
                            break Err(Http1Error::Malformed(String::from(
                                "chunk size line too long",
                            )));
                        }
                        break Ok(false);
                    };
                    let line = core::str::from_utf8(&raw[pos..pos + line_end]).map_err(|_| {
                        Http1Error::Malformed(String::from("chunk size line is not valid UTF-8"))
                    })?;
                    let hex_part = line.split(';').next().unwrap_or("").trim();
                    if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                        break Err(Http1Error::Malformed(format!(
                            "invalid hex chunk size `{hex_part}`"
                        )));
                    }
                    let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| {
                        Http1Error::BodyTooLarge {
                            limit: self.max_body_bytes,
                        }
                    })?;
                    pos += line_end + 2;
                    if chunk_len == 0 {
                        self.step = ChunkStep::Trailers;
                    } else {
                        let projected = self.decoded_len.checked_add(chunk_len).ok_or(
                            Http1Error::BodyTooLarge {
                                limit: self.max_body_bytes,
                            },
                        )?;
                        if projected > self.max_body_bytes {
                            break Err(Http1Error::BodyTooLarge {
                                limit: self.max_body_bytes,
                            });
                        }
                        self.step = ChunkStep::Data(chunk_len);
                    }
                }
                ChunkStep::Data(rem) => {
                    let avail = raw.len().saturating_sub(pos);
                    if avail == 0 {
                        break Ok(false);
                    }
                    let take = rem.min(avail);
                    out.extend_from_slice(&raw[pos..pos + take]);
                    self.decoded_len += take;
                    pos += take;
                    if rem == take {
                        self.step = ChunkStep::DataCrLf;
                    } else {
                        self.step = ChunkStep::Data(rem - take);
                        break Ok(false);
                    }
                }
                ChunkStep::DataCrLf => {
                    if raw.len().saturating_sub(pos) < 2 {
                        break Ok(false);
                    }
                    if &raw[pos..pos + 2] != b"\r\n" {
                        break Err(Http1Error::Malformed(String::from(
                            "missing CRLF after chunk payload",
                        )));
                    }
                    pos += 2;
                    self.step = ChunkStep::SizeLine;
                }
                ChunkStep::Trailers => {
                    let rem = &raw[pos..];
                    if rem.starts_with(b"\r\n") {
                        pos += 2;
                        self.step = ChunkStep::Done;
                        break Ok(true);
                    }
                    if let Some(end) = find_header_end(rem) {
                        if end > self.max_trailer_bytes {
                            break Err(Http1Error::HeaderTooLarge {
                                limit: self.max_trailer_bytes,
                            });
                        }
                        if end > 0 {
                            *trailers_out = Some(crate::stream::decode_utf8_trailers(&rem[..end])?);
                        }
                        pos += end + 4;
                        self.step = ChunkStep::Done;
                        break Ok(true);
                    }
                    if rem.len() > self.max_trailer_bytes {
                        break Err(Http1Error::HeaderTooLarge {
                            limit: self.max_trailer_bytes,
                        });
                    }
                    break Ok(false);
                }
            }
        };
        if pos > 0 {
            raw.drain(..pos);
        }
        res
    }
}

// ---------------------------------------------------------------------------
// Incremental Streaming HTTP/1.1 Response Decoder
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ResponseBodyMode {
    Empty,
    ContentLength(usize),
    Chunked(ChunkedBodyDecoder),
    CloseDelimited,
}

/// Incremental, bounded HTTP/1.1 wire response decoder supporting:
/// - `1xx` interim response skipping (up to [`MAX_INTERIM_RESPONSES`], preserving `101`),
/// - `HEAD`, `204`, `304`, and `101` empty bodies,
/// - `Content-Length` with conflicting-header smuggling checks,
/// - streaming RFC 9112 `Transfer-Encoding: chunked` without waiting for peer EOF,
/// - close-delimited responses via [`Self::finish_eof`],
/// - case-insensitive lowercase header normalization with duplicate joining (`", "`).
#[derive(Debug)]
pub struct Http1ResponseDecoder {
    is_head: bool,
    max_header_bytes: usize,
    max_body_bytes: usize,
    interim_seen: usize,
    buf: Vec<u8>,
    status: Option<u16>,
    headers: BTreeMap<String, String>,
    body_mode: Option<ResponseBodyMode>,
    body: Vec<u8>,
    complete: bool,
}

impl Http1ResponseDecoder {
    /// Creates a new response decoder for request `method` with a hard
    /// `max_body_bytes` response payload ceiling and [`DEFAULT_MAX_HEADER_BYTES`]
    /// header limit.
    #[must_use]
    pub fn new(method: &str, max_body_bytes: usize) -> Self {
        Self {
            is_head: method.eq_ignore_ascii_case("HEAD"),
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes,
            interim_seen: 0,
            buf: Vec::with_capacity(2048),
            status: None,
            headers: BTreeMap::new(),
            body_mode: None,
            body: Vec::new(),
            complete: false,
        }
    }

    /// Overrides the maximum response header (and chunked trailer) byte ceiling.
    #[inline]
    #[must_use]
    pub const fn with_max_header_bytes(mut self, limit: usize) -> Self {
        self.max_header_bytes = limit;
        self
    }

    /// Returns `true` once the complete HTTP response has been decoded.
    #[inline]
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.complete
    }

    /// Feeds raw response bytes into the decoder, returning `Ok(true)` as soon
    /// as the full response is ready to extract via [`Self::take_response`] or
    /// [`Self::into_response`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<bool, Http1Error> {
        if self.complete {
            return Ok(true);
        }
        if !bytes.is_empty() {
            self.buf.extend_from_slice(bytes);
        }

        loop {
            if self.body_mode.is_none() {
                let Some(hdr_end) = find_header_end(&self.buf) else {
                    if self.buf.len() > self.max_header_bytes {
                        return Err(Http1Error::HeaderTooLarge {
                            limit: self.max_header_bytes,
                        });
                    }
                    return Ok(false);
                };
                if hdr_end > self.max_header_bytes {
                    return Err(Http1Error::HeaderTooLarge {
                        limit: self.max_header_bytes,
                    });
                }

                let head_str = core::str::from_utf8(&self.buf[..hdr_end]).map_err(|_| {
                    Http1Error::Malformed(String::from("HTTP response headers are not valid UTF-8"))
                })?;
                let (status, headers, mode) = parse_response_head(
                    head_str,
                    self.is_head,
                    self.max_body_bytes,
                    self.max_header_bytes,
                )?;
                self.buf.drain(..hdr_end + 4);

                // RFC 9110 §15.2: skip 1xx interim responses (such as 100 Continue), except 101.
                if (100..200).contains(&status) && status != 101 {
                    self.interim_seen += 1;
                    if self.interim_seen > MAX_INTERIM_RESPONSES {
                        return Err(Http1Error::Malformed(String::from(
                            "too many 1xx interim HTTP responses",
                        )));
                    }
                    continue;
                }

                self.status = Some(status);
                self.headers = headers;
                if let ResponseBodyMode::ContentLength(n) = mode {
                    self.body.reserve(n.min(64 * 1024));
                }
                self.body_mode = Some(mode);
            }

            match self.body_mode.as_mut().expect("body_mode initialized") {
                ResponseBodyMode::Empty => {
                    self.complete = true;
                    return Ok(true);
                }
                ResponseBodyMode::ContentLength(expected) => {
                    let expected = *expected;
                    let remaining = expected.saturating_sub(self.body.len());
                    let take = remaining.min(self.buf.len());
                    if take > 0 {
                        self.body.extend_from_slice(&self.buf[..take]);
                        self.buf.drain(..take);
                    }
                    if self.body.len() >= expected {
                        self.complete = true;
                        return Ok(true);
                    }
                    return Ok(false);
                }
                ResponseBodyMode::CloseDelimited => {
                    if !self.buf.is_empty() {
                        let new_len = self.body.len().saturating_add(self.buf.len());
                        if new_len > self.max_body_bytes {
                            return Err(Http1Error::BodyTooLarge {
                                limit: self.max_body_bytes,
                            });
                        }
                        self.body.extend_from_slice(&self.buf);
                        self.buf.clear();
                    }
                    return Ok(false);
                }
                ResponseBodyMode::Chunked(chunked) => {
                    let done = chunked.advance(&mut self.buf, &mut self.body)?;
                    if done {
                        self.complete = true;
                        return Ok(true);
                    }
                    return Ok(false);
                }
            }
        }
    }

    /// Signals transport EOF (TCP FIN / TLS `close_notify`) and returns the
    /// finalized [`WireHttpResponse`] if framing is complete or close-delimited.
    pub fn finish_eof(&mut self) -> Result<WireHttpResponse, Http1Error> {
        if self.complete {
            return self.take_response();
        }
        match self.body_mode {
            Some(ResponseBodyMode::CloseDelimited | ResponseBodyMode::Empty) => {
                self.complete = true;
                self.take_response()
            }
            _ => Err(Http1Error::Incomplete),
        }
    }

    /// Extracts the decoded [`WireHttpResponse`] from a completed decoder.
    pub fn take_response(&mut self) -> Result<WireHttpResponse, Http1Error> {
        if !self.complete {
            return Err(Http1Error::Incomplete);
        }
        let status = self
            .status
            .take()
            .ok_or_else(|| Http1Error::Malformed(String::from("missing HTTP status")))?;
        Ok(WireHttpResponse {
            status,
            headers: core::mem::take(&mut self.headers),
            body: core::mem::take(&mut self.body),
        })
    }

    /// Consumes a completed decoder and returns the decoded [`WireHttpResponse`].
    pub fn into_response(mut self) -> Result<WireHttpResponse, Http1Error> {
        self.take_response()
    }
}

fn parse_response_head(
    head: &str,
    is_head_req: bool,
    max_body_bytes: usize,
    max_header_bytes: usize,
) -> Result<(u16, BTreeMap<String, String>, ResponseBodyMode), Http1Error> {
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .filter(|l| !l.is_empty())
        .ok_or_else(|| Http1Error::Malformed(String::from("empty HTTP status line")))?;
    let mut status_parts = status_line.split_ascii_whitespace();
    let version = status_parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(Http1Error::Malformed(format!(
            "unsupported HTTP response version `{version}`"
        )));
    }
    let code_str = status_parts
        .next()
        .ok_or_else(|| Http1Error::Malformed(String::from("missing HTTP status code")))?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Http1Error::Malformed(format!(
            "invalid HTTP status code `{code_str}`"
        )));
    }
    let status = code_str.parse::<u16>().map_err(|_| {
        Http1Error::Malformed(format!("invalid HTTP status code `{code_str}`"))
    })?;

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut has_transfer_encoding = false;
    let mut final_coding_is_chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
            Http1Error::Malformed(String::from("malformed HTTP response header line"))
        })?;
        let name = raw_name.trim().to_ascii_lowercase();
        let val = raw_val.trim();
        if name.is_empty() || !name.bytes().all(is_http_tchar) {
            return Err(Http1Error::Malformed(String::from(
                "invalid HTTP response header name",
            )));
        }

        if name == "content-length" {
            let parsed = parse_strict_content_length_value(val)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(Http1Error::Malformed(String::from(
                    "conflicting duplicate Content-Length headers",
                )));
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding" {
            has_transfer_encoding = true;
            for coding in val.split(',').map(str::trim).filter(|c| !c.is_empty()) {
                final_coding_is_chunked = coding.eq_ignore_ascii_case("chunked");
            }
        }

        headers
            .entry(name)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(val);
            })
            .or_insert_with(|| val.to_owned());
    }

    let mode = if is_head_req || status == 204 || status == 304 || (100..200).contains(&status) {
        ResponseBodyMode::Empty
    } else if has_transfer_encoding {
        if final_coding_is_chunked {
            ResponseBodyMode::Chunked(
                ChunkedBodyDecoder::new(max_body_bytes).with_max_trailer_bytes(max_header_bytes),
            )
        } else {
            ResponseBodyMode::CloseDelimited
        }
    } else if let Some(len) = content_length {
        if len > max_body_bytes {
            return Err(Http1Error::BodyTooLarge {
                limit: max_body_bytes,
            });
        }
        if len == 0 {
            ResponseBodyMode::Empty
        } else {
            ResponseBodyMode::ContentLength(len)
        }
    } else {
        ResponseBodyMode::CloseDelimited
    };

    Ok((status, headers, mode))
}
