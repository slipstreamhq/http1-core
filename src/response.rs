//! Shared binary-safe HTTP application request and response value types.

use alloc::{string::String, vec::Vec};
use core::fmt::Write as _;

use crate::{
    codec::{Http1Error, encode_response_with_headers, parse_query_param},
    headers::HeaderMap,
};

/// Owned, binary-safe inbound HTTP request value type for async service handlers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedHttpRequest {
    /// HTTP verb (`"GET"`, `"POST"`, `"PUT"`, `"DELETE"`, etc.).
    pub method: String,
    /// Path component before `?`.
    pub path: String,
    /// Full request target including optional query string.
    pub raw_path: String,
    /// Validated case-insensitive request headers.
    pub headers: HeaderMap,
    /// Raw request payload bytes (binary-safe).
    pub body: Vec<u8>,
}

impl OwnedHttpRequest {
    /// Constructs an [`OwnedHttpRequest`] from `(method, raw_path, body)` with an empty [`HeaderMap`].
    #[must_use]
    pub fn new(
        method: impl Into<String>,
        raw_path: impl Into<String>,
        body: impl Into<Vec<u8>>,
    ) -> Self {
        let raw_path = raw_path.into();
        let path = String::from(raw_path.split('?').next().unwrap_or(&raw_path));
        Self {
            method: method.into(),
            path,
            raw_path,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    /// Replaces this request's [`HeaderMap`].
    #[must_use]
    pub fn with_headers(mut self, headers: HeaderMap) -> Self {
        self.headers = headers;
        self
    }

    /// Populates [`Self::headers`] from a pre-validated raw HTTP/1.1 request head block.
    #[must_use]
    pub fn with_raw_headers(mut self, raw_head: &str) -> Self {
        self.headers = HeaderMap::parse_raw_head_lossy(raw_head);
        self
    }

    /// Case-insensitive header lookup against [`Self::headers`].
    #[inline]
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name)
    }

    /// Returns [`Self::body`] decoded as UTF-8 if valid UTF-8.
    #[inline]
    #[must_use]
    pub fn body_str(&self) -> Option<&str> {
        core::str::from_utf8(&self.body).ok()
    }

    /// Looks up query parameter `key` inside [`Self::raw_path`].
    #[inline]
    #[must_use]
    pub fn query_param(&self, key: &str) -> Option<&str> {
        parse_query_param(&self.raw_path, key)
    }
}

/// Shared, binary-safe HTTP response value type used across pure-core
/// applications and HTTP/1.1 servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status line suffix (for example `"200 OK"`, `"201 Created"`, `"404 Not Found"`).
    pub status: &'static str,
    /// MIME `Content-Type` header value.
    pub content_type: &'static str,
    /// Optional additional validated response headers (`Allow`, `ETag`, `traceparent`, etc.).
    pub headers: HeaderMap,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds an HTTP response with explicit `status`, `content_type`, and `body`.
    #[inline]
    #[must_use]
    pub fn new(status: &'static str, content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            content_type,
            headers: HeaderMap::new(),
            body: body.into(),
        }
    }

    /// Inserts a validated extra response header (replacing any existing case-insensitive match).
    pub fn try_with_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, Http1Error> {
        self.headers.try_insert(name, value)?;
        Ok(self)
    }

    /// Appends a validated extra response header (preserving multi-value headers like `Set-Cookie`).
    pub fn try_with_appended_header(
        mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<Self, Http1Error> {
        self.headers.try_append(name, value)?;
        Ok(self)
    }

    /// Builds a JSON response with `status` and `body`.
    #[inline]
    #[must_use]
    pub fn json(status: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self::new(status, "application/json", body)
    }

    /// Builds a plain-text UTF-8 response with `status` and `body`.
    #[inline]
    #[must_use]
    pub fn text(status: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self::new(status, "text/plain; charset=utf-8", body)
    }

    /// `200 OK` JSON response.
    #[inline]
    #[must_use]
    pub fn ok_json(body: impl Into<Vec<u8>>) -> Self {
        Self::json("200 OK", body)
    }

    /// `201 Created` JSON response.
    #[inline]
    #[must_use]
    pub fn created_json(body: impl Into<Vec<u8>>) -> Self {
        Self::json("201 Created", body)
    }

    /// `200 OK` HTML response.
    #[inline]
    #[must_use]
    pub fn ok_html(body: impl Into<Vec<u8>>) -> Self {
        Self::new("200 OK", "text/html; charset=utf-8", body)
    }

    /// `200 OK` plain-text UTF-8 response.
    #[inline]
    #[must_use]
    pub fn ok_text(body: impl Into<Vec<u8>>) -> Self {
        Self::text("200 OK", body)
    }

    /// `200 OK` raw binary response (`application/octet-stream`).
    #[inline]
    #[must_use]
    pub fn ok_bytes(body: impl Into<Vec<u8>>) -> Self {
        Self::new("200 OK", "application/octet-stream", body)
    }

    /// Builds an RFC 8259 properly escaped `{"error":"..."}` JSON error response.
    #[must_use]
    pub fn error_json(status: &'static str, msg: &str) -> Self {
        let mut out = String::with_capacity(msg.len() + 16);
        out.push_str("{\"error\":\"");
        escape_json_str(&mut out, msg);
        out.push_str("\"}");
        Self::json(status, out.into_bytes())
    }

    /// `400 Bad Request` JSON error.
    #[inline]
    #[must_use]
    pub fn bad_request(msg: &str) -> Self {
        Self::error_json("400 Bad Request", msg)
    }

    /// `404 Not Found` JSON error.
    #[inline]
    #[must_use]
    pub fn not_found(msg: &str) -> Self {
        Self::error_json("404 Not Found", msg)
    }

    /// `405 Method Not Allowed` JSON error.
    #[inline]
    #[must_use]
    pub fn method_not_allowed() -> Self {
        Self::json("405 Method Not Allowed", b"{\"error\":\"method_not_allowed\"}".to_vec())
    }

    /// `409 Conflict` JSON error.
    #[inline]
    #[must_use]
    pub fn conflict(msg: &str) -> Self {
        Self::error_json("409 Conflict", msg)
    }

    /// `500 Internal Server Error` JSON error.
    #[inline]
    #[must_use]
    pub fn internal_error(msg: &str) -> Self {
        Self::error_json("500 Internal Server Error", msg)
    }

    /// `503 Service Unavailable` JSON error.
    #[inline]
    #[must_use]
    pub fn service_unavailable(msg: &str) -> Self {
        Self::error_json("503 Service Unavailable", msg)
    }

    /// Parses the leading 3-digit HTTP status code from [`Self::status`],
    /// returning `0` if malformed.
    #[inline]
    #[must_use]
    pub fn status_code(&self) -> u16 {
        let b = self.status.as_bytes();
        if b.len() >= 3 && b[0].is_ascii_digit() && b[1].is_ascii_digit() && b[2].is_ascii_digit() {
            u16::from(b[0] - b'0') * 100 + u16::from(b[1] - b'0') * 10 + u16::from(b[2] - b'0')
        } else {
            0
        }
    }

    /// Appends this response serialized as an HTTP/1.1 wire message into `out`.
    pub fn encode_wire(&self, keep_alive: bool, out: &mut Vec<u8>) {
        encode_response_with_headers(
            self.status,
            self.content_type,
            &self.body,
            keep_alive,
            Some("no-store"),
            self.headers.as_slice(),
            out,
        );
    }
}

/// Appends `s` to `out` escaped strictly according to RFC 8259 JSON string
/// rules (`"`, `\`, control characters `U+0000..=U+001F`).
pub fn escape_json_str(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}
