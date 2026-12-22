//! Strict HTTP/HTTPS URL parser preserving S3 dot segments verbatim.

use alloc::{borrow::ToOwned, format, string::String};

use crate::codec::Http1Error;

/// Parses a strict dotted-quad IPv4 literal (`"a.b.c.d"`) into `[a, b, c, d]`.
///
/// Rejects empty octets, signs, non-ASCII digits, leading zeros on multi-digit
/// octets (such as `"01"`), or values above `255`.
#[must_use]
pub fn parse_ipv4_octets(host: &str) -> Option<[u8; 4]> {
    let mut parts = host.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Parsed `http://` or `https://` URL.
///
/// Supports IPv4 literals, DNS hostnames, and bracketed IPv6 literals
/// (`http://[::1]:8080/path`), while preserving origin-form dot segments
/// (`/./`, `/../`) verbatim for AWS S3 SigV4 compatibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    /// `true` for `https://`, `false` for `http://`.
    pub is_https: bool,
    /// Lowercase ASCII host without IPv6 brackets (for example `"s3.amazonaws.com"`,
    /// `"127.0.0.1"`, or `"::1"`).
    pub host: String,
    /// Parsed IPv4 octets if [`Self::host`] is a dotted-quad IPv4 literal.
    pub ipv4: Option<[u8; 4]>,
    /// `true` if [`Self::host`] was parsed from a bracketed IPv6 literal.
    pub is_ipv6: bool,
    /// Target TCP port (`80` / `443` by default when omitted in URL).
    pub port: u16,
    /// Canonical `Host` header value (omits default port `80` / `443`, retains
    /// brackets around IPv6 literals).
    pub host_header: String,
    /// Exact authority component from the URL (host + optional explicit port).
    pub authority: String,
    /// Exact origin-form request target (`path` + optional `?query`), preserving
    /// dot segments verbatim for S3 SigV4 compatibility.
    pub target: String,
}

impl ParsedUrl {
    /// Parses and validates an `http://` or `https://` URL.
    pub fn parse(raw: &str) -> Result<Self, Http1Error> {
        if raw.is_empty() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'#') {
            return Err(Http1Error::InvalidUrl(String::from(
                "URL is empty or contains whitespace, control bytes, or fragment",
            )));
        }

        let (is_https, default_port, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (true, 443u16, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (false, 80u16, r)
        } else {
            return Err(Http1Error::InvalidUrl(String::from(
                "URL scheme must be http:// or https://",
            )));
        };

        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let tail = &rest[authority_end..];
        if authority.is_empty() || authority.contains('@') {
            return Err(Http1Error::InvalidUrl(String::from(
                "URL authority is empty or contains userinfo",
            )));
        }

        let (host, is_ipv6, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
            let Some(close) = after_open.find(']') else {
                return Err(Http1Error::InvalidUrl(String::from(
                    "unterminated IPv6 bracket in URL authority",
                )));
            };
            let ipv6_raw = &after_open[..close];
            let after_close = &after_open[close + 1..];
            if ipv6_raw.is_empty()
                || !ipv6_raw.contains(':')
                || !ipv6_raw
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
            {
                return Err(Http1Error::InvalidUrl(String::from(
                    "invalid IPv6 literal in URL authority",
                )));
            }
            let port_opt = if after_close.is_empty() {
                None
            } else if let Some(p_str) = after_close.strip_prefix(':') {
                Some(parse_nonzero_port(p_str)?)
            } else {
                return Err(Http1Error::InvalidUrl(String::from(
                    "trailing characters after IPv6 authority",
                )));
            };
            (ipv6_raw.to_ascii_lowercase(), true, port_opt)
        } else {
            let (host_raw, port_opt) = if let Some(colon) = authority.rfind(':') {
                if authority[..colon].contains(':') {
                    return Err(Http1Error::InvalidUrl(String::from(
                        "unbracketed IPv6 literal in URL authority",
                    )));
                }
                let h = &authority[..colon];
                let p_str = &authority[colon + 1..];
                if h.is_empty() {
                    return Err(Http1Error::InvalidUrl(String::from(
                        "empty host before port",
                    )));
                }
                (h, Some(parse_nonzero_port(p_str)?))
            } else {
                (authority, None)
            };

            if host_raw.is_empty()
                || !host_raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            {
                return Err(Http1Error::InvalidUrl(String::from(
                    "invalid host characters",
                )));
            }
            (host_raw.to_ascii_lowercase(), false, port_opt)
        };

        let ipv4 = if is_ipv6 {
            None
        } else {
            parse_ipv4_octets(&host)
        };
        let port = port_opt.unwrap_or(default_port);
        let host_header = if is_ipv6 {
            if port == default_port {
                format!("[{host}]")
            } else {
                format!("[{host}]:{port}")
            }
        } else if port == default_port {
            host.clone()
        } else {
            format!("{host}:{port}")
        };
        let target = if tail.is_empty() {
            String::from("/")
        } else if tail.starts_with('?') {
            format!("/{tail}")
        } else {
            tail.to_owned()
        };

        Ok(Self {
            is_https,
            host,
            ipv4,
            is_ipv6,
            port,
            host_header,
            authority: authority.to_owned(),
            target,
        })
    }
}

fn parse_nonzero_port(p_str: &str) -> Result<u16, Http1Error> {
    if p_str.is_empty() || !p_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Http1Error::InvalidUrl(String::from(
            "malformed port in URL authority",
        )));
    }
    let port = p_str
        .parse::<u16>()
        .map_err(|_| Http1Error::InvalidUrl(String::from("port out of range")))?;
    if port == 0 {
        return Err(Http1Error::InvalidUrl(String::from(
            "port must be non-zero",
        )));
    }
    Ok(port)
}
