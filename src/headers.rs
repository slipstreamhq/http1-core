//! Case-insensitive, bounded, CRLF-validated `#![no_std]` HTTP [`HeaderMap`].

use alloc::{string::String, vec::Vec};

use crate::codec::{Http1Error, validate_header_name, validate_header_value};

/// Hard cap on headers stored in a single [`HeaderMap`] (prevents header-flood DoS).
pub const MAX_HEADERS: usize = 128;

/// Ordered, ASCII case-insensitive HTTP header map preserving multi-value headers
/// (such as `Set-Cookie`) while enforcing RFC 9110 syntax and CRLF-injection safety.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeaderMap {
    entries: Vec<(String, String)>,
}

impl HeaderMap {
    /// Creates an empty [`HeaderMap`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Creates an empty [`HeaderMap`] pre-allocated for `capacity` entries.
    #[inline]
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity.min(MAX_HEADERS)),
        }
    }

    /// Returns the number of `(name, value)` entries in this map.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the map contains no headers.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all header entries.
    #[inline]
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Validates `name` and `value`, removes any existing case-insensitive entries
    /// for `name`, and inserts `(name, value)`.
    pub fn try_insert(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), Http1Error> {
        let name = name.into();
        let value = value.into();
        validate_header_name(&name)?;
        validate_header_value(&name, &value)?;
        self.entries
            .retain(|(k, _)| !k.eq_ignore_ascii_case(&name));
        if self.entries.len() >= MAX_HEADERS {
            return Err(Http1Error::HeaderTooLarge { limit: MAX_HEADERS });
        }
        self.entries.push((name, value));
        Ok(())
    }

    /// Validates `name` and `value` and appends `(name, value)` without removing
    /// existing entries with the same name.
    pub fn try_append(
        &mut self,
        name: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), Http1Error> {
        let name = name.into();
        let value = value.into();
        validate_header_name(&name)?;
        validate_header_value(&name, &value)?;
        if self.entries.len() >= MAX_HEADERS {
            return Err(Http1Error::HeaderTooLarge { limit: MAX_HEADERS });
        }
        self.entries.push((name, value));
        Ok(())
    }

    /// Returns the first value associated with `name` (ASCII case-insensitive).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Iterates over all values associated with `name` (ASCII case-insensitive).
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.entries
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Returns `true` if at least one header matches `name` (ASCII case-insensitive).
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
    }

    /// Removes all entries matching `name` (ASCII case-insensitive), returning `true`
    /// if at least one entry was removed.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.entries.len() != before
    }

    /// Iterates over all `(name, value)` header pairs in insertion order.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, (String, String)> {
        self.entries.iter()
    }

    /// Returns the underlying header slice.
    #[inline]
    #[must_use]
    pub fn as_slice(&self) -> &[(String, String)] {
        &self.entries
    }

    /// Parses header lines from a raw HTTP/1.1 head block (skipping the first
    /// request or status line), rejecting malformed syntax or > [`MAX_HEADERS`] lines.
    pub fn parse_raw_head(raw_head: &str) -> Result<Self, Http1Error> {
        Self::parse_lines(raw_head.split("\r\n").skip(1))
    }

    /// Parses standalone `Name: Value` header/trailer lines separated by `\r\n`
    /// (with no leading request/status line).
    pub fn parse_header_lines(raw_lines: &str) -> Result<Self, Http1Error> {
        Self::parse_lines(raw_lines.split("\r\n"))
    }

    fn parse_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Result<Self, Http1Error> {
        let mut map = Self::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (raw_name, raw_val) = line.split_once(':').ok_or_else(|| {
                Http1Error::Malformed(String::from("malformed HTTP header line"))
            })?;
            let name = raw_name.trim();
            let val = raw_val.trim();
            validate_header_name(name).map_err(|_| {
                Http1Error::Malformed(String::from("invalid HTTP header name"))
            })?;
            validate_header_value(name, val).map_err(|_| {
                Http1Error::Malformed(String::from("invalid HTTP header value"))
            })?;
            if map.entries.len() >= MAX_HEADERS {
                return Err(Http1Error::HeaderTooLarge { limit: MAX_HEADERS });
            }
            map.entries.push((String::from(name), String::from(val)));
        }
        Ok(map)
    }

    /// Best-effort infallible header extraction from an already-validated server
    /// request head block (`headers_raw`), skipping invalid lines and capping at
    /// [`MAX_HEADERS`].
    #[must_use]
    pub fn parse_raw_head_lossy(raw_head: &str) -> Self {
        let mut map = Self::new();
        for line in raw_head.split("\r\n").skip(1) {
            if line.is_empty() || map.entries.len() >= MAX_HEADERS {
                continue;
            }
            if let Some((raw_name, raw_val)) = line.split_once(':') {
                let name = raw_name.trim();
                let val = raw_val.trim();
                if validate_header_name(name).is_ok() && validate_header_value(name, val).is_ok() {
                    map.entries.push((String::from(name), String::from(val)));
                }
            }
        }
        map
    }

    /// Appends every `(name, value)` entry as `Name: Value\r\n` into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), Http1Error> {
        for (name, val) in &self.entries {
            validate_header_name(name)?;
            validate_header_value(name, val)?;
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        Ok(())
    }
}

impl<'a> IntoIterator for &'a HeaderMap {
    type Item = &'a (String, String);
    type IntoIter = core::slice::Iter<'a, (String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.iter()
    }
}

impl IntoIterator for HeaderMap {
    type Item = (String, String);
    type IntoIter = alloc::vec::IntoIter<(String, String)>;

    fn into_iter(self) -> Self::IntoIter {
        self.entries.into_iter()
    }
}
