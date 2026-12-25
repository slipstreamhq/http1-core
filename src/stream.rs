//! Sans-IO `#![no_std]` HTTP/1.1 streaming body encoder ([`ChunkedBodyEncoder`])
//! and unified incremental body decoder ([`Http1BodyDecoder`], [`BodyFrame`]).

use alloc::{string::String, vec::Vec};

use crate::{
    codec::{
        ChunkedBodyDecoder, DEFAULT_MAX_HEADER_BYTES, Http1Error, validate_header_name,
        validate_header_value,
    },
    headers::HeaderMap,
};

/// RFC 9112 §7.1.2 trailer header names forbidden in HTTP/1.1 chunked trailers.
const FORBIDDEN_TRAILER_NAMES: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "host",
    "connection",
    "trailer",
    "te",
    "upgrade",
    "expect",
    "authorization",
    "content-encoding",
    "content-type",
    "content-range",
];

/// Formats `n` as lowercase hexadecimal ASCII bytes into `out` without `core::fmt`.
#[inline]
fn push_usize_hex_ascii(out: &mut Vec<u8>, mut n: usize) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tmp = [0u8; 16];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = HEX[n & 0xF];
        n >>= 4;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

/// Pure sans-IO RFC 9112 `Transfer-Encoding: chunked` body encoder.
#[derive(Clone, Copy, Debug, Default)]
pub struct ChunkedBodyEncoder;

impl ChunkedBodyEncoder {
    /// Encodes one non-empty data chunk as `<hex-len>\r\n<bytes>\r\n`.
    ///
    /// Empty slices are ignored so callers cannot accidentally emit a premature
    /// `0\r\n\r\n` end-of-body terminator.
    pub fn encode_chunk(chunk: &[u8], out: &mut Vec<u8>) {
        if chunk.is_empty() {
            return;
        }
        out.reserve(chunk.len() + 20);
        push_usize_hex_ascii(out, chunk.len());
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\r\n");
    }

    /// Encodes the RFC 9112 terminating `0\r\n\r\n` chunk with no trailers.
    #[inline]
    pub fn encode_final_chunk(out: &mut Vec<u8>) {
        out.extend_from_slice(b"0\r\n\r\n");
    }

    /// Encodes the terminating `0\r\n` chunk followed by CRLF-validated HTTP
    /// trailers and the final `\r\n`, rejecting framing/smuggling trailer names.
    pub fn encode_final_chunk_with_trailers(
        trailers: &HeaderMap,
        out: &mut Vec<u8>,
    ) -> Result<(), Http1Error> {
        for (name, val) in trailers {
            validate_header_name(name)?;
            validate_header_value(name, val)?;
            if FORBIDDEN_TRAILER_NAMES
                .iter()
                .any(|f| name.eq_ignore_ascii_case(f))
            {
                return Err(Http1Error::InvalidRequest(alloc::format!(
                    "forbidden HTTP chunked trailer `{name}`"
                )));
            }
        }
        out.extend_from_slice(b"0\r\n");
        for (name, val) in trailers {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(val.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

/// Incremental streaming frame emitted by [`Http1BodyDecoder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyFrame {
    /// Decoded body payload bytes.
    Data(Vec<u8>),
    /// Validated trailing headers decoded after a chunked `0\r\n` terminator.
    Trailers(HeaderMap),
    /// Clean end-of-body marker (wire bytes for any pipelined next message remain untouched).
    End,
}

#[derive(Debug)]
enum BodyDecoderMode {
    Empty {
        finished: bool,
    },
    FixedLength {
        remaining: usize,
        decoded: usize,
    },
    Chunked {
        decoder: ChunkedBodyDecoder,
        emitted_end: bool,
    },
    CloseDelimited {
        max_bytes: usize,
        decoded: usize,
        finished: bool,
    },
}

/// Unified incremental sans-IO HTTP/1.1 streaming body decoder handling
/// empty bodies, fixed `Content-Length`, RFC 9112 `Transfer-Encoding: chunked`
/// (preserving decoded trailers), and close-delimited streams.
#[derive(Debug)]
pub struct Http1BodyDecoder {
    mode: BodyDecoderMode,
}

impl Http1BodyDecoder {
    /// Decoder for a zero-length body (`HEAD`, `204`, `304`, or `Content-Length: 0`).
    #[inline]
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            mode: BodyDecoderMode::Empty { finished: false },
        }
    }

    /// Decoder for an exact `Content-Length: expected_len` body bounded by `max_bytes`.
    pub fn fixed_length(expected_len: usize, max_bytes: usize) -> Result<Self, Http1Error> {
        if expected_len > max_bytes {
            return Err(Http1Error::BodyTooLarge { limit: max_bytes });
        }
        if expected_len == 0 {
            return Ok(Self::empty());
        }
        Ok(Self {
            mode: BodyDecoderMode::FixedLength {
                remaining: expected_len,
                decoded: 0,
            },
        })
    }

    /// Decoder for an RFC 9112 `Transfer-Encoding: chunked` body bounded by
    /// `max_body_bytes` and [`DEFAULT_MAX_HEADER_BYTES`] trailers.
    #[inline]
    #[must_use]
    pub const fn chunked(max_body_bytes: usize) -> Self {
        Self {
            mode: BodyDecoderMode::Chunked {
                decoder: ChunkedBodyDecoder::new(max_body_bytes)
                    .with_max_trailer_bytes(DEFAULT_MAX_HEADER_BYTES),
                emitted_end: false,
            },
        }
    }

    /// Decoder for a close-delimited HTTP/1.x body bounded by `max_bytes`.
    #[inline]
    #[must_use]
    pub const fn close_delimited(max_bytes: usize) -> Self {
        Self {
            mode: BodyDecoderMode::CloseDelimited {
                max_bytes,
                decoded: 0,
                finished: false,
            },
        }
    }

    /// Returns `true` once [`BodyFrame::End`] has been emitted.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        match &self.mode {
            BodyDecoderMode::Empty { finished } => *finished,
            BodyDecoderMode::FixedLength { remaining, .. } => *remaining == 0,
            BodyDecoderMode::Chunked { emitted_end, .. } => *emitted_end,
            BodyDecoderMode::CloseDelimited { finished, .. } => *finished,
        }
    }

    /// Returns total decoded payload bytes emitted so far.
    #[must_use]
    pub const fn bytes_decoded(&self) -> usize {
        match &self.mode {
            BodyDecoderMode::Empty { .. } => 0,
            BodyDecoderMode::FixedLength { decoded, .. } => *decoded,
            BodyDecoderMode::Chunked { decoder, .. } => decoder.decoded_len(),
            BodyDecoderMode::CloseDelimited { decoded, .. } => *decoded,
        }
    }

    /// Incrementally decodes available bytes from `input`, leaving any trailing
    /// pipelined next-message bytes untouched in `input`.
    pub fn feed(&mut self, input: &mut Vec<u8>) -> Result<Vec<BodyFrame>, Http1Error> {
        let mut frames = Vec::new();
        match &mut self.mode {
            BodyDecoderMode::Empty { finished } => {
                if !*finished {
                    *finished = true;
                    frames.push(BodyFrame::End);
                }
            }
            BodyDecoderMode::FixedLength { remaining, decoded } => {
                if *remaining == 0 {
                    return Ok(frames);
                }
                let take = (*remaining).min(input.len());
                if take > 0 {
                    let chunk: Vec<u8> = input.drain(..take).collect();
                    *remaining -= take;
                    *decoded = decoded.saturating_add(take);
                    frames.push(BodyFrame::Data(chunk));
                }
                if *remaining == 0 {
                    frames.push(BodyFrame::End);
                }
            }
            BodyDecoderMode::Chunked {
                decoder,
                emitted_end,
            } => {
                if *emitted_end {
                    return Ok(frames);
                }
                let mut out = Vec::new();
                let mut raw_trailers = None;
                let done = decoder.advance_with_trailers(input, &mut out, &mut raw_trailers)?;
                if !out.is_empty() {
                    frames.push(BodyFrame::Data(out));
                }
                if let Some(trailer_str) = raw_trailers {
                    let map = HeaderMap::parse_header_lines(&trailer_str)?;
                    if !map.is_empty() {
                        frames.push(BodyFrame::Trailers(map));
                    }
                }
                if done {
                    *emitted_end = true;
                    frames.push(BodyFrame::End);
                }
            }
            BodyDecoderMode::CloseDelimited {
                max_bytes,
                decoded,
                finished,
            } => {
                if *finished {
                    return Ok(frames);
                }
                if !input.is_empty() {
                    let next_total = decoded.saturating_add(input.len());
                    if next_total > *max_bytes {
                        return Err(Http1Error::BodyTooLarge { limit: *max_bytes });
                    }
                    *decoded = next_total;
                    frames.push(BodyFrame::Data(core::mem::take(input)));
                }
            }
        }
        Ok(frames)
    }

    /// Signals transport EOF, emitting [`BodyFrame::End`] for empty or
    /// close-delimited streams or returning [`Http1Error::Incomplete`] if a
    /// `Content-Length` or `chunked` body was truncated prematurely.
    pub fn finish_eof(&mut self) -> Result<Vec<BodyFrame>, Http1Error> {
        match &mut self.mode {
            BodyDecoderMode::Empty { finished } => {
                if *finished {
                    Ok(Vec::new())
                } else {
                    *finished = true;
                    Ok(alloc::vec![BodyFrame::End])
                }
            }
            BodyDecoderMode::CloseDelimited { finished, .. } => {
                if *finished {
                    Ok(Vec::new())
                } else {
                    *finished = true;
                    Ok(alloc::vec![BodyFrame::End])
                }
            }
            BodyDecoderMode::FixedLength { remaining, .. } => {
                if *remaining == 0 {
                    Ok(Vec::new())
                } else {
                    Err(Http1Error::Incomplete)
                }
            }
            BodyDecoderMode::Chunked { emitted_end, .. } => {
                if *emitted_end {
                    Ok(Vec::new())
                } else {
                    Err(Http1Error::Incomplete)
                }
            }
        }
    }
}

/// Convenience helper validating that a decoded trailer block is UTF-8 before parsing.
pub(crate) fn decode_utf8_trailers(bytes: &[u8]) -> Result<String, Http1Error> {
    core::str::from_utf8(bytes)
        .map(String::from)
        .map_err(|_| Http1Error::Malformed(String::from("HTTP chunked trailers are not valid UTF-8")))
}
