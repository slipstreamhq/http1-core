//! Pure-Rust, zero-dependency `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`
//! sans-IO HTTP/1.1 protocol core shared across Tokio, Linux `io_uring`
//! Glommio, and bare-metal UEFI unikernels.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]
#![cfg_attr(doc, deny(rustdoc::broken_intra_doc_links))]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod codec;
mod date;
mod response;
mod url;

pub use crate::{
    codec::{
        ChunkedBodyDecoder, DEFAULT_MAX_HEADER_BYTES, Http1Error, Http1ResponseDecoder,
        HttpRequestHead, MAX_CHUNK_LINE_BYTES, MAX_INTERIM_RESPONSES, WireHttpResponse,
        encode_request, encode_request_head, encode_response, encode_response_head,
        find_header_end, has_header_truthy, header_value, parse_content_length, parse_query_param,
        parse_query_usize, parse_request_head, push_u64_ascii, push_usize_ascii_bytes,
        should_keep_alive, validate_header_name, validate_header_value, validate_headers,
        validate_method,
    },
    date::parse_http_date_unix_secs,
    response::{HttpResponse, OwnedHttpRequest, escape_json_str},
    url::{ParsedUrl, parse_ipv4_octets},
};
