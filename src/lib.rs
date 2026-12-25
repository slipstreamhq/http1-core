//! Pure-Rust, zero-dependency `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`
//! sans-IO HTTP/1.1 protocol core, header map, streaming body codec, and portable
//! async router/middleware seam shared across Tokio/Axum, Linux `io_uring`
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
mod headers;
mod response;
mod router;
mod stream;
mod url;

pub use crate::{
    codec::{
        ChunkedBodyDecoder, DEFAULT_MAX_HEADER_BYTES, Http1Error, Http1ResponseDecoder,
        HttpRequestHead, MAX_CHUNK_LINE_BYTES, MAX_INTERIM_RESPONSES, WireHttpResponse,
        encode_request, encode_request_head, encode_response, encode_response_head,
        encode_response_head_with_headers, encode_response_with_headers, find_header_end,
        has_header_truthy, header_value, parse_content_length, parse_query_param,
        parse_query_usize, parse_request_head, push_u64_ascii, push_usize_ascii_bytes,
        should_keep_alive, validate_header_name, validate_header_value, validate_headers,
        validate_method,
    },
    date::parse_http_date_unix_secs,
    headers::{HeaderMap, MAX_HEADERS},
    response::{HttpResponse, OwnedHttpRequest, escape_json_str},
    router::{
        HttpMethod, LocalHttpFuture, MAX_ROUTE_PARAMS, MAX_ROUTE_PATH_BYTES, MAX_ROUTE_SEGMENTS,
        PortableHandler, PortableMiddleware, PortableNext, PortableRouter, RouteContext,
        RouteMatch, RouteParams, RoutePattern, RouteTable, SendHttpFuture, SendPortableHandler,
        SendPortableMiddleware, SendPortableNext, SendPortableRouter,
    },
    stream::{BodyFrame, ChunkedBodyEncoder, Http1BodyDecoder},
    url::{ParsedUrl, parse_ipv4_octets},
};
