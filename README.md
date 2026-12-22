# http1-core

Pure-Rust, zero-dependency `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]` sans-IO HTTP/1.1 protocol core shared across Tokio, Linux `io_uring` Glommio, and bare-metal UEFI unikernels.

## Capabilities

- **Strict URL parser (`ParsedUrl`)**: `http://` and `https://`, IPv4, bracketed IPv6 (`[::1]:8080`), DNS hostnames, zero userinfo/control/fragment injection, and verbatim S3 dot-segment preservation (`/./`, `/../`).
- **Outbound HTTP/1.1 request encoding (`encode_request_head`, `encode_request`)**: strict RFC 9110 method and header token validation, CR/LF/NUL header-injection rejection, automatic `Host`, `Connection: close`, and `Content-Length` framing.
- **Incremental streaming response decoder (`Http1ResponseDecoder`, `ChunkedBodyDecoder`)**: bounded header and body ceilings, RFC 9110 `1xx` interim skipping (preserving `101`), `HEAD`/`204`/`304` empty bodies, duplicate header joining, conflicting `Content-Length` rejection, and streaming RFC 9112 `Transfer-Encoding: chunked` with extensions and trailers without waiting for EOF.
- **Server request-head parser & response encoder (`parse_request_head`, `encode_response_head`, `HttpResponse`, `OwnedHttpRequest`)**: binary-safe value types, strict `Content-Length` and `Connection: keep-alive` parsing, smuggling protection (`Transfer-Encoding` + `Content-Length` rejection), RFC 8259 JSON error escaping, and zero-`core::fmt` ASCII integer formatting.
- **Helpers**: case-insensitive header lookup (`header_value`, `has_header_truthy`), query string lookup (`parse_query_param`, `parse_query_usize`), and RFC 9110 IMF-fixdate HTTP `Date` parsing (`parse_http_date_unix_secs`).

## License

Dual-licensed under `Apache-2.0 OR MIT`.
