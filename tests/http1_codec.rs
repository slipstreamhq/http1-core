use http1_core::{
    BodyFrame, ChunkedBodyDecoder, ChunkedBodyEncoder, HeaderMap, Http1BodyDecoder, Http1Error,
    Http1ResponseDecoder, HttpResponse, LocalHttpFuture, MAX_HEADERS, OwnedHttpRequest, ParsedUrl,
    PortableMiddleware, PortableNext, PortableRouter, RouteContext, RoutePattern,
    SendPortableRouter, encode_request, encode_request_head, encode_response, escape_json_str,
    find_header_end, has_header_truthy, header_value, parse_content_length,
    parse_http_date_unix_secs, parse_ipv4_octets, parse_query_param, parse_query_usize,
    parse_request_head, push_u64_ascii, should_keep_alive,
};

#[test]
fn url_parser_supports_ipv4_ipv6_dns_and_preserves_s3_dot_segments() {
    let u1 =
        ParsedUrl::parse("https://S3.EU-NORTH-1.amazonaws.com:443/b/a/.././k?list-type=2").unwrap();
    assert!(u1.is_https);
    assert_eq!(u1.host, "s3.eu-north-1.amazonaws.com");
    assert_eq!(u1.ipv4, None);
    assert!(!u1.is_ipv6);
    assert_eq!(u1.port, 443);
    assert_eq!(u1.host_header, "s3.eu-north-1.amazonaws.com");
    assert_eq!(u1.target, "/b/a/.././k?list-type=2");

    let u2 = ParsedUrl::parse("http://169.254.169.254/latest/api/token").unwrap();
    assert!(!u2.is_https);
    assert_eq!(u2.ipv4, Some([169, 254, 169, 254]));
    assert!(!u2.is_ipv6);
    assert_eq!(u2.port, 80);
    assert_eq!(u2.host_header, "169.254.169.254");
    assert_eq!(u2.target, "/latest/api/token");

    let u3 = ParsedUrl::parse("http://[::1]:9000/bucket/key").unwrap();
    assert!(!u3.is_https);
    assert!(u3.is_ipv6);
    assert_eq!(u3.host, "::1");
    assert_eq!(u3.ipv4, None);
    assert_eq!(u3.port, 9000);
    assert_eq!(u3.host_header, "[::1]:9000");
    assert_eq!(u3.authority, "[::1]:9000");
    assert_eq!(u3.target, "/bucket/key");

    let u4 = ParsedUrl::parse("https://[2001:DB8::1]?a=1").unwrap();
    assert!(u4.is_https);
    assert!(u4.is_ipv6);
    assert_eq!(u4.host, "2001:db8::1");
    assert_eq!(u4.port, 443);
    assert_eq!(u4.host_header, "[2001:db8::1]");
    assert_eq!(u4.target, "/?a=1");

    assert_eq!(parse_ipv4_octets("10.0.42.1"), Some([10, 0, 42, 1]));
    assert_eq!(parse_ipv4_octets("01.0.0.1"), None);
    assert_eq!(parse_ipv4_octets("256.0.0.1"), None);
    assert_eq!(parse_ipv4_octets("1.2.3"), None);

    for bad in [
        "",
        "ftp://example.com/",
        "http://user:pass@example.com/",
        "http://example.com:0/",
        "http://example.com:99999/",
        "http://example.com/a#frag",
        "http://example.com/\r\n",
        "http://::1:8080/",
        "http://[::1/",
        "http://[::1]extra/",
        "http://:8080/",
    ] {
        assert!(ParsedUrl::parse(bad).is_err(), "must reject `{bad}`");
    }
}

#[test]
fn request_encoding_rejects_injection_and_handles_headers() {
    let parsed = ParsedUrl::parse("http://127.0.0.1:9000/bucket/obj").unwrap();
    let head = encode_request_head(
        "PUT",
        &parsed,
        &[(String::from("x-amz-content-sha256"), String::from("abc"))],
        5,
    )
    .unwrap();
    let head_str = core::str::from_utf8(&head).unwrap();
    assert!(head_str.starts_with("PUT /bucket/obj HTTP/1.1\r\n"));
    assert!(head_str.contains("host: 127.0.0.1:9000\r\n"));
    assert!(head_str.contains("content-length: 5\r\n"));
    assert!(head_str.contains("connection: close\r\n"));

    let full = encode_request("PUT", &parsed, &[], b"hello").unwrap();
    assert!(full.ends_with(b"\r\n\r\nhello"));

    // Reject CR/LF/NUL injection and bad methods/header names.
    assert!(matches!(
        encode_request("GET\r\n", &parsed, &[], &[]),
        Err(Http1Error::InvalidRequest(_))
    ));
    assert!(matches!(
        encode_request("get", &parsed, &[], &[]),
        Err(Http1Error::InvalidRequest(_))
    ));
    assert!(matches!(
        encode_request(
            "GET",
            &parsed,
            &[(String::from("Bad Header"), String::from("1"))],
            &[]
        ),
        Err(Http1Error::InvalidRequest(_))
    ));
    assert!(matches!(
        encode_request(
            "GET",
            &parsed,
            &[(String::from("x-test"), String::from("ok\r\nEvil: 1"))],
            &[]
        ),
        Err(Http1Error::InvalidRequest(_))
    ));
    assert!(matches!(
        encode_request(
            "GET",
            &parsed,
            &[(String::from("x-test"), String::from("ok\0nul"))],
            &[]
        ),
        Err(Http1Error::InvalidRequest(_))
    ));
}

#[test]
fn streaming_response_decoder_handles_1xx_chunked_head_duplicates_and_limits() {
    // 1. 100 Continue + chunked + chunk extensions + trailers, fed 1 byte at a time.
    let raw_chunked = b"HTTP/1.1 100 Continue\r\n\r\n\
        HTTP/1.1 200 OK\r\n\
        Transfer-Encoding: chunked\r\n\
        X-Multi: first\r\n\
        X-Multi: second\r\n\
        ETag: \"abc\"\r\n\
        \r\n\
        5;ext=1\r\nhello\r\n\
        6\r\n world\r\n\
        0\r\n\
        X-Trailer: done\r\n\
        \r\n";
    let mut dec = Http1ResponseDecoder::new("GET", 64);
    for (i, b) in raw_chunked.iter().enumerate() {
        let done = dec.feed(core::slice::from_ref(b)).unwrap();
        if i + 1 < raw_chunked.len() {
            assert!(!done, "completed prematurely at byte {i}");
        } else {
            assert!(done, "must complete immediately on final trailer CRLF without EOF");
        }
    }
    let resp = dec.into_response().unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello world");
    assert_eq!(resp.header("X-Multi"), Some("first, second"));
    assert_eq!(resp.header("etag"), Some("\"abc\""));

    // 2. Empty trailer termination (`0\r\n\r\n`) completes without waiting for EOF.
    let mut dec2 = Http1ResponseDecoder::new("GET", 32);
    assert!(
        dec2.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")
            .unwrap()
    );
    assert_eq!(dec2.into_response().unwrap().body, b"abc");

    // 3. HEAD & 204 ignore Content-Length body and finish immediately.
    let mut head_dec = Http1ResponseDecoder::new("HEAD", 10);
    assert!(
        head_dec
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 999999\r\n\r\n")
            .unwrap()
    );
    assert!(head_dec.into_response().unwrap().body.is_empty());

    let mut no_content = Http1ResponseDecoder::new("DELETE", 10);
    assert!(no_content.feed(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap());
    assert!(no_content.into_response().unwrap().body.is_empty());

    // 4. Reject signed +5 Content-Length, conflicting Content-Length, signed +5 chunk size,
    //    oversized body, and too many 1xx interim responses.
    let mut plus_cl = Http1ResponseDecoder::new("GET", 64);
    assert!(matches!(
        plus_cl.feed(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\nhello"),
        Err(Http1Error::Malformed(_))
    ));
    let mut conflict_cl = Http1ResponseDecoder::new("GET", 64);
    assert!(matches!(
        conflict_cl.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n"),
        Err(Http1Error::Malformed(_))
    ));
    let mut plus_hex = Http1ResponseDecoder::new("GET", 64);
    assert!(matches!(
        plus_hex.feed(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"),
        Err(Http1Error::Malformed(_))
    ));
    let mut too_big = Http1ResponseDecoder::new("GET", 4);
    assert!(matches!(
        too_big.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
        Err(Http1Error::BodyTooLarge { limit: 4 })
    ));
    let mut many_1xx = Http1ResponseDecoder::new("GET", 64);
    assert!(matches!(
        many_1xx.feed(
            b"HTTP/1.1 100 Continue\r\n\r\n\
              HTTP/1.1 100 Continue\r\n\r\n\
              HTTP/1.1 100 Continue\r\n\r\n\
              HTTP/1.1 100 Continue\r\n\r\n\
              HTTP/1.1 100 Continue\r\n\r\n"
        ),
        Err(Http1Error::Malformed(_))
    ));

    // 5. Close-delimited response completes on finish_eof.
    let mut close_dec = Http1ResponseDecoder::new("GET", 64);
    assert!(!close_dec.feed(b"HTTP/1.1 200 OK\r\n\r\npay").unwrap());
    assert!(!close_dec.feed(b"load").unwrap());
    assert_eq!(close_dec.finish_eof().unwrap().body, b"payload");

    // 6. Standalone ChunkedBodyDecoder handles hex overflow safely.
    let mut raw = b"ffffffffffffffffffffffff\r\n".to_vec();
    let mut out = Vec::new();
    let mut cdec = ChunkedBodyDecoder::new(1024);
    assert!(matches!(
        cdec.advance(&mut raw, &mut out),
        Err(Http1Error::BodyTooLarge { limit: 1024 })
    ));
}

#[test]
fn server_request_head_parser_enforces_smuggling_and_keep_alive_rules() {
    let raw = b"POST /items?limit=42&no_forward=1 HTTP/1.1\r\n\
                Host: localhost:8080\r\n\
                Content-Length: 11\r\n\
                X-Glommio-Forwarded: true\r\n\
                \r\n\
                hello world";
    let hdr_end = find_header_end(raw).unwrap();
    let head = parse_request_head(&raw[..hdr_end]).unwrap();
    assert_eq!(head.method, "POST");
    assert_eq!(head.path, "/items");
    assert_eq!(head.raw_path, "/items?limit=42&no_forward=1");
    assert_eq!(head.content_length, 11);
    assert!(head.keep_alive);
    assert!(!head.is_chunked);
    assert_eq!(header_value(head.headers_raw, "host"), Some("localhost:8080"));
    assert!(has_header_truthy(head.headers_raw, "x-glommio-forwarded"));
    assert_eq!(parse_query_param(head.raw_path, "no_forward"), Some("1"));
    assert_eq!(parse_query_usize(head.raw_path, "limit", 10), 42);
    assert_eq!(parse_query_usize(head.raw_path, "missing", 10), 10);

    // HTTP/1.0 defaults to close unless Connection: keep-alive is set.
    let h10_close = parse_request_head(b"GET / HTTP/1.0\r\nHost: x").unwrap();
    assert!(!h10_close.keep_alive);
    let h10_ka =
        parse_request_head(b"GET / HTTP/1.0\r\nConnection: keep-alive").unwrap();
    assert!(h10_ka.keep_alive);
    assert!(!should_keep_alive("GET / HTTP/1.1\r\nConnection: keep-alive, close", "HTTP/1.1"));

    // Reject TE + CL smuggling, conflicting CL, and whitespace before colon.
    assert!(parse_request_head(
        b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5"
    )
    .is_err());
    assert!(parse_request_head(
        b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 7"
    )
    .is_err());
    assert!(parse_request_head(b"GET / HTTP/1.1\r\nHost : bad").is_err());
    assert_eq!(parse_content_length("POST / HTTP/1.1\r\nContent-Length: 5, 5").unwrap(), Some(5));
    assert!(parse_content_length("POST / HTTP/1.1\r\nContent-Length: 5, 6").is_err());
}

#[test]
fn shared_http_response_json_escaping_wire_encoding_and_dates() {
    let resp = HttpResponse::bad_request("bad \"quote\" \\ line\nctrl\x01");
    assert_eq!(resp.status_code(), 400);
    assert_eq!(
        core::str::from_utf8(&resp.body).unwrap(),
        r#"{"error":"bad \"quote\" \\ line\nctrl\u0001"}"#
    );

    let mut wire = Vec::new();
    resp.encode_wire(true, &mut wire);
    let wire_str = core::str::from_utf8(&wire).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 400 Bad Request\r\n"));
    assert!(wire_str.contains("Connection: keep-alive\r\n\r\n"));

    let mut wire2 = Vec::new();
    encode_response("200 OK", "text/plain", b"hi", false, None, &mut wire2);
    assert_eq!(
        core::str::from_utf8(&wire2).unwrap(),
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"
    );

    let mut digits = String::new();
    push_u64_ascii(&mut digits, 0);
    digits.push(',');
    push_u64_ascii(&mut digits, u64::MAX);
    assert_eq!(digits, "0,18446744073709551615");

    let mut escaped = String::new();
    escape_json_str(&mut escaped, "\x08\x0c\r\n\t\"\\");
    assert_eq!(escaped, r#"\b\f\r\n\t\"\\"#);

    let owned = OwnedHttpRequest {
        method: String::from("GET"),
        path: String::from("/items"),
        raw_path: String::from("/items?page=3"),
        headers: HeaderMap::new(),
        body: b"bin\xFF".to_vec(),
    };
    assert_eq!(owned.body_str(), None);
    assert_eq!(owned.query_param("page"), Some("3"));

    assert_eq!(
        parse_http_date_unix_secs("Sun, 06 Nov 1994 08:49:37 GMT"),
        Some(784_111_777)
    );
    assert_eq!(
        parse_http_date_unix_secs("Thu, 29 Feb 2024 12:34:56 GMT"),
        Some(1_709_210_096)
    );
    assert_eq!(
        parse_http_date_unix_secs("Fri, 29 Feb 2023 00:00:00 GMT"),
        None
    );
    assert_eq!(
        parse_http_date_unix_secs("Sun, +06 Nov 1994 08:49:37 GMT"),
        None
    );
}

#[test]
fn deterministic_hostile_fuzz_never_panics() {
    let mut state: u64 = 0xD1B5_4A32_D192_ED03;
    let mut next_u64 = || {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        state
    };
    let mut buf = Vec::with_capacity(256);

    for i in 0..25_000usize {
        buf.clear();
        let len = (next_u64() as usize) % 200;
        for _ in 0..len {
            let b = match (next_u64() % 16) as u8 {
                0 => b'\r',
                1 => b'\n',
                2 => b':',
                3 => b' ',
                4 => b'0',
                5 => b';',
                6 => b'/',
                7 => b'?',
                _ => (next_u64() & 0xFF) as u8,
            };
            buf.push(b);
        }

        if let Ok(s) = core::str::from_utf8(&buf) {
            let _ = ParsedUrl::parse(s);
            let _ = parse_http_date_unix_secs(s);
            let _ = parse_content_length(s);
            let _ = HeaderMap::parse_raw_head(s);
            let _ = HeaderMap::parse_raw_head_lossy(s);
            let _ = RoutePattern::parse(s);
        }
        let _ = parse_request_head(&buf);

        let mut dec = Http1ResponseDecoder::new(if i % 5 == 0 { "HEAD" } else { "GET" }, 256)
            .with_max_header_bytes(256);
        let mid = buf.len() / 2;
        if let Ok(false) = dec.feed(&buf[..mid]) {
            let _ = dec.feed(&buf[mid..]);
        }
        let _ = dec.finish_eof();

        let mut body_dec = Http1BodyDecoder::chunked(256);
        let mut raw_copy = buf.clone();
        let _ = body_dec.feed(&mut raw_copy);
        let _ = body_dec.finish_eof();
    }
}

fn block_on_ready<F: core::future::Future>(fut: F) -> F::Output {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    let mut fut = pin!(fut);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("expected synchronous ready future in http1-core unit test"),
    }
}

#[test]
fn header_map_validation_multi_value_and_response_wire_smuggling_guard() {
    let mut map = HeaderMap::new();
    map.try_insert("X-Trace-Id", "abc-123").unwrap();
    assert_eq!(map.get("x-trace-id"), Some("abc-123"));
    map.try_append("Set-Cookie", "a=1").unwrap();
    map.try_append("set-cookie", "b=2").unwrap();
    let cookies: Vec<&str> = map.get_all("Set-Cookie").collect();
    assert_eq!(cookies, vec!["a=1", "b=2"]);

    // CRLF and invalid token injection rejected fail-closed.
    assert!(map.try_insert("Bad\r\nHeader", "v").is_err());
    assert!(map.try_insert("X-Ok", "v\r\nInjected: 1").is_err());

    // Cap enforcement.
    let mut full = HeaderMap::new();
    for i in 0..MAX_HEADERS {
        full.try_append(format!("X-H-{i}"), "1").unwrap();
    }
    assert!(matches!(
        full.try_append("X-Overflow", "1"),
        Err(Http1Error::HeaderTooLarge { .. })
    ));

    // Response wire encoding emits safe extra headers and strips framing smuggling headers.
    let mut resp = HttpResponse::ok_text("hello")
        .try_with_header("ETag", "\"v1\"")
        .unwrap()
        .try_with_header("Cache-Control", "public, max-age=60")
        .unwrap();
    resp.headers.try_insert("Content-Length", "9999").unwrap();
    resp.headers.try_insert("Transfer-Encoding", "chunked").unwrap();
    let mut wire = Vec::new();
    resp.encode_wire(true, &mut wire);
    let s = core::str::from_utf8(&wire).unwrap();
    assert!(s.contains("Content-Length: 5\r\n"));
    assert!(!s.contains("Content-Length: 9999"));
    assert!(!s.contains("Transfer-Encoding: chunked"));
    assert!(s.contains("ETag: \"v1\"\r\n"));
    assert!(s.contains("Cache-Control: public, max-age=60\r\n"));
    assert!(!s.contains("Cache-Control: no-store"));
}

#[test]
fn streaming_chunked_encoder_and_body_decoder_preserve_trailers_and_pipeline() {
    let mut wire = Vec::new();
    ChunkedBodyEncoder::encode_chunk(b"", &mut wire); // empty slice must be ignored
    assert!(wire.is_empty());
    ChunkedBodyEncoder::encode_chunk(b"hello ", &mut wire);
    ChunkedBodyEncoder::encode_chunk(b"world", &mut wire);

    // Forbidden trailer rejected.
    let mut bad_trailers = HeaderMap::new();
    bad_trailers.try_insert("Content-Length", "0").unwrap();
    assert!(ChunkedBodyEncoder::encode_final_chunk_with_trailers(&bad_trailers, &mut wire).is_err());

    // Valid trailer + pipelined next request bytes.
    let mut trailers = HeaderMap::new();
    trailers.try_insert("X-Checksum", "crc32c-ok").unwrap();
    ChunkedBodyEncoder::encode_final_chunk_with_trailers(&trailers, &mut wire).unwrap();
    let pipelined = b"GET /next HTTP/1.1\r\n\r\n";
    wire.extend_from_slice(pipelined);

    // Feed 1 byte at a time into Http1BodyDecoder.
    let mut dec = Http1BodyDecoder::chunked(1024);
    let mut buf = Vec::new();
    let mut payload = Vec::new();
    let mut got_trailers = None;
    let mut got_end = false;
    for &b in &wire {
        buf.push(b);
        for frame in dec.feed(&mut buf).unwrap() {
            match frame {
                BodyFrame::Data(chunk) => payload.extend_from_slice(&chunk),
                BodyFrame::Trailers(t) => got_trailers = Some(t),
                BodyFrame::End => got_end = true,
            }
        }
    }
    assert!(got_end);
    assert!(dec.is_complete());
    assert_eq!(payload, b"hello world");
    assert_eq!(dec.bytes_decoded(), 11);
    assert_eq!(
        got_trailers.as_ref().and_then(|t| t.get("x-checksum")),
        Some("crc32c-ok")
    );
    // Pipelined bytes remain untouched in `buf`.
    assert_eq!(buf, pipelined);

    // Fixed-length streaming + EOF truncation failure.
    let mut fixed = Http1BodyDecoder::fixed_length(5, 16).unwrap();
    let mut partial = b"abc".to_vec();
    assert_eq!(
        fixed.feed(&mut partial).unwrap(),
        vec![BodyFrame::Data(b"abc".to_vec())]
    );
    assert!(matches!(fixed.finish_eof(), Err(Http1Error::Incomplete)));
    let mut rest = b"deEXTRA".to_vec();
    assert_eq!(
        fixed.feed(&mut rest).unwrap(),
        vec![BodyFrame::Data(b"de".to_vec()), BodyFrame::End]
    );
    assert_eq!(rest, b"EXTRA");
}

#[test]
fn portable_router_and_send_router_precedence_nesting_middleware_head_and_405() {
    use core::cell::RefCell;

    struct TraceMw(&'static str);
    impl PortableMiddleware<RefCell<Vec<String>>> for TraceMw {
        fn handle<'a>(
            &'a self,
            ctx: RouteContext,
            state: &'a RefCell<Vec<String>>,
            next: PortableNext<'a, RefCell<Vec<String>>>,
        ) -> LocalHttpFuture<'a> {
            let tag = self.0;
            Box::pin(async move {
                state.borrow_mut().push(format!("before:{tag}"));
                let mut resp = next.run(ctx).await;
                state.borrow_mut().push(format!("after:{tag}"));
                let _ = resp.headers.try_append("X-Mw", tag);
                resp
            })
        }
    }

    let api = PortableRouter::<RefCell<Vec<String>>>::new()
        .get("/items/special", |_ctx, _st| async {
            HttpResponse::ok_text("static-special")
        })
        .get("/items/:id", |ctx, _st| async move {
            let id = ctx.param("id").unwrap_or("?");
            HttpResponse::ok_text(format!("param:{id}"))
        })
        .post("/items", |ctx, _st| async move {
            HttpResponse::created_json(format!("{{\"body\":\"{}\"}}", ctx.body_str().unwrap_or("")))
        })
        .get("/files/*rest", |ctx, _st| async move {
            HttpResponse::ok_text(format!("wild:{}", ctx.param("rest").unwrap_or("")))
        });

    let router = PortableRouter::new()
        .nest("/v1", api)
        .layer(TraceMw("outer"))
        .layer(TraceMw("inner"));

    let state = RefCell::new(Vec::new());

    // Static route beats :param regardless of path.
    let resp = block_on_ready(router.dispatch(OwnedHttpRequest::new("GET", "/v1/items/special", Vec::new()), &state));
    assert_eq!(resp.status, "200 OK");
    assert_eq!(resp.body, b"static-special");
    assert_eq!(
        *state.borrow(),
        vec!["before:outer", "before:inner", "after:inner", "after:outer"]
    );
    let mw_hdrs: Vec<&str> = resp.headers.get_all("x-mw").collect();
    assert_eq!(mw_hdrs, vec!["inner", "outer"]);

    // Param extraction + trailing slash normalization.
    let resp_param = block_on_ready(router.dispatch(OwnedHttpRequest::new("GET", "/v1/items/42/", Vec::new()), &state));
    assert_eq!(resp_param.body, b"param:42");

    // Wildcard matching.
    let resp_wild = block_on_ready(router.dispatch(OwnedHttpRequest::new("GET", "/v1/files/a/b/c.txt", Vec::new()), &state));
    assert_eq!(resp_wild.body, b"wild:a/b/c.txt");

    // Automatic HEAD -> GET fallback strips body but preserves headers and status.
    let resp_head = block_on_ready(router.dispatch(OwnedHttpRequest::new("HEAD", "/v1/items/42", Vec::new()), &state));
    assert_eq!(resp_head.status, "200 OK");
    assert!(resp_head.body.is_empty());
    assert!(resp_head.headers.contains_key("x-mw"));

    // 405 Method Not Allowed includes Allow header.
    let resp_405 = block_on_ready(router.dispatch(OwnedHttpRequest::new("DELETE", "/v1/items", Vec::new()), &state));
    assert_eq!(resp_405.status, "405 Method Not Allowed");
    assert_eq!(resp_405.headers.get("allow"), Some("POST"));

    // 404 Not Found.
    let resp_404 = block_on_ready(router.dispatch(OwnedHttpRequest::new("GET", "/missing", Vec::new()), &state));
    assert_eq!(resp_404.status, "404 Not Found");

    // Verify SendPortableRouter compiles as Send + Sync and dispatches identically.
    fn assert_send_sync<T: Send + Sync>(_: &T) {}
    let send_router = SendPortableRouter::<u64>::new().get("/ping/:n", |ctx, state| {
        let base = *state;
        async move {
            let n: u64 = ctx.param_parse("n").unwrap_or(0);
            HttpResponse::ok_text(format!("{}", base + n))
        }
    });
    assert_send_sync(&send_router);
    let resp_send = block_on_ready(send_router.dispatch(OwnedHttpRequest::new("GET", "/ping/7", Vec::new()), &100));
    assert_eq!(resp_send.body, b"107");
}
