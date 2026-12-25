//! Lightweight `#![no_std]` portable HTTP router, path-parameter extractor,
//! and composable middleware seam shared across Tokio/Axum, Linux `io_uring`
//! `glommio-http`, and bare-metal UEFI `glommio-metal-net` / `glommio-metal-node`.
//!
//! Provides two zero-duplication router flavors over one shared [`RouteTable`]:
//! - [`PortableRouter<S>`]: `!Send` async handlers & middleware for thread-per-core
//!   and bare-metal runtimes (`glommio-http`, `glommio-metal-node`, Tokio `LocalSet`).
//! - [`SendPortableRouter<S>`]: `Send + Sync` async handlers & middleware for
//!   work-stealing / Axum routers (`actors-tokio`) as well as single-thread hosts.

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{fmt, future::Future, pin::Pin, str::FromStr};

use crate::{
    codec::Http1Error,
    headers::HeaderMap,
    response::{HttpResponse, OwnedHttpRequest},
};

/// Maximum segments permitted in a single registered route pattern or matched path.
pub const MAX_ROUTE_SEGMENTS: usize = 32;

/// Maximum path byte length accepted by [`RouteTable::match_request`].
pub const MAX_ROUTE_PATH_BYTES: usize = 8_192;

/// Maximum named parameters extracted from a single route match.
pub const MAX_ROUTE_PARAMS: usize = 16;

/// Standard HTTP methods supported by [`RouteTable`], [`PortableRouter`], and
/// [`SendPortableRouter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HttpMethod {
    /// `GET`
    Get,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `DELETE`
    Delete,
    /// `PATCH`
    Patch,
    /// `HEAD`
    Head,
    /// `OPTIONS`
    Options,
}

impl HttpMethod {
    /// Parses an uppercase HTTP method token (exact RFC 9110 case-sensitive verb).
    #[must_use]
    pub fn parse(method: &str) -> Option<Self> {
        match method {
            "GET" => Some(Self::Get),
            "POST" => Some(Self::Post),
            "PUT" => Some(Self::Put),
            "DELETE" => Some(Self::Delete),
            "PATCH" => Some(Self::Patch),
            "HEAD" => Some(Self::Head),
            "OPTIONS" => Some(Self::Options),
            _ => None,
        }
    }

    /// Returns the canonical uppercase HTTP method string.
    #[inline]
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Delete => "DELETE",
            Self::Patch => "PATCH",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Named path parameters extracted during [`RouteTable::match_request`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteParams {
    entries: Vec<(String, String)>,
}

impl RouteParams {
    /// Creates an empty [`RouteParams`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Looks up extracted parameter `name`.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// Parses extracted parameter `name` via [`FromStr`].
    #[must_use]
    pub fn parse<T: FromStr>(&self, name: &str) -> Option<T> {
        self.get(name)?.parse().ok()
    }

    /// Number of extracted parameters.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no parameters were extracted.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates over `(name, value)` pairs.
    #[inline]
    pub fn iter(&self) -> core::slice::Iter<'_, (String, String)> {
        self.entries.iter()
    }
}

/// Request + extracted path parameters passed to portable HTTP handlers and middleware.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteContext {
    /// Underlying owned HTTP request (method, path, raw_path, headers, body).
    pub request: OwnedHttpRequest,
    /// Named path parameters captured by the matched [`RoutePattern`].
    pub params: RouteParams,
}

impl RouteContext {
    /// Wraps `request` and `params` into a [`RouteContext`].
    #[inline]
    #[must_use]
    pub const fn new(request: OwnedHttpRequest, params: RouteParams) -> Self {
        Self { request, params }
    }

    /// HTTP method string (`"GET"`, `"POST"`, etc.).
    #[inline]
    #[must_use]
    pub fn method(&self) -> &str {
        &self.request.method
    }

    /// Request path before `?`.
    #[inline]
    #[must_use]
    pub fn path(&self) -> &str {
        &self.request.path
    }

    /// Full raw request target including optional `?query`.
    #[inline]
    #[must_use]
    pub fn raw_path(&self) -> &str {
        &self.request.raw_path
    }

    /// Borrows the request's [`HeaderMap`].
    #[inline]
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.request.headers
    }

    /// Case-insensitive header lookup.
    #[inline]
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.request.header(name)
    }

    /// Looks up query parameter `key` from `raw_path`.
    #[inline]
    #[must_use]
    pub fn query_param(&self, key: &str) -> Option<&str> {
        self.request.query_param(key)
    }

    /// Looks up extracted path parameter `name`.
    #[inline]
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params.get(name)
    }

    /// Parses extracted path parameter `name` via [`FromStr`].
    #[inline]
    #[must_use]
    pub fn param_parse<T: FromStr>(&self, name: &str) -> Option<T> {
        self.params.parse(name)
    }

    /// Raw binary-safe request body bytes.
    #[inline]
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.request.body
    }

    /// Request body decoded as UTF-8 if valid UTF-8.
    #[inline]
    #[must_use]
    pub fn body_str(&self) -> Option<&str> {
        self.request.body_str()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PatternSegment {
    Static(String),
    Param(String),
    Wildcard(String),
}

/// Compiled route pattern supporting static segments (`/items`), named parameters
/// (`/items/:id`), and trailing wildcards (`/files/*rest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutePattern {
    raw: String,
    segments: Vec<PatternSegment>,
    static_count: usize,
    has_wildcard: bool,
}

impl RoutePattern {
    /// Compiles a route pattern string (must start with `'/'`).
    pub fn parse(pattern: &str) -> Result<Self, Http1Error> {
        if pattern.is_empty()
            || !pattern.starts_with('/')
            || pattern.len() > MAX_ROUTE_PATH_BYTES
            || pattern.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            return Err(Http1Error::InvalidRequest(format!(
                "invalid route pattern `{pattern}`"
            )));
        }

        let trimmed = strip_trailing_slash(pattern);
        if trimmed == "/" {
            return Ok(Self {
                raw: String::from("/"),
                segments: Vec::new(),
                static_count: 0,
                has_wildcard: false,
            });
        }

        let mut segments = Vec::new();
        let mut static_count = 0usize;
        let mut param_count = 0usize;
        let mut has_wildcard = false;

        let raw_parts: Vec<&str> = trimmed.split('/').skip(1).collect();
        if raw_parts.len() > MAX_ROUTE_SEGMENTS {
            return Err(Http1Error::InvalidRequest(format!(
                "route pattern exceeds {MAX_ROUTE_SEGMENTS} segments"
            )));
        }

        for (idx, seg) in raw_parts.iter().enumerate() {
            if seg.is_empty() {
                return Err(Http1Error::InvalidRequest(format!(
                    "empty segment in route pattern `{pattern}`"
                )));
            }
            if let Some(name) = seg.strip_prefix(':') {
                if name.is_empty() {
                    return Err(Http1Error::InvalidRequest(format!(
                        "empty parameter name in route pattern `{pattern}`"
                    )));
                }
                param_count += 1;
                if param_count > MAX_ROUTE_PARAMS {
                    return Err(Http1Error::InvalidRequest(format!(
                        "route pattern exceeds {MAX_ROUTE_PARAMS} parameters"
                    )));
                }
                segments.push(PatternSegment::Param(String::from(name)));
            } else if let Some(name) = seg.strip_prefix('*') {
                if idx + 1 != raw_parts.len() {
                    return Err(Http1Error::InvalidRequest(format!(
                        "wildcard segment must be final in route pattern `{pattern}`"
                    )));
                }
                if name.is_empty() {
                    return Err(Http1Error::InvalidRequest(format!(
                        "empty wildcard name in route pattern `{pattern}`"
                    )));
                }
                param_count += 1;
                if param_count > MAX_ROUTE_PARAMS {
                    return Err(Http1Error::InvalidRequest(format!(
                        "route pattern exceeds {MAX_ROUTE_PARAMS} parameters"
                    )));
                }
                has_wildcard = true;
                segments.push(PatternSegment::Wildcard(String::from(name)));
            } else {
                static_count += 1;
                segments.push(PatternSegment::Static(String::from(*seg)));
            }
        }

        Ok(Self {
            raw: String::from(trimmed),
            segments,
            static_count,
            has_wildcard,
        })
    }

    /// Returns the normalized pattern string.
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Joins `prefix` in front of this pattern (for router nesting).
    pub fn with_prefix(&self, prefix: &str) -> Result<Self, Http1Error> {
        let norm_prefix = strip_trailing_slash(prefix);
        if norm_prefix.is_empty() || !norm_prefix.starts_with('/') {
            return Err(Http1Error::InvalidRequest(format!(
                "invalid nest prefix `{prefix}`"
            )));
        }
        let joined = if norm_prefix == "/" {
            self.raw.clone()
        } else if self.raw == "/" {
            String::from(norm_prefix)
        } else {
            format!("{norm_prefix}{}", self.raw)
        };
        Self::parse(&joined)
    }

    /// Specificity rank tuple: static routes outrank param routes, which outrank wildcards.
    #[inline]
    fn precedence_key(&self) -> (u8, usize, usize) {
        let kind_rank = if self.has_wildcard {
            0
        } else if self.static_count == self.segments.len() {
            2
        } else {
            1
        };
        (kind_rank, self.static_count, self.segments.len())
    }

    /// Attempts to match `path` (before `?`), returning extracted [`RouteParams`] on match.
    #[must_use]
    pub fn matches(&self, path: &str) -> Option<RouteParams> {
        if path.is_empty()
            || !path.starts_with('/')
            || path.len() > MAX_ROUTE_PATH_BYTES
            || path.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
        {
            return None;
        }
        let clean = strip_trailing_slash(path.split('?').next().unwrap_or(path));
        if clean == "/" {
            return if self.segments.is_empty() {
                Some(RouteParams::new())
            } else {
                None
            };
        }

        let mut path_iter = clean.split('/').skip(1);
        let mut params = RouteParams::new();

        for (idx, pat) in self.segments.iter().enumerate() {
            if idx >= MAX_ROUTE_SEGMENTS {
                return None;
            }
            match pat {
                PatternSegment::Static(expected) => {
                    let actual = path_iter.next()?;
                    if actual != expected {
                        return None;
                    }
                }
                PatternSegment::Param(name) => {
                    let actual = path_iter.next()?;
                    if actual.is_empty() {
                        return None;
                    }
                    params
                        .entries
                        .push((name.clone(), String::from(actual)));
                }
                PatternSegment::Wildcard(name) => {
                    let first = path_iter.next()?;
                    let mut rest = String::from(first);
                    let mut seg_count = idx + 1;
                    for extra in path_iter {
                        seg_count += 1;
                        if seg_count > MAX_ROUTE_SEGMENTS {
                            return None;
                        }
                        rest.push('/');
                        rest.push_str(extra);
                    }
                    params.entries.push((name.clone(), rest));
                    return Some(params);
                }
            }
        }

        if path_iter.next().is_some() {
            return None;
        }
        Some(params)
    }
}

#[inline]
fn strip_trailing_slash(path: &str) -> &str {
    if path.len() > 1 {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    }
}

/// Result of matching `(method, path)` against a [`RouteTable`].
#[derive(Debug)]
pub enum RouteMatch<'a, H> {
    /// Route matched `handler` with extracted `params`.
    Matched {
        /// Matched route handler.
        handler: &'a H,
        /// Captured path parameters.
        params: RouteParams,
        /// `true` when a `HEAD` request matched a `GET` handler automatically.
        head_fallback: bool,
    },
    /// At least one route matched `path`, but not for the requested HTTP method.
    MethodNotAllowed {
        /// Deduplicated list of permitted methods for this path (suitable for `Allow`).
        allowed: Vec<HttpMethod>,
    },
    /// No registered route matched `path`.
    NotFound,
}

struct RouteEntry<H> {
    method: HttpMethod,
    pattern: RoutePattern,
    handler: H,
}

/// Generic `#![no_std]` HTTP route table shared by [`PortableRouter`] and
/// [`SendPortableRouter`], matching static -> param -> wildcard in deterministic
/// precedence order with automatic `HEAD` fallback and `405 Method Not Allowed`.
pub struct RouteTable<H> {
    entries: Vec<RouteEntry<H>>,
}

impl<H> fmt::Debug for RouteTable<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouteTable")
            .field("route_count", &self.entries.len())
            .finish()
    }
}

impl<H> Default for RouteTable<H> {
    fn default() -> Self {
        Self::new()
    }
}

impl<H> RouteTable<H> {
    /// Creates an empty [`RouteTable`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns the number of registered routes.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no routes are registered.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Inserts a validated `(method, pattern, handler)` route.
    pub fn try_insert(
        &mut self,
        method: HttpMethod,
        pattern: &str,
        handler: H,
    ) -> Result<(), Http1Error> {
        let compiled = RoutePattern::parse(pattern)?;
        self.entries.push(RouteEntry {
            method,
            pattern: compiled,
            handler,
        });
        Ok(())
    }

    /// Inserts all routes from `other` prefixed with `prefix`.
    pub fn try_nest(&mut self, prefix: &str, other: Self) -> Result<(), Http1Error> {
        for entry in other.entries {
            let nested = entry.pattern.with_prefix(prefix)?;
            self.entries.push(RouteEntry {
                method: entry.method,
                pattern: nested,
                handler: entry.handler,
            });
        }
        Ok(())
    }

    /// Matches `(method, path)` in deterministic specificity order.
    #[must_use]
    pub fn match_request(&self, method: &str, path: &str) -> RouteMatch<'_, H> {
        let parsed_method = HttpMethod::parse(method);
        let mut best_exact: Option<((u8, usize, usize), &H, RouteParams)> = None;
        let mut best_head_get: Option<((u8, usize, usize), &H, RouteParams)> = None;
        let mut allowed: Vec<HttpMethod> = Vec::new();

        for entry in &self.entries {
            let Some(params) = entry.pattern.matches(path) else {
                continue;
            };
            if !allowed.contains(&entry.method) {
                allowed.push(entry.method);
            }
            if entry.method == HttpMethod::Get && !allowed.contains(&HttpMethod::Head) {
                allowed.push(HttpMethod::Head);
            }
            let rank = entry.pattern.precedence_key();
            if Some(entry.method) == parsed_method {
                if best_exact
                    .as_ref()
                    .is_none_or(|(best_rank, _, _)| rank > *best_rank)
                {
                    best_exact = Some((rank, &entry.handler, params));
                }
            } else if parsed_method == Some(HttpMethod::Head)
                && entry.method == HttpMethod::Get
                && best_head_get
                    .as_ref()
                    .is_none_or(|(best_rank, _, _)| rank > *best_rank)
            {
                best_head_get = Some((rank, &entry.handler, params));
            }
        }

        if let Some((_, handler, params)) = best_exact {
            return RouteMatch::Matched {
                handler,
                params,
                head_fallback: false,
            };
        }
        if let Some((_, handler, params)) = best_head_get {
            return RouteMatch::Matched {
                handler,
                params,
                head_fallback: true,
            };
        }
        if !allowed.is_empty() {
            allowed.sort();
            return RouteMatch::MethodNotAllowed { allowed };
        }
        RouteMatch::NotFound
    }
}

fn method_not_allowed_response(allowed: &[HttpMethod]) -> HttpResponse {
    let mut allow_val = String::new();
    for (idx, m) in allowed.iter().enumerate() {
        if idx > 0 {
            allow_val.push_str(", ");
        }
        allow_val.push_str(m.as_str());
    }
    let mut resp = HttpResponse::method_not_allowed();
    let _ = resp.headers.try_insert("Allow", allow_val);
    resp
}

// ---------------------------------------------------------------------------
// `!Send` Thread-Per-Core / Bare-Metal Portable Router
// ---------------------------------------------------------------------------

/// Boxed `!Send` asynchronous HTTP handler future.
pub type LocalHttpFuture<'a> = Pin<Box<dyn Future<Output = HttpResponse> + 'a>>;

/// Shard-local (`!Send`-capable) asynchronous route handler over state `S`.
pub trait PortableHandler<S>: 'static {
    /// Handles a matched HTTP request against shared shard state `state`.
    fn call<'a>(&'a self, ctx: RouteContext, state: &'a S) -> LocalHttpFuture<'a>;
}

impl<S, F, Fut> PortableHandler<S> for F
where
    S: 'static,
    F: Fn(RouteContext, &S) -> Fut + 'static,
    Fut: Future<Output = HttpResponse> + 'static,
{
    fn call<'a>(&'a self, ctx: RouteContext, state: &'a S) -> LocalHttpFuture<'a> {
        Box::pin((self)(ctx, state))
    }
}

/// Continuation invoking the next middleware or matched handler in [`PortableRouter`].
pub struct PortableNext<'a, S> {
    middlewares: &'a [Box<dyn PortableMiddleware<S>>],
    handler: &'a dyn PortableHandler<S>,
    state: &'a S,
}

impl<S> fmt::Debug for PortableNext<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableNext")
            .field("remaining_middlewares", &self.middlewares.len())
            .finish()
    }
}

impl<'a, S: 'static> PortableNext<'a, S> {
    /// Runs the remainder of the middleware chain and the terminal route handler.
    pub fn run(self, ctx: RouteContext) -> LocalHttpFuture<'a> {
        if let Some((first, rest)) = self.middlewares.split_first() {
            let next = PortableNext {
                middlewares: rest,
                handler: self.handler,
                state: self.state,
            };
            first.handle(ctx, self.state, next)
        } else {
            self.handler.call(ctx, self.state)
        }
    }
}

/// Composable `!Send` HTTP middleware layer for [`PortableRouter`].
pub trait PortableMiddleware<S>: 'static {
    /// Intercepts `ctx` before and/or after invoking `next.run(ctx)`.
    fn handle<'a>(
        &'a self,
        ctx: RouteContext,
        state: &'a S,
        next: PortableNext<'a, S>,
    ) -> LocalHttpFuture<'a>;
}

/// Lightweight `#![no_std]` `!Send`-capable async HTTP router with middleware,
/// nesting, path params, `HEAD` fallback, and `405 Allow` headers.
pub struct PortableRouter<S = ()> {
    routes: RouteTable<Box<dyn PortableHandler<S>>>,
    middlewares: Vec<Box<dyn PortableMiddleware<S>>>,
}

impl<S> fmt::Debug for PortableRouter<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortableRouter")
            .field("routes", &self.routes)
            .field("middleware_count", &self.middlewares.len())
            .finish()
    }
}

impl<S: 'static> Default for PortableRouter<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: 'static> PortableRouter<S> {
    /// Creates an empty [`PortableRouter`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            routes: RouteTable::new(),
            middlewares: Vec::new(),
        }
    }

    /// Registers a route for `(method, pattern)`.
    pub fn try_route<H: PortableHandler<S>>(
        mut self,
        method: HttpMethod,
        pattern: &str,
        handler: H,
    ) -> Result<Self, Http1Error> {
        self.routes.try_insert(method, pattern, Box::new(handler))?;
        Ok(self)
    }

    /// Registers a route for `(method, pattern)`, panicking only on malformed static patterns.
    #[must_use]
    pub fn route<H: PortableHandler<S>>(self, method: HttpMethod, pattern: &str, handler: H) -> Self {
        self.try_route(method, pattern, handler)
            .expect("valid static route pattern")
    }

    /// Registers a `GET` async closure handler.
    #[must_use]
    pub fn get<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + 'static,
        Fut: Future<Output = HttpResponse> + 'static,
    {
        self.route(HttpMethod::Get, pattern, handler)
    }

    /// Registers a `POST` async closure handler.
    #[must_use]
    pub fn post<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + 'static,
        Fut: Future<Output = HttpResponse> + 'static,
    {
        self.route(HttpMethod::Post, pattern, handler)
    }

    /// Registers a `PUT` async closure handler.
    #[must_use]
    pub fn put<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + 'static,
        Fut: Future<Output = HttpResponse> + 'static,
    {
        self.route(HttpMethod::Put, pattern, handler)
    }

    /// Registers a `DELETE` async closure handler.
    #[must_use]
    pub fn delete<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + 'static,
        Fut: Future<Output = HttpResponse> + 'static,
    {
        self.route(HttpMethod::Delete, pattern, handler)
    }

    /// Registers a `PATCH` async closure handler.
    #[must_use]
    pub fn patch<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + 'static,
        Fut: Future<Output = HttpResponse> + 'static,
    {
        self.route(HttpMethod::Patch, pattern, handler)
    }

    /// Mounts all routes from `sub` under `prefix`.
    pub fn try_nest(mut self, prefix: &str, sub: Self) -> Result<Self, Http1Error> {
        self.routes.try_nest(prefix, sub.routes)?;
        Ok(self)
    }

    /// Mounts all routes from `sub` under `prefix`, panicking only on malformed prefix.
    #[must_use]
    pub fn nest(self, prefix: &str, sub: Self) -> Self {
        self.try_nest(prefix, sub).expect("valid route nest prefix")
    }

    /// Appends a [`PortableMiddleware`] layer (outermost layers run first).
    #[must_use]
    pub fn layer<M: PortableMiddleware<S>>(mut self, middleware: M) -> Self {
        self.middlewares.push(Box::new(middleware));
        self
    }

    /// Dispatches `request` against registered routes and middleware using `state`.
    pub async fn dispatch(&self, request: OwnedHttpRequest, state: &S) -> HttpResponse {
        match self.routes.match_request(&request.method, &request.path) {
            RouteMatch::Matched {
                handler,
                params,
                head_fallback,
            } => {
                let ctx = RouteContext::new(request, params);
                let next = PortableNext {
                    middlewares: &self.middlewares,
                    handler: handler.as_ref(),
                    state,
                };
                let mut resp = next.run(ctx).await;
                if head_fallback {
                    resp.body.clear();
                }
                resp
            }
            RouteMatch::MethodNotAllowed { allowed } => method_not_allowed_response(&allowed),
            RouteMatch::NotFound => HttpResponse::not_found("route not found"),
        }
    }
}

// ---------------------------------------------------------------------------
// `Send + Sync` Portable Router (Axum / Multi-Thread Tokio + Single-Thread Hosts)
// ---------------------------------------------------------------------------

/// Boxed `Send` asynchronous HTTP handler future.
pub type SendHttpFuture<'a> = Pin<Box<dyn Future<Output = HttpResponse> + Send + 'a>>;

/// `Send + Sync` asynchronous route handler over shared state `S`.
pub trait SendPortableHandler<S>: Send + Sync + 'static {
    /// Handles a matched HTTP request against shared state `state`.
    fn call<'a>(&'a self, ctx: RouteContext, state: &'a S) -> SendHttpFuture<'a>;
}

impl<S, F, Fut> SendPortableHandler<S> for F
where
    S: Send + Sync + 'static,
    F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = HttpResponse> + Send + 'static,
{
    fn call<'a>(&'a self, ctx: RouteContext, state: &'a S) -> SendHttpFuture<'a> {
        Box::pin((self)(ctx, state))
    }
}

/// Continuation invoking the next middleware or matched handler in [`SendPortableRouter`].
pub struct SendPortableNext<'a, S> {
    middlewares: &'a [Arc<dyn SendPortableMiddleware<S>>],
    handler: &'a dyn SendPortableHandler<S>,
    state: &'a S,
}

impl<S> fmt::Debug for SendPortableNext<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendPortableNext")
            .field("remaining_middlewares", &self.middlewares.len())
            .finish()
    }
}

impl<'a, S: Send + Sync + 'static> SendPortableNext<'a, S> {
    /// Runs the remainder of the middleware chain and the terminal route handler.
    pub fn run(self, ctx: RouteContext) -> SendHttpFuture<'a> {
        if let Some((first, rest)) = self.middlewares.split_first() {
            let next = SendPortableNext {
                middlewares: rest,
                handler: self.handler,
                state: self.state,
            };
            first.handle(ctx, self.state, next)
        } else {
            self.handler.call(ctx, self.state)
        }
    }
}

/// Composable `Send + Sync` HTTP middleware layer for [`SendPortableRouter`].
pub trait SendPortableMiddleware<S>: Send + Sync + 'static {
    /// Intercepts `ctx` before and/or after invoking `next.run(ctx)`.
    fn handle<'a>(
        &'a self,
        ctx: RouteContext,
        state: &'a S,
        next: SendPortableNext<'a, S>,
    ) -> SendHttpFuture<'a>;
}

/// Lightweight `#![no_std]` `Send + Sync` async HTTP router directly bridgeable onto
/// Axum (Tokio), `glommio-http` (Linux `io_uring`), and `glommio-metal-net` (bare metal).
pub struct SendPortableRouter<S = ()> {
    routes: RouteTable<Arc<dyn SendPortableHandler<S>>>,
    middlewares: Vec<Arc<dyn SendPortableMiddleware<S>>>,
}

impl<S> fmt::Debug for SendPortableRouter<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendPortableRouter")
            .field("routes", &self.routes)
            .field("middleware_count", &self.middlewares.len())
            .finish()
    }
}

impl<S: Send + Sync + 'static> Default for SendPortableRouter<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: Send + Sync + 'static> SendPortableRouter<S> {
    /// Creates an empty [`SendPortableRouter`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            routes: RouteTable::new(),
            middlewares: Vec::new(),
        }
    }

    /// Registers a `Send + Sync` route for `(method, pattern)`.
    pub fn try_route<H: SendPortableHandler<S>>(
        mut self,
        method: HttpMethod,
        pattern: &str,
        handler: H,
    ) -> Result<Self, Http1Error> {
        self.routes.try_insert(method, pattern, Arc::new(handler))?;
        Ok(self)
    }

    /// Registers a `Send + Sync` route for `(method, pattern)`.
    #[must_use]
    pub fn route<H: SendPortableHandler<S>>(
        self,
        method: HttpMethod,
        pattern: &str,
        handler: H,
    ) -> Self {
        self.try_route(method, pattern, handler)
            .expect("valid static route pattern")
    }

    /// Registers a `Send + Sync` `GET` async closure handler.
    #[must_use]
    pub fn get<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HttpResponse> + Send + 'static,
    {
        self.route(HttpMethod::Get, pattern, handler)
    }

    /// Registers a `Send + Sync` `POST` async closure handler.
    #[must_use]
    pub fn post<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HttpResponse> + Send + 'static,
    {
        self.route(HttpMethod::Post, pattern, handler)
    }

    /// Registers a `Send + Sync` `PUT` async closure handler.
    #[must_use]
    pub fn put<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HttpResponse> + Send + 'static,
    {
        self.route(HttpMethod::Put, pattern, handler)
    }

    /// Registers a `Send + Sync` `DELETE` async closure handler.
    #[must_use]
    pub fn delete<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HttpResponse> + Send + 'static,
    {
        self.route(HttpMethod::Delete, pattern, handler)
    }

    /// Registers a `Send + Sync` `PATCH` async closure handler.
    #[must_use]
    pub fn patch<F, Fut>(self, pattern: &str, handler: F) -> Self
    where
        F: Fn(RouteContext, &S) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = HttpResponse> + Send + 'static,
    {
        self.route(HttpMethod::Patch, pattern, handler)
    }

    /// Mounts all routes from `sub` under `prefix`.
    pub fn try_nest(mut self, prefix: &str, sub: Self) -> Result<Self, Http1Error> {
        self.routes.try_nest(prefix, sub.routes)?;
        Ok(self)
    }

    /// Mounts all routes from `sub` under `prefix`.
    #[must_use]
    pub fn nest(self, prefix: &str, sub: Self) -> Self {
        self.try_nest(prefix, sub).expect("valid route nest prefix")
    }

    /// Appends a [`SendPortableMiddleware`] layer (outermost layers run first).
    #[must_use]
    pub fn layer<M: SendPortableMiddleware<S>>(mut self, middleware: M) -> Self {
        self.middlewares.push(Arc::new(middleware));
        self
    }

    /// Dispatches `request` against registered routes and middleware using `state`.
    pub async fn dispatch(&self, request: OwnedHttpRequest, state: &S) -> HttpResponse {
        match self.routes.match_request(&request.method, &request.path) {
            RouteMatch::Matched {
                handler,
                params,
                head_fallback,
            } => {
                let ctx = RouteContext::new(request, params);
                let next = SendPortableNext {
                    middlewares: &self.middlewares,
                    handler: handler.as_ref(),
                    state,
                };
                let mut resp = next.run(ctx).await;
                if head_fallback {
                    resp.body.clear();
                }
                resp
            }
            RouteMatch::MethodNotAllowed { allowed } => method_not_allowed_response(&allowed),
            RouteMatch::NotFound => HttpResponse::not_found("route not found"),
        }
    }
}
