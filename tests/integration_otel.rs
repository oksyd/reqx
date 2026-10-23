#![cfg(all(feature = "otel", any(feature = "_async", feature = "_blocking")))]

mod support;

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use opentelemetry::baggage::BaggageExt;
use opentelemetry::propagation::TextMapCompositePropagator;
#[cfg(feature = "_async")]
use opentelemetry::trace::FutureExt;
use opentelemetry::trace::{SpanKind, Status, TraceContextExt, Tracer};
use opentelemetry::{Context, KeyValue, global};
use opentelemetry_sdk::propagation::{BaggagePropagator, TraceContextPropagator};
use opentelemetry_sdk::trace::{InMemorySpanExporter, SdkTracerProvider, SpanData};
use reqx::advanced::{Interceptor, RequestContext};
use reqx::prelude::{RedirectPolicy, RetryPolicy};

fn exporter() -> &'static InMemorySpanExporter {
    static EXPORTER: OnceLock<InMemorySpanExporter> = OnceLock::new();
    EXPORTER.get_or_init(|| {
        support::install_crypto_provider();
        let exporter = InMemorySpanExporter::default();
        global::set_tracer_provider(
            SdkTracerProvider::builder()
                .with_simple_exporter(exporter.clone())
                .build(),
        );
        global::set_text_map_propagator(TextMapCompositePropagator::new(vec![
            Box::new(TraceContextPropagator::new()),
            Box::new(BaggagePropagator::new()),
        ]));
        exporter
    })
}

fn parent() -> Context {
    exporter();
    let span = global::tracer("reqx-test").start_with_context("upstream", &Context::new());
    Context::new()
        .with_span(span)
        .with_baggage([KeyValue::new("tenant", "test")])
}

fn client_spans(parent: &Context) -> Vec<SpanData> {
    exporter()
        .get_finished_spans()
        .expect("exported spans")
        .into_iter()
        .filter(|span| {
            span.span_kind == SpanKind::Client
                && span.span_context.trace_id() == parent.span().span_context().trace_id()
        })
        .collect()
}

fn one_client_span(parent: &Context) -> SpanData {
    let mut spans = client_spans(parent);
    assert_eq!(
        spans.len(),
        1,
        "exactly one completed CLIENT span per logical request"
    );
    let span = spans.pop().expect("client span");
    assert_eq!(span.parent_span_id, parent.span().span_context().span_id());
    span
}

fn assert_propagated(request: &RecordedRequest, parent: &Context, client: &SpanData) {
    let extracted = global::get_text_map_propagator(|p| p.extract(&request.headers));
    assert_eq!(
        extracted.span().span_context().trace_id(),
        parent.span().span_context().trace_id()
    );
    assert_eq!(
        extracted.span().span_context().span_id(),
        client.span_context.span_id()
    );
    assert_ne!(
        client.span_context.span_id(),
        parent.span().span_context().span_id()
    );
    assert_eq!(
        request.headers.get("baggage").map(String::as_str),
        Some("tenant=test")
    );
    assert_eq!(
        request
            .headers
            .get("tracestate")
            .map(String::as_str)
            .unwrap_or_default(),
        parent.span().span_context().trace_state().header(),
        "tracestate must come from the CLIENT span, including an empty state"
    );
    let downstream = global::tracer("test-server").start_with_context("downstream", &extracted);
    let downstream = Context::new().with_span(downstream);
    downstream.span().end();
    let finished = exporter().get_finished_spans().expect("downstream export");
    let server_span = finished
        .iter()
        .find(|span| span.span_context.span_id() == downstream.span().span_context().span_id())
        .expect("server span");
    assert_eq!(server_span.parent_span_id, client.span_context.span_id());
}

struct StaleHeaders;
impl Interceptor for StaleHeaders {
    fn on_request(&self, _: &RequestContext, headers: &mut http::HeaderMap) {
        for (key, value) in [
            ("traceparent", "caller-value"),
            ("tracestate", "caller=stale"),
            ("baggage", "caller=stale"),
        ] {
            headers.insert(
                http::HeaderName::from_static(key),
                http::HeaderValue::from_static(value),
            );
        }
    }
}

fn configured<T>(builder: reqx::ClientBuilder<T>, origins: &[&str]) -> reqx::ClientBuilder<T> {
    builder
        .otel_enabled(true)
        .otel_propagation_origins(origins)
        .expect("trusted origins")
        .request_timeout(Duration::from_secs(3))
        .redirect_policy(RedirectPolicy::limited(4))
        .retry_policy(
            RetryPolicy::standard()
                .max_attempts(3)
                .base_backoff(Duration::from_millis(1))
                .max_backoff(Duration::from_millis(1))
                .jitter_ratio(0.0),
        )
        .interceptor(Arc::new(StaleHeaders))
}

#[derive(Clone)]
struct RecordedRequest {
    path: String,
    headers: HashMap<String, String>,
}

enum Reply {
    Status(u16),
    Redirect(String),
    Truncated,
    Hold { send_headers: bool },
}

struct Server {
    url: String,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    stopped: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl Server {
    fn new(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let url = format!("http://{}", listener.local_addr().expect("server address"));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stopped = Arc::new(AtomicBool::new(false));
        let captured = Arc::clone(&requests);
        let stop = Arc::clone(&stopped);
        let join = thread::spawn(move || {
            for reply in replies {
                let mut stream = loop {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1))
                        }
                        Err(e) => panic!("accept request: {e}"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read timeout");
                let mut raw = Vec::new();
                while !raw.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if stream.read(&mut byte).expect("read request") == 0 {
                        return;
                    }
                    raw.push(byte[0]);
                }
                let text = String::from_utf8(raw).expect("ASCII request");
                let mut lines = text.split("\r\n");
                let path = lines
                    .next()
                    .expect("request line")
                    .split_whitespace()
                    .nth(1)
                    .expect("request path")
                    .to_owned();
                let headers = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(key, value)| (key.to_ascii_lowercase(), value.trim().to_owned()))
                    .collect();
                captured
                    .lock()
                    .expect("captured requests")
                    .push(RecordedRequest { path, headers });
                let response = match reply {
                    Reply::Status(status) => format!(
                        "HTTP/1.1 {status} Test\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    ),
                    Reply::Redirect(location) => format!(
                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    Reply::Truncated => {
                        "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nx"
                            .to_owned()
                    }
                    Reply::Hold { send_headers } => {
                        if send_headers {
                            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n");
                        }
                        while !stop.load(Ordering::Relaxed) {
                            thread::sleep(Duration::from_millis(1));
                        }
                        return;
                    }
                };
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self {
            url,
            requests,
            stopped,
            join: Some(join),
        }
    }

    fn requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().expect("captured requests").clone()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            join.join().expect("test server thread");
        }
    }
}

#[cfg(feature = "_async")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn async_retries_and_same_origin_redirects_propagate_one_client_span() {
    let parent = parent();
    let server = Server::new(vec![
        Reply::Redirect("/next".into()),
        Reply::Status(503),
        Reply::Status(200),
    ]);
    let client = configured(reqx::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    client
        .get("/start")
        .send()
        .with_context(parent.clone())
        .await
        .expect("retried request");
    let span = one_client_span(&parent);
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_propagated(request, &parent, &span);
    }
}

#[cfg(feature = "_blocking")]
#[test]
fn blocking_retries_and_same_origin_redirects_propagate_one_client_span() {
    let parent = parent();
    let server = Server::new(vec![
        Reply::Redirect("/next".into()),
        Reply::Status(503),
        Reply::Status(200),
    ]);
    let client = configured(reqx::blocking::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    {
        let _guard = parent.clone().attach();
        client.get("/start").send().expect("retried request");
    }
    let span = one_client_span(&parent);
    let requests = server.requests();
    assert_eq!(requests.len(), 3);
    for request in &requests {
        assert_propagated(request, &parent, &span);
    }
}

fn assert_redirect_headers(
    requests: &[RecordedRequest],
    parent: &Context,
    enabled: bool,
    allow_target: bool,
) {
    let span = one_client_span(parent);
    assert_eq!(requests.len(), 2);
    for (index, request) in requests.iter().enumerate() {
        if !enabled {
            assert_eq!(
                request.headers.get("traceparent").map(String::as_str),
                Some("caller-value")
            );
            assert_eq!(
                request.headers.get("tracestate").map(String::as_str),
                Some("caller=stale")
            );
            assert_eq!(
                request.headers.get("baggage").map(String::as_str),
                Some("caller=stale")
            );
        } else if index == 0 || allow_target {
            assert_propagated(request, parent, &span);
        } else {
            for key in ["traceparent", "tracestate", "baggage"] {
                assert!(!request.headers.contains_key(key));
            }
        }
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn async_cross_origin_redirects_follow_the_allowlist_and_disabled_mode_preserves_headers() {
    for (enabled, allow_target) in [(true, false), (true, true), (false, false)] {
        let parent = parent();
        let target = Server::new(vec![Reply::Status(200)]);
        let source = Server::new(vec![Reply::Redirect(target.url.clone())]);
        let origins: Vec<_> = if !enabled {
            vec![]
        } else if allow_target {
            vec![source.url.as_str(), target.url.as_str()]
        } else {
            vec![source.url.as_str()]
        };
        let client = configured(reqx::Client::builder(&source.url), &origins)
            .build()
            .expect("client");
        client
            .get("/")
            .send()
            .with_context(parent.clone())
            .await
            .expect("redirect response");
        let requests: Vec<_> = source
            .requests()
            .into_iter()
            .chain(target.requests())
            .collect();
        assert_redirect_headers(&requests, &parent, enabled, allow_target);
    }
}

#[cfg(feature = "_blocking")]
#[test]
fn blocking_cross_origin_redirects_follow_the_allowlist_and_disabled_mode_preserves_headers() {
    for (enabled, allow_target) in [(true, false), (true, true), (false, false)] {
        let parent = parent();
        let target = Server::new(vec![Reply::Status(200)]);
        let source = Server::new(vec![Reply::Redirect(target.url.clone())]);
        let origins: Vec<_> = if !enabled {
            vec![]
        } else if allow_target {
            vec![source.url.as_str(), target.url.as_str()]
        } else {
            vec![source.url.as_str()]
        };
        let client = configured(reqx::blocking::Client::builder(&source.url), &origins)
            .build()
            .expect("client");
        {
            let _guard = parent.clone().attach();
            client.get("/").send().expect("redirect response");
        }
        let requests: Vec<_> = source
            .requests()
            .into_iter()
            .chain(target.requests())
            .collect();
        assert_redirect_headers(&requests, &parent, enabled, allow_target);
    }
}

#[cfg(feature = "_async")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_async_requests_keep_their_parent_context_across_task_switches() {
    let parents: Vec<_> = (0..8).map(|_| parent()).collect();
    let server = Server::new((0..parents.len()).map(|_| Reply::Status(200)).collect());
    let client = configured(reqx::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    let mut tasks = Vec::new();
    for (index, parent) in parents.iter().enumerate() {
        let client = client.clone();
        tasks.push(tokio::spawn(
            async move {
                tokio::task::yield_now().await;
                client
                    .get(format!("/{index}"))
                    .send()
                    .await
                    .expect("concurrent response");
                tokio::task::yield_now().await;
            }
            .with_context(parent.clone()),
        ));
    }
    for task in tasks {
        task.await.expect("request task");
    }
    assert!(!Context::current().span().span_context().is_valid());
    let requests = server.requests();
    assert_eq!(requests.len(), parents.len());
    for (index, parent) in parents.iter().enumerate() {
        let request = requests
            .iter()
            .find(|r| r.path == format!("/{index}"))
            .expect("request captured");
        assert_propagated(request, parent, &one_client_span(parent));
    }
}

fn assert_completion(parent: &Context, outcome: &str) {
    let span = one_client_span(parent);
    assert!(span.end_time >= span.start_time);
    let canceled = span
        .attributes
        .iter()
        .any(|a| a.key.as_str() == "reqx.request.canceled" && a.value.to_string() == "true");
    assert_eq!(canceled, outcome == "drop" || outcome == "cancel");
    assert_eq!(
        matches!(span.status, Status::Error { .. }),
        outcome == "error"
    );
}

#[cfg(feature = "_blocking")]
#[test]
fn concurrent_blocking_requests_keep_their_parent_context() {
    let parents: Vec<_> = (0..4).map(|_| parent()).collect();
    let server = Server::new((0..parents.len()).map(|_| Reply::Status(200)).collect());
    let client = configured(reqx::blocking::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    thread::scope(|scope| {
        for (index, parent) in parents.iter().enumerate() {
            let client = &client;
            scope.spawn(move || {
                let _guard = parent.clone().attach();
                client
                    .get(format!("/{index}"))
                    .send()
                    .expect("concurrent response");
            });
        }
    });
    assert!(!Context::current().span().span_context().is_valid());
    let requests = server.requests();
    assert_eq!(requests.len(), parents.len());
    for (index, parent) in parents.iter().enumerate() {
        let request = requests
            .iter()
            .find(|r| r.path == format!("/{index}"))
            .expect("request captured");
        assert_propagated(request, parent, &one_client_span(parent));
    }
}

#[cfg(feature = "_blocking")]
#[test]
fn blocking_timeout_ends_its_client_span() {
    let parent = parent();
    let server = Server::new(vec![Reply::Hold {
        send_headers: false,
    }]);
    let client = configured(reqx::blocking::Client::builder(&server.url), &[&server.url])
        .request_timeout(Duration::from_millis(50))
        .retry_policy(RetryPolicy::disabled())
        .build()
        .expect("client");
    let result = {
        let _guard = parent.clone().attach();
        client.get("/").send()
    };
    assert!(matches!(result, Err(reqx::Error::Timeout { .. })));
    assert_completion(&parent, "error");
}

#[test]
fn propagation_origins_validate_without_accepting_paths_or_credentials() {
    #[cfg(feature = "_async")]
    use reqx::Client;
    #[cfg(not(feature = "_async"))]
    use reqx::blocking::Client;
    for origin in [
        "",
        "/relative",
        "ftp://example.com",
        "https://user:password@example.com",
        "https://example.com/path",
        "https://example.com?token=secret",
        "https://example.com/#fragment",
    ] {
        assert!(
            Client::builder("https://example.com")
                .otel_propagation_origins([origin])
                .is_err()
        );
    }
    for origin in [
        "http://example.com",
        "https://example.com/",
        "https://EXAMPLE.com:443",
        "http://[::1]:8080",
    ] {
        assert!(
            Client::builder("https://example.com")
                .otel_propagation_origins([origin])
                .is_ok()
        );
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn telemetry_disabled_or_an_empty_allowlist_does_not_rewrite_headers() {
    for telemetry_enabled in [false, true] {
        let parent = parent();
        let server = Server::new(vec![Reply::Status(200)]);
        let builder = configured(reqx::Client::builder(&server.url), &[&server.url]);
        let builder = if telemetry_enabled {
            builder
                .otel_propagation_origins(std::iter::empty::<&str>())
                .expect("clear origins")
        } else {
            builder.otel_enabled(false)
        };
        let client = builder.build().expect("client");
        client
            .get("/")
            .send()
            .with_context(parent.clone())
            .await
            .expect("response");
        assert_eq!(server.requests()[0].headers["traceparent"], "caller-value");
        assert_eq!(client_spans(&parent).len(), usize::from(telemetry_enabled));
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn propagation_checks_the_initial_absolute_target_and_scheme() {
    for allowed in ["http://localhost:1", "https://127.0.0.1"] {
        let parent = parent();
        let server = Server::new(vec![Reply::Status(200)]);
        let origin = if allowed.starts_with("https:") {
            server.url.replacen("http:", "https:", 1)
        } else {
            allowed.to_owned()
        };
        let client = configured(reqx::Client::builder("http://localhost:1"), &[&origin])
            .build()
            .expect("client");
        client
            .get(&server.url)
            .send()
            .with_context(parent.clone())
            .await
            .expect("absolute target");
        for key in ["traceparent", "tracestate", "baggage"] {
            assert!(!server.requests()[0].headers.contains_key(key));
        }
        one_client_span(&parent);
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn async_stream_spans_end_on_eof_error_or_drop() {
    for outcome in ["success", "error", "drop"] {
        let parent = parent();
        let server = Server::new(vec![if outcome == "error" {
            Reply::Truncated
        } else {
            Reply::Status(200)
        }]);
        let client = configured(reqx::Client::builder(&server.url), &[&server.url])
            .build()
            .expect("client");
        let stream = client
            .get("/")
            .send_stream()
            .with_context(parent.clone())
            .await
            .expect("response headers");
        assert!(
            client_spans(&parent).is_empty(),
            "span remains open while response body is owned"
        );
        if outcome == "drop" {
            drop(stream);
        } else {
            let result = stream.into_response_limited(32).await;
            assert_eq!(result.is_err(), outcome == "error");
        }
        assert_completion(&parent, outcome);
    }
}

#[cfg(feature = "_blocking")]
#[test]
fn blocking_stream_spans_end_on_eof_error_or_drop() {
    for outcome in ["success", "error", "drop"] {
        let parent = parent();
        let server = Server::new(vec![if outcome == "error" {
            Reply::Truncated
        } else {
            Reply::Status(200)
        }]);
        let client = configured(reqx::blocking::Client::builder(&server.url), &[&server.url])
            .build()
            .expect("client");
        let stream = {
            let _guard = parent.clone().attach();
            client.get("/").send_stream().expect("response headers")
        };
        assert!(client_spans(&parent).is_empty());
        if outcome == "drop" {
            drop(stream);
        } else {
            let result = stream.into_response_limited(32);
            assert_eq!(result.is_err(), outcome == "error");
        }
        assert_completion(&parent, outcome);
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn canceling_a_stream_read_ends_its_client_span() {
    let parent = parent();
    let server = Server::new(vec![Reply::Hold { send_headers: true }]);
    let client = configured(reqx::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    let stream = client
        .get("/")
        .send_stream()
        .with_context(parent.clone())
        .await
        .expect("headers");
    let mut read = Box::pin(stream.into_response_limited(32));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut read)
            .await
            .is_err()
    );
    assert!(client_spans(&parent).is_empty());
    drop(read);
    assert_completion(&parent, "cancel");
    assert_propagated(&server.requests()[0], &parent, &one_client_span(&parent));
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn canceling_an_async_request_ends_its_client_span() {
    let parent = parent();
    let server = Server::new(vec![Reply::Hold {
        send_headers: false,
    }]);
    let client = configured(reqx::Client::builder(&server.url), &[&server.url])
        .build()
        .expect("client");
    let task = tokio::spawn(client.get("/").send().with_context(parent.clone()));
    tokio::time::timeout(Duration::from_secs(2), async {
        while server.requests().is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("request reached server");
    task.abort();
    assert!(task.await.expect_err("canceled task").is_cancelled());
    assert_completion(&parent, "cancel");
}
