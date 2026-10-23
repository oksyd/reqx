#[cfg(feature = "otel")]
mod enabled {
    use std::sync::Arc;
    use std::time::Duration;

    use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
    use opentelemetry::global;
    use opentelemetry::metrics::{Counter, Histogram};
    use opentelemetry::propagation::Injector;
    use opentelemetry::trace::{Span, SpanKind, Status, TraceContextExt, Tracer};
    use opentelemetry::{Context, KeyValue};

    use crate::core::error::Error;
    use crate::core::extensions::OtelPathNormalizer;
    use crate::core::util::{normalize_host_key, same_origin};

    #[derive(Clone, Debug, Default)]
    pub(crate) struct OtelTelemetry {
        inner: Option<Arc<OtelInner>>,
    }

    struct OtelInner {
        client_name: Arc<str>,
        path_normalizer: Arc<dyn OtelPathNormalizer>,
        propagation_origins: Vec<Uri>,
        tracer: global::BoxedTracer,
        requests_started: Counter<u64>,
        requests_succeeded: Counter<u64>,
        requests_failed: Counter<u64>,
        requests_canceled: Counter<u64>,
        retries: Counter<u64>,
        request_latency_ms: Histogram<f64>,
    }

    impl std::fmt::Debug for OtelInner {
        fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter
                .debug_struct("OtelInner")
                .field("client_name", &self.client_name)
                .finish_non_exhaustive()
        }
    }

    #[derive(Debug, Default)]
    pub(crate) struct OtelRequestSpan {
        context: Option<Context>,
    }

    impl OtelTelemetry {
        pub(crate) fn try_enabled(
            client_name: impl Into<String>,
            path_normalizer: Arc<dyn OtelPathNormalizer>,
            propagation_origins: Vec<Uri>,
        ) -> crate::Result<Self> {
            let meter = global::meter("reqx");
            let tracer = global::tracer("reqx");
            let client_name = Arc::<str>::from(client_name.into());
            Ok(Self {
                inner: Some(Arc::new(OtelInner {
                    client_name,
                    path_normalizer,
                    propagation_origins,
                    tracer,
                    requests_started: meter
                        .u64_counter("reqx.request.started")
                        .with_description("Total started HTTP requests")
                        .build(),
                    requests_succeeded: meter
                        .u64_counter("reqx.request.succeeded")
                        .with_description("Total successful HTTP requests")
                        .build(),
                    requests_failed: meter
                        .u64_counter("reqx.request.failed")
                        .with_description("Total failed HTTP requests")
                        .build(),
                    requests_canceled: meter
                        .u64_counter("reqx.request.canceled")
                        .with_description("Total canceled HTTP requests")
                        .build(),
                    retries: meter
                        .u64_counter("reqx.request.retries")
                        .with_description("Total retry attempts")
                        .build(),
                    request_latency_ms: meter
                        .f64_histogram("reqx.request.duration.ms")
                        .with_unit("ms")
                        .with_description("End-to-end request latency in milliseconds")
                        .build(),
                })),
            })
        }

        pub(crate) fn disabled() -> Self {
            Self::default()
        }

        pub(crate) fn record_request_started(&self) {
            let Some(inner) = &self.inner else {
                return;
            };
            inner.requests_started.add(1, &base_attributes(inner));
        }

        pub(crate) fn record_request_succeeded(&self, status: u16) {
            let Some(inner) = &self.inner else {
                return;
            };
            let attributes = [
                KeyValue::new("reqx.client", Arc::clone(&inner.client_name)),
                KeyValue::new("http.response.status_code", i64::from(status)),
            ];
            inner.requests_succeeded.add(1, &attributes);
        }

        pub(crate) fn record_request_failed(&self, error: &Error) {
            let Some(inner) = &self.inner else {
                return;
            };
            let attributes = [
                KeyValue::new("reqx.client", Arc::clone(&inner.client_name)),
                KeyValue::new("error.type", error.code().as_str()),
            ];
            inner.requests_failed.add(1, &attributes);
        }

        pub(crate) fn record_request_canceled(&self) {
            let Some(inner) = &self.inner else {
                return;
            };
            inner.requests_canceled.add(1, &base_attributes(inner));
        }

        pub(crate) fn record_retry(&self) {
            let Some(inner) = &self.inner else {
                return;
            };
            inner.retries.add(1, &base_attributes(inner));
        }

        pub(crate) fn record_request_latency(&self, latency: Duration) {
            let Some(inner) = &self.inner else {
                return;
            };
            inner
                .request_latency_ms
                .record(latency.as_secs_f64() * 1000.0, &base_attributes(inner));
        }

        pub(crate) fn start_request_span(
            &self,
            method: &Method,
            uri: &str,
            stream: bool,
        ) -> OtelRequestSpan {
            let Some(inner) = &self.inner else {
                return OtelRequestSpan::default();
            };

            let operation = if stream {
                "reqx.http.request.stream"
            } else {
                "reqx.http.request"
            };
            let parent = Context::current();
            let mut span = inner
                .tracer
                .span_builder(operation)
                .with_kind(SpanKind::Client)
                .start_with_context(&inner.tracer, &parent);
            for attribute in request_span_attributes(
                Arc::clone(&inner.client_name),
                inner.path_normalizer.as_ref(),
                method,
                uri,
            ) {
                span.set_attribute(attribute);
            }

            OtelRequestSpan {
                context: Some(parent.with_span(span)),
            }
        }

        pub(crate) fn inject_context(
            &self,
            request_span: &OtelRequestSpan,
            uri: &Uri,
            headers: &mut HeaderMap,
        ) {
            let Some(inner) = &self.inner else {
                return;
            };
            if inner.propagation_origins.is_empty() {
                return;
            }
            let allowed = inner
                .propagation_origins
                .iter()
                .any(|origin| same_origin(origin, uri));
            global::get_text_map_propagator(|propagator| {
                for field in propagator.fields() {
                    headers.remove(field);
                }
                if allowed && let Some(context) = &request_span.context {
                    propagator.inject_context(context, &mut HeaderInjector(headers));
                }
            });
        }

        pub(crate) fn finish_request_span_success(
            &self,
            request_span: OtelRequestSpan,
            status: u16,
        ) {
            let Some(context) = request_span.context.as_ref() else {
                return;
            };
            let span = context.span();
            span.set_attribute(KeyValue::new(
                "http.response.status_code",
                i64::from(status),
            ));
            span.end();
        }

        pub(crate) fn finish_request_span_error(
            &self,
            request_span: OtelRequestSpan,
            error: &Error,
        ) {
            let Some(context) = request_span.context.as_ref() else {
                return;
            };
            let span = context.span();
            for attribute in error_span_attributes(error) {
                span.set_attribute(attribute);
            }
            span.set_status(error_span_status(error));
            span.end();
        }

        pub(crate) fn finish_request_span_canceled(&self, request_span: OtelRequestSpan) {
            let Some(context) = request_span.context.as_ref() else {
                return;
            };
            let span = context.span();
            span.set_attribute(KeyValue::new("reqx.request.canceled", true));
            span.end();
        }
    }

    struct HeaderInjector<'a>(&'a mut HeaderMap);

    impl Injector for HeaderInjector<'_> {
        fn set(&mut self, key: &str, value: String) {
            // Propagators must emit valid HTTP fields. Never log rejected values.
            if let (Ok(name), Ok(mut value)) = (
                HeaderName::from_bytes(key.as_bytes()),
                HeaderValue::from_str(&value),
            ) {
                value.set_sensitive(true);
                self.0.insert(name, value);
            }
        }
    }

    fn request_span_attributes(
        client_name: Arc<str>,
        path_normalizer: &dyn OtelPathNormalizer,
        method: &Method,
        uri: &str,
    ) -> Vec<KeyValue> {
        let mut attributes = Vec::with_capacity(6);
        attributes.push(KeyValue::new("reqx.client", client_name));
        attributes.push(KeyValue::new(
            "http.request.method",
            method.as_str().to_owned(),
        ));
        if let Ok(parsed) = uri.parse::<Uri>() {
            if let Some(scheme) = parsed.scheme_str() {
                attributes.push(KeyValue::new("url.scheme", scheme.to_owned()));
            }
            if let Some(host) = parsed.host() {
                let host = normalize_host_key(host).unwrap_or_else(|| host.to_owned());
                attributes.push(KeyValue::new("server.address", host));
            }
            if let Some(port) = parsed.port_u16() {
                attributes.push(KeyValue::new("server.port", i64::from(port)));
            }
            let path = path_normalizer.normalize_path(parsed.path());
            if !path.is_empty() {
                attributes.push(KeyValue::new("url.path", path));
            }
        }
        attributes
    }

    fn error_span_attributes(error: &Error) -> impl Iterator<Item = KeyValue> {
        let status = if let Error::HttpStatus { status, .. } = error {
            Some(KeyValue::new(
                "http.response.status_code",
                i64::from(*status),
            ))
        } else {
            None
        };
        std::iter::once(KeyValue::new("error.type", error.code().as_str())).chain(status)
    }

    fn error_span_status(error: &Error) -> Status {
        Status::error(error.code().as_str())
    }

    fn base_attributes(inner: &OtelInner) -> [KeyValue; 1] {
        [KeyValue::new("reqx.client", Arc::clone(&inner.client_name))]
    }

    #[cfg(test)]
    mod tests {
        use super::{error_span_attributes, error_span_status, request_span_attributes};
        use crate::core::error::{Error, TimeoutPhase};
        use crate::core::extensions::{OtelPathNormalizer, StandardOtelPathNormalizer};
        use opentelemetry::trace::Status;

        struct FixedPathNormalizer;

        impl OtelPathNormalizer for FixedPathNormalizer {
            fn normalize_path(&self, _path: &str) -> String {
                "/normalized".to_owned()
            }
        }

        #[test]
        fn request_span_attributes_do_not_include_url_full() {
            let attributes = request_span_attributes(
                "sdk".into(),
                &FixedPathNormalizer,
                &http::Method::GET,
                "https://api.example.com/v1/orders/123?token=secret",
            );
            let keys = attributes
                .iter()
                .map(|item| item.key.as_str())
                .collect::<Vec<_>>();
            assert!(keys.contains(&"reqx.client"));
            assert!(keys.contains(&"http.request.method"));
            assert!(keys.contains(&"url.path"));
            assert!(!keys.contains(&"url.full"));

            let normalized = attributes
                .iter()
                .find(|item| item.key.as_str() == "url.path")
                .map(|item| item.value.to_string());
            assert_eq!(normalized.as_deref(), Some("/normalized"));
        }

        #[test]
        fn request_span_attributes_normalize_trailing_dot_server_address() {
            let attributes = request_span_attributes(
                "sdk".into(),
                &FixedPathNormalizer,
                &http::Method::GET,
                "https://api.example.com./v1/orders",
            );
            let server_address = attributes
                .iter()
                .find(|item| item.key.as_str() == "server.address")
                .map(|item| item.value.to_string());
            assert_eq!(server_address.as_deref(), Some("api.example.com"));
        }

        #[test]
        fn error_span_attributes_include_error_type_only() {
            let error = Error::Timeout {
                phase: TimeoutPhase::Transport,
                timeout_ms: 10,
                method: http::Method::GET,
                uri: "https://api.example.com/v1/items".to_owned(),
            };
            let attributes: Vec<_> = error_span_attributes(&error).collect();
            let keys = attributes
                .iter()
                .map(|item| item.key.as_str())
                .collect::<Vec<_>>();
            assert!(keys.contains(&"error.type"));
            assert!(!keys.contains(&"error.message"));
        }

        #[test]
        fn error_span_attributes_include_http_status_for_status_errors() {
            let error = Error::HttpStatus {
                status: 503,
                method: http::Method::GET,
                uri: "https://api.example.com/v1/items".to_owned(),
                headers: Box::new(http::HeaderMap::new()),
                body: String::new(),
            };
            let attributes: Vec<_> = error_span_attributes(&error).collect();
            let status = attributes
                .iter()
                .find(|item| item.key.as_str() == "http.response.status_code")
                .map(|item| item.value.to_string());

            assert_eq!(status.as_deref(), Some("503"));
        }

        #[test]
        fn error_span_status_uses_stable_error_code() {
            let error = Error::Timeout {
                phase: TimeoutPhase::Transport,
                timeout_ms: 10,
                method: http::Method::GET,
                uri: "https://api.example.com/v1/items".to_owned(),
            };

            assert_eq!(
                error_span_status(&error),
                Status::error(error.code().as_str().to_owned())
            );
        }

        #[test]
        fn standard_path_normalizer_reduces_dynamic_segments() {
            let normalizer = StandardOtelPathNormalizer;
            let normalized = normalizer.normalize_path(
                "/v1/orders/123456789012/items/550e8400-e29b-41d4-a716-446655440000",
            );
            assert_eq!(normalized, "/v1/orders/:int/items/:uuid");
        }
    }
}

#[cfg(not(feature = "otel"))]
mod enabled {
    use std::sync::Arc;
    use std::time::Duration;

    use http::{HeaderMap, Method, Uri};

    use crate::core::error::Error;
    use crate::core::extensions::OtelPathNormalizer;

    #[derive(Clone, Debug, Default)]
    pub(crate) struct OtelTelemetry;

    #[derive(Debug, Default)]
    pub(crate) struct OtelRequestSpan;

    impl OtelTelemetry {
        pub(crate) fn try_enabled(
            _client_name: impl Into<String>,
            _path_normalizer: Arc<dyn OtelPathNormalizer>,
            _propagation_origins: Vec<Uri>,
        ) -> crate::Result<Self> {
            Err(Error::FeatureUnavailable {
                feature: "otel",
                capability: "OpenTelemetry observer emission",
            })
        }

        pub(crate) fn disabled() -> Self {
            Self
        }

        pub(crate) fn record_request_started(&self) {}

        pub(crate) fn record_request_succeeded(&self, _status: u16) {}

        pub(crate) fn record_request_failed(&self, _error: &Error) {}

        pub(crate) fn record_request_canceled(&self) {}

        pub(crate) fn record_retry(&self) {}

        pub(crate) fn record_request_latency(&self, _latency: Duration) {}

        pub(crate) fn start_request_span(
            &self,
            _method: &Method,
            _uri: &str,
            _stream: bool,
        ) -> OtelRequestSpan {
            OtelRequestSpan
        }

        pub(crate) fn inject_context(
            &self,
            _request_span: &OtelRequestSpan,
            _uri: &Uri,
            _headers: &mut HeaderMap,
        ) {
        }

        pub(crate) fn finish_request_span_success(
            &self,
            _request_span: OtelRequestSpan,
            _status: u16,
        ) {
        }

        pub(crate) fn finish_request_span_error(
            &self,
            _request_span: OtelRequestSpan,
            _error: &Error,
        ) {
        }

        pub(crate) fn finish_request_span_canceled(&self, _request_span: OtelRequestSpan) {}
    }
}

pub(crate) use enabled::{OtelRequestSpan, OtelTelemetry};
