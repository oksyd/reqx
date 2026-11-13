use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, PROXY_AUTHORIZATION};
use http::{HeaderMap, Method, Request, Response as HttpResponse, Uri};
use hyper::body::Incoming;
use tokio::time::{sleep, timeout, timeout_at};
use tracing::{Instrument, debug, info_span, warn};

use crate::async_client::body::{
    ReadBodyError, ReqBody, RequestBody, buffered_req_body, read_all_body_limited,
};
use crate::async_client::request::RequestBuilder;
use crate::core::content_encoding::{
    decode_content_encoded_body_limited, should_decode_content_encoded_body,
};
use crate::core::error::Error;
use crate::core::execution::{
    AttemptGuards, BodyReadFailure, BodyReadOutcome, BodyReadRetryContext,
    RequestExecutionPreparation, RequestExecutionState, RetryAttemptState, RetrySchedule,
    TransportFailurePlan, prepare_retry_request_input, server_throttle_delay,
};
use crate::core::metrics::{MetricsSnapshot, PendingRequest};
use crate::core::policy::{RequestContext, StatusPolicy};
use crate::core::proxy::should_bypass_proxy_uri;
use crate::core::request_builder::RequestExecutionOverrides;
use crate::core::retry::{RetryDecision, RetryReason};
use crate::core::util::{
    bounded_retry_delay, deadline_exceeded_error, duration_millis_ceil,
    duration_millis_u64_saturating, total_timeout_deadline,
};
use crate::http::response::{Response, ResponseStream, ResponseStreamContext};
use crate::rate_limit::{
    ServerThrottleScope, resolve_server_throttle_scope, server_throttle_scope_from_headers,
};
use crate::tls::TlsBackend;
use tokio::sync::OwnedSemaphorePermit;

use super::adaptive::AdaptiveConcurrencyPermit;
use super::transport::TransportRequestError;
use super::{Client, ClientBuilder};

/// Keeps the final transport attempt open until its body is consumed or streamed.
struct AttemptResponse {
    response: HttpResponse<Incoming>,
    response_headers: HeaderMap,
    attempts: AttemptGuards<crate::resilience::CircuitAttempt, AdaptiveConcurrencyPermit>,
    host_permit: Option<OwnedSemaphorePermit>,
    transport_timeout: Duration,
    span: tracing::Span,
    started: Instant,
}

fn remove_content_encoding_headers(headers: &mut HeaderMap) {
    headers.remove(CONTENT_ENCODING);
    headers.remove(CONTENT_LENGTH);
}

impl Client {
    /// Starts building a client for requests rooted at `base_url`.
    pub fn builder(base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder::new(
            base_url,
            super::builder::AsyncTransportOptions::default(),
            super::transport::default_tls_backend(),
        )
    }

    /// Starts building a request with an explicit HTTP method.
    pub fn request(&self, method: Method, path: impl Into<String>) -> RequestBuilder {
        RequestBuilder::new(self.clone(), method, path.into())
    }

    /// Starts a `GET` request.
    pub fn get(&self, path: impl Into<String>) -> RequestBuilder {
        self.request(Method::GET, path)
    }

    /// Starts a `POST` request.
    pub fn post(&self, path: impl Into<String>) -> RequestBuilder {
        self.request(Method::POST, path)
    }

    /// Starts a `PUT` request.
    pub fn put(&self, path: impl Into<String>) -> RequestBuilder {
        self.request(Method::PUT, path)
    }

    /// Starts a `PATCH` request.
    pub fn patch(&self, path: impl Into<String>) -> RequestBuilder {
        self.request(Method::PATCH, path)
    }

    /// Starts a `DELETE` request.
    pub fn delete(&self, path: impl Into<String>) -> RequestBuilder {
        self.request(Method::DELETE, path)
    }

    /// Returns the current client metrics snapshot.
    pub fn metrics_snapshot(&self) -> MetricsSnapshot {
        self.inner.metrics.snapshot()
    }

    /// Returns the TLS backend chosen for this client.
    pub fn tls_backend(&self) -> TlsBackend {
        self.inner.tls_backend
    }

    /// Returns the default status policy applied to requests.
    pub fn default_status_policy(&self) -> StatusPolicy {
        self.inner.request_defaults.status_policy
    }

    fn should_apply_http_proxy_auth_header(&self, uri: &Uri) -> bool {
        let Some(proxy_config) = &self.inner.proxy_config else {
            return false;
        };
        let Some(scheme) = uri.scheme_str() else {
            return false;
        };
        if !scheme.eq_ignore_ascii_case("http") {
            return false;
        }
        !should_bypass_proxy_uri(&proxy_config.no_proxy_rules, uri)
    }

    fn apply_http_proxy_auth_header(&self, uri: &Uri, headers: &mut HeaderMap) {
        if !self.should_apply_http_proxy_auth_header(uri)
            || headers.contains_key(PROXY_AUTHORIZATION)
        {
            return;
        }
        if let Some(proxy_config) = &self.inner.proxy_config
            && let Some(proxy_authorization) = &proxy_config.authorization
        {
            headers.insert(PROXY_AUTHORIZATION, proxy_authorization.clone());
        }
    }

    fn run_response_interceptors(
        &self,
        context: &RequestContext,
        status: http::StatusCode,
        headers: &HeaderMap,
    ) {
        for interceptor in &self.inner.interceptors {
            interceptor.on_response(context, status, headers);
        }
    }

    fn run_error_interceptors(&self, context: &RequestContext, error: &Error) {
        for interceptor in &self.inner.interceptors {
            interceptor.on_error(context, error);
        }
    }

    fn run_request_start_observers(&self, context: &RequestContext) {
        for observer in &self.inner.observers {
            observer.on_request_start(context);
        }
    }

    fn run_retry_observers(
        &self,
        context: &RequestContext,
        decision: &RetryDecision,
        delay: Duration,
    ) {
        for observer in &self.inner.observers {
            observer.on_retry_scheduled(context, decision, delay);
        }
    }

    fn run_server_throttle_observers(
        &self,
        context: &RequestContext,
        scope: ServerThrottleScope,
        delay: Duration,
    ) {
        for observer in &self.inner.observers {
            observer.on_server_throttle(context, scope, delay);
        }
    }

    fn stream_response(
        &self,
        attempt: AttemptResponse,
        execution: &RequestExecutionState,
        completion: PendingRequest,
        global_permit: Option<OwnedSemaphorePermit>,
    ) -> ResponseStream {
        let AttemptResponse {
            response,
            response_headers,
            mut attempts,
            host_permit,
            transport_timeout,
            ..
        } = attempt;
        let status = response.status();
        let lifecycle = execution.response_completion(status).into_stream_lifecycle(
            &mut attempts,
            self.inner.retry_budget.clone(),
            completion.into_stream(status.as_u16()),
        );
        let timing = execution.stream_timing();
        ResponseStream::new(
            status,
            response_headers,
            response.into_body(),
            ResponseStreamContext {
                method: execution.current_method().clone(),
                uri_raw: execution.current_uri().to_string(),
                uri_redacted: execution.current_redacted_uri().to_owned(),
                timeout_ms: duration_millis_ceil(transport_timeout),
                total_timeout_ms: timing.total_timeout_ms,
                deadline_at: timing.deadline_at,
                deadline_slack: self.inner.stream_deadline_slack,
                lifecycle,
                global_permit,
                host_permit,
            },
        )
    }

    fn try_consume_retry_budget(&self, method: &Method, uri: &str) -> Result<(), Error> {
        let Some(retry_budget) = &self.inner.retry_budget else {
            return Ok(());
        };
        if retry_budget.try_consume_retry() {
            Ok(())
        } else {
            Err(Error::RetryBudgetExhausted {
                method: method.clone(),
                uri: uri.to_owned(),
            })
        }
    }

    fn begin_circuit_attempt(
        &self,
        method: &Method,
        uri: &str,
    ) -> Result<Option<crate::resilience::CircuitAttempt>, Error> {
        let Some(circuit_breaker) = &self.inner.circuit_breaker else {
            return Ok(None);
        };

        match circuit_breaker.begin() {
            Ok(attempt) => Ok(Some(attempt)),
            Err(retry_after) => Err(Error::CircuitOpen {
                method: method.clone(),
                uri: uri.to_owned(),
                retry_after_ms: duration_millis_ceil(retry_after),
            }),
        }
    }

    async fn begin_adaptive_attempt(
        &self,
        total_timeout: Option<Duration>,
        request_started_at: Instant,
        method: &Method,
        uri: &str,
    ) -> Result<Option<AdaptiveConcurrencyPermit>, Error> {
        let Some(controller) = self.inner.adaptive_concurrency.as_ref() else {
            return Ok(None);
        };
        let Some(deadline_at) = total_timeout_deadline(total_timeout, request_started_at) else {
            return Ok(Some(controller.acquire().await));
        };
        if Instant::now() >= deadline_at {
            return Err(deadline_exceeded_error(total_timeout, method, uri));
        }

        match timeout_at(
            tokio::time::Instant::from_std(deadline_at),
            controller.acquire(),
        )
        .await
        {
            Ok(permit) => Ok(Some(permit)),
            Err(_) => Err(deadline_exceeded_error(total_timeout, method, uri)),
        }
    }

    async fn acquire_rate_limit_slot(
        &self,
        host: Option<&str>,
        total_timeout: Option<Duration>,
        request_started_at: Instant,
        method: &Method,
        uri: &str,
    ) -> Result<(), Error> {
        let Some(rate_limiter) = &self.inner.rate_limiter else {
            return Ok(());
        };

        loop {
            let wait = rate_limiter.acquire_delay(host);
            if wait.is_zero() {
                return Ok(());
            }
            let Some(wait) = bounded_retry_delay(wait, total_timeout, request_started_at) else {
                return Err(deadline_exceeded_error(total_timeout, method, uri));
            };
            sleep(wait).await;
        }
    }

    fn observe_server_throttle(
        &self,
        context: &RequestContext,
        status: http::StatusCode,
        headers: &HeaderMap,
        host: Option<&str>,
        fallback_delay: Duration,
    ) {
        if status != http::StatusCode::TOO_MANY_REQUESTS {
            return;
        }
        let throttle_delay =
            server_throttle_delay(self.inner.clock.as_ref(), headers, fallback_delay);
        let header_scope_hint = server_throttle_scope_from_headers(headers);
        let resolved_scope = match &self.inner.rate_limiter {
            Some(rate_limiter) => rate_limiter.observe_server_throttle(
                host,
                throttle_delay,
                self.inner.server_throttle_scope,
                header_scope_hint,
            ),
            None => resolve_server_throttle_scope(
                self.inner.server_throttle_scope,
                header_scope_hint,
                host.is_some(),
                false,
                false,
            ),
        };
        self.run_server_throttle_observers(context, resolved_scope, throttle_delay);
    }

    fn decode_response_body_limited(
        &self,
        body: Bytes,
        headers: &HeaderMap,
        max_response_body_bytes: usize,
        status: http::StatusCode,
        context: &RequestContext,
    ) -> Result<Bytes, Error> {
        let method = context.method();
        let redacted_uri = context.uri();
        if !should_decode_content_encoded_body(method, status, body.len()) {
            return Ok(body);
        }
        decode_content_encoded_body_limited(body, headers, max_response_body_bytes)
            .map_err(|error| error.into_error(method, redacted_uri, max_response_body_bytes))
            .inspect_err(|error| self.run_error_interceptors(context, error))
    }

    fn prepare_retry(
        &self,
        retry_attempt: RetryAttemptState<'_>,
        context: &RequestContext,
        retry_decision: &RetryDecision,
        requested_delay: Duration,
        error: &Error,
    ) -> Result<RetrySchedule, Error> {
        let retry_schedule = match retry_attempt.prepare_retry_schedule(
            retry_decision,
            requested_delay,
            |method, uri| self.try_consume_retry_budget(method, uri),
        ) {
            Ok(schedule) => schedule,
            Err(error) => {
                self.run_error_interceptors(context, &error);
                return Err(error);
            }
        };
        let RetrySchedule::Scheduled { delay: retry_delay } = retry_schedule else {
            return Ok(RetrySchedule::NotScheduled);
        };

        let delay_ms = duration_millis_u64_saturating(retry_delay);
        match retry_decision.reason() {
            RetryReason::Status(status) => {
                warn!(
                    status = status.as_u16(),
                    delay_ms,
                    error = %error,
                    "retrying request after retryable status"
                );
            }
            RetryReason::ResponseBodyRead => {
                warn!(
                    delay_ms,
                    error = %error,
                    "retrying request after response body read error"
                );
            }
            RetryReason::Timeout(_) => {
                warn!(delay_ms, error = %error, "retrying request after timeout");
            }
            RetryReason::Transport(_) => {
                warn!(delay_ms, error = %error, "retrying request after transport error");
            }
        }

        self.inner.metrics.record_retry();
        self.run_retry_observers(context, retry_decision, retry_delay);
        Ok(RetrySchedule::Scheduled { delay: retry_delay })
    }

    fn prepare_status_retry(
        &self,
        state: &mut RequestExecutionState,
        context: &RequestContext,
        status: http::StatusCode,
        headers: &HeaderMap,
    ) -> Result<RetrySchedule, Error> {
        let retry_plan = state.status_retry_plan(
            status,
            headers,
            self.inner.clock.as_ref(),
            self.inner.backoff_source.as_deref(),
        );
        let retry_error = state.status_retry_error(status, headers);
        self.prepare_retry(
            state.retry_attempt(),
            context,
            &retry_plan.decision,
            retry_plan.delay,
            &retry_error,
        )
    }

    fn handle_body_read_failure(
        &self,
        read_context: &mut BodyReadRetryContext<'_>,
        failure: BodyReadFailure,
    ) -> Result<BodyReadOutcome, Error> {
        let (error, retry_plan) = match failure {
            BodyReadFailure::Terminal { error } => {
                self.run_error_interceptors(read_context.context(), &error);
                return Err(error);
            }
            BodyReadFailure::Retryable { error, retry_plan } => (error, retry_plan),
        };

        let context = read_context.context();
        match self.prepare_retry(
            read_context.retry_attempt(),
            context,
            &retry_plan.decision,
            retry_plan.delay,
            &error,
        )? {
            RetrySchedule::Scheduled { delay } => return Ok(BodyReadOutcome::Retry(delay)),
            RetrySchedule::NotScheduled => {}
        }
        self.run_error_interceptors(context, &error);
        Err(error)
    }

    async fn read_response_body_with_retry(
        &self,
        body: Incoming,
        mut read_context: BodyReadRetryContext<'_>,
    ) -> Result<BodyReadOutcome, Error> {
        match timeout(
            read_context.read_timeout(),
            read_all_body_limited(body, read_context.max_response_body_bytes()),
        )
        .await
        {
            Ok(Ok(body)) => Ok(BodyReadOutcome::Body(body)),
            Ok(Err(ReadBodyError::Read(source))) => {
                let failure = read_context
                    .response_body_read_failure(source, self.inner.backoff_source.as_deref());
                self.handle_body_read_failure(&mut read_context, failure)
            }
            Ok(Err(ReadBodyError::TooLarge { actual_bytes })) => {
                let error = read_context.response_body_too_large_error(actual_bytes);
                self.run_error_interceptors(read_context.context(), &error);
                Err(error)
            }
            Err(_) => {
                let failure = read_context
                    .response_body_timeout_failure(self.inner.backoff_source.as_deref());
                self.handle_body_read_failure(&mut read_context, failure)
            }
        }
    }

    async fn read_decoded_response_body_with_retry(
        &self,
        body: Incoming,
        response_headers: &mut HeaderMap,
        status: http::StatusCode,
        read_context: BodyReadRetryContext<'_>,
    ) -> Result<BodyReadOutcome, Error> {
        let max_response_body_bytes = read_context.max_response_body_bytes();
        let context = read_context.context();
        let deadline = read_context.deadline();
        if let Some(error) = deadline.error_if_elapsed() {
            self.run_error_interceptors(context, &error);
            return Err(error);
        }
        let response_body = match self
            .read_response_body_with_retry(body, read_context)
            .await?
        {
            BodyReadOutcome::Body(body) => body,
            BodyReadOutcome::Retry(delay) => return Ok(BodyReadOutcome::Retry(delay)),
        };
        if let Some(error) = deadline.error_if_elapsed() {
            self.run_error_interceptors(context, &error);
            return Err(error);
        }
        let should_decode_response_body =
            should_decode_content_encoded_body(context.method(), status, response_body.len());
        let response_body = self.decode_response_body_limited(
            response_body,
            response_headers,
            max_response_body_bytes,
            status,
            context,
        )?;
        if let Some(error) = deadline.error_if_elapsed() {
            self.run_error_interceptors(context, &error);
            return Err(error);
        }
        if should_decode_response_body && response_headers.contains_key(CONTENT_ENCODING) {
            remove_content_encoding_headers(response_headers);
        }
        Ok(BodyReadOutcome::Body(response_body))
    }

    async fn acquire_global_request_permit(
        &self,
        total_timeout: Option<Duration>,
        request_started_at: Instant,
        method: &Method,
        uri: &str,
    ) -> Result<Option<OwnedSemaphorePermit>, Error> {
        let Some(limiters) = &self.inner.request_limiters else {
            return Ok(None);
        };
        let Some(deadline_at) = total_timeout_deadline(total_timeout, request_started_at) else {
            return limiters.acquire_global().await;
        };
        if Instant::now() >= deadline_at {
            return Err(deadline_exceeded_error(total_timeout, method, uri));
        }

        match timeout_at(
            tokio::time::Instant::from_std(deadline_at),
            limiters.acquire_global(),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(deadline_exceeded_error(total_timeout, method, uri)),
        }
    }

    async fn acquire_host_request_permit(
        &self,
        host: Option<&str>,
        total_timeout: Option<Duration>,
        request_started_at: Instant,
        method: &Method,
        uri: &str,
    ) -> Result<Option<OwnedSemaphorePermit>, Error> {
        let Some(limiters) = &self.inner.request_limiters else {
            return Ok(None);
        };
        let Some(deadline_at) = total_timeout_deadline(total_timeout, request_started_at) else {
            return limiters.acquire_host(host).await;
        };
        if Instant::now() >= deadline_at {
            return Err(deadline_exceeded_error(total_timeout, method, uri));
        }

        match timeout_at(
            tokio::time::Instant::from_std(deadline_at),
            limiters.acquire_host(host),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(deadline_exceeded_error(total_timeout, method, uri)),
        }
    }

    async fn send_transport_request(
        &self,
        transport_timeout: Duration,
        request: Request<ReqBody>,
    ) -> Result<HttpResponse<Incoming>, TransportRequestError> {
        match timeout(transport_timeout, self.inner.transport.request(request)).await {
            Ok(result) => result,
            Err(_) => Err(TransportRequestError::Timeout),
        }
    }

    pub(crate) async fn send_request(
        &self,
        method: Method,
        path: String,
        headers: HeaderMap,
        body: Option<RequestBody>,
        execution_options: RequestExecutionOverrides,
    ) -> Result<Response, Error> {
        let request_input = prepare_retry_request_input(RequestExecutionPreparation {
            endpoint_selector: self.inner.endpoint_selector.as_deref(),
            configured_base_url: &self.inner.base_url,
            method,
            path,
            default_headers: &self.inner.default_headers,
            headers,
            body,
            execution_options,
            defaults: &self.inner.request_defaults,
            default_auto_accept_encoding: self.inner.buffered_auto_accept_encoding,
        })?;
        let redacted_uri_text = request_input.redacted_uri_text.clone();
        let method = request_input.method.clone();
        let total_timeout = request_input.execution_options.total_timeout;
        let request_started_at = Instant::now();
        let completion = self.inner.metrics.pending_request(
            &method,
            &redacted_uri_text,
            false,
            request_started_at,
        );
        let _global_permit = match self
            .acquire_global_request_permit(
                total_timeout,
                request_started_at,
                &method,
                &redacted_uri_text,
            )
            .await
        {
            Ok(permit) => permit,
            Err(error) => {
                completion.complete_error(&error);
                return Err(error);
            }
        };

        let (mut execution, mut body) = RequestExecutionState::from_request(
            request_input,
            request_started_at,
            self.inner.retry_eligibility.as_ref(),
        );
        let result = self
            .send_buffered_with_retry(&mut execution, &mut body, &completion)
            .await;

        match &result {
            Ok(response) => completion.complete_success(response.status().as_u16()),
            Err(error) => completion.complete_error(error),
        }
        result
    }

    pub(crate) async fn send_request_stream(
        &self,
        method: Method,
        path: String,
        headers: HeaderMap,
        body: Option<RequestBody>,
        execution_options: RequestExecutionOverrides,
    ) -> Result<ResponseStream, Error> {
        let request_input = prepare_retry_request_input(RequestExecutionPreparation {
            endpoint_selector: self.inner.endpoint_selector.as_deref(),
            configured_base_url: &self.inner.base_url,
            method,
            path,
            default_headers: &self.inner.default_headers,
            headers,
            body,
            execution_options,
            defaults: &self.inner.request_defaults,
            default_auto_accept_encoding: self.inner.stream_auto_accept_encoding,
        })?;
        let redacted_uri_text = request_input.redacted_uri_text.clone();
        let method = request_input.method.clone();
        let total_timeout = request_input.execution_options.total_timeout;
        let request_started_at = Instant::now();
        let completion = self.inner.metrics.pending_request(
            &method,
            &redacted_uri_text,
            true,
            request_started_at,
        );
        let global_permit = match self
            .acquire_global_request_permit(
                total_timeout,
                request_started_at,
                &method,
                &redacted_uri_text,
            )
            .await
        {
            Ok(permit) => permit,
            Err(error) => {
                completion.complete_error(&error);
                return Err(error);
            }
        };
        let (mut execution, mut body) = RequestExecutionState::from_request(
            request_input,
            request_started_at,
            self.inner.retry_eligibility.as_ref(),
        );
        match self
            .send_stream_with_retry(&mut execution, &mut body, &completion)
            .await
        {
            Ok(attempt) => Ok(self.stream_response(attempt, &execution, completion, global_permit)),
            Err(error) => {
                completion.complete_error(&error);
                Err(error)
            }
        }
    }

    async fn send_buffered_with_retry(
        &self,
        execution: &mut RequestExecutionState,
        body: &mut RequestBody,
        completion: &PendingRequest,
    ) -> Result<Response, Error> {
        loop {
            let attempt = self
                .send_response(execution, body, completion, false)
                .await?;
            let span = attempt.span.clone();
            match self.read_attempt_response(attempt, execution).await? {
                BodyReadOutcome::Body(response) => {
                    if execution.accepts_response_status(response.status()) {
                        return Ok(response);
                    }
                    return Err(self.reject_response(execution, &response));
                }
                BodyReadOutcome::Retry(delay) => {
                    if !delay.is_zero() {
                        sleep(delay).instrument(span).await;
                    }
                }
            }
        }
    }

    async fn send_stream_with_retry(
        &self,
        execution: &mut RequestExecutionState,
        body: &mut RequestBody,
        completion: &PendingRequest,
    ) -> Result<AttemptResponse, Error> {
        loop {
            let attempt = self
                .send_response(execution, body, completion, true)
                .await?;
            if execution.accepts_response_status(attempt.response.status()) {
                return Ok(attempt);
            }
            let span = attempt.span.clone();
            match self.read_attempt_response(attempt, execution).await? {
                BodyReadOutcome::Body(response) => {
                    return Err(self.reject_response(execution, &response));
                }
                BodyReadOutcome::Retry(delay) => {
                    if !delay.is_zero() {
                        sleep(delay).instrument(span).await;
                    }
                }
            }
        }
    }

    fn reject_response(&self, execution: &RequestExecutionState, response: &Response) -> Error {
        let error =
            execution.response_status_error(response.status(), response.headers(), response.body());
        self.run_error_interceptors(&execution.context(), &error);
        error
    }

    async fn read_attempt_response(
        &self,
        attempt: AttemptResponse,
        execution: &mut RequestExecutionState,
    ) -> Result<BodyReadOutcome<Response>, Error> {
        let AttemptResponse {
            response,
            mut response_headers,
            mut attempts,
            host_permit,
            span,
            started,
            ..
        } = attempt;
        let status = response.status();
        let context = execution.context();
        let Some(read_timeout) = execution.phase_timeout() else {
            let error = execution.deadline_error();
            attempts.mark_failure();
            self.run_error_interceptors(&context, &error);
            return Err(error);
        };

        let response_body = match attempts.record_failure_on_error(
            self.read_decoded_response_body_with_retry(
                response.into_body(),
                &mut response_headers,
                status,
                execution.body_read_retry_context(&context, read_timeout),
            )
            .instrument(span.clone())
            .await,
        )? {
            BodyReadOutcome::Body(body) => body,
            BodyReadOutcome::Retry(retry_delay) => {
                attempts.mark_failure();
                drop(host_permit);
                return Ok(BodyReadOutcome::Retry(retry_delay));
            }
        };

        execution
            .response_completion(status)
            .record_completed(&mut attempts, self.inner.retry_budget.as_ref());
        debug!(parent: &span, status = status.as_u16(),
            elapsed_ms = duration_millis_u64_saturating(started.elapsed()), "response body completed");
        Ok(BodyReadOutcome::Body(Response::new(
            status,
            response_headers,
            response_body,
        )))
    }

    async fn send_response(
        &self,
        execution: &mut RequestExecutionState,
        body: &mut RequestBody,
        completion: &PendingRequest,
        stream: bool,
    ) -> Result<AttemptResponse, Error> {
        while execution.can_attempt() {
            let span = if stream {
                info_span!(
                    "reqx.request.stream",
                    client = %self.inner.client_name,
                    method = %execution.current_method(),
                    uri = %execution.current_redacted_uri(),
                    attempt = execution.attempt(),
                    max_attempts = execution.max_attempts()
                )
            } else {
                info_span!(
                    "reqx.request",
                    client = %self.inner.client_name,
                    method = %execution.current_method(),
                    uri = %execution.current_redacted_uri(),
                    attempt = execution.attempt(),
                    max_attempts = execution.max_attempts()
                )
            };
            let started = Instant::now();
            let mut context = execution.context();
            span.in_scope(|| self.run_request_start_observers(&context));
            debug!(parent: &span, "sending request");
            let rate_limit_host = execution.rate_limit_host();
            if let Err(error) = self
                .acquire_rate_limit_slot(
                    rate_limit_host.as_deref(),
                    execution.total_timeout(),
                    execution.request_started_at(),
                    execution.current_method(),
                    execution.current_redacted_uri(),
                )
                .instrument(span.clone())
                .await
            {
                self.run_error_interceptors(&context, &error);
                return Err(error);
            }
            let host_permit = match self
                .acquire_host_request_permit(
                    rate_limit_host.as_deref(),
                    execution.total_timeout(),
                    execution.request_started_at(),
                    execution.current_method(),
                    execution.current_redacted_uri(),
                )
                .instrument(span.clone())
                .await
            {
                Ok(permit) => permit,
                Err(error) => {
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };
            let circuit_attempt = match self
                .begin_circuit_attempt(execution.current_method(), execution.current_redacted_uri())
            {
                Ok(attempt) => attempt,
                Err(error) => {
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };
            let mut attempts: AttemptGuards<
                crate::resilience::CircuitAttempt,
                AdaptiveConcurrencyPermit,
            > = AttemptGuards::new(circuit_attempt, None);
            let adaptive_attempt = match self
                .begin_adaptive_attempt(
                    execution.total_timeout(),
                    execution.request_started_at(),
                    execution.current_method(),
                    execution.current_redacted_uri(),
                )
                .instrument(span.clone())
                .await
            {
                Ok(attempt) => attempt,
                Err(error) => {
                    attempts.cancel();
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };
            attempts.set_adaptive(adaptive_attempt);
            let attempt_headers = execution.prepare_attempt_headers(
                body.known_length(),
                &self.inner.interceptors,
                completion,
                self.inner.retry_eligibility.as_ref(),
            );
            context = execution.context();
            let mut attempt_headers = match attempt_headers {
                Ok(headers) => headers,
                Err(error) => {
                    attempts.cancel();
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };
            self.apply_http_proxy_auth_header(execution.current_uri(), &mut attempt_headers);
            let Some(transport_timeout) = execution.phase_timeout() else {
                let error = execution.deadline_error();
                attempts.cancel();
                self.run_error_interceptors(&context, &error);
                return Err(error);
            };
            let request_body = match body.take_for_attempt() {
                RequestBody::Buffered(bytes) => buffered_req_body(bytes),
                RequestBody::Streaming(stream) => stream,
            };
            let mut request = Request::new(request_body);
            *request.method_mut() = execution.current_method().clone();
            *request.uri_mut() = execution.current_uri().clone();
            *request.headers_mut() = attempt_headers;
            let response = match self
                .send_transport_request(transport_timeout, request)
                .instrument(span.clone())
                .await
            {
                Ok(response) => response,
                Err(error) => {
                    let error = error.into_error(execution, transport_timeout);
                    match execution
                        .transport_failure_plan(&error, self.inner.backoff_source.as_deref())
                    {
                        TransportFailurePlan::Retry(retry_plan) => {
                            match attempts.record_failure_for_retry_schedule(self.prepare_retry(
                                execution.retry_attempt(),
                                &context,
                                &retry_plan.decision,
                                retry_plan.delay,
                                &error,
                            ))? {
                                RetrySchedule::Scheduled { delay: retry_delay } => {
                                    drop(host_permit);
                                    if !retry_delay.is_zero() {
                                        sleep(retry_delay).instrument(span.clone()).await;
                                    }
                                    continue;
                                }
                                RetrySchedule::NotScheduled => {
                                    attempts.mark_failure();
                                }
                            }
                        }
                        TransportFailurePlan::Terminal {
                            attempt_disposition,
                        } => {
                            attempt_disposition.apply(&mut attempts);
                        }
                    }
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };

            let status = response.status();
            let response_headers = response.headers().clone();
            let redirect_action = match execution.next_redirect_action(status, &response_headers) {
                Ok(action) => action,
                Err(error) => {
                    attempts.mark_failure();
                    self.run_error_interceptors(&context, &error);
                    return Err(error);
                }
            };
            if let Some(redirect_action) = redirect_action {
                self.run_response_interceptors(&context, status, &response_headers);
                attempts.mark_success();
                let drops_body = execution
                    .apply_redirect(redirect_action, self.inner.retry_eligibility.as_ref());
                if drops_body {
                    *body = RequestBody::default();
                }
                continue;
            }

            self.run_response_interceptors(&context, status, &response_headers);

            if !status.is_success() {
                let server_throttle_fallback_delay =
                    execution.retry_backoff(self.inner.backoff_source.as_deref());
                self.observe_server_throttle(
                    &context,
                    status,
                    &response_headers,
                    rate_limit_host.as_deref(),
                    server_throttle_fallback_delay,
                );
                match attempts.record_failure_for_retry_schedule(self.prepare_status_retry(
                    execution,
                    &context,
                    status,
                    &response_headers,
                ))? {
                    RetrySchedule::Scheduled { delay: retry_delay } => {
                        drop(response);
                        drop(host_permit);
                        if !retry_delay.is_zero() {
                            sleep(retry_delay).instrument(span.clone()).await;
                        }
                        continue;
                    }
                    RetrySchedule::NotScheduled => {
                        // Keep the attempt open so terminal non-success handling can record the
                        // correct success/failure disposition.
                    }
                }
            }

            return Ok(AttemptResponse {
                response,
                response_headers,
                attempts,
                host_permit,
                transport_timeout,
                span,
                started,
            });
        }
        let error = execution.deadline_error();
        self.run_error_interceptors(&execution.context(), &error);
        Err(error)
    }
}
