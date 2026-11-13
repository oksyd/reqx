//! Completion state shared by both streaming transports.
//!
//! A stream records exactly one terminal outcome. Dropping an unfinished stream
//! records cancellation; transport-specific stream bodies retain ownership of
//! their I/O resources and concurrency permits.
//! Completion accounting is required at construction. Taking the active state
//! consumes both accounting and resilience hooks before any terminal callback.

use crate::core::error::Error;
use crate::core::metrics::StreamCompletion;

pub(crate) trait StreamOutcomeHooks {
    fn complete_success(&mut self);

    fn complete_error(&mut self, error: &Error);

    fn complete_canceled(&mut self);
}

pub(crate) struct StreamLifecycle {
    active: Option<ActiveStream>,
}

struct ActiveStream {
    completion: StreamCompletion,
    hooks: Option<Box<dyn StreamOutcomeHooks + Send>>,
}

impl StreamLifecycle {
    pub(crate) fn new(
        completion: StreamCompletion,
        hooks: Option<Box<dyn StreamOutcomeHooks + Send>>,
    ) -> Self {
        Self {
            active: Some(ActiveStream { completion, hooks }),
        }
    }

    pub(crate) fn complete_success(&mut self) {
        if let Some(mut active) = self.active.take() {
            if let Some(hooks) = &mut active.hooks {
                hooks.complete_success();
            }
            active.completion.complete_success();
        }
    }

    pub(crate) fn complete_error(&mut self, error: &Error) {
        if let Some(mut active) = self.active.take() {
            if let Some(hooks) = &mut active.hooks {
                hooks.complete_error(error);
            }
            active.completion.complete_error(error);
        }
    }

    pub(crate) fn complete_canceled(&mut self) {
        if let Some(mut active) = self.active.take() {
            if let Some(hooks) = &mut active.hooks {
                hooks.complete_canceled();
            }
            active.completion.complete_canceled();
        }
    }
}

impl std::fmt::Debug for StreamLifecycle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("StreamLifecycle")
            .field("completed", &self.active.is_none())
            .finish()
    }
}

impl Drop for StreamLifecycle {
    fn drop(&mut self) {
        self.complete_canceled();
    }
}
