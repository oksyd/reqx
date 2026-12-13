use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH};
use http::{HeaderMap, Uri};

use super::tls::build_sync_tls_config;
use crate::core::error::TransportErrorKind;
use crate::core::proxy::ProxyConfig;
use crate::core::util::read_retry_interrupted;
use crate::tls::{TlsBackend, TlsOptions};

pub(super) fn remove_content_encoding_headers(headers: &mut HeaderMap) {
    headers.remove(CONTENT_ENCODING);
    headers.remove(CONTENT_LENGTH);
}

pub(super) fn is_proxy_bypassed(proxy: &ProxyConfig, uri: &Uri) -> bool {
    crate::core::proxy::should_bypass_proxy_uri(&proxy.no_proxy_rules, uri)
}

pub(super) fn make_agent_configs(
    tls_backend: TlsBackend,
    tls_options: &TlsOptions,
    pool_idle_timeout: Duration,
    pool_max_idle_per_host: usize,
    pool_max_idle_connections: usize,
    proxy_uri: Option<&Uri>,
) -> crate::Result<(ureq::config::Config, Option<ureq::config::Config>)> {
    let tls_config = build_sync_tls_config(tls_backend, tls_options)?;
    let make_config = |proxy| {
        ureq::Agent::config_builder()
            .http_status_as_error(false)
            // reqx owns redirect semantics; keep ureq from auto-following 3xx.
            .max_redirects(0)
            .max_redirects_will_error(false)
            .user_agent(ureq::config::AutoHeaderValue::None)
            .max_idle_age(pool_idle_timeout)
            .max_idle_connections_per_host(pool_max_idle_per_host)
            .max_idle_connections(pool_max_idle_connections)
            .tls_config(tls_config.clone())
            .proxy(proxy)
            .build()
    };
    let direct = make_config(None);
    let proxy = proxy_uri
        .map(|uri| {
            let proxy = ureq::Proxy::new(&uri.to_string()).map_err(|_| {
                crate::core::error::Error::InvalidProxyConfig {
                    proxy_uri: crate::core::util::redact_uri_for_logs(&uri.to_string()),
                    message: "failed to initialize blocking proxy from http_proxy URI".to_owned(),
                }
            })?;
            Ok(make_config(Some(proxy)))
        })
        .transpose()?;
    Ok((direct, proxy))
}

pub(super) struct TransportAgents {
    pub(super) direct: ureq::Agent,
    pub(super) proxy: Option<ureq::Agent>,
}

pub(crate) fn is_timeout_io_error(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ) || error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ureq::Error>())
        .is_some_and(|source| matches!(source, ureq::Error::Timeout(_)))
}

pub(super) fn classify_ureq_transport_error(error: &ureq::Error) -> TransportErrorKind {
    match error {
        ureq::Error::HostNotFound => TransportErrorKind::Dns,
        ureq::Error::Tls(_) => TransportErrorKind::Tls,
        #[cfg(feature = "_blocking-rustls")]
        ureq::Error::Rustls(_) => TransportErrorKind::Tls,
        #[cfg(feature = "blocking-tls-native")]
        ureq::Error::NativeTls(_) => TransportErrorKind::Tls,
        #[cfg(feature = "blocking-tls-native")]
        ureq::Error::Der(_) => TransportErrorKind::Tls,
        ureq::Error::Pem(_) => TransportErrorKind::Tls,
        ureq::Error::ConnectProxyFailed(_) | ureq::Error::ConnectionFailed => {
            TransportErrorKind::Connect
        }
        ureq::Error::Io(source) if crate::core::util::is_tls_error(source) => {
            TransportErrorKind::Tls
        }
        ureq::Error::Io(source) => {
            crate::core::util::classify_io_transport_error_kind(source.kind(), false)
                .unwrap_or(TransportErrorKind::Other)
        }
        _ => TransportErrorKind::Other,
    }
}

#[derive(Debug)]
pub(super) enum ReadBodyError {
    Read(std::io::Error),
    TooLarge { actual_bytes: usize },
}

pub(super) fn read_all_body_limited(
    response: &mut ureq::http::Response<ureq::Body>,
    max_bytes: usize,
) -> Result<Bytes, ReadBodyError> {
    let mut reader = response.body_mut().as_reader();
    read_reader_limited(&mut reader, max_bytes)
}

fn read_reader_limited<R: std::io::Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Bytes, ReadBodyError> {
    let mut collected = Vec::new();
    let mut chunk = [0_u8; 8192];
    let mut total_len = 0_usize;

    loop {
        let read = read_retry_interrupted(reader, &mut chunk).map_err(ReadBodyError::Read)?;
        if read == 0 {
            break;
        }
        total_len = total_len.saturating_add(read);
        if total_len > max_bytes {
            return Err(ReadBodyError::TooLarge {
                actual_bytes: total_len,
            });
        }
        collected.extend_from_slice(&chunk[..read]);
    }

    Ok(Bytes::from(collected))
}

#[cfg(test)]
mod read_tests {
    use std::io::{self, Read};

    use super::read_reader_limited;

    struct InterruptedOnceReader {
        data: Vec<u8>,
        offset: usize,
        interrupted: bool,
    }

    impl InterruptedOnceReader {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                offset: 0,
                interrupted: false,
            }
        }
    }

    impl Read for InterruptedOnceReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::ErrorKind::Interrupted.into());
            }
            if self.offset >= self.data.len() {
                return Ok(0);
            }

            let read = buffer.len().min(self.data.len() - self.offset);
            buffer[..read].copy_from_slice(&self.data[self.offset..self.offset + read]);
            self.offset += read;
            Ok(read)
        }
    }

    #[test]
    fn read_reader_limited_retries_interrupted_reads() {
        let mut reader = InterruptedOnceReader::new(b"response");
        let body =
            read_reader_limited(&mut reader, 16).expect("interrupted read should be retried");

        assert_eq!(body.as_ref(), b"response");
    }
}

#[cfg(test)]
mod transport_error_classification_tests {
    use super::classify_ureq_transport_error;
    use crate::core::error::TransportErrorKind;

    #[cfg(feature = "_blocking-rustls")]
    #[test]
    fn wrapped_tls_errors_retain_their_category() {
        for kind in [
            std::io::ErrorKind::InvalidData,
            std::io::ErrorKind::Other,
            std::io::ErrorKind::ConnectionReset,
        ] {
            let error = ureq::Error::Io(std::io::Error::new(
                kind,
                std::io::Error::other(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::Expired,
                )),
            ));
            assert_eq!(
                classify_ureq_transport_error(&error),
                TransportErrorKind::Tls
            );
        }
        let error = ureq::Error::Io(std::io::Error::other(
            "certificate error in arbitrary user text",
        ));
        assert_eq!(
            classify_ureq_transport_error(&error),
            TransportErrorKind::Other
        );
    }

    #[test]
    fn blocking_transport_maps_extended_connect_error_kinds() {
        let host_unreachable =
            ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::HostUnreachable));
        assert_eq!(
            classify_ureq_transport_error(&host_unreachable),
            TransportErrorKind::Connect
        );

        let network_unreachable =
            ureq::Error::Io(std::io::Error::from(std::io::ErrorKind::NetworkUnreachable));
        assert_eq!(
            classify_ureq_transport_error(&network_unreachable),
            TransportErrorKind::Connect
        );
    }
}

#[cfg(test)]
mod contract_tests;
