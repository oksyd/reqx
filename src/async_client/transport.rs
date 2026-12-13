#[cfg(feature = "_async-rustls")]
use std::sync::Arc;
use std::time::Duration;

use http::{Request, Response as HttpResponse};
use hyper::body::Incoming;
#[cfg(feature = "_async-rustls")]
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::rt::TokioExecutor;
#[cfg(feature = "_async-rustls")]
use tracing::warn;

use super::proxy::ProxyConnector;
use super::transport_error::classify_transport_error;
use crate::async_client::body::ReqBody;
use crate::core::error::{Error, transport_error};
use crate::core::execution::RequestExecutionState;
use crate::core::util::duration_millis_ceil;
use crate::tls::{TlsBackend, TlsOptions, TlsRootStore, tls_config_error};
#[cfg(feature = "async-tls-native")]
use crate::tls::{TlsClientIdentity, TlsVersion, parse_pem_certificate_blocks};

#[cfg(feature = "_async-rustls")]
fn build_rustls_root_store(
    tls_backend: TlsBackend,
    tls_options: &TlsOptions,
) -> crate::Result<rustls::RootCertStore> {
    let mut roots = match tls_options.root_store {
        TlsRootStore::BackendDefault | TlsRootStore::WebPki => {
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
        }
        TlsRootStore::System | TlsRootStore::Specific => rustls::RootCertStore::empty(),
    };

    if tls_options.root_store == TlsRootStore::System {
        let loaded = rustls_native_certs::load_native_certs();
        if !loaded.errors.is_empty() {
            warn!(
                backend = tls_backend.as_str(),
                error_count = loaded.errors.len(),
                "system root certificate loading returned partial errors"
            );
        }
        roots.add_parsable_certificates(loaded.certs);
    }

    for certificate in tls_options.rustls_roots(tls_backend)? {
        roots.add(certificate).map_err(|source| {
            tls_config_error(
                tls_backend,
                format!("failed to parse custom root certificate: {source}"),
            )
        })?;
    }
    if roots.is_empty() {
        return Err(tls_config_error(
            tls_backend,
            "failed to load system root certificates",
        ));
    }
    Ok(roots)
}

#[cfg(feature = "_async-rustls")]
fn build_rustls_config(
    backend: TlsBackend,
    options: &TlsOptions,
) -> crate::Result<rustls::ClientConfig> {
    let provider = backend.rustls_provider()?;
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(options.versions.rustls_versions())
        .map_err(|source| Error::TlsBackendInit {
            backend: backend.as_str(),
            message: source.to_string(),
        })?
        .with_root_certificates(build_rustls_root_store(backend, options)?);

    let Some(identity) = &options.client_identity else {
        return Ok(builder.with_no_client_auth());
    };
    let key = identity.pem(backend)?.certified_key(backend, &provider)?;
    Ok(builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key))))
}

#[cfg(feature = "_async-rustls")]
type RustlsHttpsConnector = hyper_rustls::HttpsConnector<ProxyConnector>;

pub(super) enum TransportClient {
    #[cfg(feature = "_async-rustls")]
    Rustls(HyperClient<RustlsHttpsConnector, ReqBody>),
    #[cfg(feature = "async-tls-native")]
    Native(HyperClient<hyper_tls::HttpsConnector<ProxyConnector>, ReqBody>),
}

impl TransportClient {
    pub(super) async fn request(
        &self,
        request: Request<ReqBody>,
    ) -> Result<HttpResponse<Incoming>, TransportRequestError> {
        match self {
            #[cfg(feature = "_async-rustls")]
            Self::Rustls(client) => client.request(request).await,
            #[cfg(feature = "async-tls-native")]
            Self::Native(client) => client.request(request).await,
        }
        .map_err(TransportRequestError::Transport)
    }
}

pub(super) enum TransportRequestError {
    Transport(hyper_util::client::legacy::Error),
    Timeout,
}

impl TransportRequestError {
    pub(super) fn into_error(
        self,
        execution: &RequestExecutionState,
        transport_timeout: Duration,
    ) -> Error {
        match self {
            Self::Transport(source) => transport_error(
                classify_transport_error(&source),
                execution.current_method().clone(),
                execution.current_redacted_uri().to_owned(),
                source,
            ),
            Self::Timeout => {
                execution.transport_timeout_error(duration_millis_ceil(transport_timeout))
            }
        }
    }
}

#[cfg(feature = "_async-rustls")]
fn rustls_connector(
    tls_config: rustls::ClientConfig,
    connector: ProxyConnector,
    http2_only: bool,
) -> RustlsHttpsConnector {
    let builder = HttpsConnectorBuilder::new()
        .with_tls_config(tls_config)
        .https_or_http();
    // ALPN must advertise only protocols the HTTP client is configured to speak.
    if http2_only {
        builder.enable_http2().wrap_connector(connector)
    } else {
        builder
            .enable_http1()
            .enable_http2()
            .wrap_connector(connector)
    }
}

#[cfg(feature = "async-tls-native")]
fn native_tls_protocol(version: TlsVersion) -> native_tls::Protocol {
    match version {
        TlsVersion::V1_2 => native_tls::Protocol::Tlsv12,
        TlsVersion::V1_3 => native_tls::Protocol::Tlsv13,
    }
}

#[cfg(feature = "async-tls-native")]
fn build_native_tls_connector(
    tls_options: &TlsOptions,
    http2_only: bool,
) -> crate::Result<native_tls::TlsConnector> {
    let mut connector_builder = native_tls::TlsConnector::builder();
    connector_builder.request_alpns(if http2_only {
        &["h2"]
    } else {
        &["h2", "http/1.1"]
    });

    connector_builder.disable_built_in_roots(tls_options.root_store == TlsRootStore::Specific);

    for certificate in tls_options.native_roots()? {
        connector_builder.add_root_certificate(certificate);
    }

    if let Some(identity) = &tls_options.client_identity {
        let identity = match identity {
            TlsClientIdentity::Pem(pem) => {
                parse_pem_certificate_blocks(
                    TlsBackend::NativeTls,
                    &pem.cert_chain,
                    "mTLS certificate chain",
                )?;
                pem.native_identity()?
            }
            TlsClientIdentity::Pkcs12 {
                identity_der,
                password,
            } => native_tls::Identity::from_pkcs12(identity_der, password).map_err(|source| {
                tls_config_error(
                    TlsBackend::NativeTls,
                    format!("failed to parse PKCS#12 mTLS identity: {source}"),
                )
            })?,
        };
        connector_builder.identity(identity);
    }

    if let Some(min) = tls_options.versions.min {
        connector_builder.min_protocol_version(Some(native_tls_protocol(min)));
    }
    if let Some(max) = tls_options.versions.max {
        connector_builder.max_protocol_version(Some(native_tls_protocol(max)));
    }

    connector_builder
        .build()
        .map_err(|source| Error::TlsBackendInit {
            backend: TlsBackend::NativeTls.as_str(),
            message: source.to_string(),
        })
}

pub(super) fn build_transport_client(
    tls_backend: TlsBackend,
    connector: ProxyConnector,
    tls_options: &TlsOptions,
    pool_idle_timeout: Duration,
    pool_max_idle_per_host: usize,
    http2_only: bool,
) -> crate::Result<TransportClient> {
    tls_options.validate_roots(tls_backend)?;
    tls_options.versions.validate(tls_backend)?;

    let mut client = HyperClient::builder(TokioExecutor::new());
    client
        .pool_idle_timeout(pool_idle_timeout)
        .pool_max_idle_per_host(pool_max_idle_per_host)
        .http2_only(http2_only);

    match tls_backend {
        #[cfg(feature = "async-tls-native")]
        TlsBackend::NativeTls => {
            let tls = build_native_tls_connector(tls_options, http2_only)?;
            let https = hyper_tls::HttpsConnector::from((connector, tls.into()));
            Ok(TransportClient::Native(client.build(https)))
        }
        #[cfg(feature = "_async-rustls")]
        _ => {
            let config = build_rustls_config(tls_backend, tls_options)?;
            let https = rustls_connector(config, connector, http2_only);
            Ok(TransportClient::Rustls(client.build(https)))
        }
        #[cfg(not(feature = "_async-rustls"))]
        _ => Err(Error::TlsBackendUnavailable {
            backend: tls_backend.as_str(),
        }),
    }
}
