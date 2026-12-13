use ureq::tls::{Certificate, ClientCert, PrivateKey, RootCerts, TlsConfig, TlsProvider};

#[cfg(feature = "blocking-tls-native")]
use crate::tls::parse_pem_certificate_blocks;
use crate::tls::{TlsBackend, TlsOptions, TlsRootStore, tls_config_error};

pub(super) fn build_sync_tls_config(
    backend: TlsBackend,
    options: &TlsOptions,
) -> crate::Result<TlsConfig> {
    options.validate_roots(backend)?;
    match backend {
        #[cfg(feature = "blocking-tls-native")]
        TlsBackend::NativeTls => native_config(options),
        #[cfg(feature = "_blocking-rustls")]
        _ => rustls_config(backend, options),
        #[cfg(not(feature = "_blocking-rustls"))]
        _ => Err(crate::Error::TlsBackendUnavailable {
            backend: backend.as_str(),
        }),
    }
}

fn certificate(der: &[u8]) -> Certificate<'static> {
    Certificate::from_der(der).to_owned()
}

fn client_cert(
    backend: TlsBackend,
    chain: &[Certificate<'static>],
    private_key_pem: &[u8],
) -> crate::Result<ClientCert> {
    let key = PrivateKey::from_pem(private_key_pem).map_err(|error| {
        tls_config_error(
            backend,
            format!("failed to parse mTLS private key PEM: {error}"),
        )
    })?;
    Ok(ClientCert::new_with_certs(chain, key))
}

#[cfg(feature = "_blocking-rustls")]
fn rustls_config(backend: TlsBackend, options: &TlsOptions) -> crate::Result<TlsConfig> {
    let provider = backend.rustls_provider()?;
    // ureq defers these fallible steps to the first handshake and assumes success.
    #[cfg(feature = "blocking-tls-rustls-no-provider")]
    if backend == TlsBackend::RustlsNoProvider {
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(rustls::ALL_VERSIONS)
            .map_err(|error| crate::Error::TlsBackendInit {
                backend: backend.as_str(),
                message: error.to_string(),
            })?;
    }

    let mut builder = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(rustls_roots(backend, options)?);
    if let Some(identity) = &options.client_identity {
        let pem = identity.pem(backend)?;
        let key = pem.certified_key(backend, &provider)?;
        let chain: Vec<_> = key
            .cert
            .iter()
            .map(|cert| certificate(cert.as_ref()))
            .collect();
        builder = builder.client_cert(Some(client_cert(backend, &chain, &pem.private_key)?));
    }
    Ok(builder.unversioned_rustls_crypto_provider(provider).build())
}

#[cfg(feature = "_blocking-rustls")]
fn rustls_roots(backend: TlsBackend, options: &TlsOptions) -> crate::Result<RootCerts> {
    if options.root_certificates.is_empty() {
        return Ok(match options.root_store {
            TlsRootStore::System => RootCerts::PlatformVerifier,
            _ => RootCerts::WebPki,
        });
    }
    let mut roots = match options.root_store {
        TlsRootStore::WebPki => webpki_root_certs::TLS_SERVER_ROOT_CERTS
            .iter()
            .map(|der| certificate(der.as_ref()))
            .collect::<Vec<_>>(),
        TlsRootStore::System => {
            let loaded = rustls_native_certs::load_native_certs();
            if loaded.certs.is_empty() && !loaded.errors.is_empty() {
                return Err(tls_config_error(
                    backend,
                    "failed to load system root certificates",
                ));
            }
            loaded
                .certs
                .iter()
                .map(|der| certificate(der.as_ref()))
                .collect()
        }
        _ => Vec::new(),
    };

    // ureq skips invalid roots, so reject malformed explicit roots before handing them over.
    let mut store = rustls::RootCertStore::empty();
    for der in options.rustls_roots(backend)? {
        store.add(der.as_ref().into()).map_err(|error| {
            tls_config_error(
                backend,
                format!("failed to parse custom root certificate: {error}"),
            )
        })?;
        roots.push(certificate(der.as_ref()));
    }
    Ok(roots.into())
}

#[cfg(feature = "blocking-tls-native")]
fn native_config(options: &TlsOptions) -> crate::Result<TlsConfig> {
    let backend = TlsBackend::NativeTls;
    let mut builder = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(native_roots(options)?);
    if let Some(identity) = &options.client_identity {
        let pem = identity.pem(backend)?;
        let chain =
            parse_pem_certificate_blocks(backend, &pem.cert_chain, "mTLS certificate chain")?
                .into_iter()
                .map(|block| {
                    Certificate::from_pem(block).map_err(|error| {
                        tls_config_error(
                            backend,
                            format!("failed to parse PEM mTLS certificate: {error}"),
                        )
                    })
                })
                .collect::<crate::Result<Vec<_>>>()?;
        // Some platforms only check the key when the identity is bound to a connector.
        native_tls::TlsConnector::builder()
            .disable_built_in_roots(true)
            .identity(pem.native_identity()?)
            .build()
            .map_err(|error| crate::Error::TlsBackendInit {
                backend: backend.as_str(),
                message: error.to_string(),
            })?;
        builder = builder.client_cert(Some(client_cert(backend, &chain, &pem.private_key)?));
    }
    Ok(builder.build())
}

#[cfg(feature = "blocking-tls-native")]
fn native_roots(options: &TlsOptions) -> crate::Result<RootCerts> {
    let backend = TlsBackend::NativeTls;
    if options.root_certificates.is_empty() {
        return Ok(RootCerts::PlatformVerifier);
    }
    if options.root_store == TlsRootStore::System {
        return Err(tls_config_error(
            backend,
            "blocking native-tls backend cannot combine system roots with custom root CAs, use tls_root_store(TlsRootStore::Specific) to trust only explicit roots",
        ));
    }
    let mut roots = Vec::new();
    for root in options.native_roots()? {
        let der = root.to_der().map_err(|error| {
            tls_config_error(
                backend,
                format!("failed to encode custom root certificate: {error}"),
            )
        })?;
        roots.push(certificate(&der));
    }
    Ok(roots.into())
}

#[cfg(all(test, feature = "_blocking-rustls"))]
mod rustls_tls_config_tests {
    use super::build_sync_tls_config;
    use crate::tls::{TlsBackend, TlsOptions, TlsRootCertificate, TlsRootStore};

    fn test_tls_backend() -> TlsBackend {
        TlsBackend::for_blocking()
            .find(|backend| *backend != TlsBackend::NativeTls)
            .unwrap()
    }

    #[cfg(feature = "blocking-tls-rustls-no-provider")]
    #[test]
    fn no_provider_backend_preserves_installed_provider_identity() {
        crate::test_support::install_crypto_provider();
        let config = build_sync_tls_config(TlsBackend::RustlsNoProvider, &TlsOptions::default())
            .expect("custom provider TLS config");
        let configured = config
            .unversioned_rustls_crypto_provider()
            .as_deref()
            .expect("explicit provider on ureq config");
        let installed = rustls::crypto::CryptoProvider::get_default().expect("installed provider");
        assert!(std::ptr::eq(configured, installed.as_ref()));
    }

    #[test]
    fn webpki_root_store_appends_custom_roots() {
        crate::test_support::install_crypto_provider();
        let custom_root = webpki_root_certs::TLS_SERVER_ROOT_CERTS[0]
            .as_ref()
            .to_vec();
        let options = TlsOptions {
            root_store: TlsRootStore::WebPki,
            root_certificates: vec![TlsRootCertificate::Der(custom_root)],
            ..TlsOptions::default()
        };

        let config = build_sync_tls_config(test_tls_backend(), &options)
            .expect("rustls should combine webpki roots with custom roots");

        match config.root_certs() {
            ureq::tls::RootCerts::Specific(certs) => {
                assert_eq!(
                    certs.len(),
                    webpki_root_certs::TLS_SERVER_ROOT_CERTS.len() + 1
                );
            }
            other => panic!("unexpected root cert config: {other:?}"),
        }
    }

    #[test]
    fn webpki_root_store_rejects_invalid_custom_root() {
        crate::test_support::install_crypto_provider();
        let options = TlsOptions {
            root_store: TlsRootStore::WebPki,
            root_certificates: vec![TlsRootCertificate::Der(vec![1, 2, 3, 4])],
            ..TlsOptions::default()
        };

        let error = build_sync_tls_config(test_tls_backend(), &options)
            .expect_err("invalid custom root should fail before webpki roots are added");

        match error {
            crate::core::error::Error::TlsConfig { message, .. } => {
                assert!(message.contains("failed to parse custom root certificate"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}

#[cfg(all(test, feature = "blocking-tls-native"))]
mod native_tls_config_tests {
    use super::build_sync_tls_config;
    use crate::core::error::Error;
    use crate::tls::{TlsBackend, TlsOptions, TlsRootStore};

    #[test]
    fn native_tls_backend_default_uses_platform_roots() {
        crate::test_support::install_crypto_provider();
        let config = build_sync_tls_config(TlsBackend::NativeTls, &TlsOptions::default())
            .expect("native-tls config should build");

        assert_eq!(config.provider(), ureq::tls::TlsProvider::NativeTls);
        assert!(matches!(
            config.root_certs(),
            &ureq::tls::RootCerts::PlatformVerifier
        ));
    }

    #[test]
    fn native_tls_specific_rejects_invalid_custom_root() {
        crate::test_support::install_crypto_provider();
        let options = TlsOptions {
            root_store: TlsRootStore::Specific,
            root_certificates: vec![crate::tls::TlsRootCertificate::Der(vec![1, 2, 3, 4])],
            ..TlsOptions::default()
        };

        let error = build_sync_tls_config(TlsBackend::NativeTls, &options)
            .expect_err("native-tls should reject invalid custom roots during config build");

        match error {
            Error::TlsConfig { message, .. } => {
                assert!(message.contains("failed to parse custom root certificate"));
            }
            other => panic!("unexpected error: {other}"),
        }
    }
}
