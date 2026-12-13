#![cfg(any(feature = "_async", feature = "_blocking"))]

#[path = "support/backends.rs"]
mod backends;
#[path = "support/identity.rs"]
mod identity;
mod support;

use identity::Identity;
use rcgen::ExtendedKeyUsagePurpose::ClientAuth;
use reqx::{Error, TlsBackend, TlsRootStore};

#[cfg(all(
    debug_assertions,
    any(
        feature = "async-tls-rustls-graviola",
        feature = "blocking-tls-rustls-graviola"
    )
))]
#[test]
fn graviola_rejects_unsupported_cpus_at_build_time() {
    // Graviola's debug builds can mask CPU features. Isolate the override
    // so other TLS tests can still use the real CPU in parallel.
    const DISABLE_AES: &str = "GRAVIOLA_CPU_DISABLE_aes";
    if std::env::var_os(DISABLE_AES).is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "graviola_rejects_unsupported_cpus_at_build_time"])
            .env(DISABLE_AES, "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    assert!(!graviola::util::is_cpu_supported());
    let check = |error| {
        assert!(matches!(
            error,
            Some(Error::TlsBackendInit {
                backend: "rustls-graviola",
                ..
            })
        ));
    };
    let url = "https://localhost";
    #[cfg(feature = "async-tls-rustls-graviola")]
    check(reqx::Client::builder(url).build().err());
    #[cfg(feature = "blocking-tls-rustls-graviola")]
    check(reqx::blocking::Client::builder(url).build().err());
}

#[cfg(feature = "_async")]
#[test]
fn async_backend_selection_respects_features_and_priority() {
    support::install_crypto_provider();
    let expected = backends::ASYNC;
    let builder = || reqx::Client::builder("https://localhost");
    let default = builder().build().unwrap().tls_backend();
    assert_eq!(default, expected[0]);
    check_selection(expected, |backend| {
        builder()
            .tls_backend(backend)
            .build()
            .map(|client| client.tls_backend())
    });
}

#[cfg(feature = "_blocking")]
#[test]
fn blocking_backend_selection_respects_features_and_priority() {
    support::install_crypto_provider();
    let expected = backends::BLOCKING;
    let builder = || reqx::blocking::Client::builder("https://localhost");
    let default = builder().build().unwrap().tls_backend();
    assert_eq!(default, expected[0]);
    check_selection(expected, |backend| {
        builder()
            .tls_backend(backend)
            .build()
            .map(|client| client.tls_backend())
    });
}

fn check_selection(
    expected: &[TlsBackend],
    build: impl Fn(TlsBackend) -> reqx::Result<TlsBackend>,
) {
    for backend in [
        TlsBackend::RustlsAwsLcRs,
        TlsBackend::RustlsRing,
        TlsBackend::NativeTls,
        TlsBackend::RustlsGraviola,
        TlsBackend::RustlsNoProvider,
    ] {
        match build(backend) {
            Ok(selected) => {
                assert!(
                    expected.contains(&backend),
                    "{backend:?} should be unavailable"
                );
                assert_eq!(selected, backend);
            }
            Err(Error::TlsBackendUnavailable { backend: name }) => {
                assert!(
                    !expected.contains(&backend),
                    "{backend:?} should be available"
                );
                assert_eq!(name, backend.as_str());
            }
            Err(error) => panic!("unexpected error for {backend:?}: {error}"),
        }
    }
}

#[test]
fn mtls_identities_are_validated_at_build_time() {
    support::install_crypto_provider();
    let url = "https://localhost";
    #[cfg(feature = "_async")]
    check_identities(backends::ASYNC, |backend, cert, key| {
        reqx::Client::builder(url)
            .tls_backend(backend)
            .tls_client_identity_pem(cert, key)
            .build()
            .map(|_| ())
    });
    #[cfg(feature = "_blocking")]
    check_identities(backends::BLOCKING, |backend, cert, key| {
        reqx::blocking::Client::builder(url)
            .tls_backend(backend)
            .tls_client_identity_pem(cert, key)
            .build()
            .map(|_| ())
    });
}

fn check_identities(
    backends: &[TlsBackend],
    build: impl Fn(TlsBackend, &str, &str) -> reqx::Result<()>,
) {
    let client = Identity::new(["client.example"], ClientAuth);
    let cert = format!("{}{}", client.cert.pem(), client.ca.pem());
    let valid = pem::encode(&client.key);
    let wrong = pem::encode(&Identity::new(["other.example"], ClientAuth).key);
    let mixed_chain = format!("{cert}{valid}");
    let invalid_key = "-----BEGIN PRIVATE KEY-----\nAQID\n-----END PRIVATE KEY-----\n";
    for &backend in backends {
        build(backend, &cert, &valid).unwrap();
        for (chain, key) in [
            (mixed_chain.as_str(), valid.as_str()),
            ("", &valid),
            (&cert, ""),
            (&cert, invalid_key),
        ] {
            assert!(
                matches!(build(backend, chain, key), Err(Error::TlsConfig { backend: name, .. }) if name == backend.as_str()),
                "malformed identity for {backend:?}"
            );
        }
        if backend == TlsBackend::NativeTls {
            // Native TLS delegates key matching to the platform. OpenSSL checks on build.
            #[cfg(target_os = "linux")]
            assert!(matches!(
                build(backend, &cert, &wrong),
                Err(Error::TlsBackendInit { .. } | Error::TlsConfig { .. })
            ));
        } else {
            assert!(
                matches!(build(backend, &cert, &wrong), Err(Error::TlsConfig { backend: name, .. }) if name == backend.as_str())
            );
        }
    }
}

fn invalid_root<T>(builder: reqx::ClientBuilder<T>) -> reqx::ClientBuilder<T> {
    builder
        .tls_root_store(TlsRootStore::Specific)
        .tls_root_ca_pem("-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n")
}

#[test]
fn root_pem_rejects_non_certificate_blocks() {
    support::install_crypto_provider();
    let url = "https://localhost";
    #[cfg(feature = "_async")]
    for &backend in backends::ASYNC {
        let result = invalid_root(reqx::Client::builder(url).tls_backend(backend)).build();
        assert!(
            matches!(result, Err(Error::TlsConfig { message, .. }) if message.contains("non-certificate block"))
        );
    }
    #[cfg(feature = "_blocking")]
    for &backend in backends::BLOCKING {
        let result =
            invalid_root(reqx::blocking::Client::builder(url).tls_backend(backend)).build();
        assert!(
            matches!(result, Err(Error::TlsConfig { message, .. }) if message.contains("non-certificate block"))
        );
    }
}

#[cfg(feature = "_blocking-rustls")]
#[test]
fn blocking_rustls_can_extend_system_roots() {
    support::install_crypto_provider();
    let custom = Identity::new(["localhost"], rcgen::ExtendedKeyUsagePurpose::ServerAuth);
    for &backend in backends::BLOCKING {
        if backend != TlsBackend::NativeTls {
            reqx::blocking::Client::builder("https://localhost")
                .tls_backend(backend)
                .tls_root_store(TlsRootStore::System)
                .tls_root_ca_der(custom.ca.der().as_ref())
                .build()
                .expect("system roots can be extended");
        }
    }
}
