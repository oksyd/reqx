#![cfg(any(feature = "_async", feature = "_blocking"))]

#[path = "support/backends.rs"]
mod backends;
#[path = "support/tls.rs"]
mod tls;

use reqx::{Error, TlsBackend};

fn assert_provider_error(error: Error, available: bool) {
    match error {
        Error::TlsBackendInit { backend, message } if available => {
            assert_eq!(backend, "rustls-no-provider");
            assert!(message.contains("install_default"));
        }
        Error::TlsBackendUnavailable { backend } if !available => {
            assert_eq!(backend, "rustls-no-provider");
        }
        other => panic!("unexpected provider error: {other:?}"),
    }
}

// One test in its own executable: no other test can install a global provider
// before the missing-provider assertions, even under nextest or --all-features.
#[tokio::test]
async fn caller_installed_crypto_provider_contract() {
    #[cfg(feature = "_async")]
    assert_provider_error(
        reqx::Client::builder("https://localhost")
            .tls_backend(TlsBackend::RustlsNoProvider)
            .build()
            .err()
            .expect("uninstalled or disabled provider must fail during build"),
        cfg!(feature = "async-tls-rustls-no-provider"),
    );
    #[cfg(feature = "_blocking")]
    assert_provider_error(
        reqx::blocking::Client::builder("https://localhost")
            .tls_backend(TlsBackend::RustlsNoProvider)
            .build()
            .err()
            .expect("uninstalled or disabled provider must fail during build"),
        cfg!(feature = "blocking-tls-rustls-no-provider"),
    );

    #[cfg(any(
        feature = "async-tls-rustls-no-provider",
        feature = "blocking-tls-rustls-no-provider"
    ))]
    {
        assert!(rustls::crypto::CryptoProvider::get_default().is_none());
        rustls_graviola::default_provider()
            .install_default()
            .unwrap();
    }
    tls::verify_handshakes(|backend| {
        matches!(
            backend,
            TlsBackend::RustlsNoProvider | TlsBackend::NativeTls
        )
    })
    .await;
}
