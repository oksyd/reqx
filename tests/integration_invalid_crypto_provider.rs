#![cfg(any(feature = "_async-rustls", feature = "_blocking-rustls"))]

#[path = "support/backends.rs"]
mod backends;
#[path = "support/tls.rs"]
mod tls;

use reqx::TlsBackend;
use rustls::crypto::CryptoProvider;

fn built_in(backend: TlsBackend) -> bool {
    !matches!(
        backend,
        TlsBackend::NativeTls | TlsBackend::RustlsNoProvider
    )
}

// Keep both global states in a single isolated process, even under cargo test.
#[tokio::test]
async fn only_no_provider_uses_the_process_default() {
    assert!(CryptoProvider::get_default().is_none());
    tls::verify_handshakes(built_in).await;
    assert!(CryptoProvider::get_default().is_none());

    let mut provider = rustls_graviola::default_provider();
    provider.cipher_suites.clear();
    provider.install_default().unwrap();
    tls::verify_handshakes(built_in).await;
    assert!(
        CryptoProvider::get_default()
            .unwrap()
            .cipher_suites
            .is_empty()
    );

    #[cfg(feature = "async-tls-rustls-no-provider")]
    assert!(matches!(
        reqx::Client::builder("https://localhost")
            .tls_backend(reqx::TlsBackend::RustlsNoProvider)
            .build(),
        Err(reqx::Error::TlsBackendInit { .. })
    ));
    #[cfg(feature = "blocking-tls-rustls-no-provider")]
    assert!(matches!(
        reqx::blocking::Client::builder("https://localhost")
            .tls_backend(reqx::TlsBackend::RustlsNoProvider)
            .build(),
        Err(reqx::Error::TlsBackendInit { .. })
    ));
}
