#![cfg(any(feature = "_async", feature = "_blocking"))]

#[path = "support/backends.rs"]
mod backends;
#[path = "support/identity.rs"]
mod identity;
mod support;

use std::sync::Arc;
use std::time::Duration;

use identity::Identity;
use rcgen::ExtendedKeyUsagePurpose::ServerAuth;
#[cfg(feature = "_async")]
use reqx::Client;
#[cfg(feature = "_async-rustls")]
use reqx::TlsVersion;
use reqx::prelude::{RetryPolicy, TlsRootStore};
use reqx::{Error, TlsBackend, TransportErrorKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, rustls};

#[cfg(feature = "_async-rustls")]
fn rustls_backends() -> impl Iterator<Item = TlsBackend> {
    backends::ASYNC
        .iter()
        .copied()
        .filter(|backend| *backend != TlsBackend::NativeTls)
}

#[cfg(feature = "_async")]
fn test_tls_material() -> Identity {
    Identity::new(["localhost", "127.0.0.1"], ServerAuth)
}

fn server_config(
    versions: &[&'static rustls::SupportedProtocolVersion],
    tls_material: &Identity,
) -> rustls::ServerConfig {
    let cert_chain = vec![
        tls_material.cert.der().clone(),
        tls_material.ca.der().clone(),
    ];
    let private_key = rustls::pki_types::PrivatePkcs8KeyDer::from(tls_material.key.contents());

    rustls::ServerConfig::builder_with_provider(Arc::new(rustls_graviola::default_provider()))
        .with_protocol_versions(versions)
        .expect("configure server protocol versions")
        .with_no_client_auth()
        .with_single_cert(cert_chain, private_key.clone_key().into())
        .expect("configure test certificate")
}

#[cfg(feature = "_async-rustls")]
async fn start_tls_server(
    version: &'static rustls::SupportedProtocolVersion,
    tls_material: &Identity,
) -> (String, JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls test server");
    let port = listener
        .local_addr()
        .expect("read tls test server address")
        .port();
    let acceptor = TlsAcceptor::from(Arc::new(server_config(&[version], tls_material)));
    let join = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept tls test connection");
        let Ok(mut tls_stream) = acceptor.accept(stream).await else {
            return false;
        };

        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(tls_stream.read_u8().await.expect("read tls test request"));
            assert!(request.len() < 8192);
        }

        tls_stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .expect("write tls test response");
        let _ = tls_stream.shutdown().await;
        true
    });

    (format!("https://localhost:{port}"), join)
}

#[cfg(feature = "_async-rustls")]
#[tokio::test]
async fn rustls_webpki_root_store_appends_custom_ca() {
    support::install_crypto_provider();
    let material = test_tls_material();
    for backend in rustls_backends() {
        let (url, server) = start_tls_server(&rustls::version::TLS13, &material).await;
        let client = Client::builder(url)
            .request_timeout(Duration::from_secs(2))
            .retry_policy(RetryPolicy::disabled())
            .tls_backend(backend)
            .tls_root_store(TlsRootStore::WebPki)
            .tls_root_ca_pem(material.ca.pem())
            .build()
            .expect("build webpki plus custom CA client");
        let response = client.get("/webpki-plus-custom-ca").send().await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(server.await.unwrap());
    }
}

#[cfg(feature = "_async-rustls")]
#[test]
fn rustls_webpki_root_store_rejects_mixed_valid_and_invalid_custom_pem_roots() {
    support::install_crypto_provider();
    let mixed_pem = format!(
        "{}\n-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n",
        test_tls_material().ca.pem()
    );
    for backend in rustls_backends() {
        let result = Client::builder("https://localhost")
            .tls_backend(backend)
            .tls_root_store(TlsRootStore::WebPki)
            .tls_root_ca_pem(mixed_pem.as_str())
            .build();
        assert!(
            matches!(result, Err(Error::TlsConfig { message, .. }) if message.contains("failed to parse custom root certificate")),
            "{backend:?}"
        );
    }
}

#[cfg(feature = "_async-rustls")]
#[tokio::test]
async fn rustls_version_bounds_restrict_handshakes() {
    use rustls::version::{TLS12, TLS13};

    support::install_crypto_provider();
    let material = test_tls_material();
    for backend in rustls_backends() {
        for (server_version, client_version, compatible) in [
            (&TLS12, TlsVersion::V1_2, true),
            (&TLS13, TlsVersion::V1_3, true),
            (&TLS12, TlsVersion::V1_3, false),
            (&TLS13, TlsVersion::V1_2, false),
        ] {
            let (url, server) = start_tls_server(server_version, &material).await;
            let builder = Client::builder(url)
                .tls_backend(backend)
                .tls_root_store(TlsRootStore::Specific)
                .tls_root_ca_pem(material.ca.pem())
                .request_timeout(Duration::from_secs(2))
                .retry_policy(RetryPolicy::disabled());
            let client = if compatible {
                builder.tls_version(client_version)
            } else if client_version == TlsVersion::V1_3 {
                builder.tls_min_version(client_version)
            } else {
                builder.tls_max_version(client_version)
            }
            .build()
            .unwrap();
            let result = client.get("/version-check").send().await;
            if compatible {
                assert_eq!(result.unwrap().status(), http::StatusCode::OK);
            } else {
                assert!(
                    matches!(
                        result,
                        Err(Error::Transport {
                            kind: TransportErrorKind::Tls,
                            ..
                        })
                    ),
                    "{backend:?} {client_version:?}: {result:?}"
                );
            }
            assert_eq!(
                server.await.unwrap(),
                compatible,
                "{backend:?} {client_version:?}"
            );
        }
    }
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn tls_backends_negotiate_only_enabled_http_protocols() {
    support::install_crypto_provider();
    let tls_material = test_tls_material();
    for &backend in backends::ASYNC {
        for (http2_only, protocols, expected) in [
            (true, vec![b"h2".to_vec()], b"h2".as_slice()),
            (false, vec![b"h2".to_vec()], b"h2"),
            (false, vec![b"http/1.1".to_vec()], b"http/1.1"),
            // Server preference must not negotiate HTTP/1 when the client only speaks HTTP/2.
            (true, vec![b"http/1.1".to_vec(), b"h2".to_vec()], b"h2"),
            (
                false,
                vec![b"http/1.1".to_vec(), b"h2".to_vec()],
                b"http/1.1",
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
            let base_url = format!(
                "https://localhost:{}",
                listener.local_addr().expect("address").port()
            );
            let mut config = server_config(&[&rustls::version::TLS12], &tls_material);
            config.alpn_protocols = protocols;
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.expect("connection");
                let tls = TlsAcceptor::from(Arc::new(config))
                    .accept(socket)
                    .await
                    .expect("TLS handshake");
                tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
            });
            let client = Client::builder(&base_url)
                .tls_backend(backend)
                .tls_root_store(TlsRootStore::Specific)
                .tls_root_ca_pem(tls_material.ca.pem())
                .http2_only(http2_only)
                .request_timeout(Duration::from_secs(2))
                .retry_policy(RetryPolicy::disabled())
                .build()
                .expect("TLS client");
            // The server closes after the handshake; only protocol negotiation is under test.
            let _ = client.get("/").send().await;
            let negotiated = tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .expect("handshake completed")
                .expect("server task");
            assert_eq!(
                negotiated.as_deref(),
                Some(expected),
                "backend={backend:?}, http2_only={http2_only}"
            );
        }
    }
}

async fn start_dns_identity_server(
    material: &Identity,
) -> (std::net::SocketAddr, JoinHandle<Option<(String, String)>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let acceptor = TlsAcceptor::from(Arc::new(server_config(rustls::ALL_VERSIONS, material)));
    let server = tokio::spawn(async move {
        tokio::time::timeout(Duration::from_secs(4), async move {
            let (socket, _) = listener.accept().await.expect("connection");
            let Ok(mut tls) = acceptor.accept(socket).await else {
                return None;
            };
            let name = tls.get_ref().1.server_name().unwrap_or_default().to_owned();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                match tls.read_u8().await {
                    Ok(byte) => header.push(byte),
                    Err(_) => return None,
                }
                assert!(header.len() < 8192);
            }
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .expect("response");
            let _ = tls.shutdown().await;
            Some((name, String::from_utf8(header).expect("header")))
        })
        .await
        .expect("TLS server deadline")
    });
    (address, server)
}

async fn check_dns_identity(
    backends: &[TlsBackend],
    request: impl AsyncFn(TlsBackend, std::net::SocketAddr, String) -> reqx::Result<reqx::Response>,
) {
    support::install_crypto_provider();
    for &backend in backends {
        for (hostname, valid) in [("pinned.invalid", true), ("wrong.invalid", false)] {
            let material = Identity::new([hostname], ServerAuth);
            let (address, server) = start_dns_identity_server(&material).await;
            let response = request(backend, address, material.ca.pem()).await;
            let observed = server.await.expect("server");
            if valid {
                assert!(response.is_ok(), "{backend:?}: {response:?}");
                let (sni, header) = observed.expect("TLS accepted");
                assert_eq!(sni, "pinned.invalid");
                assert!(
                    header
                        .to_ascii_lowercase()
                        .contains("host: pinned.invalid\r\n")
                );
                assert!(header.starts_with("GET /identity "));
            } else {
                assert!(observed.is_none(), "certificate mismatch must prevent HTTP");
                assert!(
                    matches!(
                        response,
                        Err(Error::Transport {
                            kind: TransportErrorKind::Tls,
                            ..
                        })
                    ),
                    "{backend:?}: {response:?}"
                );
            }
        }
    }
}

fn pinned<T>(
    builder: reqx::ClientBuilder<T>,
    backend: TlsBackend,
    address: std::net::SocketAddr,
    ca: String,
) -> reqx::ClientBuilder<T> {
    builder
        .tls_backend(backend)
        .tls_root_store(TlsRootStore::Specific)
        .tls_root_ca_pem(ca)
        .resolve("pinned.invalid", address)
        .expect("valid DNS override")
        .request_timeout(Duration::from_secs(2))
        .retry_policy(RetryPolicy::disabled())
}

#[cfg(feature = "_async")]
#[tokio::test]
async fn dns_overrides_preserve_async_tls_identity() {
    check_dns_identity(backends::ASYNC, async |backend, address, ca| {
        pinned(
            Client::builder("https://pinned.invalid"),
            backend,
            address,
            ca,
        )
        .build()?
        .get("/identity")
        .send()
        .await
    })
    .await;
}

#[cfg(feature = "_blocking")]
#[tokio::test]
async fn dns_overrides_preserve_blocking_tls_identity() {
    check_dns_identity(backends::BLOCKING, async |backend, address, ca| {
        tokio::task::spawn_blocking(move || {
            let builder = reqx::blocking::Client::builder("https://pinned.invalid");
            pinned(builder, backend, address, ca)
                .build()?
                .get("/identity")
                .send()
        })
        .await
        .expect("blocking request")
    })
    .await;
}
