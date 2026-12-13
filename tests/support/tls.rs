mod identity;

use std::sync::Arc;
use std::time::Duration;

use identity::Identity;
use rcgen::ExtendedKeyUsagePurpose::{ClientAuth, ServerAuth};
use reqx::{TlsBackend, TlsRootStore, prelude::RetryPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{TlsAcceptor, rustls};

use crate::backends;

const TIMEOUT: Duration = Duration::from_secs(5);

struct Server {
    url: String,
    ca: String,
    client_cert: String,
    client_key: String,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    async fn start() -> Self {
        let server = Identity::new(["localhost"], ServerAuth);
        let client = Identity::new(["client.example"], ClientAuth);
        let provider = Arc::new(rustls_graviola::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(client.ca.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server.cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(server.key.into_contents()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://localhost:{}",
            listener.local_addr().unwrap().port()
        );
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = TlsAcceptor::from(Arc::new(config))
                .accept(socket)
                .await
                .unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(tls.read_u8().await.unwrap());
                assert!(request.len() < 8192);
            }
            assert!(request.starts_with(b"GET /provider HTTP/1.1\r\n"));
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
        });
        Self {
            url,
            ca: server.ca.pem(),
            client_cert: client.cert.pem(),
            client_key: pem::encode(&client.key),
            task,
        }
    }

    fn configure<T>(
        &self,
        builder: reqx::ClientBuilder<T>,
        backend: TlsBackend,
    ) -> reqx::ClientBuilder<T> {
        builder
            .tls_backend(backend)
            .tls_root_store(TlsRootStore::Specific)
            .tls_root_ca_pem(self.ca.as_str())
            .tls_client_identity_pem(self.client_cert.as_str(), self.client_key.as_str())
            .retry_policy(RetryPolicy::disabled())
            .request_timeout(TIMEOUT)
    }
}

/// The server requires a verified client certificate for every request.
pub async fn verify_handshakes(include: impl Fn(TlsBackend) -> bool) {
    #[cfg(feature = "_async")]
    for &backend in backends::ASYNC {
        if include(backend) {
            let server = Server::start().await;
            let client = server
                .configure(reqx::Client::builder(&server.url), backend)
                .build()
                .unwrap();
            assert_eq!(client.tls_backend(), backend);
            let response = client.get("/provider").send().await.unwrap();
            assert_eq!(response.body().as_ref(), b"ok");
            server.task.await.unwrap();
        }
    }
    #[cfg(feature = "_blocking")]
    for &backend in backends::BLOCKING {
        if include(backend) {
            let server = Server::start().await;
            let client = server
                .configure(reqx::blocking::Client::builder(&server.url), backend)
                .build()
                .unwrap();
            assert_eq!(client.tls_backend(), backend);
            let response = tokio::task::spawn_blocking(move || client.get("/provider").send())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(response.body().as_ref(), b"ok");
            server.task.await.unwrap();
        }
    }
}
