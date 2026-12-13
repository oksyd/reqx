use std::time::Duration;

use reqx::prelude::{Client, TlsRootStore};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Replace with your real certificate paths.
    let ca_pem = std::fs::read("certs/ca.pem")?;
    let client_cert_chain_pem = std::fs::read("certs/client-cert-chain.pem")?;
    let client_key_pem = std::fs::read("certs/client-key.pem")?;

    #[cfg(feature = "async-tls-rustls-no-provider")]
    rustls_graviola::default_provider()
        .install_default()
        .expect("install application crypto provider");

    let client = Client::builder("https://minio.internal.example.com")
        .client_name("reqx-example-custom-ca-mtls")
        .request_timeout(Duration::from_secs(5))
        .tls_root_store(TlsRootStore::Specific)
        .tls_root_ca_pem(ca_pem)
        .tls_client_identity_pem(client_cert_chain_pem, client_key_pem)
        .build()?;

    println!("selected tls backend = {:?}", client.tls_backend());

    // For a native TLS client with a PKCS#12 identity, use the following.
    //
    // let identity_p12 = std::fs::read("certs/client-identity.p12")?;
    // let client = Client::builder("https://minio.internal.example.com")
    //     .tls_backend(reqx::TlsBackend::NativeTls)
    //     .tls_root_store(TlsRootStore::Specific)
    //     .tls_root_ca_pem(std::fs::read("certs/ca.pem")?)
    //     .tls_client_identity_pkcs12(identity_p12, "changeit")
    //     .build()?;

    Ok(())
}
