use std::time::Duration;

use reqx::prelude::{Client, TlsRootStore, TlsVersion};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "async-tls-rustls-no-provider")]
    rustls_graviola::default_provider()
        .install_default()
        .expect("install application crypto provider");

    let client = Client::builder("https://postman-echo.com")
        .client_name("reqx-example-tls")
        .request_timeout(Duration::from_secs(3))
        .tls_root_store(TlsRootStore::System)
        // Cap negotiation at TLS 1.2 for version-intolerant endpoints.
        .tls_max_version(TlsVersion::V1_2)
        .build()?;
    println!("selected tls backend = {:?}", client.tls_backend());

    let response = client.get("/status/200").send().await?;
    println!("GET /status/200 => status={}", response.status());

    Ok(())
}
