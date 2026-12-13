use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;

use super::{
    PemIdentity, TlsBackend, TlsOptions, TlsRootCertificate, parse_pem_certificate_blocks,
    tls_config_error,
};
use crate::Error;

impl TlsBackend {
    /// Select the provider explicitly without changing the process-wide default.
    /// Transport builders check their own feature availability before calling this.
    pub(crate) fn rustls_provider(self) -> crate::Result<Arc<CryptoProvider>> {
        match self {
            #[cfg(any(
                feature = "async-tls-rustls-aws-lc-rs",
                feature = "blocking-tls-rustls-aws-lc-rs"
            ))]
            Self::RustlsAwsLcRs => Ok(Arc::new(rustls::crypto::aws_lc_rs::default_provider())),
            #[cfg(any(
                feature = "async-tls-rustls-ring",
                feature = "blocking-tls-rustls-ring"
            ))]
            #[expect(
                deprecated,
                reason = "rustls 0.23 has a single explicit ring constructor"
            )]
            Self::RustlsRing => Ok(Arc::new(rustls::crypto::ring::default_provider())),
            #[cfg(any(
                feature = "async-tls-rustls-graviola",
                feature = "blocking-tls-rustls-graviola"
            ))]
            Self::RustlsGraviola => cfg_select! {
                any(target_arch = "x86_64", target_arch = "aarch64") => {
                    if graviola::util::is_cpu_supported() {
                        Ok(Arc::new(rustls_graviola::default_provider()))
                    } else {
                        Err(Error::TlsBackendInit {
                            backend: self.as_str(),
                            message: "Graviola does not support this CPU. Select another TLS backend."
                                .into(),
                        })
                    }
                }
                _ => {
                    compile_error!(
                        "Graviola requires x86_64 or aarch64. Disable default features and select another TLS backend."
                    )
                }
            },
            #[cfg(any(
                feature = "async-tls-rustls-no-provider",
                feature = "blocking-tls-rustls-no-provider"
            ))]
            Self::RustlsNoProvider => {
                CryptoProvider::get_default()
                    .cloned()
                    .ok_or_else(|| Error::TlsBackendInit {
                        backend: self.as_str(),
                        message:
                            "call CryptoProvider::install_default() before building this client"
                                .to_owned(),
                    })
            }
            _ => Err(Error::TlsBackendUnavailable {
                backend: self.as_str(),
            }),
        }
    }
}

fn certificates(
    backend: TlsBackend,
    pem: &[u8],
    context: &str,
) -> crate::Result<Vec<CertificateDer<'static>>> {
    parse_pem_certificate_blocks(backend, pem, context)?
        .into_iter()
        .map(|block| {
            CertificateDer::from_pem_slice(block).map_err(|source| {
                tls_config_error(backend, format!("failed to parse PEM {context}: {source}"))
            })
        })
        .collect()
}

impl TlsOptions {
    pub(crate) fn rustls_roots(
        &self,
        backend: TlsBackend,
    ) -> crate::Result<Vec<CertificateDer<'_>>> {
        let mut roots = Vec::new();
        for root in &self.root_certificates {
            match root {
                TlsRootCertificate::Pem(pem) => {
                    roots.extend(certificates(backend, pem, "root certificate")?)
                }
                TlsRootCertificate::Der(der) => roots.push(CertificateDer::from(der.as_slice())),
            }
        }
        Ok(roots)
    }
}

impl PemIdentity {
    pub(crate) fn certified_key(
        &self,
        backend: TlsBackend,
        provider: &CryptoProvider,
    ) -> crate::Result<CertifiedKey> {
        let chain = certificates(backend, &self.cert_chain, "mTLS certificate chain")?;
        let key = PrivateKeyDer::from_pem_slice(&self.private_key).map_err(|source| {
            tls_config_error(
                backend,
                format!("failed to parse mTLS private key PEM: {source}"),
            )
        })?;
        CertifiedKey::from_der(chain, key, provider).map_err(|source| {
            tls_config_error(
                backend,
                format!("failed to configure mTLS identity: {source}"),
            )
        })
    }
}
