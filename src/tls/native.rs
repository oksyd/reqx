use native_tls::{Certificate, Identity};

use super::{
    PemIdentity, TlsBackend, TlsOptions, TlsRootCertificate, parse_pem_certificate_blocks,
    tls_config_error,
};

impl TlsOptions {
    pub(crate) fn native_roots(&self) -> crate::Result<Vec<Certificate>> {
        let backend = TlsBackend::NativeTls;
        let invalid = |source| {
            tls_config_error(
                backend,
                format!("failed to parse custom root certificate: {source}"),
            )
        };
        let mut roots = Vec::new();
        for root in &self.root_certificates {
            match root {
                TlsRootCertificate::Pem(pem) => {
                    for block in parse_pem_certificate_blocks(backend, pem, "root certificate")? {
                        roots.push(Certificate::from_pem(block).map_err(invalid)?);
                    }
                }
                TlsRootCertificate::Der(der) => {
                    roots.push(Certificate::from_der(der).map_err(invalid)?);
                }
            }
        }
        Ok(roots)
    }
}

impl PemIdentity {
    pub(crate) fn native_identity(&self) -> crate::Result<Identity> {
        Identity::from_pkcs8(&self.cert_chain, &self.private_key).map_err(|error| {
            tls_config_error(
                TlsBackend::NativeTls,
                format!("failed to parse PKCS#8 mTLS identity: {error}"),
            )
        })
    }
}
