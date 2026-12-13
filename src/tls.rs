use std::fmt;

#[cfg(any(test, feature = "_async", feature = "_blocking"))]
use crate::core::error::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
/// TLS backend selected at runtime from capabilities compiled into the client.
///
/// Each transport needs its matching Cargo feature. Selecting an unavailable
/// backend fails at construction with [`crate::Error::TlsBackendUnavailable`]. When more
/// than one backend is compiled, the default priority for that transport is
/// Graviola, AWS-LC, ring, native TLS, then the caller-installed provider.
/// Cargo features are additive. Use `default-features = false` to replace the
/// default Graviola backend, and select a backend explicitly when combining features.
///
/// Ring, AWS-LC, and Graviola are configured directly per client. The no-provider
/// variant uses a process-wide rustls provider installed by the application.
/// Install it once before building clients. If it is missing, `build()` returns
/// [`crate::Error::TlsBackendInit`].
/// Graviola's provider selection does not change upload checksums or retry jitter.
///
/// Async rustls/native backends support TLS version bounds. Blocking ureq
/// does not expose version-bound setters. Root-store and identity limitations
/// are documented on `ClientBuilder` and [`TlsRootStore`].
pub enum TlsBackend {
    /// `rustls` backed by `ring`. This provider lacks post-quantum key exchange.
    RustlsRing,
    /// `rustls` backed by the `aws-lc-rs` crypto provider.
    RustlsAwsLcRs,
    /// The default `rustls` provider. Graviola builds on `x86_64` and `aarch64`.
    /// If the CPU lacks the [required instructions](https://github.com/ctz/graviola#limitations),
    /// `build()` returns [`crate::Error::TlsBackendInit`] without changing backends.
    RustlsGraviola,
    /// `rustls` backed by a crypto provider installed by the caller as the
    /// process-wide default (via `rustls::crypto::CryptoProvider::install_default`),
    /// e.g. the `rustls-graviola` provider, instead of a provider
    /// hard-selected by this crate.
    RustlsNoProvider,
    /// The platform-native TLS stack exposed by `native-tls`.
    NativeTls,
}

#[cfg(any(feature = "_async", feature = "_blocking"))]
impl TlsBackend {
    const PRIORITY: [Self; 5] = [
        Self::RustlsGraviola,
        Self::RustlsAwsLcRs,
        Self::RustlsRing,
        Self::NativeTls,
        Self::RustlsNoProvider,
    ];

    #[cfg(feature = "_async")]
    pub(crate) fn for_async() -> impl Iterator<Item = Self> {
        Self::PRIORITY.into_iter().filter(|backend| match backend {
            Self::RustlsAwsLcRs => cfg!(feature = "async-tls-rustls-aws-lc-rs"),
            Self::RustlsRing => cfg!(feature = "async-tls-rustls-ring"),
            Self::NativeTls => cfg!(feature = "async-tls-native"),
            Self::RustlsGraviola => cfg!(feature = "async-tls-rustls-graviola"),
            Self::RustlsNoProvider => cfg!(feature = "async-tls-rustls-no-provider"),
        })
    }

    #[cfg(feature = "_blocking")]
    pub(crate) fn for_blocking() -> impl Iterator<Item = Self> {
        Self::PRIORITY.into_iter().filter(|backend| match backend {
            Self::RustlsAwsLcRs => cfg!(feature = "blocking-tls-rustls-aws-lc-rs"),
            Self::RustlsRing => cfg!(feature = "blocking-tls-rustls-ring"),
            Self::NativeTls => cfg!(feature = "blocking-tls-native"),
            Self::RustlsGraviola => cfg!(feature = "blocking-tls-rustls-graviola"),
            Self::RustlsNoProvider => cfg!(feature = "blocking-tls-rustls-no-provider"),
        })
    }
}

impl TlsBackend {
    /// Returns a stable backend identifier for logs, metrics, and errors.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RustlsRing => "rustls-ring",
            Self::RustlsAwsLcRs => "rustls-aws-lc-rs",
            Self::RustlsGraviola => "rustls-graviola",
            Self::RustlsNoProvider => "rustls-no-provider",
            Self::NativeTls => "native-tls",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
/// Supported TLS protocol versions.
pub enum TlsVersion {
    /// TLS 1.2.
    V1_2,
    /// TLS 1.3.
    V1_3,
}

impl TlsVersion {
    /// Returns the wire-format display name for this TLS version.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1_2 => "TLS1.2",
            Self::V1_3 => "TLS1.3",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
/// Root certificate source used when verifying TLS peers.
pub enum TlsRootStore {
    #[default]
    /// Use the backend's default trust store behavior.
    ///
    /// For `rustls` backends this uses bundled Mozilla roots. For `native-tls`
    /// it uses the platform trust store.
    BackendDefault,
    /// Use the bundled Mozilla roots from `webpki-roots`.
    ///
    /// Rustls backends append any certificates supplied with `tls_root_ca_*`
    /// to this bundled root set. This is unsupported by `native-tls` backends.
    WebPki,
    /// Use the operating system trust store.
    System,
    /// Use only certificates explicitly supplied with `tls_root_ca_*`.
    Specific,
}

#[derive(Clone)]
pub(crate) enum TlsRootCertificate {
    Pem(Vec<u8>),
    Der(Vec<u8>),
}

impl fmt::Debug for TlsRootCertificate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(pem) => formatter
                .debug_struct("Pem")
                .field("pem_len", &pem.len())
                .finish(),
            Self::Der(der) => formatter
                .debug_struct("Der")
                .field("der_len", &der.len())
                .finish(),
        }
    }
}

#[derive(Clone)]
pub(crate) struct PemIdentity {
    pub(crate) cert_chain: Vec<u8>,
    pub(crate) private_key: Vec<u8>,
}

#[derive(Clone)]
pub(crate) enum TlsClientIdentity {
    Pem(PemIdentity),
    #[cfg(any(test, feature = "_async"))]
    Pkcs12 {
        identity_der: Vec<u8>,
        password: String,
    },
}

#[cfg(any(feature = "_async-rustls", feature = "_blocking"))]
impl TlsClientIdentity {
    pub(crate) fn pem(&self, _backend: TlsBackend) -> crate::Result<&PemIdentity> {
        match self {
            Self::Pem(identity) => Ok(identity),
            #[cfg(any(test, feature = "_async"))]
            Self::Pkcs12 { .. } => Err(tls_config_error(
                _backend,
                "PKCS#12 identity requires async native-tls, use a PEM certificate chain and private key",
            )),
        }
    }
}

impl fmt::Debug for TlsClientIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem(identity) => formatter
                .debug_struct("Pem")
                .field("cert_chain_pem_len", &identity.cert_chain.len())
                .field("private_key_pem_len", &identity.private_key.len())
                .finish(),
            #[cfg(any(test, feature = "_async"))]
            Self::Pkcs12 {
                identity_der,
                password,
            } => formatter
                .debug_struct("Pkcs12")
                .field("identity_der_len", &identity_der.len())
                .field("password_len", &password.len())
                .finish(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct TlsOptions {
    pub(crate) backend: Option<TlsBackend>,
    pub(crate) root_store: TlsRootStore,
    pub(crate) root_certificates: Vec<TlsRootCertificate>,
    pub(crate) client_identity: Option<TlsClientIdentity>,
    #[cfg(feature = "_async")]
    pub(crate) versions: TlsVersionBounds,
}

#[cfg(any(feature = "_async", feature = "_blocking"))]
impl TlsOptions {
    pub(crate) fn select_backend(
        &self,
        mut available: impl Iterator<Item = TlsBackend>,
    ) -> crate::Result<TlsBackend> {
        available
            .find(|candidate| self.backend.is_none_or(|backend| backend == *candidate))
            .ok_or_else(|| Error::TlsBackendUnavailable {
                backend: self.backend.map_or("default", TlsBackend::as_str),
            })
    }

    pub(crate) fn validate_roots(&self, backend: TlsBackend) -> crate::Result<()> {
        let custom = !self.root_certificates.is_empty();
        let message = match self.root_store {
            TlsRootStore::BackendDefault if custom => {
                "custom root CAs require tls_root_store(TlsRootStore::WebPki), tls_root_store(TlsRootStore::System), or tls_root_store(TlsRootStore::Specific)"
            }
            TlsRootStore::Specific if !custom => {
                "tls_root_store(TlsRootStore::Specific) requires at least one root CA"
            }
            TlsRootStore::WebPki if backend == TlsBackend::NativeTls => {
                "tls_root_store(TlsRootStore::WebPki) is unsupported for native-tls, use System or Specific"
            }
            _ => return Ok(()),
        };
        Err(tls_config_error(backend, message))
    }
}

#[cfg(any(feature = "async-tls-native", feature = "blocking-tls-native"))]
mod native;
#[cfg(any(feature = "_async-rustls", feature = "_blocking-rustls"))]
mod rustls_config;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg(any(test, feature = "_async"))]
pub(crate) struct TlsVersionBounds {
    pub(crate) min: Option<TlsVersion>,
    pub(crate) max: Option<TlsVersion>,
}

#[cfg(any(test, feature = "_async"))]
impl TlsVersionBounds {
    pub(crate) fn validate(self, backend: TlsBackend) -> crate::Result<()> {
        if let (Some(min), Some(max)) = (self.min, self.max)
            && min > max
        {
            return Err(tls_config_error(
                backend,
                format!(
                    "invalid TLS version range: min version {} is greater than max version {}",
                    min.as_str(),
                    max.as_str()
                ),
            ));
        }
        Ok(())
    }

    #[cfg(feature = "_async-rustls")]
    pub(crate) fn rustls_versions(self) -> &'static [&'static rustls::SupportedProtocolVersion] {
        const TLS13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
        const TLS12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
        match (self.min, self.max) {
            (Some(TlsVersion::V1_3), _) => TLS13,
            (_, Some(TlsVersion::V1_2)) => TLS12,
            _ => rustls::ALL_VERSIONS,
        }
    }
}

#[cfg(any(test, feature = "_async", feature = "_blocking"))]
pub(crate) fn tls_config_error(backend: TlsBackend, message: impl Into<String>) -> Error {
    Error::TlsConfig {
        backend: backend.as_str(),
        message: message.into(),
    }
}

#[cfg(any(test, feature = "_async", feature = "_blocking"))]
pub(crate) fn parse_pem_certificate_blocks<'a>(
    backend: TlsBackend,
    mut pem: &'a [u8],
    context: &str,
) -> crate::Result<Vec<&'a [u8]>> {
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";

    let invalid = |reason: &str| tls_config_error(backend, format!("PEM {context} {reason}"));
    let mut blocks = Vec::new();
    pem = pem.trim_ascii_start();
    while !pem.is_empty() {
        let Some(body) = pem.strip_prefix(BEGIN) else {
            return Err(invalid(if pem.starts_with(b"-----BEGIN ") {
                "contains a non-certificate block"
            } else if pem.starts_with(b"-----END ") {
                "contains an end marker without a matching begin marker"
            } else {
                "contains data outside certificate blocks"
            }));
        };
        // Base64 never contains a dash. The first delimiter must close this certificate.
        let end = body
            .iter()
            .position(|&byte| byte == b'-')
            .unwrap_or(body.len());
        let marker = &body[end..];
        if marker.starts_with(b"-----BEGIN ") {
            return Err(invalid("contains a nested begin marker"));
        }
        let Some(tail) = marker.strip_prefix(END) else {
            return Err(invalid("block is missing its END CERTIFICATE marker"));
        };
        let line_end = tail
            .iter()
            .take_while(|&&byte| matches!(byte, b'\r' | b'\n'))
            .count();
        blocks.push(&pem[..pem.len() - tail.len() + line_end]);
        pem = tail.trim_ascii_start();
    }
    if blocks.is_empty() {
        return Err(invalid("contains no certificate blocks"));
    }
    Ok(blocks)
}

#[cfg(test)]
mod contract_tests;
