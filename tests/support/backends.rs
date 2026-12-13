use reqx::TlsBackend;

#[cfg(feature = "_async")]
pub const ASYNC: &[TlsBackend] = &[
    #[cfg(feature = "async-tls-rustls-graviola")]
    TlsBackend::RustlsGraviola,
    #[cfg(feature = "async-tls-rustls-aws-lc-rs")]
    TlsBackend::RustlsAwsLcRs,
    #[cfg(feature = "async-tls-rustls-ring")]
    TlsBackend::RustlsRing,
    #[cfg(feature = "async-tls-native")]
    TlsBackend::NativeTls,
    #[cfg(feature = "async-tls-rustls-no-provider")]
    TlsBackend::RustlsNoProvider,
];

#[cfg(feature = "_blocking")]
pub const BLOCKING: &[TlsBackend] = &[
    #[cfg(feature = "blocking-tls-rustls-graviola")]
    TlsBackend::RustlsGraviola,
    #[cfg(feature = "blocking-tls-rustls-aws-lc-rs")]
    TlsBackend::RustlsAwsLcRs,
    #[cfg(feature = "blocking-tls-rustls-ring")]
    TlsBackend::RustlsRing,
    #[cfg(feature = "blocking-tls-native")]
    TlsBackend::NativeTls,
    #[cfg(feature = "blocking-tls-rustls-no-provider")]
    TlsBackend::RustlsNoProvider,
];
