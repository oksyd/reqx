use super::TlsVersionBounds;

use crate::core::error::Error;
use crate::tls::{
    PemIdentity, TlsBackend, TlsClientIdentity, TlsOptions, TlsRootCertificate, TlsRootStore,
    TlsVersion,
};

#[test]
fn tls_version_bounds_validate_range() {
    let valid = TlsVersionBounds {
        min: Some(TlsVersion::V1_2),
        max: Some(TlsVersion::V1_3),
    };
    valid.validate(TlsBackend::RustlsRing).unwrap();

    let invalid = TlsVersionBounds {
        min: Some(TlsVersion::V1_3),
        max: Some(TlsVersion::V1_2),
    };
    match invalid.validate(TlsBackend::RustlsRing) {
        Ok(_) => panic!("invalid tls version bounds should fail"),
        Err(Error::TlsConfig { message, .. }) => {
            assert!(message.contains("min version"));
        }
        Err(other) => panic!("unexpected error: {other}"),
    }
}

#[test]
fn tls_options_debug_omits_key_material_and_passwords() {
    let pem_options = TlsOptions {
        root_store: TlsRootStore::Specific,
        root_certificates: vec![
            TlsRootCertificate::Pem(b"secret-root-ca-pem".to_vec()),
            TlsRootCertificate::Der(b"secret-root-ca-der".to_vec()),
        ],
        client_identity: Some(TlsClientIdentity::Pem(PemIdentity {
            cert_chain: b"secret-cert-chain".to_vec(),
            private_key: b"secret-private-key".to_vec(),
        })),
        ..TlsOptions::default()
    };
    let debug = format!("{pem_options:?}");

    assert!(debug.contains("root_certificates"));
    assert!(debug.contains("private_key_pem_len"));
    assert!(!debug.contains("secret-root-ca-pem"));
    assert!(!debug.contains("secret-root-ca-der"));
    assert!(!debug.contains("secret-cert-chain"));
    assert!(!debug.contains("secret-private-key"));

    let pkcs12_options = TlsOptions {
        client_identity: Some(TlsClientIdentity::Pkcs12 {
            identity_der: b"secret-pkcs12-identity".to_vec(),
            password: "secret-password".to_owned(),
        }),
        ..TlsOptions::default()
    };
    let debug = format!("{pkcs12_options:?}");

    assert!(debug.contains("identity_der_len"));
    assert!(debug.contains("password_len"));
    assert!(!debug.contains("secret-pkcs12-identity"));
    assert!(!debug.contains("secret-password"));
}

#[test]
fn certificate_bundles_allow_whitespace_and_multiple_line_endings() {
    let first = "-----BEGIN CERTIFICATE-----\r\nAQID\r\n-----END CERTIFICATE-----\r\n";
    let second = "-----BEGIN CERTIFICATE-----\nBAUG\n-----END CERTIFICATE-----";
    let input = format!(" \n{first}\t {second} \t");
    let blocks =
        super::parse_pem_certificate_blocks(TlsBackend::RustlsAwsLcRs, input.as_bytes(), "test")
            .unwrap();
    assert_eq!(blocks, [first.as_bytes(), second.as_bytes()]);
}

#[test]
fn certificate_bundles_reject_invalid_boundaries() {
    let valid = "-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n";
    let missing_end = "missing its END CERTIFICATE marker";
    let outside = "data outside certificate blocks";
    for (text, reason) in [
        ("", "no certificate blocks"),
        (" \r\n", "no certificate blocks"),
        (
            "-----END CERTIFICATE-----",
            "without a matching begin marker",
        ),
        (
            "-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----",
            "nested begin marker",
        ),
        (
            "-----BEGIN CERTIFICATE-----\nAQID\n-----END PRIVATE KEY-----\n-----END CERTIFICATE-----",
            missing_end,
        ),
        (
            "-----BEGIN PRIVATE KEY-----\nAQIDBA==\n-----END PRIVATE KEY-----\n",
            "non-certificate block",
        ),
        (
            &format!("{valid}-----BEGIN CERTIFICATE-----\nAQID\n"),
            missing_end,
        ),
        (&format!("Bag Attributes\n{valid}"), outside),
        (&format!("{valid}trailing data"), outside),
    ] {
        let result = super::parse_pem_certificate_blocks(
            TlsBackend::RustlsAwsLcRs,
            text.as_bytes(),
            "root certificate",
        );
        assert!(
            matches!(&result, Err(Error::TlsConfig { message, .. }) if message.contains(reason)),
            "{text:?} returned {result:?}"
        );
    }
}
