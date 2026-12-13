use graviola::hashing::{Hash, Sha256};
use graviola::signing::ecdsa::{P256, SigningKey};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertifiedIssuer, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyIdMethod, KeyUsagePurpose,
};

/// A fresh CA, leaf certificate and PKCS#8 key for a loopback TLS test.
pub struct Identity {
    pub ca: Certificate,
    pub cert: Certificate,
    pub key: pem::Pem,
}

impl Identity {
    pub fn new<const N: usize>(names: [&str; N], usage: ExtendedKeyUsagePurpose) -> Self {
        let ca_key = TestKey::generate();
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "reqx test CA");
        ca.serial_number = Some(1.into());
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca.key_identifier_method =
            KeyIdMethod::PreSpecified(Sha256::hash(&ca_key.public).as_ref()[..20].to_vec());
        let issuer = CertifiedIssuer::self_signed(ca, ca_key).unwrap();

        let key = TestKey::generate();
        let mut leaf = CertificateParams::new(names.map(str::to_owned)).unwrap();
        leaf.serial_number = Some(2.into());
        leaf.use_authority_key_identifier_extension = true;
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf.extended_key_usages = vec![usage];
        Self {
            ca: issuer.as_ref().clone(),
            cert: leaf.signed_by(&key, &issuer).unwrap(),
            key: pem::Pem::new(
                "PRIVATE KEY",
                key.signing.to_pkcs8_der(&mut [0; 256]).unwrap(),
            ),
        }
    }
}

// rcgen's built-in signers would add ring or AWS-LC to every test build.
struct TestKey {
    signing: SigningKey<P256>,
    public: [u8; 65],
}

impl TestKey {
    fn generate() -> Self {
        let signing = SigningKey::<P256>::generate().unwrap();
        let public = signing.private_key.public_key_uncompressed();
        Self { signing, public }
    }
}

impl rcgen::PublicKeyData for TestKey {
    fn der_bytes(&self) -> &[u8] {
        &self.public
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for TestKey {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        self.signing
            .sign_asn1::<Sha256>(&[message], &mut [0; 128])
            .map(<[u8]>::to_vec)
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}
