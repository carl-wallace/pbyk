//! Tests of `purebred_authorize_request`'s verification, through `authorize_signed_data`, against a
//! PKI generated here: messages captured from a portal stop verifying when their certificates
//! expire. A portal sends only messages that verify, so enrollments (run_all's enrollment capture)
//! exercise acceptance; these cover what a portal never sends.

use std::{str::FromStr, sync::LazyLock};

use certval::{CertFile, CertSource, CertVector, PkiEnvironment, TaSource};
use certval_cms::{IncludeCertificates, SignedDataBuilder, Signer as CmsSigner, SignerCredential};
use cms::{content_info::ContentInfo, signed_data::SignedData};
use const_oid::db::{
    rfc5280::{
        ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_BASIC_CONSTRAINTS, ID_CE_KEY_USAGE,
        ID_CE_SUBJECT_KEY_IDENTIFIER,
    },
    rfc5911::{ID_MESSAGE_DIGEST, ID_SIGNED_DATA},
};
use der::{
    Decode, Encode,
    asn1::{Any, OctetString, SetOfVec},
};
use rsa::{PrivateKey as RsaPrivateKey, pkcs1v15::SigningKey};
use sha2::{Digest, Sha256};
use signature::{Keypair, SignatureEncoding, Signer};
use x509_cert::{
    Certificate, TbsCertificate,
    attr::Attribute,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    ext::{
        Extension,
        pkix::{
            AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
        },
    },
    name::Name,
    serial_number::SerialNumber,
    spki::{EncodePublicKey, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef},
    time::Validity,
};

use pbykcorelib::{
    Error, Result,
    misc::{
        pki::{new_cms_environment, new_pki_environment},
        rng::pb_rng,
        scep::prepare_enveloped_data,
        utils::{authorize_signed_data, purebred_authorize_request},
    },
};

/// A root, an intermediate it issued, and two end entity certificates the intermediate issued
/// for one key: `portal` permits signing, `portal_without_signing` permits key encipherment only.
struct TestPki {
    root: Certificate,
    intermediate: Certificate,
    portal_key: SigningKey<Sha256>,
    portal: Certificate,
    portal_without_signing: Certificate,
}

static PKI: LazyLock<TestPki> = LazyLock::new(TestPki::new);

/// Issues a certificate with the extensions path validation looks at.
struct Issued {
    subject: Name,
    issuer: Name,
    ca: bool,
    key_usage: KeyUsage,
}

impl BuilderProfile for Issued {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }
    fn get_subject(&self) -> Name {
        self.subject.clone()
    }
    fn build_extensions(
        &self,
        spk: SubjectPublicKeyInfoRef<'_>,
        issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        let key_id = |spk: SubjectPublicKeyInfoRef<'_>| {
            OctetString::new(Sha256::digest(spk.subject_public_key.raw_bytes()).to_vec()).unwrap()
        };
        let extension = |extn_id, critical, value: Vec<u8>| Extension {
            extn_id,
            critical,
            extn_value: OctetString::new(value).unwrap(),
        };
        let basic_constraints = BasicConstraints {
            ca: self.ca,
            path_len_constraint: None,
        };
        let akid = AuthorityKeyIdentifier {
            key_identifier: Some(key_id(issuer_spk)),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        Ok(vec![
            extension(
                ID_CE_BASIC_CONSTRAINTS,
                true,
                basic_constraints.to_der().unwrap(),
            ),
            extension(ID_CE_KEY_USAGE, true, self.key_usage.to_der().unwrap()),
            extension(
                ID_CE_SUBJECT_KEY_IDENTIFIER,
                false,
                SubjectKeyIdentifier(key_id(spk)).to_der().unwrap(),
            ),
            extension(
                ID_CE_AUTHORITY_KEY_IDENTIFIER,
                false,
                akid.to_der().unwrap(),
            ),
        ])
    }
}

impl TestPki {
    fn new() -> Self {
        let root_name = Name::from_str("CN=pbykcorelib test root").unwrap();
        let intermediate_name = Name::from_str("CN=pbykcorelib test intermediate").unwrap();
        let portal_name = Name::from_str("CN=pbykcorelib test portal").unwrap();
        let ca_usage = KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign);

        let root_key = new_signing_key();
        let root = issue(
            Issued {
                subject: root_name.clone(),
                issuer: root_name.clone(),
                ca: true,
                key_usage: ca_usage,
            },
            1,
            &root_key,
            &root_key,
        );
        let intermediate_key = new_signing_key();
        let intermediate = issue(
            Issued {
                subject: intermediate_name.clone(),
                issuer: root_name,
                ca: true,
                key_usage: ca_usage,
            },
            2,
            &intermediate_key,
            &root_key,
        );
        let portal_key = new_signing_key();
        let portal_as = |serial, usage: KeyUsages| {
            issue(
                Issued {
                    subject: portal_name.clone(),
                    issuer: intermediate_name.clone(),
                    ca: false,
                    key_usage: KeyUsage(usage.into()),
                },
                serial,
                &portal_key,
                &intermediate_key,
            )
        };
        let portal = portal_as(3, KeyUsages::DigitalSignature);
        let portal_without_signing = portal_as(4, KeyUsages::KeyEncipherment);
        TestPki {
            root,
            intermediate,
            portal_key,
            portal,
            portal_without_signing,
        }
    }

    /// An environment whose only trust anchor is the root, with an empty certificate source
    /// where `pki_environment_for` sets the store's intermediates: path building needs a
    /// source, and with none the paths a message's CA certificates give are never tried.
    fn environment(&self) -> PkiEnvironment {
        let mut ta_source = TaSource::new();
        ta_source.push(CertFile {
            filename: "root.der".to_string(),
            bytes: self.root.to_der().unwrap(),
        });
        ta_source.initialize().unwrap();
        let mut pe = new_pki_environment();
        pe.add_trust_anchor_source(Box::new(ta_source));
        pe.set_certificate_source(CertSource::new());
        pe
    }
}

fn new_signing_key() -> SigningKey<Sha256> {
    SigningKey::<Sha256>::new(RsaPrivateKey::new(&mut pb_rng(), 2048).unwrap())
}

/// A signer whose self-signed certificate permits signing but has no path to the root.
fn stranger() -> (SigningKey<Sha256>, Certificate) {
    let name = Name::from_str("CN=pbykcorelib test stranger").unwrap();
    let key = new_signing_key();
    let cert = issue(
        Issued {
            subject: name.clone(),
            issuer: name,
            ca: false,
            key_usage: KeyUsage(KeyUsages::DigitalSignature.into()),
        },
        5,
        &key,
        &key,
    );
    (key, cert)
}

/// Issues a certificate under `profile` for `subject_key`, signed by `issuer_key`.
fn issue(
    profile: Issued,
    serial: u8,
    subject_key: &SigningKey<Sha256>,
    issuer_key: &SigningKey<Sha256>,
) -> Certificate {
    let spki = subject_key.verifying_key().to_public_key_der().unwrap();
    CertificateBuilder::new(
        profile,
        SerialNumber::new(&[serial]).unwrap(),
        Validity::from_now(core::time::Duration::from_secs(600)).unwrap(),
        SubjectPublicKeyInfoOwned::from_der(spki.as_bytes()).unwrap(),
    )
    .unwrap()
    .build::<_, rsa::pkcs1v15::Signature>(issuer_key)
    .unwrap()
}

/// A SignedData over `content` signed by each of `signers`, carrying their certificates
/// (unless `include` says not to) and `extra_certificates`.
fn sign(
    content: &[u8],
    signers: &[(&SigningKey<Sha256>, &Certificate)],
    extra_certificates: &[&Certificate],
    include: IncludeCertificates,
) -> ContentInfo {
    let credentials: Vec<_> = signers
        .iter()
        .map(|(key, cert)| {
            SignerCredential::<_, rsa::pkcs1v15::Signature>::new((*cert).clone(), (*key).clone())
        })
        .collect();
    let mut builder = SignedDataBuilder::new(content);
    builder.include_certificates(include);
    for credential in &credentials {
        builder.add_signer(CmsSigner::explicit(credential));
    }
    for cert in extra_certificates {
        builder.add_certificate((*cert).clone());
    }
    builder
        .build(&new_cms_environment(new_pki_environment()))
        .unwrap()
        .content_info
}

/// The portal's message, carrying the intermediate its path needs.
fn from_portal(content: &[u8]) -> ContentInfo {
    sign(
        content,
        &[(&PKI.portal_key, &PKI.portal)],
        &[&PKI.intermediate],
        IncludeCertificates::Signers,
    )
}

/// `content_info` with its SignedData changed by `change`.
fn altered(content_info: &ContentInfo, change: impl FnOnce(&mut SignedData)) -> ContentInfo {
    let mut signed_data: SignedData = content_info.content.decode_as().unwrap();
    change(&mut signed_data);
    ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data).unwrap(),
    }
}

fn authorize(content_info: &ContentInfo) -> Result<Vec<u8>> {
    authorize_signed_data(content_info, PKI.environment())
}

#[test]
fn authorizes_a_signer_with_a_path_through_a_carried_intermediate() {
    let message = from_portal(b"phase 1 response");
    assert_eq!(authorize(&message), Ok(b"phase 1 response".to_vec()));
}

#[test]
fn rejects_changed_content() {
    let message = altered(&from_portal(b"phase 1 response"), |sd| {
        let changed = OctetString::new(&b"phase 1 respons!"[..]).unwrap();
        sd.encap_content_info.econtent = Some(Any::encode_from(&changed).unwrap());
    });
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[test]
fn rejects_a_signer_without_a_path_to_the_anchor() {
    let (device_key, device) = stranger();
    let message = sign(
        b"phase 1 response",
        &[(&device_key, &device)],
        &[],
        IncludeCertificates::Signers,
    );
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[test]
fn rejects_a_path_whose_intermediate_is_not_carried() {
    let message = sign(
        b"phase 1 response",
        &[(&PKI.portal_key, &PKI.portal)],
        &[],
        IncludeCertificates::Signers,
    );
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[test]
fn rejects_a_message_without_the_signers_certificate() {
    let message = sign(
        b"phase 1 response",
        &[(&PKI.portal_key, &PKI.portal)],
        &[&PKI.intermediate],
        IncludeCertificates::None,
    );
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[test]
fn rejects_a_signer_whose_certificate_does_not_permit_signing() {
    let message = sign(
        b"phase 1 response",
        &[(&PKI.portal_key, &PKI.portal_without_signing)],
        &[&PKI.intermediate],
        IncludeCertificates::Signers,
    );
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

/// One verified signer is enough, wherever it comes in the message.
#[test]
fn authorizes_when_a_later_signer_verifies() {
    let (device_key, device) = stranger();
    let message = sign(
        b"phase 1 response",
        &[(&device_key, &device), (&PKI.portal_key, &PKI.portal)],
        &[&PKI.intermediate],
        IncludeCertificates::Signers,
    );
    assert_eq!(authorize(&message), Ok(b"phase 1 response".to_vec()));
}

#[test]
fn rejects_several_signers_when_none_verifies() {
    let (device_key, device) = stranger();
    let message = sign(
        b"phase 1 response",
        &[
            (&device_key, &device),
            (&PKI.portal_key, &PKI.portal_without_signing),
        ],
        &[&PKI.intermediate],
        IncludeCertificates::Signers,
    );
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

/// The signer's signed attributes without the message digest, signed again so that only the
/// missing attribute is wrong.
#[test]
fn rejects_a_signer_without_a_message_digest() {
    let message = altered(&from_portal(b"phase 1 response"), |sd| {
        let mut signer_infos = sd.signer_infos.0.clone().into_vec();
        let signer_info = &mut signer_infos[0];
        let attrs: Vec<Attribute> = signer_info
            .signed_attrs
            .as_ref()
            .unwrap()
            .iter()
            .filter(|a| a.oid != ID_MESSAGE_DIGEST)
            .cloned()
            .collect();
        let attrs = SetOfVec::try_from(attrs).unwrap();
        let signature: rsa::pkcs1v15::Signature = PKI.portal_key.sign(&attrs.to_der().unwrap());
        signer_info.signature = OctetString::new(signature.to_vec()).unwrap();
        signer_info.signed_attrs = Some(attrs);
        sd.signer_infos.0 = SetOfVec::try_from(signer_infos).unwrap();
    });
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

/// The signed content-type attribute says id-data; the encapsulated content claims another
/// type. The signature does not cover eContentType, so only the attribute check catches it.
#[test]
fn rejects_a_content_type_the_signed_attribute_disagrees_with() {
    let message = altered(&from_portal(b"phase 1 response"), |sd| {
        sd.encap_content_info.econtent_type = ID_SIGNED_DATA;
    });
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[test]
fn rejects_content_that_is_not_signed_data() {
    let enveloped =
        prepare_enveloped_data(b"phase 1 response", &PKI.portal_without_signing).unwrap();
    let message = ContentInfo::from_der(&enveloped).unwrap();
    assert_eq!(authorize(&message), Err(Error::BadInput));
}

#[tokio::test]
async fn rejects_bytes_that_are_not_a_content_info() {
    assert!(matches!(
        purebred_authorize_request(b"phase 1 response", "dev").await,
        Err(Error::Asn1(_))
    ));
}
