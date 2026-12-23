//! Post-quantum device keys on a YubiKey
//!
//! A YubiKey whose PIV applet supports ML-DSA and ML-KEM gets two device keys at pre-enroll, laid
//! out as in the PQC beta testing:
//!
//! - an ML-DSA-87 signing key in the card authentication slot (9E), with a self-signed
//!   certificate, which authenticates the device's requests;
//! - an ML-KEM-1024 key in retired slot 20 (0x95), with a certificate issued by the ML-DSA key,
//!   which the portal encrypts its responses to. A KEM key cannot sign, so it cannot self-sign.
//!
//! Recovered decryption keys fill the key management slot and the retired slots from the bottom,
//! so retired slot 20 stays clear of them.

use std::{
    str::FromStr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use log::{debug, error, info};
use plist::Dictionary;
use rand_core::TryRng;
use sha1::{Digest, Sha1};
use signature::Signer as _;
use yubikey::{
    MgmKey, PinPolicy, TouchPolicy, Version, YubiKey,
    certificate::{CertInfo, yubikey_signer},
    piv::{self, AlgorithmId, RetiredSlotId, SlotId},
};

use const_oid::db::{
    fips204::{ID_ML_DSA_44, ID_ML_DSA_65, ID_ML_DSA_87},
    rfc5280::{ID_CE_AUTHORITY_KEY_IDENTIFIER, ID_CE_KEY_USAGE, ID_CE_SUBJECT_KEY_IDENTIFIER},
    rfc5912::ID_CCT_PKI_DATA,
};
use crmf::{
    pop::{PopoSigningKey, ProofOfPossession},
    request::CertReqMsg,
};
use der::{Decode, Document, Encode, asn1::OctetString, referenced::OwnedToRef};
use x509_cert::{
    Certificate, TbsCertificate,
    builder::{Builder, CertificateBuilder, profile::BuilderProfile},
    ext::{
        Extension,
        pkix::{AuthorityKeyIdentifier, KeyUsage, KeyUsages, SubjectKeyIdentifier},
    },
    name::Name,
    serial_number::SerialNumber,
    spki::{
        self, AlgorithmIdentifierOwned, DynSignatureAlgorithmIdentifier, EncodePublicKey,
        SignatureBitStringEncoding, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
    },
    time::{Time, Validity},
};

use pbykcorelib::misc::{
    cmc::{IssuedCertificate, cert_request, issued_certificate, pki_data},
    network::post_body,
    rng::pb_rng,
    scep::get_challenge_and_url,
    utils::{
        get_email_addresses, get_signed_data, get_signed_data_with_certificates, get_subject_name,
    },
};

use crate::{Error, Result, utils::get_cert_from_slot};

/// The slot holding the ML-DSA device signing key and its certificate.
pub(crate) const PQC_SIGNING_SLOT: SlotId = SlotId::CardAuthentication;

/// The slot holding the ML-KEM device decryption key and its certificate.
pub(crate) const PQC_KEM_SLOT: SlotId = SlotId::Retired(RetiredSlotId::R20);

/// How long the pre-enroll certificates are valid, as for the RSA self-signed certificate.
const PREENROLL_VALIDITY: Duration = Duration::from_secs(365 * 24 * 60 * 60 * 10);

/// An ML-DSA signature, as the applet returns it: raw FIPS 204 bytes with no wrapper.
#[derive(Clone, Debug)]
struct MlDsaSignature(Vec<u8>);

impl TryFrom<&[u8]> for MlDsaSignature {
    type Error = signature::Error;

    fn try_from(bytes: &[u8]) -> core::result::Result<Self, Self::Error> {
        if bytes.is_empty() {
            return Err(signature::Error::new());
        }
        Ok(Self(bytes.to_vec()))
    }
}

impl SignatureBitStringEncoding for MlDsaSignature {
    fn to_bitstring(&self) -> der::Result<der::asn1::BitString> {
        der::asn1::BitString::new(0, self.0.as_slice())
    }
}

/// An ML-DSA public key, kept as the SubjectPublicKeyInfo the YubiKey returned, which names the
/// parameter set.
#[derive(Clone, Debug)]
struct MlDsaPublicKey(SubjectPublicKeyInfoOwned);

impl TryFrom<SubjectPublicKeyInfoRef<'_>> for MlDsaPublicKey {
    type Error = spki::Error;

    fn try_from(spki: SubjectPublicKeyInfoRef<'_>) -> core::result::Result<Self, Self::Error> {
        Ok(Self(SubjectPublicKeyInfoOwned::from_der(&spki.to_der()?)?))
    }
}

impl EncodePublicKey for MlDsaPublicKey {
    fn to_public_key_der(&self) -> spki::Result<Document> {
        Ok(Document::try_from(self.0.to_der()?)?)
    }
}

impl DynSignatureAlgorithmIdentifier for MlDsaPublicKey {
    fn signature_algorithm_identifier(&self) -> spki::Result<AlgorithmIdentifierOwned> {
        // FIPS 204 carries the parameter set in the OID, so the key's own algorithm identifier is
        // also the signature's.
        Ok(self.0.algorithm.clone())
    }
}

/// The ML-DSA-87 key in a PIV slot, for signing with the card through `yubikey_signer`.
struct CardMlDsa87;

impl yubikey_signer::KeyType for CardMlDsa87 {
    type Error = signature::Error;
    type Signature = MlDsaSignature;
    type VerifyingKey = MlDsaPublicKey;
    type PublicKey = MlDsaPublicKey;

    const ALGORITHM: AlgorithmId = AlgorithmId::MlDsa87;

    /// ML-DSA signs the message itself, so there is no host-side digest.
    fn prepare(input: &[u8]) -> signature::Result<Vec<u8>> {
        Ok(input.to_vec())
    }

    /// Pure ML-DSA has no prehash variant, so a prehashed message is refused.
    fn prepare_prehash(_hashed: &[u8]) -> signature::Result<Vec<u8>> {
        Err(signature::Error::new())
    }

    fn read_signature(input: &[u8]) -> signature::Result<Self::Signature> {
        MlDsaSignature::try_from(input)
    }
}

/// Names issuer and subject outright and adds key usage, subject key identifier and authority key
/// identifier. Used for both device certificates: the self-signed ML-DSA certificate (issuer and
/// subject equal) and the ML-KEM certificate it issues.
struct IssuedBy {
    /// The certificate's issuer.
    issuer: Name,
    /// The certificate's subject.
    subject: Name,
    /// The single key usage the certificate asserts, as a critical keyUsage.
    key_usage: KeyUsages,
}

/// The RFC 5280 method 1 key identifier: SHA-1 of the subjectPublicKey bits.
fn key_id(spk: &SubjectPublicKeyInfoRef<'_>) -> der::Result<OctetString> {
    OctetString::new(Sha1::digest(spk.subject_public_key.raw_bytes()).to_vec())
}

/// An extension whose value is the DER encoding of `value`.
fn extension(
    extn_id: const_oid::ObjectIdentifier,
    critical: bool,
    value: &impl Encode,
) -> der::Result<Extension> {
    Ok(Extension {
        extn_id,
        critical,
        extn_value: OctetString::new(value.to_der()?)?,
    })
}

impl BuilderProfile for IssuedBy {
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
        let akid = AuthorityKeyIdentifier {
            key_identifier: Some(key_id(&issuer_spk)?),
            authority_cert_issuer: None,
            authority_cert_serial_number: None,
        };
        Ok(vec![
            extension(ID_CE_KEY_USAGE, true, &KeyUsage(self.key_usage.into()))?,
            extension(
                ID_CE_SUBJECT_KEY_IDENTIFIER,
                false,
                &SubjectKeyIdentifier(key_id(&spk)?),
            )?,
            extension(ID_CE_AUTHORITY_KEY_IDENTIFIER, false, &akid)?,
        ])
    }
}

/// Verifies the PIN and authenticates with the management key, as each card operation here needs.
fn authenticate(yubikey: &mut YubiKey, pin: &[u8], mgmt_key: &MgmKey) -> Result<()> {
    yubikey.verify_pin(pin).map_err(|e| {
        error!("Failed to verify PIN while preparing post-quantum device keys: {e:?}");
        Error::YubiKey(e)
    })?;
    yubikey.authenticate(mgmt_key).map_err(|e| {
        error!("Failed to authenticate with the management key while preparing post-quantum device keys: {e:?}");
        Error::YubiKey(e)
    })
}

/// Generates an `algorithm` key in `slot`, returning its public key.
fn generate(
    yubikey: &mut YubiKey,
    slot: SlotId,
    algorithm: AlgorithmId,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<SubjectPublicKeyInfoOwned> {
    authenticate(yubikey, pin, mgmt_key)?;
    debug!("Generating a {algorithm:?} key in slot {slot}");
    piv::generate(
        yubikey,
        slot,
        algorithm,
        PinPolicy::Default,
        TouchPolicy::Default,
    )
    .map_err(|e| {
        error!("Failed to generate a {algorithm:?} key in slot {slot}: {e:?}");
        Error::YubiKey(e)
    })
}

/// A validity starting now and lasting [PREENROLL_VALIDITY].
fn validity() -> Result<Validity> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unrecognized)?;
    let not_before = Time::try_from(UNIX_EPOCH + now).map_err(Error::Asn1)?;
    let not_after = Time::try_from(UNIX_EPOCH + now + PREENROLL_VALIDITY).map_err(Error::Asn1)?;
    Ok(Validity::new(not_before, not_after))
}

/// Builds a certificate for `subject_spki`, signed on the card by the ML-DSA-87 key in
/// `signing_slot`, whose public key is `signing_spki`.
#[allow(clippy::too_many_arguments)]
fn sign_on_card(
    yubikey: &mut YubiKey,
    signing_slot: SlotId,
    signing_spki: &SubjectPublicKeyInfoOwned,
    profile: IssuedBy,
    subject_spki: SubjectPublicKeyInfoOwned,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<Certificate> {
    let mut serial = [0u8; 20];
    pb_rng()
        .try_fill_bytes(&mut serial)
        .map_err(|_| Error::Unrecognized)?;
    serial[0] = 0x01;
    let serial = SerialNumber::new(&serial[..]).map_err(Error::Asn1)?;
    let builder =
        CertificateBuilder::new(profile, serial, validity()?, subject_spki).map_err(|e| {
            error!("Failed to prepare a post-quantum device certificate: {e:?}");
            Error::Unrecognized
        })?;

    authenticate(yubikey, pin, mgmt_key)?;
    let signer = card_signer(yubikey, signing_slot, signing_spki)?;
    builder.build::<_, MlDsaSignature>(&signer).map_err(|e| {
        error!("Failed to sign a post-quantum device certificate on the YubiKey: {e:?}");
        Error::Signature
    })
}

/// Writes `cert` into `slot`.
fn install(
    yubikey: &mut YubiKey,
    slot: SlotId,
    cert: &Certificate,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<()> {
    authenticate(yubikey, pin, mgmt_key)?;
    yubikey::certificate::Certificate { cert: cert.clone() }
        .write(yubikey, slot, CertInfo::Uncompressed)
        .map_err(|e| {
            error!("Failed to write a certificate to slot {slot}: {e:?}");
            Error::YubiKey(e)
        })
}

/// The ML-DSA-87 key in `slot`, whose public key is `spki`, as a signer.
fn card_signer<'y>(
    yubikey: &'y mut YubiKey,
    slot: SlotId,
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<yubikey_signer::Signer<'y, CardMlDsa87>> {
    yubikey_signer::Signer::<'_, CardMlDsa87>::new(yubikey, slot, spki.owned_to_ref())
        .map_err(Error::YubiKey)
}

/// Builds a signed CMC request for `spki`, for a certificate whose subject is `subject` and whose
/// subjectAltName has `email_addresses` and `upn`, if any, valid until `not_after` (see
/// [cert_request]).
///
/// The request is signed on the card by the ML-DSA key in `signing_slot` through
/// `signing_cert`, which the RA needs to be self-signed. When `spki` is that key, the request also
/// has a signature proof of possession. An ML-KEM key cannot sign, so its request has none, and
/// the RA vouches for it.
#[allow(clippy::too_many_arguments)]
fn cmc_request(
    yubikey: &mut YubiKey,
    signing_slot: SlotId,
    signing_cert: &Certificate,
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    email_addresses: &[String],
    upn: Option<&str>,
    not_after: Option<SystemTime>,
    challenge: &str,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<Vec<u8>> {
    let signing_spki = signing_cert
        .tbs_certificate()
        .subject_public_key_info()
        .clone();
    let pop = spki == signing_spki;
    let cert_req =
        cert_request(subject, spki, email_addresses, upn, not_after).map_err(Error::Pbykcorelib)?;

    // The signature slot's PIN policy is "always": the PIN is verified again before each of the
    // two signatures below, the proof of possession and the request's.
    let popo = if pop {
        authenticate(yubikey, pin, mgmt_key)?;
        let signer = card_signer(yubikey, signing_slot, &signing_spki)?;
        let signature = signer.try_sign(&cert_req.to_der()?).map_err(|e| {
            error!("Failed to sign the proof of possession on the YubiKey: {e:?}");
            Error::Signature
        })?;
        Some(ProofOfPossession::Signature(Box::new(PopoSigningKey {
            poposk_input: None,
            alg_id: signing_spki.algorithm.clone(),
            signature: signature.to_bitstring()?,
        })))
    } else {
        None
    };
    let content = pki_data(
        CertReqMsg {
            cert_req,
            popo,
            reg_info: None,
        },
        challenge,
    )
    .map_err(Error::Pbykcorelib)?;
    authenticate(yubikey, pin, mgmt_key)?;
    let signer = card_signer(yubikey, signing_slot, &signing_spki)?;
    get_signed_data(&signer, signing_cert, &content, Some(ID_CCT_PKI_DATA))
        .map_err(Error::Pbykcorelib)
}

/// Posts a CMC request to the RA at `url` and returns the certificate issued for `spki`.
async fn submit_cmc_request(
    url: &str,
    request: &[u8],
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<IssuedCertificate> {
    debug!("Submitting a CMC request to {url}");
    let response = post_body(url, request, "application/pkcs7-mime")
        .await
        .map_err(Error::Pbykcorelib)?;
    issued_certificate(&response, spki).map_err(Error::Pbykcorelib)
}

/// The device certificates a pre-enroll with post-quantum keys presents.
pub(crate) struct PqcDeviceCertificates {
    /// The ML-DSA-87 self-signed certificate in [PQC_SIGNING_SLOT].
    pub(crate) signing: Certificate,
    /// The ML-KEM-1024 certificate in [PQC_KEM_SLOT], issued by the ML-DSA-87 key.
    pub(crate) kem: Certificate,
}

/// Whether the YubiKey's PIV applet supports the post-quantum device keys.
///
/// For now this means the PQC beta applet. It reports version 0.0.1 (development firmware), which
/// the `yubikey` crate's `pqc-upstream` branch reports as 6.0.0, so 6.0.0 is what is tested here.
/// Release firmware will need a different test.
///
/// Setting `PBYK_CLASSIC` to a non-empty value makes this false, so a PQC-capable YubiKey
/// pre-enrolls with the classic device key. Test scripts use it to run a classic round and a PQC
/// round on the same YubiKey.
pub(crate) fn supports_pqc_keys(yubikey: &YubiKey) -> bool {
    if std::env::var_os("PBYK_CLASSIC").is_some_and(|v| !v.is_empty()) {
        info!("PBYK_CLASSIC is set: using the classic device key");
        return false;
    }
    yubikey.version()
        == Version {
            major: 6,
            minor: 0,
            patch: 0,
        }
}

/// Generates the two post-quantum device keys and their certificates and writes the certificates
/// to their slots. The ML-DSA certificate's subject is `name`; the ML-KEM certificate's issuer is
/// `name` and its subject is `kem_name`.
pub(crate) fn generate_pqc_device_keys(
    yubikey: &mut YubiKey,
    name: &str,
    kem_name: &str,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<PqcDeviceCertificates> {
    let name = Name::from_str(name)?;
    let kem_name = Name::from_str(kem_name)?;

    let signing_spki = generate(
        yubikey,
        PQC_SIGNING_SLOT,
        AlgorithmId::MlDsa87,
        pin,
        mgmt_key,
    )?;
    let signing = sign_on_card(
        yubikey,
        PQC_SIGNING_SLOT,
        &signing_spki,
        IssuedBy {
            issuer: name.clone(),
            subject: name.clone(),
            key_usage: KeyUsages::DigitalSignature,
        },
        signing_spki.clone(),
        pin,
        mgmt_key,
    )?;
    install(yubikey, PQC_SIGNING_SLOT, &signing, pin, mgmt_key)?;

    let kem_spki = generate(yubikey, PQC_KEM_SLOT, AlgorithmId::MlKem1024, pin, mgmt_key)?;
    let kem = sign_on_card(
        yubikey,
        PQC_SIGNING_SLOT,
        &signing_spki,
        IssuedBy {
            issuer: name,
            subject: kem_name,
            key_usage: KeyUsages::KeyEncipherment,
        },
        kem_spki,
        pin,
        mgmt_key,
    )?;
    install(yubikey, PQC_KEM_SLOT, &kem, pin, mgmt_key)?;

    Ok(PqcDeviceCertificates { signing, kem })
}

/// Whether `cert` contains an ML-DSA public key, i.e., whether the device enrolled with
/// post-quantum keys.
pub(crate) fn is_ml_dsa(cert: &Certificate) -> bool {
    matches!(
        cert.tbs_certificate()
            .subject_public_key_info()
            .algorithm
            .oid,
        ID_ML_DSA_44 | ID_ML_DSA_65 | ID_ML_DSA_87
    )
}

/// Returns a SignedData over `content`, signed on the card by the ML-DSA key in
/// [PQC_SIGNING_SLOT], whose certificate is `cert`. The SignedData also contains
/// `ca_certificates`, so the portal can build a path to `cert`. Used for the Phase 2 and Phase 3
/// requests.
pub(crate) fn sign_with_device_key(
    yubikey: &mut YubiKey,
    cert: &Certificate,
    ca_certificates: &[Certificate],
    content: &[u8],
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<Vec<u8>> {
    authenticate(yubikey, pin, mgmt_key)?;
    let spki = cert.tbs_certificate().subject_public_key_info().clone();
    let signer = card_signer(yubikey, PQC_SIGNING_SLOT, &spki)?;
    get_signed_data_with_certificates(&signer, cert, content, None, ca_certificates)
        .map_err(Error::Pbykcorelib)
}

/// Obtains the device certificates for the post-quantum keys through the RA, as the portal's two
/// CMC payloads direct: `signing` for the ML-DSA key and `kem` for the ML-KEM key.
///
/// The ML-DSA key is replaced: a new one is requested first, signed by itself through a temporary
/// self-signed certificate. The ML-KEM key from pre-enroll is kept. Its request is signed by the
/// new ML-DSA key through the same certificate. Each issued certificate is written to its slot. Returns the ML-DSA
/// certificate, which signs the Phase 3 request, with the CA certificates from its response.
pub(crate) async fn process_cmc_payloads(
    yubikey: &mut YubiKey,
    signing: &Dictionary,
    kem: &Dictionary,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<IssuedCertificate> {
    let (challenge, url) = get_challenge_and_url(signing).map_err(Error::Pbykcorelib)?;
    let subject = get_subject_name(signing).map_err(Error::Pbykcorelib)?;
    info!("Requesting the ML-DSA device certificate");
    let signing_spki = generate(
        yubikey,
        PQC_SIGNING_SLOT,
        AlgorithmId::MlDsa87,
        pin,
        mgmt_key,
    )?;
    let self_signed = sign_on_card(
        yubikey,
        PQC_SIGNING_SLOT,
        &signing_spki,
        IssuedBy {
            issuer: subject.clone(),
            subject: subject.clone(),
            key_usage: KeyUsages::DigitalSignature,
        },
        signing_spki.clone(),
        pin,
        mgmt_key,
    )?;
    let request = cmc_request(
        yubikey,
        PQC_SIGNING_SLOT,
        &self_signed,
        subject,
        signing_spki.clone(),
        &[],
        None,
        None,
        &challenge,
        pin,
        mgmt_key,
    )?;
    let signing_issued = submit_cmc_request(&url, &request, &signing_spki).await?;
    install(
        yubikey,
        PQC_SIGNING_SLOT,
        &signing_issued.certificate,
        pin,
        mgmt_key,
    )?;

    let (challenge, url) = get_challenge_and_url(kem).map_err(Error::Pbykcorelib)?;
    let subject = get_subject_name(kem).map_err(Error::Pbykcorelib)?;
    info!("Requesting the ML-KEM device certificate");
    // The pre-enroll ML-KEM key is kept and certified. The portal already holds its pre-enroll
    // certificate, which this device's UKM and recovery responses are encrypted to, and its
    // pre-enroll attestation covers this key.
    let kem_spki = get_cert_from_slot(yubikey, PQC_KEM_SLOT)?
        .tbs_certificate()
        .subject_public_key_info()
        .clone();
    let request = cmc_request(
        yubikey,
        PQC_SIGNING_SLOT,
        &self_signed,
        subject,
        kem_spki.clone(),
        &[],
        None,
        None,
        &challenge,
        pin,
        mgmt_key,
    )?;
    let kem_issued = submit_cmc_request(&url, &request, &kem_spki).await?;
    install(
        yubikey,
        PQC_KEM_SLOT,
        &kem_issued.certificate,
        pin,
        mgmt_key,
    )?;

    Ok(signing_issued)
}

/// Obtains a user certificate for a new ML-DSA-87 key through the RA, as a CMC payload from UKM
/// directs.
///
/// As for an RSA key from a SCEP payload, the key goes in the signature slot when the payload has
/// email addresses, and in the PIV authentication slot otherwise. The request is signed by the new
/// key through a temporary self-signed certificate. The issued certificate is written to the slot.
pub(crate) async fn process_cmc_user_payload(
    yubikey: &mut YubiKey,
    payload: &Dictionary,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<()> {
    let key_type = payload.get("Key Type").and_then(|k| k.as_string());
    if key_type != Some("ML-DSA") {
        error!("Unsupported key type in a UKM CMC payload: {key_type:?}");
        return Err(Error::UnexpectedValue);
    }
    let (challenge, url) = get_challenge_and_url(payload).map_err(Error::Pbykcorelib)?;
    let subject = get_subject_name(payload).map_err(Error::Pbykcorelib)?;
    let email_addresses = get_email_addresses(payload);
    // Apple's SCEP payload names a UPN as SubjectAltName's ntPrincipalName. The portal sends one
    // for a PIV authentication certificate.
    let upn = payload
        .get("SubjectAltName")
        .and_then(|san| san.as_dictionary())
        .and_then(|san| san.get("ntPrincipalName"))
        .and_then(|upn| upn.as_string());
    // The user's CAC notAfter, which the certificate is to end with.
    let not_after = payload
        .get("NotAfter")
        .and_then(|d| d.as_date())
        .map(SystemTime::from);
    let slot = if email_addresses.is_empty() {
        SlotId::Authentication
    } else {
        SlotId::Signature
    };
    info!("Requesting an ML-DSA user certificate for slot {slot}");

    let spki = generate(yubikey, slot, AlgorithmId::MlDsa87, pin, mgmt_key)?;
    let self_signed = sign_on_card(
        yubikey,
        slot,
        &spki,
        IssuedBy {
            issuer: subject.clone(),
            subject: subject.clone(),
            key_usage: KeyUsages::DigitalSignature,
        },
        spki.clone(),
        pin,
        mgmt_key,
    )?;
    let request = cmc_request(
        yubikey,
        slot,
        &self_signed,
        subject,
        spki.clone(),
        &email_addresses,
        upn,
        not_after,
        &challenge,
        pin,
        mgmt_key,
    )?;
    let issued = submit_cmc_request(&url, &request, &spki).await?;
    install(yubikey, slot, &issued.certificate, pin, mgmt_key)
}
