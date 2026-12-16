//! Executes Pre-enroll (i.e., Phase 0) in preparation for Purebred enrollment of a YubiKey device

use log::{debug, info};

use sha1::{Digest, Sha1};

use base64ct::{Base64, Encoding};
use der::Encode;

use yubikey::{
    MgmAlgorithmId, MgmKey, Uuid, YubiKey,
    piv::{AlgorithmId, SlotId},
};

use pbykcorelib::misc::{network::post_body, utils::buffer_to_hex};

use crate::{
    Error, Result,
    misc_yubikey::{
        pqc::{PQC_KEM_SLOT, PQC_SIGNING_SLOT, generate_pqc_device_keys, supports_pqc_keys},
        utils::{generate_self_signed_cert, get_attestation_p7},
    },
    ota::Preenroll,
};

/// Executes "Phase 0" to prepare a YubiKey for enrollment
///
/// A new key pair and self-signed certificate are generated using the [CardAuthentication](SlotId::CardAuthentication)
/// slot and an [attestation](https://developers.yubico.com/PIV/Introduction/PIV_attestation.html)
/// is obtained for the new key. The new self-signed certificate and attestation are encoded as a
/// Preenroll message along with various other information, including the pre-enroll OTP, agent
/// EDIPI and information read from the YubiKey. The message is then sent to the portal identified
/// by the `base_url` parameter.
///
/// On a YubiKey whose PIV applet supports post-quantum keys, two keys are generated instead (see
/// [crate::misc_yubikey::pqc]): an ML-DSA-87 key in the card authentication slot with a self-signed
/// certificate, and an ML-KEM-1024 key in retired slot 20 with a certificate issued by the ML-DSA
/// key. Both certificates and both attestations are sent.
///
/// Upon success a string containing a hash of the self-signed certificate is returned. With
/// post-quantum keys the hash covers the ML-DSA certificate followed by the ML-KEM certificate.
///
/// # Arguments
/// * `yubikey` - handle to YubiKey to enroll
/// * `agent_edipi` - string containing 10 digit EDIPI of Purebred Agent who provided the `pre_enroll_otp` parameter
/// * `pre_enroll_otp`- string containing 8 digit time-limited one-time password value provided by Purebred Agent identified by the `agent_edipi` parameter
/// * `base_url` - base URI of Purebred portal to use to enroll YubiKey, for example, `https://pb2.redhoundsoftware.net`
pub async fn pre_enroll(
    yubikey: &mut YubiKey,
    agent_edipi: &str,
    pre_enroll_otp: &str,
    base_url: &str,
    pin: &[u8],
    mgmt_key: &MgmKey,
) -> Result<String> {
    info!("Pre-enrolling YubiKey with serial {}", yubikey.serial());

    let uuid = Uuid::new_v4();

    let name = format!("cn={uuid},c=US");
    let (der_cert, kem_der_cert, attestation_p7, attestation_kem_p7) = if supports_pqc_keys(yubikey)
    {
        info!("Generating post-quantum device keys");
        let certs = generate_pqc_device_keys(
            yubikey,
            &name,
            &format!("cn={uuid} encryption,c=US"),
            pin,
            mgmt_key,
        )?;
        debug!("Generating attestations for slots {PQC_SIGNING_SLOT} and {PQC_KEM_SLOT}");
        let attestation = get_attestation_p7(yubikey, PQC_SIGNING_SLOT, pin, mgmt_key)?;
        let attestation_kem = get_attestation_p7(yubikey, PQC_KEM_SLOT, pin, mgmt_key)?;
        (
            certs.signing.to_der()?,
            Some(certs.kem.to_der()?),
            attestation,
            Some(attestation_kem),
        )
    } else {
        debug!("Generating self-signed device certificate");
        let algorithm = match mgmt_key.algorithm_id() {
            MgmAlgorithmId::ThreeDes => AlgorithmId::Rsa2048,
            _ => AlgorithmId::Rsa3072,
        };
        let self_signed_cert = generate_self_signed_cert(
            yubikey,
            SlotId::CardAuthentication,
            algorithm,
            name.as_str(),
            pin,
            mgmt_key,
        )?;
        debug!(
            "Generating attestation for self-signed certificate in {} slot",
            SlotId::CardAuthentication
        );
        let attestation = get_attestation_p7(yubikey, SlotId::CardAuthentication, pin, mgmt_key)?;
        let der_cert = match self_signed_cert.to_der() {
            Ok(der_cert) => der_cert,
            Err(e) => return Err(Error::Asn1(e)),
        };
        (der_cert, None, attestation, None)
    };

    let mut hasher = Sha1::new();
    hasher.update(der_cert.as_slice());
    if let Some(kem) = &kem_der_cert {
        hasher.update(kem.as_slice());
    }
    let hash = hasher.finalize().to_vec();

    let preenroll = Preenroll {
        uuid: uuid.to_string(),
        edipi: agent_edipi.to_string(),
        serial: yubikey.serial().to_string(),
        certificate: Base64::encode_string(der_cert.as_slice()),
        kem_certificate: kem_der_cert.as_deref().map(Base64::encode_string),
        otp: pre_enroll_otp.to_string(),
        device_type: "Yubikey".to_string(),
        os: yubikey.version().to_string(),
        product: yubikey.name().to_string(),
        yubikey_attestation: Base64::encode_string(attestation_p7.as_slice()),
        yubikey_attestation_kem: attestation_kem_p7.as_deref().map(Base64::encode_string),
        version: yubikey.version().to_string(),
    };

    let json_preenroll = match serde_json::to_string(&preenroll) {
        Ok(json) => json,
        Err(e) => return Err(e.into()),
    };

    debug!("Submitting pre-enrollment request");
    match post_body(
        format!("{base_url}/pb/admin_submit").as_str(),
        json_preenroll.as_bytes(),
        "application/json",
    )
    .await
    {
        Ok(_) => Ok(buffer_to_hex(hash.as_slice())),
        Err(e) => Err(Error::Pbykcorelib(e)),
    }
}
