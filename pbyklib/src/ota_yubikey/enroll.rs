//! Executes OTA protocol in support of Purebred enrollment of a YubiKey device

use std::io::Cursor;

use log::{error, info};
use plist::Value;

use der::{Decode, Encode};
use rsa::{PublicKey as RsaPublicKey, traits::PublicKeyParts};
use spki::{DecodePublicKey, SubjectPublicKeyInfoRef};
use x509_cert::Certificate;

use yubikey::{
    MgmKey, YubiKey,
    certificate::yubikey_signer::{Rsa2048, Rsa3072, Rsa4096, RsaLength, YubiRsa},
    piv::{AlgorithmId, SlotId::CardAuthentication},
};

use pbykcorelib::misc::{
    cmc::{CMC_PAYLOAD_TYPE, IssuedCertificate},
    network::post_body,
    utils::{get_as_string, get_signed_data},
};

use crate::{
    Error, Result,
    misc_yubikey::{
        p12::import_p12,
        pqc::{PQC_KEM_SLOT, is_ml_dsa, process_cmc_payloads, sign_with_device_key},
        retry::retry_after_pcsc_drop,
        scep::process_scep_payload,
        utils::{get_uuid_from_cert, verify_and_decrypt},
        yk_signer::YkSigner,
    },
    ota::{OtaActionInputs, Phase2Request, Phase3Request, phase1, phase3, post_phase3},
    utils::get_cert_from_slot,
};

/// Signs Phase 2 request using a template to determine signer type, i.e., 2048, 3072 or 4096.
///
/// The signer is created here rather than by the caller so that the whole operation can be repeated
/// after a reconnect: the signer borrows the YubiKey for its lifetime, and one built against a
/// connection that has since been reset cannot be reused.
fn sign_phase2<RL: RsaLength>(
    yubikey: &mut YubiKey,
    phase2_req: &[u8],
    self_signed_cert: &Certificate,
    enc_spki: &[u8],
) -> Result<Vec<u8>> {
    let spki_ref = SubjectPublicKeyInfoRef::from_der(enc_spki)?;
    let signer: yubikey::certificate::yubikey_signer::Signer<'_, YubiRsa<RL>> =
        yubikey::certificate::yubikey_signer::Signer::new(yubikey, CardAuthentication, spki_ref)
            .map_err(|_| Error::Unrecognized)?;

    match get_signed_data(&signer, self_signed_cert, phase2_req, None) {
        Ok(d) => Ok(d),
        Err(e) => {
            error!("Failed to generate SignedData for Phase 2 request: {e:?}");
            Err(Error::Pbykcorelib(e))
        }
    }
}

/// Returns the content of the CMC payload whose `Key Type` is `key_type` from the Phase 2 response.
fn cmc_payload<'a>(payloads: &'a [plist::Value], key_type: &str) -> Result<&'a plist::Dictionary> {
    for payload in payloads {
        let Some(dict) = payload.as_dictionary() else {
            continue;
        };
        if dict.get("PayloadType").and_then(|t| t.as_string()) != Some(CMC_PAYLOAD_TYPE) {
            continue;
        }
        let Some(content) = dict.get("PayloadContent").and_then(|c| c.as_dictionary()) else {
            continue;
        };
        if content.get("Key Type").and_then(|k| k.as_string()) == Some(key_type) {
            return Ok(content);
        }
    }
    error!("The Phase 2 response has no CMC payload for {key_type}");
    Err(Error::Plist)
}

/// Executes Phase 2 for a YubiKey with post-quantum keys.
///
/// The request is signed by the ML-DSA key in the card authentication slot, through the
/// self-signed certificate `self_signed_cert` from pre-enroll. The response is encrypted to the
/// pre-enroll ML-KEM key in retired slot 20. It contains two CMC payloads, one for each device
/// key, which are processed by [process_cmc_payloads]. Returns the issued ML-DSA certificate, with
/// the CA certificates from its response.
async fn phase2_pqc(
    yubikey: &mut YubiKey,
    phase2_req: &[u8],
    self_signed_cert: &Certificate,
    url: &str,
    pin: &[u8],
    mgmt_key: &MgmKey,
    env: &str,
) -> Result<IssuedCertificate> {
    info!("Executing Phase 2 with post-quantum keys");
    let signed = sign_with_device_key(yubikey, self_signed_cert, &[], phase2_req, pin, mgmt_key)?;
    let p2resp = post_body(url, &signed, "application/pkcs7-signature; charset=utf-8").await?;
    let phase2_resp_xml = verify_and_decrypt(
        yubikey,
        PQC_KEM_SLOT,
        &p2resp,
        true,
        pin,
        mgmt_key,
        env,
        AlgorithmId::MlKem1024,
    )
    .await?;

    let profile2 = Value::from_reader(Cursor::new(phase2_resp_xml)).map_err(|e| {
        error!("Failed to parse Phase2 response as a configuration profile: {e:?}");
        Error::Plist
    })?;
    let Some(payloads) = profile2.as_array() else {
        error!("Failed to parse Phase2 configuration profile as an array");
        return Err(Error::Plist);
    };
    let signing = cmc_payload(payloads, "ML-DSA")?;
    let kem = cmc_payload(payloads, "ML-KEM")?;
    let cert = process_cmc_payloads(yubikey, signing, kem, pin, mgmt_key).await?;
    Ok(cert)
}

/// Execute the phase 2 portion of the OTA protocol as part of Purebred enrollment
async fn phase2(
    yubikey: &mut YubiKey,
    phase2_req: &[u8],
    self_signed_cert: &Certificate,
    url: &str,
    pin: &[u8],
    mgmt_key: &MgmKey,
    env: &str,
) -> Result<Vec<u8>> {
    info!("Executing Phase 2");

    if let Err(e) = yubikey.verify_pin(pin) {
        error!("Failed to verify PIN in prepare_csr: {e:?}");
        return Err(Error::YubiKey(e));
    }
    if let Err(e) = yubikey.authenticate(mgmt_key) {
        error!("Failed to authenticate using management key in prepare_csr: {e:?}");
        return Err(Error::YubiKey(e));
    }

    let enc_spki = self_signed_cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let key_size = get_rsa_key_size(&enc_spki)?;
    let signing_label = format!("Signing of a Phase 2 request using slot {CardAuthentication}");
    let (signed_data_pkcs7_der, alg) = match key_size {
        2048 => (
            retry_after_pcsc_drop(yubikey, pin, mgmt_key, &signing_label, |yubikey| {
                sign_phase2::<Rsa2048>(yubikey, phase2_req, self_signed_cert, &enc_spki)
            })?,
            AlgorithmId::Rsa2048,
        ),
        3072 => (
            retry_after_pcsc_drop(yubikey, pin, mgmt_key, &signing_label, |yubikey| {
                sign_phase2::<Rsa3072>(yubikey, phase2_req, self_signed_cert, &enc_spki)
            })?,
            AlgorithmId::Rsa3072,
        ),
        4096 => (
            retry_after_pcsc_drop(yubikey, pin, mgmt_key, &signing_label, |yubikey| {
                sign_phase2::<Rsa4096>(yubikey, phase2_req, self_signed_cert, &enc_spki)
            })?,
            AlgorithmId::Rsa4096,
        ),
        _ => {
            error!("Unsupported RSA key size: {key_size}");
            return Err(Error::BadInput);
        }
    };

    let p2resp = post_body(
        url,
        &signed_data_pkcs7_der,
        "application/pkcs7-signature; charset=utf-8",
    )
    .await?;

    let phase2_resp_xml = verify_and_decrypt(
        yubikey,
        CardAuthentication,
        &p2resp,
        true,
        pin,
        mgmt_key,
        env,
        alg,
    )
    .await?;

    let pt_cursor = Cursor::new(phase2_resp_xml);
    let profile2 = match Value::from_reader(pt_cursor) {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to parse Phase2 response as a configuration profile: {e:?}");
            return Err(Error::Plist);
        }
    };

    let profile2_array = match profile2.as_array() {
        Some(p) => p,
        None => {
            error!("Failed to parse Phase2 configuration profile as an array");
            return Err(Error::Plist);
        }
    };

    if profile2_array.is_empty() {
        error!("Phase2 configuration profile array is empty");
        return Err(Error::Plist);
    }

    let profile2_dict = match profile2_array[0].as_dictionary() {
        Some(d) => d,
        None => {
            error!("Failed to parse Phase2 payload as a dictionary");
            return Err(Error::Plist);
        }
    };

    let payload_type = match profile2_dict.get("PayloadType") {
        Some(pt) => match pt.as_string() {
            Some(s) => {
                if "com.apple.security.scep" != s && "com.apple.security.pkcs12" != s {
                    error!("Unexpected PayloadType read from Phase2 response: {s}");
                    return Err(Error::Plist);
                }
                s
            }
            None => {
                error!("Failed to parse PayloadType from Phase2 response as a string");
                return Err(Error::Plist);
            }
        },
        None => {
            error!("Failed to read PayloadType from Phase2 response");
            return Err(Error::Plist);
        }
    };

    if "com.apple.security.scep" == payload_type {
        let pc = match profile2_dict.get("PayloadContent") {
            Some(v) => match v.as_dictionary() {
                Some(pc) => pc,
                None => {
                    error!("Failed to parse Phase2 SCEP payload content as a dictionary");
                    return Err(Error::Plist);
                }
            },
            None => {
                error!("Failed to read payload content from Phase2 SCEP payload");
                return Err(Error::Plist);
            }
        };

        process_scep_payload(
            yubikey,
            pc,
            true,
            pin,
            mgmt_key,
            get_as_string(profile2_dict, "PayloadDisplayName"),
            env,
        )
        .await
    } else {
        let payload_content = match profile2_dict.get("PayloadContent") {
            Some(pc) => match pc.as_data() {
                Some(d) => d,
                None => {
                    error!("Failed to parse PayloadContent as a data for PKCS #12 payload.");
                    return Err(Error::Plist);
                }
            },
            None => {
                error!("PKCS #12 payload missing PayloadContent.");
                return Err(Error::Plist);
            }
        };
        let password = match profile2_dict.get("Password") {
            Some(pc) => match pc.as_string() {
                Some(d) => d,
                None => {
                    error!("Failed to parse Password as a data for PKCS #12 payload.");
                    return Err(Error::Plist);
                }
            },
            None => {
                error!("PKCS #12 payload missing Password.");
                return Err(Error::Plist);
            }
        };
        import_p12(
            yubikey,
            payload_content,
            password,
            u8::MAX,
            Some(CardAuthentication),
            pin,
            mgmt_key,
        )
        .await
    }
}

/// Executes the OTA protocol (with encrypted phase 2 response) to complete Purebred enrollment, which
/// includes issuance of a certificate for the device. User keys are provisioned via [ukm](crate::ota::ukm::ukm()) and [recover](crate::ota::recover::recover()).
///
/// # Arguments
/// * `yubikey` - handle to YubiKey to enroll
/// * `agent_edipi` - string containing 10 digit EDIPI of Purebred Agent who provided the `otp` field of the `oai` parameter
/// * `oai` - structure containing information used to prepare URI to execute OTA protocol
/// * `pin` - YubiKey PIN required to provision user-related slots on the given YubiKey device (may be omitted for VSC enrollments)
/// * `mgmt_key` - YubiKey management key value (may be omitted for VSC enrollments)
/// * `env` - identifies the environment in which enrollment is being performed, i.e., DEV, NIPR, SIPR, OM_NIPR, OM_SIPR
pub async fn enroll(
    yubikey: &mut YubiKey,
    agent_edipi: &str,
    oai: &OtaActionInputs,
    pin: &[u8],
    mgmt_key: &MgmKey,
    env: &str,
) -> Result<()> {
    info!(
        "Enrolling YubiKey with serial {} for the {env} environment",
        yubikey.serial()
    );

    let uuid = match get_uuid_from_cert(yubikey) {
        Ok(uuid) => uuid,
        Err(e) => {
            error!(
                "Failed to read UUID from device certificate in CardAuthentication slot. Try resetting the device and re-enrolling: {e:?}"
            );
            return Err(e);
        }
    };

    //----------------------------------------------------------------------------------
    // Phase 1
    //----------------------------------------------------------------------------------
    let (p1_challenge, p1_resp_url) = phase1(&oai.to_enroll_url(&uuid, agent_edipi), env).await?;

    //----------------------------------------------------------------------------------
    // Phase 2
    //----------------------------------------------------------------------------------
    let p2 = Phase2Request {
        CHALLENGE: p1_challenge.to_string(),
        SERIAL: yubikey.serial().to_string(),
        PRODUCT: yubikey.name().to_string(),
        VERSION: yubikey.version().to_string(),
        UDID: uuid.to_string(),
    };
    let mut p2_xml = vec![];
    if let Err(e) = plist::to_writer_xml(&mut p2_xml, &p2) {
        error!("Failed to encode Phase2 request: {e:?}");
        return Err(Error::Plist);
    }

    let cert = get_cert_from_slot(yubikey, CardAuthentication)?;

    let p3 = Phase3Request {
        SERIAL: yubikey.serial().to_string(),
        PRODUCT: yubikey.name().to_string(),
        VERSION: yubikey.version().to_string(),
        UDID: uuid.to_string(),
    };
    let mut p3_xml = vec![];
    if let Err(e) = plist::to_writer_xml(&mut p3_xml, &p3) {
        error!("Failed to encode Phase3 request: {e:?}");
        return Err(Error::Plist);
    }

    if is_ml_dsa(&cert) {
        let issued = phase2_pqc(yubikey, &p2_xml, &cert, &p1_resp_url, pin, mgmt_key, env).await?;
        info!("Executing Phase 3");
        let signed = sign_with_device_key(
            yubikey,
            &issued.certificate,
            &issued.ca_certificates,
            &p3_xml,
            pin,
            mgmt_key,
        )?;
        return post_phase3(&signed, &p1_resp_url).await;
    }

    let new_cert_bytes = phase2(yubikey, &p2_xml, &cert, &p1_resp_url, pin, mgmt_key, env).await?;
    let new_cert = match Certificate::from_der(&new_cert_bytes) {
        Ok(c) => c,
        Err(e) => {
            error!("Failed to parse new device certificate: {e:?}");
            return Err(Error::Asn1(e));
        }
    };

    //----------------------------------------------------------------------------------
    // Phase 3
    //----------------------------------------------------------------------------------

    let enc_spki = new_cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()?;
    let spki_ref = SubjectPublicKeyInfoRef::from_der(&enc_spki)?;

    let key_size = get_rsa_key_size(&enc_spki)?;
    match key_size {
        2048 => sign_phase3::<Rsa2048>(yubikey, &p3_xml, &new_cert, spki_ref, &p1_resp_url).await,
        3072 => sign_phase3::<Rsa3072>(yubikey, &p3_xml, &new_cert, spki_ref, &p1_resp_url).await,
        4096 => sign_phase3::<Rsa4096>(yubikey, &p3_xml, &new_cert, spki_ref, &p1_resp_url).await,
        _ => {
            error!("Unsupported RSA key size: {key_size}");
            Err(Error::BadInput)
        }
    }
}

/// Returns the RSA key size for the given encoded SubjectPublicKeyInfo.
pub fn get_rsa_key_size(enc_spki: &[u8]) -> Result<u32> {
    let rsa_key = match RsaPublicKey::from_public_key_der(enc_spki) {
        Ok(rsa_key) => rsa_key,
        Err(e) => {
            error!("Failed to parse public key as an RsaPublicKey: {e}");
            return Err(Error::BadInput);
        }
    };

    Ok(rsa_key.n_bits_precision())
}

/// Returns an AlgorithmId consistent with the RSA key size for the given encoded SubjectPublicKeyInfo.
pub fn get_rsa_algorithm(enc_spki: &[u8]) -> Result<AlgorithmId> {
    match get_rsa_key_size(enc_spki)? {
        2048 => Ok(AlgorithmId::Rsa2048),
        3072 => Ok(AlgorithmId::Rsa3072),
        4096 => Ok(AlgorithmId::Rsa4096),
        _ => {
            error!("Failed to read RSA key size in get_rsa_algorithm");
            Err(Error::Unrecognized)
        }
    }
}

/// Signs Phase 3 request using a template to determine signer type, i.e., 2048, 3072 or 4096.
async fn sign_phase3<'y, RL: RsaLength>(
    yubikey: &mut YubiKey,
    p3_xml: &[u8],
    new_cert: &Certificate,
    spki_ref: SubjectPublicKeyInfoRef<'y>,
    p1_resp_url: &str,
) -> Result<()> {
    let signer: YkSigner<'_, YubiRsa<RL>> =
        YkSigner::new(yubikey, CardAuthentication, spki_ref).map_err(|_| Error::Unrecognized)?;

    phase3(&signer, p3_xml, new_cert, p1_resp_url).await
}
