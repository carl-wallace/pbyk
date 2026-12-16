//! Device-agnostic support for CMC (RFC 5272) enrollment through the Purebred RA
//!
//! A device with post-quantum keys requests its device certificates with CMC rather than SCEP. Each
//! request is a Full PKI Request holding one CRMF request (RFC 4211), signed by the device and
//! posted to the RA URL in the portal's CMC payload, a payload of type [CMC_PAYLOAD_TYPE]. The RA checks it, signs it, and forwards the
//! CRMF request to the CA. The CA's response comes back unchanged.
//!
//! This module builds the parts that do not involve the device's keys: the certificate request,
//! the `PKIData` around it, and reading the issued certificate from the response. Signing is done
//! by the caller, with the key on the device.

use std::time::{Duration, SystemTime};

use log::error;

use cms::{cert::CertificateChoices, content_info::ContentInfo, signed_data::SignedData};
use const_oid::{
    ObjectIdentifier,
    db::{
        rfc5280::ID_CE_SUBJECT_ALT_NAME,
        rfc5911::ID_SIGNED_DATA,
        rfc5912::{ID_CCT_PKI_RESPONSE, ID_CMC_REG_INFO, ID_CMC_STATUS_INFO_V_2},
    },
};
use crmf::request::{CertReqMsg, CertRequest, CertTemplate, OptionalValidity};
use der::{
    Any, Decode, Encode,
    asn1::{Ia5String, Int, OctetString, SetOfVec, Utf8StringRef},
};
use x509_cert::{
    Certificate,
    certificate::Version,
    ext::{
        Extension,
        pkix::{
            SubjectAltName,
            name::{GeneralName, OtherName},
        },
    },
    name::Name,
    spki::SubjectPublicKeyInfoOwned,
    time::Time,
};

use certval_cms::SignerPolicy;
use cmc::{
    BodyPartId, CmcStatus, CmcStatusInfoV2, PkiData, PkiResponse, TaggedAttribute, TaggedRequest,
};

use crate::{
    Error, Result,
    misc::pki::{new_cms_environment, new_pki_environment},
};

/// How long a device certificate requested through CMC is valid. The CA's profiles take the
/// validity from the request, and the portal names none for a device certificate. Three years of
/// 365 days stays within the CA's limit of three calendar years.
const DEVICE_CERTIFICATE_VALIDITY: Duration = Duration::from_secs(3 * 365 * 24 * 60 * 60);

/// The `PayloadType` of a portal payload whose `PayloadContent` directs a certificate request with
/// CMC through the RA. Its content has the keys a SCEP payload's has, plus `NotAfter` for a user
/// certificate.
pub const CMC_PAYLOAD_TYPE: &str = "red.hound.cmc";

/// The Microsoft User Principal Name otherName (1.3.6.1.4.1.311.20.2.3), which const-oid's database
/// does not have.
const ID_MS_UPN: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.20.2.3");

/// The body part ID of the one certificate request in a `PKIData`. It is also the request's
/// `certReqId`.
const REQUEST_BODY_PART_ID: BodyPartId = 1;

/// The body part ID of the control holding the challenge.
const CHALLENGE_BODY_PART_ID: BodyPartId = 2;

/// The shortest two's-complement big-endian encoding of `value`, as a DER INTEGER requires.
fn minimal_be(value: BodyPartId) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let first = bytes
        .iter()
        .position(|b| *b != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = bytes[first..].to_vec();
    if out[0] & 0x80 != 0 {
        out.insert(0, 0);
    }
    out
}

/// Returns the certificate request for `spki`, for a certificate whose subject is `subject`,
/// valid from now until `not_after`. A user certificate ends with the user's CAC, whose notAfter the
/// portal sends. With no `not_after`, as for a device certificate, the certificate is valid for
/// three years. Any `email_addresses` are requested as rfc822Name entries in a
/// subjectAltName extension, as for a signature certificate, and a `upn` as a User Principal Name
/// otherName, as for a PIV authentication certificate.
pub fn cert_request(
    subject: Name,
    spki: SubjectPublicKeyInfoOwned,
    email_addresses: &[String],
    upn: Option<&str>,
    not_after: Option<SystemTime>,
) -> Result<CertRequest> {
    let now = SystemTime::now();
    let not_before = Time::try_from(now)?;
    let not_after = Time::try_from(not_after.unwrap_or(now + DEVICE_CERTIFICATE_VALIDITY))?;
    let mut names = email_addresses
        .iter()
        .map(|email| Ok(GeneralName::Rfc822Name(Ia5String::new(email)?)))
        .collect::<der::Result<Vec<_>>>()?;
    if let Some(upn) = upn {
        names.push(GeneralName::OtherName(OtherName {
            type_id: ID_MS_UPN,
            value: Any::encode_from(&Utf8StringRef::new(upn)?)?,
        }));
    }
    let extensions = if names.is_empty() {
        None
    } else {
        Some(vec![Extension {
            extn_id: ID_CE_SUBJECT_ALT_NAME,
            critical: false,
            extn_value: OctetString::new(SubjectAltName(names).to_der()?)?,
        }])
    };
    Ok(CertRequest {
        cert_req_id: Int::new(&minimal_be(REQUEST_BODY_PART_ID))?,
        cert_template: CertTemplate {
            version: Some(Version::V3),
            serial_number: None,
            signature: None,
            issuer: None,
            validity: Some(OptionalValidity {
                not_before: Some(not_before),
                not_after: Some(not_after),
            }),
            subject: Some(subject),
            subject_public_key_info: Some(spki),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions,
        },
        controls: None,
    })
}

/// Returns the DER encoding of a `PKIData` holding `request` and, as an `id-cmc-regInfo` control
/// for the RA, the challenge from the portal's payload. The RA forwards only the request to the CA.
pub fn pki_data(request: CertReqMsg, challenge: &str) -> Result<Vec<u8>> {
    let reg_info = Any::encode_from(&OctetString::new(challenge.as_bytes())?)?;
    let pki_data = PkiData {
        control_sequence: vec![TaggedAttribute {
            body_part_id: CHALLENGE_BODY_PART_ID,
            attr_type: ID_CMC_REG_INFO,
            attr_values: SetOfVec::try_from(vec![reg_info])?,
        }],
        req_sequence: vec![TaggedRequest::Crm(Box::new(request))],
        cms_sequence: vec![],
        other_msg_sequence: vec![],
    };
    Ok(pki_data.to_der()?)
}

/// A certificate issued through CMC, with the other certificates the CA's response contained.
pub struct IssuedCertificate {
    /// The certificate issued for the requested key.
    pub certificate: Certificate,
    /// The response's other certificates, such as the CA's certificate, but not self-signed ones. A
    /// device sends them along with its signatures so that the portal can build a path to
    /// `certificate`. A root is left out: the portal has to trust it already, and an ML-DSA root
    /// adds several kilobytes to each request.
    pub ca_certificates: Vec<Certificate>,
}

/// Reads the certificate issued for `spki` from the CA's response to a CMC request.
///
/// The response must be a `SignedData` over a `PKIResponse` whose signature verifies, with a
/// `statusInfoV2` of success. The signature is checked against the certificate in the response; the
/// CA's certificate is not validated here. The issued certificate is the one whose public key is
/// `spki`. The response's other certificates are returned with it.
pub fn issued_certificate(
    response: &[u8],
    spki: &SubjectPublicKeyInfoOwned,
) -> Result<IssuedCertificate> {
    let content_info = ContentInfo::from_der(response)?;
    if content_info.content_type != ID_SIGNED_DATA {
        error!(
            "The CMC response is not a SignedData: {}",
            content_info.content_type
        );
        return Err(Error::ParseError);
    }
    let env = new_cms_environment(new_pki_environment());
    let verified =
        env.verify_signed_data(&content_info, None, None, SignerPolicy::AllMustVerify)?;
    if verified.content_type != ID_CCT_PKI_RESPONSE {
        error!(
            "The CMC response does not contain a PKIResponse: {}",
            verified.content_type
        );
        return Err(Error::ParseError);
    }

    let pki_response = PkiResponse::from_der(&verified.content)?;
    let mut status = None;
    for control in &pki_response.control_sequence {
        if control.attr_type == ID_CMC_STATUS_INFO_V_2 {
            for value in control.attr_values.iter() {
                status = Some(value.decode_as::<CmcStatusInfoV2>()?);
            }
        }
    }
    let Some(status) = status else {
        error!("The CMC response has no statusInfoV2");
        return Err(Error::ParseError);
    };
    if status.cmc_status != CmcStatus::Success {
        error!(
            "The CA did not issue the certificate: {:?} {}",
            status.cmc_status,
            status.status_string.unwrap_or_default()
        );
        return Err(Error::UnexpectedValue);
    }

    let signed_data = SignedData::from_der(&content_info.content.to_der()?)?;
    let mut issued = None;
    let mut ca_certificates = vec![];
    for choice in signed_data
        .certificates
        .iter()
        .flat_map(|certs| certs.0.iter())
    {
        let CertificateChoices::Certificate(cert) = choice else {
            continue;
        };
        let tbs = cert.tbs_certificate();
        if issued.is_none() && tbs.subject_public_key_info() == spki {
            issued = Some(cert.clone());
        } else if tbs.subject() != tbs.issuer() {
            ca_certificates.push(cert.clone());
        }
    }
    let Some(certificate) = issued else {
        error!("No certificate in the CMC response is for the requested key");
        return Err(Error::NotFound);
    };
    Ok(IssuedCertificate {
        certificate,
        ca_certificates,
    })
}
