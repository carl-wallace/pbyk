//! The device-agnostic parts of a CMC request: the certificate request and the `PKIData`.

use std::{str::FromStr, time::SystemTime};

use const_oid::db::{fips204::ID_ML_DSA_87, rfc5912::ID_CMC_REG_INFO};
use crmf::request::CertReqMsg;
use der::{Decode, asn1::OctetString};
use x509_cert::{
    name::Name,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
};

use cmc::{PkiData, TaggedRequest};
use pbykcorelib::misc::cmc::{cert_request, issued_certificate, pki_data};

fn spki() -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ID_ML_DSA_87,
            parameters: None,
        },
        subject_public_key: der::asn1::BitString::from_bytes(&[1, 2, 3]).expect("bit string"),
    }
}

#[test]
fn the_request_names_the_subject_key_and_three_years() {
    let subject = Name::from_str("CN=device,C=US").expect("name");
    let request = cert_request(subject.clone(), spki(), &[], None, None).expect("request");
    let template = &request.cert_template;
    assert_eq!(template.subject.as_ref(), Some(&subject));
    assert_eq!(template.subject_public_key_info.as_ref(), Some(&spki()));

    let validity = template.validity.as_ref().expect("validity");
    let not_before = validity.not_before.expect("notBefore").to_system_time();
    let not_after = validity.not_after.expect("notAfter").to_system_time();
    let years = not_after
        .duration_since(not_before)
        .expect("notAfter after notBefore")
        .as_secs()
        / (365 * 24 * 60 * 60);
    assert_eq!(years, 3);
    assert!(not_before <= SystemTime::now());
}

#[test]
fn the_pki_data_holds_the_request_and_the_challenge() {
    let request = cert_request(
        Name::from_str("CN=device").expect("name"),
        spki(),
        &[],
        None,
        None,
    )
    .expect("request");
    let der = pki_data(
        CertReqMsg {
            cert_req: request.clone(),
            popo: None,
            reg_info: None,
        },
        "123456:signature",
    )
    .expect("PKIData");

    let pki_data = PkiData::from_der(&der).expect("decode");
    let [TaggedRequest::Crm(msg)] = pki_data.req_sequence.as_slice() else {
        panic!("expected one CRMF request");
    };
    assert_eq!(msg.cert_req, request);

    let [control] = pki_data.control_sequence.as_slice() else {
        panic!("expected one control");
    };
    assert_eq!(control.attr_type, ID_CMC_REG_INFO);
    let value = control.attr_values.iter().next().expect("a value");
    let challenge: OctetString = value.decode_as().expect("OCTET STRING");
    assert_eq!(challenge.as_bytes(), b"123456:signature");
}

#[test]
fn a_response_that_is_not_signed_data_is_refused() {
    assert!(issued_certificate(b"not DER", &spki()).is_err());
}

#[test]
fn email_addresses_are_requested_as_a_subject_alt_name() {
    use const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME;
    use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};

    let request = cert_request(
        Name::from_str("CN=user").expect("name"),
        spki(),
        &["user@example.com".to_string()],
        None,
        None,
    )
    .expect("request");
    let extensions = request.cert_template.extensions.expect("extensions");
    let [san] = extensions.as_slice() else {
        panic!("expected one extension");
    };
    assert_eq!(san.extn_id, ID_CE_SUBJECT_ALT_NAME);
    let names = SubjectAltName::from_der(san.extn_value.as_bytes()).expect("SAN");
    let [GeneralName::Rfc822Name(email)] = names.0.as_slice() else {
        panic!("expected one rfc822Name");
    };
    assert_eq!(email.as_str(), "user@example.com");
}

#[test]
fn a_upn_is_requested_as_an_other_name() {
    use const_oid::db::rfc5280::ID_CE_SUBJECT_ALT_NAME;
    use der::asn1::Utf8StringRef;
    use x509_cert::ext::pkix::{SubjectAltName, name::GeneralName};

    let request = cert_request(
        Name::from_str("CN=user").expect("name"),
        spki(),
        &[],
        Some("1234567890123456@mil"),
        None,
    )
    .expect("request");
    let extensions = request.cert_template.extensions.expect("extensions");
    let [san] = extensions.as_slice() else {
        panic!("expected one extension");
    };
    assert_eq!(san.extn_id, ID_CE_SUBJECT_ALT_NAME);
    let names = SubjectAltName::from_der(san.extn_value.as_bytes()).expect("SAN");
    let [GeneralName::OtherName(other)] = names.0.as_slice() else {
        panic!("expected one otherName");
    };
    assert_eq!(other.type_id.to_string(), "1.3.6.1.4.1.311.20.2.3");
    let upn: Utf8StringRef<'_> = other.value.decode_as().expect("UTF8String");
    assert_eq!(upn.as_str(), "1234567890123456@mil");
}

#[test]
fn a_named_not_after_is_requested_as_is() {
    use std::time::Duration;

    // Five years out: longer than a device certificate's three years, as a CAC's can be.
    let not_after = SystemTime::UNIX_EPOCH + Duration::from_secs(1_950_000_000);
    let request = cert_request(
        Name::from_str("CN=user").expect("name"),
        spki(),
        &[],
        None,
        Some(not_after),
    )
    .expect("request");
    let validity = request.cert_template.validity.expect("validity");
    assert_eq!(
        validity.not_after.expect("notAfter").to_system_time(),
        not_after
    );
}
