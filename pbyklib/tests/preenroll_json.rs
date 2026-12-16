//! The pre-enroll JSON: the post-quantum fields appear only when there are post-quantum keys, so
//! a pre-enroll without them is sent exactly as before.

use pbyklib::ota::data::Preenroll;

fn preenroll() -> Preenroll {
    Preenroll {
        uuid: "uuid".to_string(),
        edipi: "1234567890".to_string(),
        serial: "12345678".to_string(),
        certificate: "Y2VydA==".to_string(),
        otp: "12345678".to_string(),
        device_type: "Yubikey".to_string(),
        os: "5.7.1".to_string(),
        product: "YubiKey 5 NFC".to_string(),
        yubikey_attestation: "YXR0".to_string(),
        version: "5.7.1".to_string(),
        ..Preenroll::default()
    }
}

#[test]
fn a_classic_preenroll_has_no_kem_fields() {
    let json = serde_json::to_value(preenroll()).expect("serialize");
    let object = json.as_object().expect("an object");
    assert!(!object.contains_key("kem_certificate"));
    assert!(!object.contains_key("yubikey_attestation_kem"));
}

#[test]
fn a_pqc_preenroll_has_both_kem_fields() {
    let pqc = Preenroll {
        kem_certificate: Some("a2Vt".to_string()),
        yubikey_attestation_kem: Some("YXR0a2Vt".to_string()),
        ..preenroll()
    };
    let json = serde_json::to_value(pqc).expect("serialize");
    assert_eq!(json["kem_certificate"], "a2Vt");
    assert_eq!(json["yubikey_attestation_kem"], "YXR0a2Vt");
}
