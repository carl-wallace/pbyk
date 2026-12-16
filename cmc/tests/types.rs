//! Encoding and decoding of the CMC types the RA and its clients exchange.

use const_oid::{
    ObjectIdentifier,
    db::rfc5912::{ID_CMC_LRA_POP_WITNESS, ID_CMC_STATUS_INFO_V_2},
};
use crmf::request::CertReqMsg;
use crmf::request::CertRequest;
use crmf::request::CertTemplate;
use der::Any;
use der::Decode;
use der::Encode;
use der::asn1::GeneralizedTime;
use der::asn1::Int;
use der::asn1::Null;
use der::asn1::OctetString;
use der::asn1::SetOfVec;

use cmc::BodyPartReference;
use cmc::CmcFailInfo;
use cmc::CmcStatus;
use cmc::CmcStatusInfoV2;
use cmc::LraPopWitness;
use cmc::OtherMsg;
use cmc::PendInfo;
use cmc::PkiData;
use cmc::PkiResponse;
use cmc::TaggedAttribute;
use cmc::TaggedRequest;

fn empty_cert_req_msg() -> CertReqMsg {
    CertReqMsg {
        cert_req: CertRequest {
            cert_req_id: Int::new(&[1]).expect("certReqId"),
            cert_template: CertTemplate {
                version: None,
                serial_number: None,
                signature: None,
                issuer: None,
                validity: None,
                subject: None,
                subject_public_key_info: None,
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: None,
            },
            controls: None,
        },
        popo: None,
        reg_info: None,
    }
}

fn status_attribute(info: &CmcStatusInfoV2) -> TaggedAttribute {
    let mut attr_values = SetOfVec::new();
    attr_values
        .insert(Any::encode_from(info).expect("encode status"))
        .expect("insert status");
    TaggedAttribute {
        body_part_id: 1,
        attr_type: ID_CMC_STATUS_INFO_V_2,
        attr_values,
    }
}

#[test]
fn tagged_request_alternatives_have_distinct_tags() {
    let crm = TaggedRequest::Crm(Box::new(empty_cert_req_msg()));
    let orm = TaggedRequest::Orm(OtherMsg {
        body_part_id: 2,
        other_msg_type: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37623.99"),
        other_msg_value: Any::from(Null),
    });

    let crm_der = crm.to_der().expect("encode crm");
    let orm_der = orm.to_der().expect("encode orm");
    assert_eq!(crm_der[0], 0xA1, "crm is [1] constructed");
    assert_eq!(orm_der[0], 0xA2, "orm is [2] constructed");

    assert_eq!(TaggedRequest::from_der(&crm_der).expect("decode crm"), crm);
    assert_eq!(TaggedRequest::from_der(&orm_der).expect("decode orm"), orm);
}

#[test]
fn pki_data_with_crm_round_trips() {
    let witness = LraPopWitness {
        pki_data_body_id: 0,
        body_ids: vec![1],
    };
    let mut attr_values = SetOfVec::new();
    attr_values
        .insert(Any::encode_from(&witness).expect("encode witness"))
        .expect("insert witness");
    let pki_data = PkiData {
        control_sequence: vec![TaggedAttribute {
            body_part_id: 1,
            attr_type: ID_CMC_LRA_POP_WITNESS,
            attr_values,
        }],
        req_sequence: vec![TaggedRequest::Crm(Box::new(empty_cert_req_msg()))],
        cms_sequence: vec![],
        other_msg_sequence: vec![],
    };
    let der = pki_data.to_der().expect("encode PKIData");
    assert_eq!(PkiData::from_der(&der).expect("decode PKIData"), pki_data);
}

#[test]
fn lra_pop_witness_encoding() {
    // LraPopWitness { pkiDataBodyid 0, bodyIds { 1 } }, as Dogtag's CMCRequest writes it
    let witness = LraPopWitness {
        pki_data_body_id: 0,
        body_ids: vec![1],
    };
    let expected = [0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x01];
    assert_eq!(witness.to_der().expect("encode witness"), expected);
    assert_eq!(LraPopWitness::from_der(&expected).expect("decode"), witness);
}

#[test]
fn failed_status_with_fail_info_round_trips() {
    let info = CmcStatusInfoV2 {
        cmc_status: CmcStatus::Failed,
        body_list: vec![BodyPartReference::BodyPartId(1)],
        status_string: Some("Invalid Credential.".to_string()),
        other_status_info: Some(Any::encode_from(&CmcFailInfo::BadRequest).expect("failInfo")),
    };
    let response = PkiResponse {
        control_sequence: vec![status_attribute(&info)],
        cms_sequence: vec![],
        other_msg_sequence: vec![],
    };
    let der = response.to_der().expect("encode PKIResponse");
    let decoded = PkiResponse::from_der(&der).expect("decode PKIResponse");
    assert_eq!(decoded, response);

    let value = decoded.control_sequence[0]
        .attr_values
        .iter()
        .next()
        .expect("status value");
    let decoded_info: CmcStatusInfoV2 = value.decode_as().expect("decode status");
    assert_eq!(decoded_info, info);
    assert_eq!(decoded_info.fail_info(), Some(CmcFailInfo::BadRequest));
    assert_eq!(decoded_info.pend_info(), None);
    assert_eq!(decoded_info.extended_fail_info(), None);
}

#[test]
fn pending_status_with_pend_info_and_body_part_path() {
    let pend = PendInfo {
        pend_token: OctetString::new(vec![1, 2, 3]).expect("token"),
        pend_time: GeneralizedTime::from_unix_duration(core::time::Duration::from_secs(
            1_800_000_000,
        ))
        .expect("time"),
    };
    let info = CmcStatusInfoV2 {
        cmc_status: CmcStatus::Pending,
        body_list: vec![BodyPartReference::BodyPartPath(vec![1, 2])],
        status_string: None,
        other_status_info: Some(Any::encode_from(&pend).expect("pendInfo")),
    };
    let der = info.to_der().expect("encode status");
    let decoded = CmcStatusInfoV2::from_der(&der).expect("decode status");
    assert_eq!(decoded, info);
    assert_eq!(decoded.pend_info(), Some(pend));
    assert_eq!(decoded.fail_info(), None);
}

#[test]
fn success_status_without_other_info() {
    // CMCStatusInfoV2 { success, { 1 } }
    let der = [0x30, 0x08, 0x02, 0x01, 0x00, 0x30, 0x03, 0x02, 0x01, 0x01];
    let info = CmcStatusInfoV2::from_der(&der).expect("decode status");
    assert_eq!(info.cmc_status, CmcStatus::Success);
    assert_eq!(info.body_list, vec![BodyPartReference::BodyPartId(1)]);
    assert_eq!(info.status_string, None);
    assert_eq!(info.fail_info(), None);
}
