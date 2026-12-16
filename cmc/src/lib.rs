//! Just enough [CMC](https://www.rfc-editor.org/rfc/rfc5272) to parse attestations from a TPM-backed virtual smart card and
//! to interact with a Red Hat CA: Full PKI Requests and Responses for enrollment through an RA (CMC status, LRA POP
//! witness) and revocation requests.

#![forbid(unsafe_code)]
#![warn(
    clippy::alloc_instead_of_core,
    clippy::mod_module_files,
    clippy::std_instead_of_alloc,
    clippy::std_instead_of_core,
    clippy::unwrap_used,
    missing_docs,
    rust_2018_idioms,
    unused_lifetimes,
    unused_qualifications
)]
#![doc = include_str!("../README.md")]
use cms::content_info::ContentInfo;
use const_oid::ObjectIdentifier;
use crmf::request::CertReqMsg;
use der::asn1::{GeneralizedTime, OctetString};
use der::{Any, Choice, Enumerated, Sequence, asn1::SetOfVec};
use x509_cert::ext::pkix::CrlReason;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::{
    Certificate, attr::AttributeValue, request::CertReq, spki::SubjectPublicKeyInfoOwned,
};

/// Object identifier used to identify [AIKPub and certificate information](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/2c1dd79f-eb4c-42b6-ac68-703a991edc32).
///
/// ```text
/// id-enrollAikInfo OBJECT IDENTIFIER ::= { iso(1)
///     identified-organization(3) dod(6) internet(1) private(4) enterprise(1)
///     microsoft(311) certsrv(21) 39 }
/// ```
pub const ID_ENROLL_AIK_INFO: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.21.39");

/// The `PKIData` type is defined in [RFC 5272 Section 3.2.1].
///
/// ```text
///  PKIData ::= SEQUENCE {
///      controlSequence    SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
///      reqSequence        SEQUENCE SIZE(0..MAX) OF TaggedRequest,
///      cmsSequence        SEQUENCE SIZE(0..MAX) OF TaggedContentInfo,
///      otherMsgSequence   SEQUENCE SIZE(0..MAX) OF OtherMsg
///  }
/// ```
///
/// [RFC 5272 Section 3.2.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct PkiData {
    pub control_sequence: Vec<TaggedAttribute>,
    pub req_sequence: Vec<TaggedRequest>,
    pub cms_sequence: Vec<TaggedContentInfo>,
    pub other_msg_sequence: Vec<OtherMsg>,
}

/// The `PKIResponse` type is defined in [RFC 5272 Section 3.2.2].
///
/// ```text
///  PKIResponse ::= SEQUENCE {
///      controlSequence   SEQUENCE SIZE(0..MAX) OF TaggedAttribute,
///      cmsSequence       SEQUENCE SIZE(0..MAX) OF TaggedContentInfo,
///      otherMsgSequence  SEQUENCE SIZE(0..MAX) OF OtherMsg
///  }
/// ```
///
/// [RFC 5272 Section 3.2.2]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.2
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct PkiResponse {
    pub control_sequence: Vec<TaggedAttribute>,
    pub cms_sequence: Vec<TaggedContentInfo>,
    pub other_msg_sequence: Vec<OtherMsg>,
}

/// The `BodyPartID` type is defined in [RFC 5272 Section 3.2.2].
///
///```text
/// bodyIdMax INTEGER ::= 4294967295
///
/// BodyPartID ::= INTEGER(0..bodyIdMax)
/// ```
///
/// [RFC 5272 Section 3.2.2]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.2
pub type BodyPartId = u32;

/// The `TaggedAttribute` type is defined in [RFC 5272 Section 3.2.1.1].
///
/// ```text
///  TaggedAttribute ::= SEQUENCE {
///      bodyPartID         BodyPartID,
///      attrType           OBJECT IDENTIFIER,
///      attrValues         SET OF AttributeValue
///  }
/// ```
///
/// [RFC 5272 Section 3.2.1.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct TaggedAttribute {
    pub body_part_id: BodyPartId,
    pub attr_type: ObjectIdentifier,
    pub attr_values: SetOfVec<AttributeValue>,
}

/// The `TaggedRequest` type is defined in [RFC 5272 Section 3.2.1.2].
///
/// ```text
///   TaggedRequest ::= CHOICE {
///       tcr               [0] TaggedCertificationRequest,
///       crm               [1] CertReqMsg,
///       orm               [2] SEQUENCE {
///           bodyPartID            BodyPartID,
///           requestMessageType    OBJECT IDENTIFIER,
///           requestMessageValue   ANY DEFINED BY requestMessageType
///       }
///   }
/// ```
///
/// [RFC 5272 Section 3.2.1.2]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1.2
#[derive(Clone, Debug, PartialEq, Eq, Choice)]
#[allow(missing_docs)]
pub enum TaggedRequest {
    #[asn1(context_specific = "0", tag_mode = "IMPLICIT", constructed = "true")]
    Tcr(Box<TaggedCertificationRequest>),
    #[asn1(context_specific = "1", tag_mode = "IMPLICIT", constructed = "true")]
    Crm(Box<CertReqMsg>),
    #[asn1(context_specific = "2", tag_mode = "IMPLICIT", constructed = "true")]
    Orm(OtherMsg),
}

/// The `TaggedCertificationRequest` type is defined in [RFC 5272 Section 3.2.1.2.1].
///
/// ```text
///   TaggedCertificationRequest ::= SEQUENCE {
///       bodyPartID            BodyPartID,
///       certificationRequest  CertificationRequest
///   }
/// ```
///
/// [RFC 5272 Section 3.2.1.2.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1.2.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct TaggedCertificationRequest {
    pub body_part_id: BodyPartId,
    pub cert_req: CertReq,
}

/// The `TaggedContentInfo` type is defined in [RFC 5272 Section 3.2.1.3].
///
/// ```text
///  TaggedContentInfo ::= SEQUENCE {
///      bodyPartID              BodyPartID,
///      contentInfo             ContentInfo
///  }
/// ```
///
/// [RFC 5272 Section 3.2.1.3]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1.3
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct TaggedContentInfo {
    pub body_part_id: BodyPartId,
    pub content_info: ContentInfo,
}

/// The `OtherMsg` type is defined in [RFC 5272 Section 3.2.1.4].
///
/// ```text
///  OtherMsg ::= SEQUENCE {
///      bodyPartID        BodyPartID,
///      otherMsgType      OBJECT IDENTIFIER,
///      otherMsgValue     ANY DEFINED BY otherMsgType }
/// ```
///
/// [RFC 5272 Section 3.2.1.4]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.1.4
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct OtherMsg {
    pub body_part_id: BodyPartId,
    pub other_msg_type: ObjectIdentifier,
    pub other_msg_value: Any,
}

/// Structure of the value contained in an attribute identified by [ID_ENROLL_AIK_INFO].
///
/// The structure is defined
/// [here](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/2c1dd79f-eb4c-42b6-ac68-703a991edc32?redirectedfrom=MSDN)
/// as follows:
///
/// ```text
/// AttestationIdentityKeyInfo ::= SEQUENCE SIZE (1..2) OF ANY
/// ```
/// This is far too open-ended. The following structure matches the prose associated with the definition
/// above and provides an easier mechanism for working with the contents of the attribute.
///
/// ```text
/// AttestationIdentityKeyInfo ::= SEQUENCE
/// {
///     aikPub SubjectPublicKeyInfo,
///     aikCert Certificate OPTIONAL
/// }
// / ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub struct AttestationIdentityKeyInfo {
    /// Public key portion of an Attestation Identity Key's private/public key pair (AIKPub)
    pub aik_pub: SubjectPublicKeyInfoOwned,
    /// Attestation certificate (AIKCert)
    pub aik_cert: Option<Certificate>,
}

///
/// ```text
/// RevokeRequest ::= SEQUENCE {
///   issuerName      Name,
///   serialNumber    INTEGER,
///   reason          CRLReason,
///   invalidityDate  GeneralizedTime OPTIONAL,
///   sharedSecret    OCTET STRING OPTIONAL,
///   comment         UTF8string OPTIONAL }
/// ```
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct RevokeRequest {
    pub issuer_name: Name,
    pub serial_number: SerialNumber,
    pub reason: CrlReason,
    pub invalidity_date: Option<GeneralizedTime>,
    pub shared_secret: Option<OctetString>,
    pub comment: Option<String>,
}

/// The `CMCStatus` type is defined in [RFC 5272 Section 6.1.4].
///
/// ```text
/// CMCStatus ::= INTEGER {
///     success         (0),
///     failed          (2),
///     pending         (3),
///     noSupport       (4),
///     confirmRequired (5),
///     popRequired     (6),
///     partial         (7)
/// }
/// ```
///
/// [RFC 5272 Section 6.1.4]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.1.4
#[derive(Clone, Copy, Debug, Eq, PartialEq, Enumerated)]
#[asn1(type = "INTEGER")]
#[repr(u32)]
#[allow(missing_docs)]
pub enum CmcStatus {
    Success = 0,
    Failed = 2,
    Pending = 3,
    NoSupport = 4,
    ConfirmRequired = 5,
    PopRequired = 6,
    Partial = 7,
}

/// The `CMCFailInfo` type is defined in [RFC 5272 Section 6.1.4].
///
/// ```text
/// CMCFailInfo ::= INTEGER {
///     badAlg          (0),
///     badMessageCheck (1),
///     badRequest      (2),
///     badTime         (3),
///     badCertId       (4),
///     unsupportedExt  (5),
///     mustArchiveKeys (6),
///     badIdentity     (7),
///     popRequired     (8),
///     popFailed       (9),
///     noKeyReuse      (10),
///     internalCAError (11),
///     tryLater        (12),
///     authDataFail    (13)
/// }
/// ```
///
/// [RFC 5272 Section 6.1.4]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.1.4
#[derive(Clone, Copy, Debug, Eq, PartialEq, Enumerated)]
#[asn1(type = "INTEGER")]
#[repr(u32)]
#[allow(missing_docs)]
pub enum CmcFailInfo {
    BadAlg = 0,
    BadMessageCheck = 1,
    BadRequest = 2,
    BadTime = 3,
    BadCertId = 4,
    UnsupportedExt = 5,
    MustArchiveKeys = 6,
    BadIdentity = 7,
    PopRequired = 8,
    PopFailed = 9,
    NoKeyReuse = 10,
    InternalCaError = 11,
    TryLater = 12,
    AuthDataFail = 13,
}

/// The `BodyPartReference` type is defined in [RFC 5272 Section 3.2.2].
///
/// ```text
/// BodyPartReference ::= CHOICE {
///     bodyPartID       BodyPartID,
///     bodyPartPath     BodyPartPath
/// }
///
/// BodyPartPath ::= SEQUENCE SIZE (1..MAX) OF BodyPartID
/// ```
///
/// [RFC 5272 Section 3.2.2]: https://datatracker.ietf.org/doc/html/rfc5272#section-3.2.2
#[derive(Clone, Debug, Eq, PartialEq, Choice)]
#[allow(missing_docs)]
pub enum BodyPartReference {
    BodyPartId(BodyPartId),
    BodyPartPath(Vec<BodyPartId>),
}

/// The `CMCStatusInfoV2` type is defined in [RFC 5272 Section 6.1.1].
///
/// ```text
/// CMCStatusInfoV2 ::= SEQUENCE {
///     cMCStatus             CMCStatus,
///     bodyList              SEQUENCE SIZE (1..MAX) OF BodyPartReference,
///     statusString          UTF8String OPTIONAL,
///     otherStatusInfo       OtherStatusInfo OPTIONAL
/// }
///
/// OtherStatusInfo ::= CHOICE {
///     failInfo              CMCFailInfo,
///     pendInfo              PendInfo,
///     extendedFailInfo      ExtendedFailInfo
/// }
/// ```
///
/// `pendInfo` and `extendedFailInfo` are both untagged SEQUENCEs, so `OtherStatusInfo` is not a
/// CHOICE `der` can derive. It is kept as [`Any`]; [`CmcStatusInfoV2::fail_info`],
/// [`CmcStatusInfoV2::pend_info`] and [`CmcStatusInfoV2::extended_fail_info`] read it.
///
/// [RFC 5272 Section 6.1.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.1.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct CmcStatusInfoV2 {
    pub cmc_status: CmcStatus,
    pub body_list: Vec<BodyPartReference>,
    pub status_string: Option<String>,
    pub other_status_info: Option<Any>,
}

impl CmcStatusInfoV2 {
    /// The `failInfo` alternative of `otherStatusInfo`, when that is what it holds.
    pub fn fail_info(&self) -> Option<CmcFailInfo> {
        self.other_status_info.as_ref()?.decode_as().ok()
    }

    /// The `pendInfo` alternative of `otherStatusInfo`, when that is what it holds.
    pub fn pend_info(&self) -> Option<PendInfo> {
        self.other_status_info.as_ref()?.decode_as().ok()
    }

    /// The `extendedFailInfo` alternative of `otherStatusInfo`, when that is what it holds.
    pub fn extended_fail_info(&self) -> Option<ExtendedFailInfo> {
        self.other_status_info.as_ref()?.decode_as().ok()
    }
}

/// The `PendInfo` type is defined in [RFC 5272 Section 6.1.1].
///
/// ```text
/// PendInfo ::= SEQUENCE {
///     pendToken        OCTET STRING,
///     pendTime         GeneralizedTime
/// }
/// ```
///
/// [RFC 5272 Section 6.1.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.1.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct PendInfo {
    pub pend_token: OctetString,
    pub pend_time: GeneralizedTime,
}

/// The `ExtendedFailInfo` type is defined in [RFC 5272 Section 6.1.1].
///
/// ```text
/// ExtendedFailInfo ::= SEQUENCE {
///     failInfoOID            OBJECT IDENTIFIER,
///     failInfoValue          ANY DEFINED BY failInfoOID
/// }
/// ```
///
/// [RFC 5272 Section 6.1.1]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.1.1
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct ExtendedFailInfo {
    pub fail_info_oid: ObjectIdentifier,
    pub fail_info_value: Any,
}

/// The `LraPopWitness` type is defined in [RFC 5272 Section 6.7].
///
/// ```text
/// LraPopWitness ::= SEQUENCE {
///     pkiDataBodyid   BodyPartID,
///     bodyIds         SEQUENCE OF BodyPartID
/// }
/// ```
///
/// [RFC 5272 Section 6.7]: https://datatracker.ietf.org/doc/html/rfc5272#section-6.7
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
#[allow(missing_docs)]
pub struct LraPopWitness {
    pub pki_data_body_id: BodyPartId,
    pub body_ids: Vec<BodyPartId>,
}
