//! Common ocsp components

use asn1_der::{typed::Sequence, DerObject};
use tracing::{error, trace};

use crate::common::asn1::{
    Oid, TryIntoSequence, ASN1_BOOLEAN, ASN1_ENUMERATED, ASN1_EXPLICIT_0, ASN1_EXPLICIT_1,
    ASN1_EXPLICIT_2, ASN1_GENERALIZED_TIME, ASN1_IA5STRING, ASN1_INTEGER, ASN1_NULL, ASN1_OCTET,
    ASN1_OID,
};
use crate::{err::OcspError, oid::*};

use super::asn1::{asn1_encode_explicit, asn1_encode_length, asn1_encode_octet, ASN1_SEQUENCE};
use crate::common::asn1::Bytes;

/// OCSP extension with internal id
#[derive(Debug, Clone)]
pub struct OcspExtI {
    /// internal id of extension, see const in [crate::oid]
    pub id: usize,
    /// extension variant
    pub ext: OcspExt,
    /// whether the extension is critical, the RFC 5280 boolean, which defaults
    /// to false
    pub critical: bool,
}

impl OcspExtI {
    /// parse ocsp extension  
    /// raw is a sequence of multiple extensions  
    /// remove explicit and implicit tags first
    pub fn parse(raw: &[u8]) -> Result<Vec<Self>, OcspError> {
        trace!("Parsing extension list");

        let mut r: Vec<OcspExtI> = Vec::new();

        let list = raw.try_into()?;
        for i in 0..list.len() {
            let ext = list.get(i).map_err(OcspError::Asn1DecodingError)?;
            let (id, critical, ext) = OcspExt::parse_oneext(ext.raw())?;
            r.push(OcspExtI { id, ext, critical });
        }

        trace!("{} extensions successfully decoded", r.len());
        Ok(r)
    }

    /// encode the extension to ASN.1 DER, writing its critical flag
    ///
    /// the extension is wrapped in the RFC 5280 extension envelope, a sequence of the
    /// extension oid, the critical boolean and the extnValue octet string, which holds
    /// the der of the extension syntax. The boolean is only written when the extension
    /// is critical, since false is its default. The oid comes from the variant rather
    /// than from the id field, so the encoding always matches the syntax
    pub fn to_der(&self) -> Result<Bytes, OcspError> {
        let ext_id = self.ext.oid_id();
        let value = self.ext.value_der()?;
        if self.critical {
            trace!("Encoding critical extension {}", ext_id);
        } else {
            trace!("Encoding extension {}", ext_id);
        }

        ext_envelope(ext_id, self.critical, &value)
    }

    /// encode a list of extensions, wrapped in explicit tag
    pub fn list_to_der(ext_list: &[OcspExtI], exp_tag: u8) -> Result<Bytes, OcspError> {
        trace!("Encoding {} ext, with tag {:02x?}", ext_list.len(), exp_tag);
        trace!("Ext list: {:?}", ext_list);

        // in req and resp, extensions are labelled either 0, 1, 2
        match exp_tag {
            ASN1_EXPLICIT_0 | ASN1_EXPLICIT_1 | ASN1_EXPLICIT_2 => {}
            _ => {
                return Err(OcspError::OcspUndefinedTagging);
            }
        }

        let mut v = vec![];
        for e in ext_list {
            v.extend(e.to_der()?)
        }

        let len = asn1_encode_length(v.len())?;
        let mut r = vec![ASN1_SEQUENCE];
        r.extend(len);
        r.extend(v);

        let mut exp = vec![exp_tag];
        let len = asn1_encode_length(r.len())?;
        exp.extend(len);
        exp.extend(r);

        trace!("Ext list successfully encoded");
        Ok(exp)
    }
}

/// RFC 6960 4.4 OCSP extensions
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcspExt {
    /// 4.4.1
    Nonce {
        /// nonce value
        nonce: Bytes,
    },
    /// 4.4.2  
    CrlRef {
        /// EXPLICIT 0 IA5String OPTIONAL
        url: Option<Bytes>,
        /// EXPLICIT 1 INTEGER OPTIONAL
        num: Option<Bytes>,
        /// EXPLICIT 2 GeneralizedTime OPTIONAL
        time: Option<Bytes>,
    },
    /// 4.4.3
    RespTypes {
        /// oids of the response types the requestor accepts,
        /// each in oid content byte form, eg. id-pkix-ocsp-basic
        oids: Vec<Bytes>,
    },
    /// 4.4.4
    ArchiveCutoff {
        /// the cutoff date in GeneralizedTime der
        time: Bytes,
    },
    /// 4.4.5
    /// crl entry extension, reason code, see RFC 5280 section 5.3
    CrlReasonCode {
        /// the reason code in enumerated der
        reason: Bytes,
    },
    /// 4.4.5
    /// crl entry extension, invalidity date, see RFC 5280 section 5.3
    InvalidDate {
        /// the invalidity date in GeneralizedTime der
        time: Bytes,
    },
    /// 4.4.6
    /// the value is kept in der, this crate does not model X.509 names
    ServiceLocator {
        /// the service locator in sequence der
        locator: Bytes,
    },
    /// 4.4.7
    /// the value is kept in der, this crate cannot represent an arbitrary
    /// algorithm identifier
    PrefSigAlgs {
        /// the preferred signature algorithms in sequence der
        algs: Bytes,
    },
    /// 4.4.8
    // SHALL be NULL per RFC 6960
    ExtRevocation,
}

impl OcspExt {
    /// pass in each sequence of extension, return the internal id, the critical
    /// flag and the OcspExt
    fn parse_oneext(oneext: &[u8]) -> Result<(usize, bool, Self), OcspError> {
        trace!("Parsing single extension {}", hex::encode(oneext));
        let oneext = oneext.try_into()?;

        let oid = oneext.get(0).map_err(OcspError::Asn1DecodingError)?;
        if oid.tag() != ASN1_OID {
            return Err(OcspError::Asn1MismatchError("OID"));
        }
        let val = oid.value();
        // translate oid
        let ext_id = match b2i_oid(val) {
            None => return Err(OcspError::Asn1OidUnknown),
            Some(v) => v,
        };

        // every extension syntax is carried in the extnValue octet string, which may
        // be preceded by the optional critical boolean
        let (critical, value) = extn_value(&oneext)?;

        let r = match ext_id {
            OCSP_EXT_NONCE_ID => {
                trace!("Found nonce extension");
                OcspExt::Nonce { nonce: value }
            }
            OCSP_EXT_CRLREF_ID => {
                trace!("Found crlref extension");
                let crl_id = value.try_into()?;
                let mut url = None;
                let mut num = None;
                let mut time = None;
                for i in 0..crl_id.len() {
                    let tmp = crl_id.get(i).map_err(OcspError::Asn1DecodingError)?;
                    let val = match tmp.tag() {
                        ASN1_EXPLICIT_0..=ASN1_EXPLICIT_2 => tmp.value(),
                        _ => return Err(OcspError::Asn1MismatchError("Ext CrlRef")),
                    };
                    match tmp.tag() {
                        ASN1_EXPLICIT_0 => {
                            let val =
                                DerObject::decode(val).map_err(OcspError::Asn1DecodingError)?;
                            url = Some(val.value().to_vec());
                        }
                        ASN1_EXPLICIT_1 => {
                            let val =
                                DerObject::decode(val).map_err(OcspError::Asn1DecodingError)?;
                            num = Some(val.value().to_vec());
                        }
                        ASN1_EXPLICIT_2 => {
                            let val =
                                DerObject::decode(val).map_err(OcspError::Asn1DecodingError)?;
                            time = Some(val.value().to_vec());
                        }
                        _ => return Err(OcspError::Asn1MismatchError("Ext CrlRef EXP tag")),
                    }
                }

                OcspExt::CrlRef { url, num, time }
            }
            OCSP_EXT_RESP_TYPE_ID => {
                trace!("Found acceptable response types extension");
                let list = value.try_into()?;
                let mut oids = Vec::with_capacity(list.len());
                for k in 0..list.len() {
                    let o = list.get(k).map_err(OcspError::Asn1DecodingError)?;
                    if o.tag() != ASN1_OID {
                        error!("Provided response type has tag {}, expecting 0x06", o.tag());
                        return Err(OcspError::Asn1MismatchError("Ext Resp Types"));
                    }
                    oids.push(o.value().to_vec());
                }

                OcspExt::RespTypes { oids }
            }
            OCSP_EXT_ARCHIVE_CUTOFF_ID => {
                trace!("Found archive cutoff extension");
                check_tag(&value, ASN1_GENERALIZED_TIME, "Ext Archive Cutoff")?;
                OcspExt::ArchiveCutoff { time: value }
            }
            OCSP_EXT_CRL_REASON_ID => {
                trace!("Found crl reason extension");
                check_tag(&value, ASN1_ENUMERATED, "Ext Crl Reason")?;
                OcspExt::CrlReasonCode { reason: value }
            }
            OCSP_EXT_INVALID_DATE_ID => {
                trace!("Found invalid date extension");
                check_tag(&value, ASN1_GENERALIZED_TIME, "Ext Invalid Date")?;
                OcspExt::InvalidDate { time: value }
            }
            OCSP_EXT_SERVICE_LOCATOR_ID => {
                trace!("Found service locator extension");
                check_tag(&value, ASN1_SEQUENCE, "Ext Service Locator")?;
                OcspExt::ServiceLocator { locator: value }
            }
            OCSP_EXT_PREF_SIG_ALGS_ID => {
                trace!("Found preferred signature algorithms extension");
                check_tag(&value, ASN1_SEQUENCE, "Ext Pref Sig Algs")?;
                OcspExt::PrefSigAlgs { algs: value }
            }
            OCSP_EXT_EXTENDED_REVOKE_ID => {
                trace!("Found extended revoke extension");
                // RFC 6960 section 4.4.8, the syntax SHALL be NULL
                check_tag(&value, ASN1_NULL, "Ext Extended Revoke")?;
                OcspExt::ExtRevocation
            }
            _ => return Err(OcspError::OcspExtUnknown),
        };

        trace!("One extension successfully decoded");
        Ok((ext_id, critical, r))
    }

    /// the internal oid id of the extension syntax
    fn oid_id(&self) -> usize {
        match self {
            OcspExt::Nonce { .. } => OCSP_EXT_NONCE_ID,
            OcspExt::CrlRef { .. } => OCSP_EXT_CRLREF_ID,
            OcspExt::RespTypes { .. } => OCSP_EXT_RESP_TYPE_ID,
            OcspExt::ArchiveCutoff { .. } => OCSP_EXT_ARCHIVE_CUTOFF_ID,
            OcspExt::CrlReasonCode { .. } => OCSP_EXT_CRL_REASON_ID,
            OcspExt::InvalidDate { .. } => OCSP_EXT_INVALID_DATE_ID,
            OcspExt::ServiceLocator { .. } => OCSP_EXT_SERVICE_LOCATOR_ID,
            OcspExt::PrefSigAlgs { .. } => OCSP_EXT_PREF_SIG_ALGS_ID,
            OcspExt::ExtRevocation => OCSP_EXT_EXTENDED_REVOKE_ID,
        }
    }

    /// the der of the extension syntax, as carried inside the extnValue octet string
    fn value_der(&self) -> Result<Bytes, OcspError> {
        Ok(match self {
            OcspExt::Nonce { nonce } => {
                trace!("Encoding nonce extension");
                nonce.clone()
            }
            OcspExt::CrlRef { url, num, time } => {
                trace!("Encoding crl ref extension");
                crl_ref_to_der(url, num, time)?
            }
            OcspExt::RespTypes { oids } => {
                trace!("Encoding acceptable response types extension");
                oid_seq_to_der(oids)?
            }
            OcspExt::ArchiveCutoff { time } => {
                trace!("Encoding archive cutoff extension");
                time.clone()
            }
            OcspExt::CrlReasonCode { reason } => {
                trace!("Encoding crl reason extension");
                reason.clone()
            }
            OcspExt::InvalidDate { time } => {
                trace!("Encoding invalid date extension");
                time.clone()
            }
            OcspExt::ServiceLocator { locator } => {
                trace!("Encoding service locator extension");
                locator.clone()
            }
            OcspExt::PrefSigAlgs { algs } => {
                trace!("Encoding preferred signature algorithms extension");
                algs.clone()
            }
            OcspExt::ExtRevocation => {
                trace!("Encoding extended revocation");
                // SHALL be NULL per RFC 6960 section 4.4.8
                vec![ASN1_NULL, 0x00]
            }
        })
    }

    /// encode one extension to ASN.1 DER, as not critical
    ///
    /// use [OcspExtI::to_der] to write out the critical boolean as well
    pub fn to_der(&self) -> Result<Bytes, OcspError> {
        ext_envelope(self.oid_id(), false, &self.value_der()?)
    }
}

/// extract the critical flag and the extnValue contents of an extension, which
/// is the der of the extension syntax
fn extn_value(oneext: &Sequence<'_>) -> Result<(bool, Bytes), OcspError> {
    let mut critical = false;
    for i in 1..oneext.len() {
        let item = oneext.get(i).map_err(OcspError::Asn1DecodingError)?;
        match item.tag() {
            ASN1_BOOLEAN => {
                // der spells true as a single 0xff byte, any other non zero byte is
                // tolerated as true
                critical = item.value().first().is_some_and(|b| *b != 0);
            }
            ASN1_OCTET => return Ok((critical, item.value().to_vec())),
            _ => {
                error!("Provided extension value has tag {}", item.tag());
                return Err(OcspError::Asn1MismatchError("Extn Value"));
            }
        }
    }

    error!("Provided extension contains no extnValue");
    Err(OcspError::Asn1LengthError("Extn Value"))
}

/// verify the tag of the value carried inside the extnValue octet string
fn check_tag(value: &[u8], tag: u8, name: &'static str) -> Result<(), OcspError> {
    let obj = DerObject::decode(value).map_err(OcspError::Asn1DecodingError)?;
    if obj.tag() != tag {
        error!(
            "Provided {} value has tag {}, expecting {:#04x}",
            name,
            obj.tag(),
            tag
        );
        return Err(OcspError::Asn1MismatchError(name));
    }

    Ok(())
}

/// build the RFC 5280 extension envelope, a sequence of the extension oid, the
/// critical boolean and the extnValue octet string wrapping the given syntax der
fn ext_envelope(ext_id: usize, critical: bool, value: &[u8]) -> Result<Bytes, OcspError> {
    let mut body = Oid { index: ext_id }.to_der_raw()?;
    if critical {
        body.extend(&[ASN1_BOOLEAN, 0x01, 0xff]);
    }
    body.extend(asn1_encode_octet(value)?);

    let len = asn1_encode_length(body.len())?;
    let mut tlv = vec![ASN1_SEQUENCE];
    tlv.extend(len);
    tlv.extend(body);
    trace!("Extension successfully encoded");
    Ok(tlv)
}

/// build the CrlID value of RFC 6960 section 4.4.2, a sequence of crlUrl
/// explicit 0 IA5String OPTIONAL, crlNum explicit 1 INTEGER OPTIONAL and
/// crlTime explicit 2 GeneralizedTime OPTIONAL
fn crl_ref_to_der(
    url: &Option<Bytes>,
    num: &Option<Bytes>,
    time: &Option<Bytes>,
) -> Result<Bytes, OcspError> {
    let mut body = vec![];
    if let Some(url) = url {
        body.extend(asn1_encode_explicit(ASN1_EXPLICIT_0, ASN1_IA5STRING, url)?);
    }
    if let Some(num) = num {
        body.extend(asn1_encode_explicit(ASN1_EXPLICIT_1, ASN1_INTEGER, num)?);
    }
    if let Some(time) = time {
        body.extend(asn1_encode_explicit(
            ASN1_EXPLICIT_2,
            ASN1_GENERALIZED_TIME,
            time,
        )?);
    }

    let len = asn1_encode_length(body.len())?;
    let mut tlv = vec![ASN1_SEQUENCE];
    tlv.extend(len);
    tlv.extend(body);
    Ok(tlv)
}

/// build a sequence of object identifiers out of raw oid content bytes
fn oid_seq_to_der(oids: &[Bytes]) -> Result<Bytes, OcspError> {
    let mut body = vec![];
    for oid in oids {
        let len = asn1_encode_length(oid.len())?;
        body.push(ASN1_OID);
        body.extend(len);
        body.extend(oid);
    }

    let len = asn1_encode_length(body.len())?;
    let mut tlv = vec![ASN1_SEQUENCE];
    tlv.extend(len);
    tlv.extend(body);
    Ok(tlv)
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::common::asn1::GeneralizedTime;

    /// test ext list to ASN.1 DER
    #[test]
    fn list_nonce_to_der() {
        let nonce = OcspExt::Nonce {
            nonce: vec![
                0x04, 0x10, 0x5E, 0x7A, 0x74, 0xE5, 0x1C, 0x86, 0x1A, 0x3F, 0x79, 0x45, 0x46, 0x58,
                0xBB, 0x09, 0x02, 0x44,
            ],
        };
        let nonce = OcspExtI {
            id: OCSP_EXT_NONCE_ID,
            ext: nonce,
            critical: false,
        };
        let list = [nonce];
        let v = OcspExtI::list_to_der(&list, ASN1_EXPLICIT_2).unwrap();
        let c = vec![
            0xa2, 0x23, 0x30, 0x21, 0x30, 0x1f, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07,
            0x30, 0x01, 0x02, 0x04, 0x12, 0x04, 0x10, 0x5E, 0x7A, 0x74, 0xE5, 0x1C, 0x86, 0x1A,
            0x3F, 0x79, 0x45, 0x46, 0x58, 0xBB, 0x09, 0x02, 0x44,
        ];

        assert_eq!(c, v);
    }

    /// test nonce to ASN.1 DER
    #[test]
    fn nonce_to_der() {
        let nonce = OcspExt::Nonce {
            nonce: vec![
                0x04, 0x10, 0x5E, 0x7A, 0x74, 0xE5, 0x1C, 0x86, 0x1A, 0x3F, 0x79, 0x45, 0x46, 0x58,
                0xBB, 0x09, 0x02, 0x44,
            ],
        };

        let v = nonce.to_der().unwrap();
        let c = vec![
            0x30, 0x1f, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x02, 0x04,
            0x12, 0x04, 0x10, 0x5E, 0x7A, 0x74, 0xE5, 0x1C, 0x86, 0x1A, 0x3F, 0x79, 0x45, 0x46,
            0x58, 0xBB, 0x09, 0x02, 0x44,
        ];

        assert_eq!(c, v);
    }

    /// extended revoke parses back from what this crate encodes
    #[test]
    fn ext_revocation_round_trip() {
        let der = OcspExt::ExtRevocation.to_der().unwrap();
        let (id, critical, ext) = OcspExt::parse_oneext(&der[..]).unwrap();

        assert_eq!(id, OCSP_EXT_EXTENDED_REVOKE_ID);
        assert!(!critical);
        assert!(matches!(ext, OcspExt::ExtRevocation));
    }

    /// extended revoke carried in the extnValue octet string, without and with the
    /// critical flag
    #[test]
    fn ext_revocation_parse() {
        // SEQUENCE { OID, OCTET STRING { NULL } }
        let wrapped = hex::decode("300f06092b060105050730010904020500").unwrap();
        // SEQUENCE { OID, BOOLEAN TRUE, OCTET STRING { NULL } }
        let critical = hex::decode("301206092b06010505073001090101ff04020500").unwrap();

        for ext in &[wrapped, critical] {
            let (id, _, parsed) = OcspExt::parse_oneext(ext).unwrap();
            assert_eq!(id, OCSP_EXT_EXTENDED_REVOKE_ID);
            assert!(matches!(parsed, OcspExt::ExtRevocation));
        }
    }

    /// extended revoke value must be NULL
    #[test]
    #[should_panic]
    fn ext_revocation_parse_err() {
        // SEQUENCE { OID, OCTET STRING { INTEGER } }
        let bad = hex::decode("301006092b060105050730010904030201ff").unwrap();
        let _ = OcspExt::parse_oneext(&bad[..]).unwrap();
    }

    /// the NULL of the extended revoke extension goes inside the extnValue octet
    /// string, as required by the RFC 5280 extension envelope
    #[test]
    fn ext_revocation_to_der() {
        let ext_rev = OcspExt::ExtRevocation;
        let v = ext_rev.to_der().unwrap();
        let c = vec![
            0x30, 0x0F, 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x09, 0x04,
            0x02, 0x05, 0x00,
        ];

        assert_eq!(c, v);
    }
    /// every extension survives an encode and parse cycle
    #[test]
    fn extensions_round_trip() {
        let gt = GeneralizedTime::new(2021, 1, 12, 3, 26, 43)
            .unwrap()
            .to_der_utc()
            .unwrap();
        let seq = vec![0x30, 0x02, 0x05, 0x00];

        let exts = vec![
            OcspExt::Nonce {
                nonce: vec![0x04, 0x02, 0x01, 0x02],
            },
            OcspExt::CrlRef {
                url: Some(b"http://example.com/crl".to_vec()),
                num: Some(vec![0x01]),
                time: Some(b"20210112032643Z".to_vec()),
            },
            OcspExt::RespTypes {
                oids: vec![vec![0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01]],
            },
            OcspExt::ArchiveCutoff { time: gt.clone() },
            OcspExt::CrlReasonCode {
                reason: vec![0x0a, 0x01, 0x03],
            },
            OcspExt::InvalidDate { time: gt },
            OcspExt::ServiceLocator {
                locator: seq.clone(),
            },
            OcspExt::PrefSigAlgs { algs: seq },
            OcspExt::ExtRevocation,
        ];

        for ext in exts {
            let der = ext.to_der().unwrap();
            let (_, _, parsed) = OcspExt::parse_oneext(&der[..]).unwrap();
            assert_eq!(ext, parsed, "{}", hex::encode(&der));
        }
    }

    /// the archive cutoff envelope, RFC 6960 section 4.4.4
    #[test]
    fn archive_cutoff_to_der() {
        let ext = OcspExt::ArchiveCutoff {
            time: GeneralizedTime::new(2021, 1, 12, 3, 26, 43)
                .unwrap()
                .to_der_utc()
                .unwrap(),
        };
        let v = ext.to_der().unwrap();
        let mut c = vec![
            0x30, 0x1e, 0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x06, 0x04,
            0x11, 0x18, 0x0f,
        ];
        c.extend(b"20210112032643Z");

        assert_eq!(c, v);
    }

    /// the crl reason envelope also proves the der bytes of the 2.5.29.21 oid
    #[test]
    fn crl_reason_to_der() {
        let ext = OcspExt::CrlReasonCode {
            reason: vec![0x0a, 0x01, 0x03],
        };
        let v = ext.to_der().unwrap();
        let c = vec![
            0x30, 0x0a, 0x06, 0x03, 0x55, 0x1d, 0x15, 0x04, 0x03, 0x0a, 0x01, 0x03,
        ];

        assert_eq!(c, v);
    }

    /// an extension flagged critical still parses, the boolean sits between the
    /// oid and the extnValue
    #[test]
    fn parse_critical_nonce() {
        // SEQUENCE { OID, BOOLEAN TRUE, OCTET STRING { OCTET STRING } }
        let der =
            hex::decode("302206092b06010505073001020101ff0412041000000000000000000000000000000000")
                .unwrap();
        let (id, critical, ext) = OcspExt::parse_oneext(&der[..]).unwrap();

        let mut nonce = vec![0x04, 0x10];
        nonce.extend(vec![0u8; 16]);
        assert_eq!(id, OCSP_EXT_NONCE_ID);
        assert!(critical);
        assert_eq!(ext, OcspExt::Nonce { nonce });
    }

    /// a value that does not match the extension syntax is rejected
    #[test]
    #[should_panic]
    fn parse_wrong_value_tag() {
        // SEQUENCE { OID id-pkix-ocsp-archive-cutoff, OCTET STRING { INTEGER } }
        let der = hex::decode("301206092b060105050730010604050203010203").unwrap();
        let _ = OcspExt::parse_oneext(&der[..]).unwrap();
    }

    /// a critical extension is written back out with its boolean, and reading it
    /// back keeps the flag
    #[test]
    fn critical_round_trip() {
        let ext = OcspExtI {
            id: OCSP_EXT_ARCHIVE_CUTOFF_ID,
            ext: OcspExt::ArchiveCutoff {
                time: GeneralizedTime::new(2021, 1, 12, 3, 26, 43)
                    .unwrap()
                    .to_der_utc()
                    .unwrap(),
            },
            critical: true,
        };
        let der = ext.to_der().unwrap();

        // the boolean sits between the oid and the extnValue, per RFC 5280
        assert_eq!(
            &der[2..13],
            &[0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x06]
        );
        assert_eq!(&der[13..16], &[0x01, 0x01, 0xff]);
        // the syntax on its own is encoded as not critical
        assert_eq!(ext.ext.to_der().unwrap()[13..15], [0x04, 0x11]);

        // SEQUENCE OF Extension holding the one critical extension
        let mut list = vec![0x30, der.len() as u8];
        list.extend(&der);

        let parsed = OcspExtI::parse(&list[..]).unwrap();
        assert_eq!(parsed.len(), 1);
        assert!(parsed[0].critical);
        assert_eq!(parsed[0].ext, ext.ext);

        let mut expect = vec![ASN1_EXPLICIT_2, list.len() as u8];
        expect.extend(&list);
        assert_eq!(
            expect,
            OcspExtI::list_to_der(&parsed, ASN1_EXPLICIT_2).unwrap()
        );
    }
}
