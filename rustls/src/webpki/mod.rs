use alloc::vec::Vec;
use core::fmt;

use pki_types::CertificateRevocationListDer;
use webpki::{CertRevocationList, InvalidNameContext, OwnedCertRevocationList};

use crate::error::{
    CertRevocationListError, CertificateError, Error, ExtendedKeyPurpose, OtherError,
};

mod anchors;
mod client_verifier;
mod server_verifier;
mod verify;

pub use anchors::RootCertStore;
pub use client_verifier::{ClientVerifierBuilder, WebPkiClientVerifier};
pub use server_verifier::{ServerVerifierBuilder, WebPkiServerVerifier};
pub use verify::{
    ParsedCertificate, verify_identity_signed_by_trust_anchor, verify_server_name,
    verify_tls12_signature, verify_tls13_signature,
};

/// An error that can occur when building a certificate verifier.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum VerifierBuilderError {
    /// No root trust anchors were provided.
    NoRootAnchors,
    /// A provided CRL could not be parsed.
    InvalidCrl(CertRevocationListError),
}

impl From<CertRevocationListError> for VerifierBuilderError {
    fn from(value: CertRevocationListError) -> Self {
        Self::InvalidCrl(value)
    }
}

impl fmt::Display for VerifierBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoRootAnchors => write!(f, "no root trust anchors were provided"),
            Self::InvalidCrl(e) => write!(f, "provided CRL could not be parsed: {e:?}"),
        }
    }
}

impl core::error::Error for VerifierBuilderError {}

fn pki_error(error: webpki::Error) -> Error {
    use webpki::Error::*;
    match error {
        BadDer | BadDerTime | TrailingData(_) => CertificateError::BadEncoding.into(),
        CertNotValidYet { time, not_before } => {
            CertificateError::NotValidYetContext { time, not_before }.into()
        }
        CertExpired { time, not_after } => {
            CertificateError::ExpiredContext { time, not_after }.into()
        }
        InvalidCertValidity => CertificateError::Expired.into(),
        UnknownIssuer => CertificateError::UnknownIssuer.into(),
        IssuerNotCertSigner => CertificateError::IssuerKeyUsageMissingCertSign.into(),
        CertNotValidForName(InvalidNameContext {
            expected,
            presented,
        }) => CertificateError::NotValidForNameContext {
            expected,
            presented,
        }
        .into(),
        CertRevoked | CertDistrusted => CertificateError::Revoked.into(),
        UnknownRevocationStatus => CertificateError::UnknownRevocationStatus.into(),
        CrlExpired { time, next_update } => {
            CertificateError::ExpiredRevocationListContext { time, next_update }.into()
        }
        CrlNotValidYet { time, this_update } => {
            CertificateError::NotValidYetRevocationListContext { time, this_update }.into()
        }
        IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl.into(),

        InvalidSignatureForPublicKey => CertificateError::BadSignature.into(),
        KeyUsageMissingDigitalSignature => CertificateError::KeyUsageMissingDigitalSignature.into(),
        UnsupportedSignatureAlgorithm(cx) => CertificateError::UnsupportedSignatureAlgorithm {
            signature_algorithm_id: cx.signature_algorithm_id,
            supported_algorithms: cx.supported_algorithms,
        }
        .into(),
        UnsupportedSignatureAlgorithmForPublicKey(cx) => {
            CertificateError::UnsupportedSignatureAlgorithmForPublicKey {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        InvalidCrlSignatureForPublicKey => CertRevocationListError::BadSignature.into(),
        UnsupportedCrlSignatureAlgorithm(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithm {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
            .into()
        }
        UnsupportedCrlSignatureAlgorithmForPublicKey(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKey {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
            .into()
        }

        RequiredEkuNotFound(webpki::RequiredEkuNotFoundContext { required, present }) => {
            CertificateError::InvalidPurposeContext {
                required: ExtendedKeyPurpose::for_values(required.oid_values()),
                presented: present
                    .into_iter()
                    .map(|eku| ExtendedKeyPurpose::for_values(eku.into_iter()))
                    .collect(),
            }
            .into()
        }

        _ => CertificateError::Other(OtherError::new(error)).into(),
    }
}

fn crl_error(e: webpki::Error) -> CertRevocationListError {
    use webpki::Error::*;
    match e {
        InvalidCrlSignatureForPublicKey => CertRevocationListError::BadSignature,
        UnsupportedCrlSignatureAlgorithm(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithm {
                signature_algorithm_id: cx.signature_algorithm_id,
                supported_algorithms: cx.supported_algorithms,
            }
        }
        UnsupportedCrlSignatureAlgorithmForPublicKey(cx) => {
            CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKey {
                signature_algorithm_id: cx.signature_algorithm_id,
                public_key_algorithm_id: cx.public_key_algorithm_id,
            }
        }
        InvalidCrlNumber | MissingCrlNumber => CertRevocationListError::InvalidCrlNumber,
        InvalidSerialNumber => CertRevocationListError::InvalidRevokedCertSerialNumber,
        IssuerNotCrlSigner => CertRevocationListError::IssuerInvalidForCrl,
        MalformedExtensions | BadDer | BadDerTime => CertRevocationListError::ParseError,
        UnsupportedCriticalExtension => CertRevocationListError::UnsupportedCriticalExtension,
        UnsupportedCrlVersion => CertRevocationListError::UnsupportedCrlVersion,
        UnsupportedDeltaCrl => CertRevocationListError::UnsupportedDeltaCrl,
        UnsupportedIndirectCrl => CertRevocationListError::UnsupportedIndirectCrl,
        UnsupportedRevocationReason => CertRevocationListError::UnsupportedRevocationReason,

        _ => CertRevocationListError::Other(OtherError::new(e)),
    }
}

fn parse_crls(
    crls: Vec<CertificateRevocationListDer<'_>>,
) -> Result<Vec<CertRevocationList<'_>>, CertRevocationListError> {
    crls.iter()
        .map(|der| OwnedCertRevocationList::from_der(der.as_ref()).map(Into::into))
        .collect::<Result<Vec<_>, _>>()
        .map_err(crl_error)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use core::time::Duration;

    use pki_types::UnixTime;

    use super::*;

    #[test]
    fn pki_errors() {
        assert_eq!(
            pki_error(webpki::Error::CertDistrusted),
            Error::InvalidCertificate(CertificateError::Revoked),
        );
        assert_eq!(
            pki_error(webpki::Error::IssuerNotCertSigner),
            Error::InvalidCertificate(CertificateError::IssuerKeyUsageMissingCertSign),
        );
        assert_eq!(
            pki_error(webpki::Error::KeyUsageMissingDigitalSignature),
            Error::InvalidCertificate(CertificateError::KeyUsageMissingDigitalSignature),
        );

        let time = UnixTime::since_unix_epoch(Duration::from_secs(2_000));
        let boundary = UnixTime::since_unix_epoch(Duration::from_secs(1_000));
        assert_eq!(
            pki_error(webpki::Error::CertNotValidYet {
                time: boundary,
                not_before: time,
            }),
            Error::InvalidCertificate(CertificateError::NotValidYetContext {
                time: boundary,
                not_before: time,
            }),
        );
        assert_eq!(
            pki_error(webpki::Error::CertExpired {
                time,
                not_after: boundary,
            }),
            Error::InvalidCertificate(CertificateError::ExpiredContext {
                time,
                not_after: boundary,
            }),
        );
        assert_eq!(
            pki_error(webpki::Error::CrlExpired {
                time,
                next_update: boundary,
            }),
            Error::InvalidCertificate(CertificateError::ExpiredRevocationListContext {
                time,
                next_update: boundary,
            }),
        );
        assert_eq!(
            pki_error(webpki::Error::CrlNotValidYet {
                time: boundary,
                this_update: time,
            }),
            Error::InvalidCertificate(CertificateError::NotValidYetRevocationListContext {
                time: boundary,
                this_update: time,
            }),
        );
        assert_eq!(
            pki_error(webpki::Error::InvalidCertValidity),
            Error::InvalidCertificate(CertificateError::Expired),
        );
        assert_eq!(
            pki_error(webpki::Error::UnsupportedSignatureAlgorithm(
                webpki::UnsupportedSignatureAlgorithmContext {
                    signature_algorithm_id: vec![1, 2],
                    supported_algorithms: vec![],
                }
            )),
            Error::InvalidCertificate(CertificateError::UnsupportedSignatureAlgorithm {
                signature_algorithm_id: vec![1, 2],
                supported_algorithms: vec![],
            }),
        );

        let Error::InvalidCertificate(CertificateError::Other(other)) =
            pki_error(webpki::Error::NameConstraintViolation)
        else {
            panic!("unmapped webpki errors should become CertificateError::Other");
        };
        assert_eq!(
            core::error::Error::source(&other).and_then(|e| e.downcast_ref::<webpki::Error>()),
            Some(&webpki::Error::NameConstraintViolation),
        );
    }

    #[test]
    fn pki_crl_errors() {
        // CRL signature errors should be turned into BadSignature.
        assert_eq!(
            pki_error(webpki::Error::InvalidCrlSignatureForPublicKey),
            Error::InvalidCertRevocationList(CertRevocationListError::BadSignature),
        );

        assert_eq!(
            pki_error(webpki::Error::UnsupportedCrlSignatureAlgorithm(
                webpki::UnsupportedSignatureAlgorithmContext {
                    signature_algorithm_id: vec![],
                    supported_algorithms: vec![],
                }
            )),
            Error::InvalidCertRevocationList(
                CertRevocationListError::UnsupportedSignatureAlgorithm {
                    signature_algorithm_id: vec![],
                    supported_algorithms: vec![],
                }
            )
        );
        assert_eq!(
            pki_error(webpki::Error::UnsupportedCrlSignatureAlgorithmForPublicKey(
                webpki::UnsupportedSignatureAlgorithmForPublicKeyContext {
                    signature_algorithm_id: vec![],
                    public_key_algorithm_id: vec![],
                }
            )),
            Error::InvalidCertRevocationList(
                CertRevocationListError::UnsupportedSignatureAlgorithmForPublicKey {
                    signature_algorithm_id: vec![],
                    public_key_algorithm_id: vec![],
                }
            )
        );

        // Revoked cert errors should be turned into Revoked.
        assert_eq!(
            pki_error(webpki::Error::CertRevoked),
            Error::InvalidCertificate(CertificateError::Revoked),
        );

        // Issuer not CRL signer errors should be turned into IssuerInvalidForCrl
        assert_eq!(
            pki_error(webpki::Error::IssuerNotCrlSigner),
            Error::InvalidCertRevocationList(CertRevocationListError::IssuerInvalidForCrl)
        );
    }

    #[test]
    fn crl_error_from_webpki() {
        use CertRevocationListError::*;
        let testcases = &[
            (webpki::Error::InvalidCrlSignatureForPublicKey, BadSignature),
            (
                webpki::Error::UnsupportedCrlSignatureAlgorithm(
                    webpki::UnsupportedSignatureAlgorithmContext {
                        signature_algorithm_id: vec![],
                        supported_algorithms: vec![],
                    },
                ),
                UnsupportedSignatureAlgorithm {
                    signature_algorithm_id: vec![],
                    supported_algorithms: vec![],
                },
            ),
            (
                webpki::Error::UnsupportedCrlSignatureAlgorithmForPublicKey(
                    webpki::UnsupportedSignatureAlgorithmForPublicKeyContext {
                        signature_algorithm_id: vec![],
                        public_key_algorithm_id: vec![],
                    },
                ),
                UnsupportedSignatureAlgorithmForPublicKey {
                    signature_algorithm_id: vec![],
                    public_key_algorithm_id: vec![],
                },
            ),
            (webpki::Error::InvalidCrlNumber, InvalidCrlNumber),
            (webpki::Error::MissingCrlNumber, InvalidCrlNumber),
            (
                webpki::Error::InvalidSerialNumber,
                InvalidRevokedCertSerialNumber,
            ),
            (webpki::Error::IssuerNotCrlSigner, IssuerInvalidForCrl),
            (webpki::Error::MalformedExtensions, ParseError),
            (webpki::Error::BadDer, ParseError),
            (webpki::Error::BadDerTime, ParseError),
            (
                webpki::Error::UnsupportedCriticalExtension,
                UnsupportedCriticalExtension,
            ),
            (webpki::Error::UnsupportedCrlVersion, UnsupportedCrlVersion),
            (webpki::Error::UnsupportedDeltaCrl, UnsupportedDeltaCrl),
            (
                webpki::Error::UnsupportedIndirectCrl,
                UnsupportedIndirectCrl,
            ),
            (
                webpki::Error::UnsupportedRevocationReason,
                UnsupportedRevocationReason,
            ),
        ];
        for t in testcases {
            std::println!("webpki: {:?}", t.0);
            std::println!("rustls: {:?}", t.1);
            assert_eq!(crl_error(t.0.clone()), t.1);
        }

        assert!(matches!(
            crl_error(webpki::Error::NameConstraintViolation),
            Other(..)
        ));
    }
}
