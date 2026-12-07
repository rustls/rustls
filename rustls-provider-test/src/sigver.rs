use rustls::crypto::{HashAlgorithm, SignatureScheme, WebPkiSupportedAlgorithms};
use rustls::pki_types::{AlgorithmIdentifier, SignatureVerificationAlgorithm, alg_id};

use super::{Error, Report, ReportItem};

pub(crate) fn test(report: &mut Report, algs: WebPkiSupportedAlgorithms) -> Result<(), Error> {
    let mut seen = Vec::new();

    for alg in algs.chain_validation_algorithms() {
        test_alg(report, &mut seen, *alg)?;
    }

    for (scheme, mapped) in algs.mapping() {
        let Some((first, rest)) = mapped.split_first() else {
            return Err(Error::from_string(format!(
                "{scheme:?} is mapped to no verification algorithms"
            )));
        };
        check_mapping(*scheme, *first, true)?;
        for alg in rest {
            check_mapping(*scheme, *alg, false)?;
        }
        for alg in *mapped {
            test_alg(report, &mut seen, *alg)?;
        }
    }

    Ok(())
}

fn test_alg(
    report: &mut Report,
    seen: &mut Vec<&'static dyn SignatureVerificationAlgorithm>,
    alg: &'static dyn SignatureVerificationAlgorithm,
) -> Result<(), Error> {
    if seen
        .iter()
        .any(|s| core::ptr::addr_eq(*s, alg))
    {
        return Ok(());
    }
    seen.push(alg);

    let Some(vector) = Kind::identify(alg).and_then(|k| k.vector()) else {
        report
            .untested
            .push(ReportItem::SignatureVerification(alg));
        return Ok(());
    };
    check_alg(alg, &vector)?;

    report
        .passed
        .push(ReportItem::SignatureVerification(alg));
    Ok(())
}

fn check_alg(alg: &dyn SignatureVerificationAlgorithm, vector: &Vector) -> Result<(), Error> {
    let verifies = |public_key: &[u8], message: &[u8], signature: &[u8]| {
        alg.verify_signature(public_key, message, signature)
            .is_ok()
    };
    let Vector {
        public_key,
        signature,
        confusable,
        weak,
    } = vector;

    Error::assert(
        verifies(public_key, MESSAGE, signature),
        &format!("{alg:?} rejected a valid signature"),
    )?;

    let mut flipped = signature.to_vec();
    flipped[signature.len() / 2] ^= 0x01;
    let truncated = &signature[..signature.len() - 1];
    let extended = [signature, &[0][..]].concat();

    for (what, public_key, message, signature) in [
        (
            "an altered message",
            *public_key,
            &b"Hello World"[..],
            *signature,
        ),
        ("an altered signature", public_key, MESSAGE, &flipped),
        ("a truncated signature", public_key, MESSAGE, truncated),
        (
            "a signature with trailing data",
            public_key,
            MESSAGE,
            &extended,
        ),
        ("an empty signature", public_key, MESSAGE, &[]),
        ("an empty public key", &[], MESSAGE, signature),
    ] {
        Error::assert(
            !verifies(public_key, message, signature),
            &format!("{alg:?} accepted {what}"),
        )?;
    }

    if let Some(confusable) = confusable {
        Error::assert(
            !verifies(public_key, MESSAGE, confusable),
            &format!("{alg:?} accepted a signature made with a different algorithm"),
        )?;
    }

    if let Some((public_key, signature)) = weak {
        Error::assert(
            !verifies(public_key, MESSAGE, signature),
            &format!("{alg:?} accepted a signature by a 2040-bit RSA key"),
        )?;
    }

    Ok(())
}

/// Check `alg` suits `scheme`.
///
/// rustls verifies TLS1.3 signatures with the `first` algorithm mapped to a scheme, so
/// that must match the scheme exactly.  Later ECDSA algorithms may use other curves,
/// which TLS1.2 allows.
fn check_mapping(
    scheme: SignatureScheme,
    alg: &dyn SignatureVerificationAlgorithm,
    first: bool,
) -> Result<(), Error> {
    let Some(kind) = Kind::identify(alg) else {
        return Ok(());
    };

    let suitable = match (scheme, kind) {
        (SignatureScheme::ECDSA_NISTP256_SHA256, Kind::Ecdsa { curve, hash }) => {
            hash == HashAlgorithm::SHA256 && (!first || curve == Curve::P256)
        }
        (SignatureScheme::ECDSA_NISTP384_SHA384, Kind::Ecdsa { curve, hash }) => {
            hash == HashAlgorithm::SHA384 && (!first || curve == Curve::P384)
        }
        (SignatureScheme::ECDSA_NISTP521_SHA512, Kind::Ecdsa { curve, hash }) => {
            hash == HashAlgorithm::SHA512 && (!first || curve == Curve::P521)
        }
        (SignatureScheme::RSA_PKCS1_SHA256, Kind::RsaPkcs1(hash))
        | (SignatureScheme::RSA_PSS_SHA256, Kind::RsaPss(hash)) => hash == HashAlgorithm::SHA256,
        (SignatureScheme::RSA_PKCS1_SHA384, Kind::RsaPkcs1(hash))
        | (SignatureScheme::RSA_PSS_SHA384, Kind::RsaPss(hash)) => hash == HashAlgorithm::SHA384,
        (SignatureScheme::RSA_PKCS1_SHA512, Kind::RsaPkcs1(hash))
        | (SignatureScheme::RSA_PSS_SHA512, Kind::RsaPss(hash)) => hash == HashAlgorithm::SHA512,
        (SignatureScheme::ED25519, Kind::Ed25519)
        | (SignatureScheme::ED448, Kind::Ed448)
        | (SignatureScheme::ML_DSA_44, Kind::MlDsa(MlDsa::MlDsa44))
        | (SignatureScheme::ML_DSA_65, Kind::MlDsa(MlDsa::MlDsa65))
        | (SignatureScheme::ML_DSA_87, Kind::MlDsa(MlDsa::MlDsa87)) => true,
        _ => false,
    };

    Error::assert(
        suitable,
        &format!(
            "{scheme:?} is mapped to unsuitable verification algorithm {alg:?}{}",
            if first { " in first place" } else { "" }
        ),
    )
}

const MESSAGE: &[u8] = b"Hello world";

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Ecdsa { curve: Curve, hash: HashAlgorithm },
    RsaPkcs1(HashAlgorithm),
    RsaPss(HashAlgorithm),
    Ed25519,
    Ed448,
    MlDsa(MlDsa),
}

impl Kind {
    fn identify(alg: &dyn SignatureVerificationAlgorithm) -> Option<Self> {
        let public_key = alg.public_key_alg_id();
        let signature = alg.signature_alg_id();

        if let Some(curve) = lookup(&CURVES, public_key) {
            return Some(Self::Ecdsa {
                curve,
                hash: lookup(&ECDSA_HASHES, signature)?,
            });
        }

        if public_key == alg_id::RSA_ENCRYPTION {
            if let Some(hash) = lookup(&RSA_PKCS1_HASHES, signature).or_else(|| {
                RSA_PKCS1_HASHES
                    .iter()
                    .find(|(id, _)| {
                        id.as_ref().strip_suffix(&[0x05, 0x00]) == Some(signature.as_ref())
                    })
                    .map(|(_, hash)| *hash)
            }) {
                return Some(Self::RsaPkcs1(hash));
            }
            return lookup(&RSA_PSS_HASHES, signature).map(Self::RsaPss);
        }

        if public_key != signature {
            return None;
        }
        if public_key == alg_id::ED25519 {
            return Some(Self::Ed25519);
        }
        if public_key == alg_id::ED448 {
            return Some(Self::Ed448);
        }
        lookup(&ML_DSA, public_key).map(Self::MlDsa)
    }

    fn vector(&self) -> Option<Vector> {
        macro_rules! file {
            ($name:literal) => {
                &include_bytes!(concat!("testdata/sigver/", $name))[..]
            };
        }

        let ecdsa = |curve: Curve, hash: HashAlgorithm| -> Option<(&'static [u8], &'static [u8])> {
            Some(match (curve, hash) {
                (Curve::P256, HashAlgorithm::SHA256) => {
                    (file!("ecdsa-p256.spk"), file!("ecdsa-p256-sha256.sig"))
                }
                (Curve::P256, HashAlgorithm::SHA384) => {
                    (file!("ecdsa-p256.spk"), file!("ecdsa-p256-sha384.sig"))
                }
                (Curve::P256, HashAlgorithm::SHA512) => {
                    (file!("ecdsa-p256.spk"), file!("ecdsa-p256-sha512.sig"))
                }
                (Curve::P384, HashAlgorithm::SHA256) => {
                    (file!("ecdsa-p384.spk"), file!("ecdsa-p384-sha256.sig"))
                }
                (Curve::P384, HashAlgorithm::SHA384) => {
                    (file!("ecdsa-p384.spk"), file!("ecdsa-p384-sha384.sig"))
                }
                (Curve::P384, HashAlgorithm::SHA512) => {
                    (file!("ecdsa-p384.spk"), file!("ecdsa-p384-sha512.sig"))
                }
                (Curve::P521, HashAlgorithm::SHA256) => {
                    (file!("ecdsa-p521.spk"), file!("ecdsa-p521-sha256.sig"))
                }
                (Curve::P521, HashAlgorithm::SHA384) => {
                    (file!("ecdsa-p521.spk"), file!("ecdsa-p521-sha384.sig"))
                }
                (Curve::P521, HashAlgorithm::SHA512) => {
                    (file!("ecdsa-p521.spk"), file!("ecdsa-p521-sha512.sig"))
                }
                _ => return None,
            })
        };

        let rsa = |pss: bool, hash: HashAlgorithm| -> Option<[&'static [u8]; 2]> {
            Some(match (pss, hash) {
                (false, HashAlgorithm::SHA256) => [
                    file!("rsa-4096-pkcs1-sha256.sig"),
                    file!("rsa-2040-pkcs1-sha256.sig"),
                ],
                (false, HashAlgorithm::SHA384) => [
                    file!("rsa-4096-pkcs1-sha384.sig"),
                    file!("rsa-2040-pkcs1-sha384.sig"),
                ],
                (false, HashAlgorithm::SHA512) => [
                    file!("rsa-4096-pkcs1-sha512.sig"),
                    file!("rsa-2040-pkcs1-sha512.sig"),
                ],
                (true, HashAlgorithm::SHA256) => [
                    file!("rsa-4096-pss-sha256.sig"),
                    file!("rsa-2040-pss-sha256.sig"),
                ],
                (true, HashAlgorithm::SHA384) => [
                    file!("rsa-4096-pss-sha384.sig"),
                    file!("rsa-2040-pss-sha384.sig"),
                ],
                (true, HashAlgorithm::SHA512) => [
                    file!("rsa-4096-pss-sha512.sig"),
                    file!("rsa-2040-pss-sha512.sig"),
                ],
                _ => return None,
            })
        };

        Some(match *self {
            Self::Ecdsa { curve, hash } => {
                let (public_key, signature) = ecdsa(curve, hash)?;
                let other_hash = match hash {
                    HashAlgorithm::SHA256 => HashAlgorithm::SHA384,
                    _ => HashAlgorithm::SHA256,
                };
                Vector {
                    public_key,
                    signature,
                    confusable: ecdsa(curve, other_hash).map(|(_, sig)| sig),
                    weak: None,
                }
            }
            Self::RsaPkcs1(hash) | Self::RsaPss(hash) => {
                let pss = matches!(self, Self::RsaPss(_));
                let [signature, weak_signature] = rsa(pss, hash)?;
                Vector {
                    public_key: file!("rsa-4096.spk"),
                    signature,
                    confusable: rsa(!pss, hash).map(|[sig, _]| sig),
                    weak: Some((file!("rsa-2040.spk"), weak_signature)),
                }
            }
            Self::Ed25519 => Vector::simple(file!("ed25519.spk"), file!("ed25519.sig")),
            Self::Ed448 => Vector::simple(file!("ed448.spk"), file!("ed448.sig")),
            Self::MlDsa(MlDsa::MlDsa44) => {
                Vector::simple(file!("ml-dsa-44.spk"), file!("ml-dsa-44.sig"))
            }
            Self::MlDsa(MlDsa::MlDsa65) => {
                Vector::simple(file!("ml-dsa-65.spk"), file!("ml-dsa-65.sig"))
            }
            Self::MlDsa(MlDsa::MlDsa87) => {
                Vector::simple(file!("ml-dsa-87.spk"), file!("ml-dsa-87.sig"))
            }
        })
    }
}

/// A valid signature over [`MESSAGE`], with related signatures that must not verify.
struct Vector {
    public_key: &'static [u8],
    signature: &'static [u8],
    /// A signature by the same key using a different algorithm.
    confusable: Option<&'static [u8]>,
    /// A public key that is too small, and a signature by it.
    weak: Option<(&'static [u8], &'static [u8])>,
}

impl Vector {
    fn simple(public_key: &'static [u8], signature: &'static [u8]) -> Self {
        Self {
            public_key,
            signature,
            confusable: None,
            weak: None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Curve {
    P256,
    P384,
    P521,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum MlDsa {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

fn lookup<T: Copy>(table: &[(AlgorithmIdentifier, T)], id: AlgorithmIdentifier) -> Option<T> {
    table
        .iter()
        .find(|(candidate, _)| *candidate == id)
        .map(|(_, value)| *value)
}

const CURVES: [(AlgorithmIdentifier, Curve); 3] = [
    (alg_id::ECDSA_P256, Curve::P256),
    (alg_id::ECDSA_P384, Curve::P384),
    (alg_id::ECDSA_P521, Curve::P521),
];

const ECDSA_HASHES: [(AlgorithmIdentifier, HashAlgorithm); 3] = [
    (alg_id::ECDSA_SHA256, HashAlgorithm::SHA256),
    (alg_id::ECDSA_SHA384, HashAlgorithm::SHA384),
    (alg_id::ECDSA_SHA512, HashAlgorithm::SHA512),
];

const RSA_PKCS1_HASHES: [(AlgorithmIdentifier, HashAlgorithm); 3] = [
    (alg_id::RSA_PKCS1_SHA256, HashAlgorithm::SHA256),
    (alg_id::RSA_PKCS1_SHA384, HashAlgorithm::SHA384),
    (alg_id::RSA_PKCS1_SHA512, HashAlgorithm::SHA512),
];

const RSA_PSS_HASHES: [(AlgorithmIdentifier, HashAlgorithm); 3] = [
    (alg_id::RSA_PSS_SHA256, HashAlgorithm::SHA256),
    (alg_id::RSA_PSS_SHA384, HashAlgorithm::SHA384),
    (alg_id::RSA_PSS_SHA512, HashAlgorithm::SHA512),
];

const ML_DSA: [(AlgorithmIdentifier, MlDsa); 3] = [
    (alg_id::ML_DSA_44, MlDsa::MlDsa44),
    (alg_id::ML_DSA_65, MlDsa::MlDsa65),
    (alg_id::ML_DSA_87, MlDsa::MlDsa87),
];
