use rustls::crypto::{KeyProvider, SignatureScheme, SigningKey, WebPkiSupportedAlgorithms};
use rustls::pki_types::PrivateKeyDer;

use super::{Error, Report, ReportItem, UnsupportedItem};

pub(crate) fn test(
    report: &mut Report,
    key_provider: &'static dyn KeyProvider,
    verifiers: WebPkiSupportedAlgorithms,
    reference: WebPkiSupportedAlgorithms,
) -> Result<(), Error> {
    for (format, expected, data) in [
        (
            "ecdsa-nistp256-sec1",
            SigningKeyType::EcdsaP256,
            PrivateKeyDer::Sec1(
                include_bytes!("testdata/nistp256key.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ecdsa-nistp256-pkcs8",
            SigningKeyType::EcdsaP256,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/nistp256key.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ecdsa-nistp384-sec1",
            SigningKeyType::EcdsaP384,
            PrivateKeyDer::Sec1(
                include_bytes!("testdata/nistp384key.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ecdsa-nistp384-pkcs8",
            SigningKeyType::EcdsaP384,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/nistp384key.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ecdsa-nistp521-sec1",
            SigningKeyType::EcdsaP521,
            PrivateKeyDer::Sec1(
                include_bytes!("testdata/nistp521key.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ecdsa-nistp521-pkcs8",
            SigningKeyType::EcdsaP521,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/nistp521key.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ed25519-pkcs8v2",
            SigningKeyType::Ed25519,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/eddsakey.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "rsa2048-pkcs1",
            SigningKeyType::Rsa2048,
            PrivateKeyDer::Pkcs1(
                include_bytes!("testdata/rsa2048key.pkcs1.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "rsa2048-pkcs8",
            SigningKeyType::Rsa2048,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/rsa2048key.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "rsa4096-pkcs8",
            SigningKeyType::Rsa4096,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/rsa4096key.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-44-seed-pkcs8",
            SigningKeyType::MlDsa44,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa44key.seed.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-44-expanded-pkcs8",
            SigningKeyType::MlDsa44,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa44key.expanded.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-44-both-pkcs8",
            SigningKeyType::MlDsa44,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa44key.both.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-65-seed-pkcs8",
            SigningKeyType::MlDsa65,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa65key.seed.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-65-expanded-pkcs8",
            SigningKeyType::MlDsa65,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa65key.expanded.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-65-both-pkcs8",
            SigningKeyType::MlDsa65,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa65key.both.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-87-seed-pkcs8",
            SigningKeyType::MlDsa87,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa87key.seed.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-87-expanded-pkcs8",
            SigningKeyType::MlDsa87,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa87key.expanded.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
        (
            "ml-dsa-87-both-pkcs8",
            SigningKeyType::MlDsa87,
            PrivateKeyDer::Pkcs8(
                include_bytes!("testdata/mldsa87key.both.pkcs8.der")
                    .as_slice()
                    .into(),
            ),
        ),
    ] {
        match key_provider.load_private_key(data) {
            Ok(k) => {
                test_signing_key(report, format, k.as_ref(), expected, &verifiers, &reference)?;
            }
            Err(error) => {
                report
                    .unsupported
                    .push(UnsupportedItem::PrivateKeyFormat {
                        format: format.to_string(),
                        error: Error::from_rustls(error, "KeyProvider::load_private_key failed"),
                    });
            }
        }
    }

    for (format, data) in [
        ("PKCS#8", PrivateKeyDer::Pkcs8(b"invalid".as_slice().into())),
        ("SEC1", PrivateKeyDer::Sec1(b"invalid".as_slice().into())),
        ("PKCS#1", PrivateKeyDer::Pkcs1(b"invalid".as_slice().into())),
    ] {
        Error::assert(
            key_provider
                .load_private_key(data)
                .is_err(),
            &format!("KeyProvider::load_private_key accepted an invalid {format} encoding"),
        )?;
    }
    Ok(())
}

fn test_signing_key(
    report: &mut Report,
    format: &str,
    signing_key: &dyn SigningKey,
    expect: SigningKeyType,
    verifiers: &WebPkiSupportedAlgorithms,
    reference: &WebPkiSupportedAlgorithms,
) -> Result<(), Error> {
    match signing_key.public_key() {
        Some(_) => report
            .passed
            .push(ReportItem::PrivateKeyCanComputePublicKey(
                format.to_string(),
            )),
        None => report
            .unsupported
            .push(UnsupportedItem::PrivateKeyCanComputePublicKey(
                format.to_string(),
            )),
    };

    Error::assert(
        signing_key
            .choose_scheme(&expect.unsuitable_schemes())
            .is_none(),
        &format!(
            "signing key {signing_key:?} for {format} responded for unsuitable schemes {:?}",
            expect.unsuitable_schemes()
        ),
    )?;

    let mut signed = false;
    for &scheme in expect.possible_schemes() {
        let Some(signer) = signing_key.choose_scheme(&[scheme]) else {
            report
                .unsupported
                .push(UnsupportedItem::PrivateKeyCanSignWith {
                    format: format.to_string(),
                    scheme,
                });
            continue;
        };
        Error::assert_eq(
            signer.scheme(),
            scheme,
            &format!("signing key for {format} chose the wrong scheme"),
        )?;
        let signature = signer.sign(MESSAGE).map_err(|e| {
            Error::from_rustls(e, &format!("{scheme:?} sign() for {format} failed"))
        })?;
        signed = true;

        let item = ReportItem::PrivateKeyCanSignWith {
            format: format.to_string(),
            scheme,
        };
        let mut verified = false;
        for (algs, whose) in [(verifiers, "under_test"), (reference, "reference")] {
            let Some(verifier) = algs
                .mapping()
                .iter()
                .find(|(s, _)| *s == scheme)
                .and_then(|(_, algs)| algs.first())
            else {
                continue;
            };
            Error::assert(
                verifier
                    .verify_signature(expect.public_key(), MESSAGE, &signature)
                    .is_ok(),
                &format!(
                    "{scheme:?} signature by {format} key did not verify with {whose} {verifier:?}"
                ),
            )?;
            verified = true;
        }
        match verified {
            true => report.passed.push(item),
            false => report.untested.push(item),
        }
    }

    if !signed {
        return Ok(());
    }
    report
        .passed
        .push(ReportItem::PrivateKeyFormat(format.to_string()));
    Ok(())
}

#[derive(Debug)]
enum SigningKeyType {
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Ed25519,
    Rsa2048,
    Rsa4096,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

impl SigningKeyType {
    fn possible_schemes(&self) -> &[SignatureScheme] {
        match self {
            Self::EcdsaP256 => &[SignatureScheme::ECDSA_NISTP256_SHA256],
            Self::EcdsaP384 => &[SignatureScheme::ECDSA_NISTP384_SHA384],
            Self::EcdsaP521 => &[SignatureScheme::ECDSA_NISTP521_SHA512],
            Self::Ed25519 => &[SignatureScheme::ED25519],
            Self::Rsa2048 | Self::Rsa4096 => &[
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ],
            Self::MlDsa44 => &[SignatureScheme::ML_DSA_44],
            Self::MlDsa65 => &[SignatureScheme::ML_DSA_65],
            Self::MlDsa87 => &[SignatureScheme::ML_DSA_87],
        }
    }

    fn unsuitable_schemes(&self) -> Vec<SignatureScheme> {
        let mut all_schemes = vec![
            SignatureScheme::RSA_PKCS1_SHA1,
            SignatureScheme::ECDSA_SHA1_Legacy,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::SM2_SM3,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::ED448,
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ];
        let desired = self.possible_schemes();
        all_schemes.retain(|s| !desired.contains(s));
        all_schemes
    }

    /// The key's raw `subjectPublicKey`.
    fn public_key(&self) -> &'static [u8] {
        match self {
            Self::EcdsaP256 => include_bytes!("testdata/sigver/ecdsa-p256.spk"),
            Self::EcdsaP384 => include_bytes!("testdata/sigver/ecdsa-p384.spk"),
            Self::EcdsaP521 => include_bytes!("testdata/sigver/ecdsa-p521.spk"),
            Self::Ed25519 => include_bytes!("testdata/sigver/ed25519.spk"),
            Self::Rsa2048 => include_bytes!("testdata/sigver/rsa-2048.spk"),
            Self::Rsa4096 => include_bytes!("testdata/sigver/rsa-4096.spk"),
            Self::MlDsa44 => include_bytes!("testdata/sigver/ml-dsa-44.spk"),
            Self::MlDsa65 => include_bytes!("testdata/sigver/ml-dsa-65.spk"),
            Self::MlDsa87 => include_bytes!("testdata/sigver/ml-dsa-87.spk"),
        }
    }
}

const MESSAGE: &[u8] = b"rustls-provider-test signing";
