use rustls::crypto::cipher::{
    EncodableVersion, InboundOpaque, OutboundPlain, Record, Tls12AeadAlgorithm,
};
use rustls::crypto::kx::KeyExchangeAlgorithm;
use rustls::crypto::tls12::Prf;
use rustls::crypto::{
    CipherSuite, CryptoProvider, HashAlgorithm, SignatureAlgorithm, SignatureScheme,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::{CipherSuiteCommon, SupportedCipherSuite, Tls12CipherSuite};

use super::{
    BaselineAead, Error, Report, ReportItem, for_each_plaintext_shape, seal_record, unhex,
};
use crate::InjectSharedSecret;

pub(crate) fn test_cipher_suite(
    report: &mut Report,
    suite: &'static Tls12CipherSuite,
    reference: &CryptoProvider,
) -> Result<(), Error> {
    let Tls12CipherSuite {
        common:
            CipherSuiteCommon {
                suite: suite_id,
                hash_provider,
                confidentiality_limit,
            },
        protocol_version: _,
        prf_provider,
        kx,
        sign,
        aead_alg,
    } = &suite;

    let Ok(d) = Decomposition::try_from(*suite_id) else {
        report
            .untested
            .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls12(suite)));
        return Ok(());
    };

    Error::assert(
        *confidentiality_limit <= d.aead.max_records(),
        &format!("excess confidentiality_limit for {suite_id:?}"),
    )?;
    if let Some(other) = reference
        .tls12_cipher_suites
        .iter()
        .find(|s| s.common.suite == *suite_id)
    {
        check_interop(
            *aead_alg,
            other.aead_alg,
            &d.aead,
            "under_test",
            "reference",
        )?;
        check_interop(
            other.aead_alg,
            *aead_alg,
            &d.aead,
            "reference",
            "under_test",
        )?;
    }
    check_aead(*aead_alg, d.aead)?;

    Error::assert_eq(hash_provider.algorithm(), d.hash, "wrong hash_provider")?;
    match d.hash {
        HashAlgorithm::SHA256 => check_prf_sha256(*prf_provider)?,
        HashAlgorithm::SHA384 => check_prf_sha384(*prf_provider)?,
        _ => unimplemented!("unhandled hash/PRF algorithm"),
    }

    Error::assert_eq(*kx, d.kx, "wrong kx")?;

    match d.sign {
        SignatureAlgorithm::ECDSA => check_ecdsa_suite(sign)?,
        SignatureAlgorithm::RSA => check_rsa_suite(sign)?,
        _ => unimplemented!("untested SignatureAlgorithm"),
    }

    report
        .passed
        .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls12(suite)));

    Ok(())
}

struct Decomposition {
    aead: BaselineAead,
    hash: HashAlgorithm,
    kx: KeyExchangeAlgorithm,
    sign: SignatureAlgorithm,
}

impl TryFrom<CipherSuite> for Decomposition {
    type Error = Error;

    fn try_from(value: CipherSuite) -> Result<Self, Self::Error> {
        Ok(match value {
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => Self {
                aead: BaselineAead::Aes128Gcm,
                hash: HashAlgorithm::SHA256,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::ECDSA,
            },
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => Self {
                aead: BaselineAead::Aes256Gcm,
                hash: HashAlgorithm::SHA384,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::ECDSA,
            },
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Self {
                aead: BaselineAead::Aes128Gcm,
                hash: HashAlgorithm::SHA256,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::RSA,
            },
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Self {
                aead: BaselineAead::Aes256Gcm,
                hash: HashAlgorithm::SHA384,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::RSA,
            },
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => Self {
                aead: BaselineAead::Chacha20Poly1305,
                hash: HashAlgorithm::SHA256,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::ECDSA,
            },
            CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => Self {
                aead: BaselineAead::Chacha20Poly1305,
                hash: HashAlgorithm::SHA256,
                kx: KeyExchangeAlgorithm::ECDHE,
                sign: SignatureAlgorithm::RSA,
            },
            _ => return Err(Error::from_string(format!("unsupported suite {value:?}"))),
        })
    }
}

/// The `new_secret` answer spans several `P_hash` iterations, and was computed with
/// Python's `hmac` module.
fn check_prf_sha256(prf: &dyn Prf) -> Result<(), Error> {
    let mut output = [0u8; 48];

    // known answer test from https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
    // (truncated to fit our API)
    prf.for_key_exchange(
        &mut output,
        Box::new(InjectSharedSecret(
            b"\x9b\xbe\x43\x6b\xa9\x40\xf0\x17\xb1\x76\x52\x84\x9a\x71\xdb\x35",
        )),
        b"unused public key",
        b"test label",
        b"\xa0\xba\x9f\x93\x6c\xda\x31\x18\x27\xa6\xf7\x96\xff\xd5\x19\x8c",
    )
    .expect("TLS1.2 PRF for_key_exchange failed");

    Error::assert_eq(
        &output,
        b"\xe3\xf2\x29\xba\x72\x7b\xe1\x7b\x8d\x12\x26\x20\x55\x7c\xd4\x53\xc2\xaa\xb2\x1d\x07\xc3\xd4\x95\
          \x32\x9b\x52\xd4\xe6\x1e\xdb\x5a\x6b\x30\x17\x91\xe9\x0d\x35\xc9\xc9\xa4\x6b\x4e\x14\xba\xf9\xaf",
        "wrong TLS1.2 PRF-SHA256 output")?;

    let mut long = [0u8; 148];
    prf.new_secret(&[0u8; 48])
        .prf(&mut long, b"label", b"seed");
    Error::assert_eq(
        &long[..],
        unhex("2c4e19498552de4a6065d3ba705902a39986d73fb7bd792a6ea28568e46e5110fd9fa6a784a5add593d190c6c78886adb16a45733a03b8e6b3dae4f8fb725ee1d7bbddaa07e0a75a60ad6163b6b4884ff412ec4640303ddef7fd1c8ad365465a827f33785ca316addd13b9628163fe18cd2ff95309add0857430026045cab1ee5cf3b8b883f7e6a05791b140c5da7963a650d666").as_slice(),
        "wrong TLS1.2 PRF-SHA256 output from new_secret")?;

    Ok(())
}

/// The `new_secret` answer spans several `P_hash` iterations, and was computed with
/// Python's `hmac` module.
fn check_prf_sha384(prf: &dyn Prf) -> Result<(), Error> {
    let mut output = [0u8; 48];

    // known answer test from https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/
    // (truncated to fit our API)
    prf.for_key_exchange(
        &mut output,
        Box::new(InjectSharedSecret(
            b"\xb8\x0b\x73\x3d\x6c\xee\xfc\xdc\x71\x56\x6e\xa4\x8e\x55\x67\xdf",
        )),
        b"unused public key",
        b"test label",
        b"\xcd\x66\x5c\xf6\xa8\x44\x7d\xd6\xff\x8b\x27\x55\x5e\xdb\x74\x65",
    )
    .expect("TLS1.2 PRF for_key_exchange failed");

    Error::assert_eq(
        &output,
        b"\x7b\x0c\x18\xe9\xce\xd4\x10\xed\x18\x04\xf2\xcf\xa3\x4a\x33\x6a\x1c\x14\xdf\xfb\x49\x00\xbb\x5f\
          \xd7\x94\x21\x07\xe8\x1c\x83\xcd\xe9\xca\x0f\xaa\x60\xbe\x9f\xe3\x4f\x82\xb1\x23\x3c\x91\x46\xa0",
        "wrong TLS1.2 PRF-SHA384 output")?;

    let mut long = [0u8; 148];
    prf.new_secret(&[0u8; 48])
        .prf(&mut long, b"label", b"seed");
    Error::assert_eq(
        &long[..],
        unhex("ad0e0a0fddd6b1409957d8bb102995be6387ff9280ea16eef08ff578cb57bebd030e78d82ef528ed1587b5124dcda52aa1b45a6ed4c594c5e25937bae29e4782f9a8e3abf29ee6347d38b63fa0d91b8927b55977dfc9900d9b251c103653c5a8dd8a4f1a4a852bb4d7669980905e0f6d02108d6eb88b8f0fee954b82486d80e78efdc9570952c7774f4bc20786c298f04d69c3a1").as_slice(),
        "wrong TLS1.2 PRF-SHA384 output from new_secret")?;

    Ok(())
}

fn check_ecdsa_suite(schemes: &[SignatureScheme]) -> Result<(), Error> {
    // these are generally required to be useful.
    Error::assert(
        schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256),
        "TLS1.2 sign field should contain ECDSA-SHA256",
    )?;
    Error::assert(
        schemes.contains(&SignatureScheme::ECDSA_NISTP384_SHA384),
        "TLS1.2 sign field should contain ECDSA-SHA384",
    )?;
    // P521 and ED25519 allowed but not required
    let p521 = schemes.contains(&SignatureScheme::ECDSA_NISTP521_SHA512);
    let ed25519 = schemes.contains(&SignatureScheme::ED25519);
    Error::assert_eq(
        schemes.len(),
        2 + (p521 as usize) + (ed25519 as usize),
        "unexpected items in TLS1.2 sign field",
    )?;
    Ok(())
}

fn check_rsa_suite(schemes: &[SignatureScheme]) -> Result<(), Error> {
    // these are generally required to be useful.
    for required in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
        SignatureScheme::RSA_PSS_SHA256,
        SignatureScheme::RSA_PSS_SHA384,
        SignatureScheme::RSA_PSS_SHA512,
    ] {
        Error::assert(
            schemes.contains(&required),
            &format!("TLS1.2 sign field should contain {required:?}"),
        )?;
    }
    Ok(())
}

fn check_aead(alg: &dyn Tls12AeadAlgorithm, baseline: BaselineAead) -> Result<(), Error> {
    let shape = alg.key_block_shape();
    baseline.check_key_block_shape(&shape)?;

    // `fips()` reports a provider-specific status; just confirm it is callable.
    let _ = alg.fips();

    // The fixed IV and explicit nonce, of the lengths announced by `key_block_shape()`.
    let write_iv = vec![0x5cu8; shape.fixed_iv_len];
    let explicit = vec![0xa3u8; shape.explicit_nonce_len];
    let expected_iv = [&write_iv[..], &explicit[..]].concat();

    // `extract_keys()` should repackage the inputs as the baseline's variant.
    let secrets = alg
        .extract_keys(baseline.aead_key(), &write_iv, &explicit)
        .map_err(|err| Error::from_rustls(err.into(), "extract_keys failed"))?;
    baseline.check_extracted_secrets(secrets, &expected_iv)?;

    let mut encrypter = alg.encrypter(baseline.aead_key(), &write_iv, &explicit);
    let mut decrypter = alg.decrypter(baseline.aead_key(), &write_iv);

    // A record sealed by `encrypter()` must decrypt back to the same plaintext under
    // `decrypter()`, leaving the type and version intact.  Sequence numbers are presented
    // in strictly increasing order, since a sealing implementation may be stateful and
    // reject reuse or rewind.
    let plaintext = RECORD_PLAINTEXT;
    let mut seq = 0;
    let mut explicit_nonces = Vec::new();
    for_each_plaintext_shape(plaintext, |what, payload| {
        let mut buffer = seal_record(
            &mut *encrypter,
            Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                payload,
            ),
            seq,
            ContentType::ApplicationData,
        )?;
        explicit_nonces.push(buffer[..shape.explicit_nonce_len].to_vec());
        let opened = decrypter
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut buffer),
                ),
                seq,
            )
            .map_err(|err| {
                Error::from_rustls(err, &format!("decrypt of own ciphertext failed for {what}"))
            })?;
        Error::assert_eq(
            opened.payload,
            plaintext,
            &format!("decrypt did not round-trip {what}"),
        )?;
        Error::assert_eq(
            opened.typ,
            ContentType::ApplicationData,
            "decrypt altered the content type",
        )?;
        Error::assert_eq(
            opened.version,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            "decrypt altered the version",
        )?;
        seq += 1;
        Ok(())
    })?;

    if shape.explicit_nonce_len > 0 {
        for (i, nonce) in explicit_nonces.iter().enumerate() {
            Error::assert(
                !explicit_nonces[..i].contains(nonce),
                &format!("encrypt reused explicit nonce {nonce:02x?} at seq {i}"),
            )?;
        }
    }

    for (kat_seq, record) in record_kats(&baseline) {
        let mut buffer = record;
        let opened = alg
            .decrypter(baseline.aead_key(), &write_iv)
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut buffer),
                ),
                kat_seq,
            )
            .map_err(|err| {
                Error::from_rustls(
                    err,
                    &format!("decrypt of known answer at seq {kat_seq} failed"),
                )
            })?;
        Error::assert_eq(
            opened.payload,
            plaintext,
            &format!("decrypt of known answer at seq {kat_seq} gave wrong plaintext"),
        )?;
    }

    // The negative cases use fresh keys so that each is exercised at its natural sequence
    // number, and seal a single seq-0 record to corrupt.
    let ciphertext = seal_record(
        &mut *alg.encrypter(baseline.aead_key(), &write_iv, &explicit),
        Record::new(
            ContentType::ApplicationData,
            EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            OutboundPlain::Single(plaintext),
        ),
        0,
        ContentType::ApplicationData,
    )?;

    // Authentication must reject a flipped tag byte.
    let mut tampered = ciphertext.clone();
    *tampered
        .last_mut()
        .expect("ciphertext is never empty") ^= 0xff;
    Error::assert(
        alg.decrypter(baseline.aead_key(), &write_iv)
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut tampered),
                ),
                0,
            )
            .is_err(),
        "decrypt accepted a tampered authentication tag",
    )?;

    for len in 0..ciphertext.len() {
        let mut short = ciphertext[..len].to_vec();
        Error::assert(
            alg.decrypter(baseline.aead_key(), &write_iv)
                .decrypt(
                    Record::new(
                        ContentType::ApplicationData,
                        EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                        InboundOpaque(&mut short),
                    ),
                    0,
                )
                .is_err(),
            &format!("decrypt accepted a record truncated to {len} bytes"),
        )?;
    }

    // The sequence number is authenticated: a seq-0 record must not decrypt as seq 1.
    let mut wrong_seq = ciphertext;
    Error::assert(
        alg.decrypter(baseline.aead_key(), &write_iv)
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut wrong_seq),
                ),
                1,
            )
            .is_err(),
        "decrypt accepted a record under the wrong sequence number",
    )?;

    Ok(())
}

/// Known answer record payloads, without their headers, as `(seq, payload)`.
///
/// Each protects [`RECORD_PLAINTEXT`] as application data under the baseline's test key
/// and a fixed IV of `0x5c` bytes.  The GCM records carry explicit nonces unrelated to
/// their sequence numbers and to the explicit nonce given to `encrypter()`, so a decrypter
/// must take the nonce from the wire.  Together with a round trip through the same
/// decrypter, and distinct explicit nonces across records, this means the encrypter cannot
/// reuse a nonce under one key.  These were computed with Python's `cryptography` package.
fn record_kats(aead: &BaselineAead) -> [(u64, Vec<u8>); 2] {
    let (first, second) = match aead {
        BaselineAead::Aes128Gcm => (
            "010203040506070892bd094663a25f37211c08a27f53ca2af89879150c51f8767256db95e603a2e1349184367c6f42fdd054a7be8bf6ef7537116cf88792d61ab04292",
            "f0e1d2c3b4a596876bb7fe90fff4cf1fc4ce7e71c5f338889786ec39520507a1b72a9a7de205868abef6922f0195865b9c59d8c5c92701a78c9decb5eba9002e3a7df8",
        ),
        BaselineAead::Aes256Gcm => (
            "0102030405060708f65dfe098ec285f6263a34eff0fa6286ac258dc8196eecbd6e20f24c26560c6a6878f53a91a0856eb544cd976c8598749886eb002e8f720346ada7",
            "f0e1d2c3b4a59687d0cad66558db0488ebe24fef7985fe98aad327e1a57e37dbfaff061d71de6ba48211ed421bb935cc9058506a61daf580e507a147ff8673b12d6db6",
        ),
        BaselineAead::Chacha20Poly1305 => (
            "2c82c9dedd2fa7f9009d3f6ea5765c1a0b45e54e635e4b534f92d7229fd0945a3bb43f4c562e17d7790a36d0943df9365df897a9f9207a6e2160bc",
            "a208563802c8d0e6ec02212f8e3f4d0444dc8ac13636325de5357f7163bd0d69ade8687b22cd0a527cb987e476cabf87dea21d0a8d777a3fbf563d",
        ),
    };
    [(3, unhex(first)), (4, unhex(second))]
}

const RECORD_PLAINTEXT: &[u8] = b"the quick brown fox jumps over the lazy dog";

/// Check records sealed by `sealer` are opened by `opener`.
fn check_interop(
    sealer: &dyn Tls12AeadAlgorithm,
    opener: &dyn Tls12AeadAlgorithm,
    baseline: &BaselineAead,
    sealer_name: &str,
    opener_name: &str,
) -> Result<(), Error> {
    let shape = sealer.key_block_shape();
    let write_iv = vec![0x5cu8; shape.fixed_iv_len];
    let explicit = vec![0xa3u8; shape.explicit_nonce_len];
    let mut encrypter = sealer.encrypter(baseline.aead_key(), &write_iv, &explicit);
    let mut decrypter = opener.decrypter(baseline.aead_key(), &write_iv);

    let plaintext = b"the quick brown fox jumps over the lazy dog";
    let mut seq = 0;
    for_each_plaintext_shape(plaintext, |what, payload| {
        let mut buffer = seal_record(
            &mut *encrypter,
            Record::new(
                ContentType::ApplicationData,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                payload,
            ),
            seq,
            ContentType::ApplicationData,
        )?;
        let opened = decrypter
            .decrypt(
                Record::new(
                    ContentType::ApplicationData,
                    EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    InboundOpaque(&mut buffer),
                ),
                seq,
            )
            .map_err(|err| {
                Error::from_rustls(
                    err,
                    &format!("{opener_name} could not decrypt {what} from {sealer_name}"),
                )
            })?;
        Error::assert_eq(
            opened.payload,
            &plaintext[..],
            &format!("{opener_name} decrypted {what} from {sealer_name} wrongly"),
        )?;
        seq += 1;
        Ok(())
    })?;

    Ok(())
}
