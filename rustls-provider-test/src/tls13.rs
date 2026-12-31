use rustls::crypto::cipher::{EncodableVersion, InboundOpaque, Iv, Record, Tls13AeadAlgorithm};
use rustls::crypto::tls13::{Hkdf, HkdfExpander, OkmBlock};
use rustls::crypto::{CipherSuite, HashAlgorithm, QuicProvider};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::{CipherSuiteCommon, SupportedCipherSuite, Tls13CipherSuite, quic};

use super::{
    BaselineAead, Error, InjectSharedSecret, Report, ReportItem, for_each_plaintext_shape,
    seal_record, unhex,
};

pub(crate) fn test_cipher_suite(
    report: &mut Report,
    suite: &'static Tls13CipherSuite,
) -> Result<(), Error> {
    let Tls13CipherSuite {
        common:
            CipherSuiteCommon {
                suite: suite_id,
                hash_provider,
                confidentiality_limit,
            },
        protocol_version: _,
        hkdf_provider,
        aead_alg,
    } = suite;

    let Some((aead, hash)) = decompose(*suite_id) else {
        report
            .untested
            .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls13(suite)));
        return Ok(());
    };

    Error::assert(
        *confidentiality_limit <= aead.max_records(),
        &format!("excess confidentiality_limit for {suite_id:?}"),
    )?;

    Error::assert_eq(hash_provider.algorithm(), hash, "wrong hash_provider")?;
    match hash {
        HashAlgorithm::SHA256 => check_hkdf(*hkdf_provider, &HKDF_SHA256)?,
        HashAlgorithm::SHA384 => check_hkdf(*hkdf_provider, &HKDF_SHA384)?,
        _ => unreachable!(),
    }
    check_hmac(*hkdf_provider, hash)?;
    check_hkdf_cases(*hkdf_provider, hash)?;

    check_aead(*aead_alg, &aead)?;

    report
        .passed
        .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls13(suite)));
    Ok(())
}

pub(crate) fn test_quic(report: &mut Report, quic: &QuicProvider) -> Result<(), Error> {
    let QuicProvider {
        cipher_suites,
        initial,
    } = quic;

    check_quic_initial_suite(*initial)?;
    report
        .passed
        .push(ReportItem::QuicInitialSuite);

    for suite in cipher_suites.iter().copied() {
        let quic::Suite { tls13: inner, quic } = suite;

        let Some((aead, _)) = decompose(inner.common.suite) else {
            report
                .untested
                .push(ReportItem::QuicSuite(suite));
            continue;
        };

        check_quic(*quic, &aead)?;
        check_quic_vectors(inner, *quic, &aead)?;

        report
            .passed
            .push(ReportItem::QuicSuite(suite));
    }

    Ok(())
}

fn decompose(suite: CipherSuite) -> Option<(BaselineAead, HashAlgorithm)> {
    Some(match suite {
        CipherSuite::TLS13_AES_128_GCM_SHA256 => (BaselineAead::Aes128Gcm, HashAlgorithm::SHA256),
        CipherSuite::TLS13_AES_256_GCM_SHA384 => (BaselineAead::Aes256Gcm, HashAlgorithm::SHA384),
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => {
            (BaselineAead::Chacha20Poly1305, HashAlgorithm::SHA256)
        }
        _ => return None,
    })
}

/// Known answers for one hash function's HKDF.
///
/// The inputs are those of RFC 5869 test case 1.  The answers were computed with Python's
/// `hmac` module, and agree with the published ones for SHA-256.
struct HkdfKnownAnswer {
    hash_len: usize,
    prk: &'static str,
    okm: &'static str,
    zero_ikm_block: &'static str,
}

const HKDF_SHA256: HkdfKnownAnswer = HkdfKnownAnswer {
    hash_len: 32,
    prk: "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    okm: "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
    zero_ikm_block: "851f1f01e163d7aa314ca24cff16bb4b2082445f7f6aabf7ece15b6ec1241687",
};

const HKDF_SHA384: HkdfKnownAnswer = HkdfKnownAnswer {
    hash_len: 48,
    prk: "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade",
    okm: "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5",
    zero_ikm_block: "48ab42af8c031c7d1717aabfb113b84348e926e30b94831d5808b4f1932ec44bac1d72dff900138c3aaecea4a8f7a5e9",
};

const HKDF_IKM: &[u8] = &[0x0b; 22];
const HKDF_SALT: &[u8] = &[
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
];
const HKDF_INFO: &[u8] = &[0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];

fn check_hkdf(hkdf: &dyn Hkdf, known: &HkdfKnownAnswer) -> Result<(), Error> {
    let okm = unhex(known.okm);
    let zero_ikm_block = unhex(known.zero_ikm_block);

    let expander = hkdf.extract_from_secret(Some(HKDF_SALT), HKDF_IKM);
    Error::assert_eq(
        expander.hash_len(),
        known.hash_len,
        "HkdfExpander::hash_len wrong",
    )?;
    check_expand(&*expander, &okm, "HKDF extract_from_secret")?;

    let mut too_long = vec![0u8; 255 * known.hash_len + 1];
    Error::assert(
        expander
            .expand_slice(&[HKDF_INFO], &mut too_long)
            .is_err(),
        "HKDF expand_slice accepted an output longer than 255 * HashLen",
    )?;

    let from_kx = hkdf
        .extract_from_kx_shared_secret(
            Some(HKDF_SALT),
            Box::new(InjectSharedSecret(HKDF_IKM)),
            b"unused public key",
        )
        .map_err(|err| Error::from_rustls(err, "HKDF extract_from_kx_shared_secret failed"))?;
    check_expand(&*from_kx, &okm, "HKDF extract_from_kx_shared_secret")?;

    let from_prk = hkdf.expander_for_okm(&OkmBlock::new(&unhex(known.prk)));
    check_expand(&*from_prk, &okm, "HKDF expander_for_okm")?;

    let zeroes = vec![0u8; known.hash_len];
    for (expander, what) in [
        (
            hkdf.extract_from_zero_ikm(None),
            "extract_from_zero_ikm(None)",
        ),
        (
            hkdf.extract_from_zero_ikm(Some(&zeroes)),
            "extract_from_zero_ikm(Some(zeroes))",
        ),
        (
            hkdf.extract_from_secret(None, &zeroes),
            "extract_from_secret(None, zeroes)",
        ),
    ] {
        Error::assert_eq(
            expander
                .expand_block(&[HKDF_INFO])
                .as_ref(),
            zero_ikm_block.as_slice(),
            &format!("HKDF {what} then expand_block gave wrong output"),
        )?;
    }

    Ok(())
}

/// Further HKDF known answers.
///
/// These cover salt, IKM, info and output spanning several hash blocks, an empty salt and
/// info, and an absent salt.  The first two take their inputs from RFC 5869 test cases 2
/// and 3, whose SHA-256 answers are the published ones.  The others were computed with
/// Python's `hmac` module.
struct HkdfCase {
    name: &'static str,
    salt: Option<Vec<u8>>,
    ikm: Vec<u8>,
    info: Vec<u8>,
    sha256: &'static str,
    sha384: &'static str,
}

fn hkdf_cases() -> [HkdfCase; 3] {
    [
        HkdfCase {
            name: "RFC 5869 test case 2",
            salt: Some((0x60..=0xaf).collect()),
            ikm: (0x00..=0x4f).collect(),
            info: (0xb0..=0xff).collect(),
            sha256: "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87",
            sha384: "484ca052b8cc724fd1c4ec64d57b4e818c7e25a8e0f4569ed72a6a05fe0649eebf69f8d5c832856bf4e4fbc17967d54975324a94987f7f41835817d8994fdbd6f4c09c5500dca24a56222fea53d8967a8b2e",
        },
        HkdfCase {
            name: "RFC 5869 test case 3",
            salt: Some(Vec::new()),
            ikm: vec![0x0b; 22],
            info: Vec::new(),
            sha256: "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
            sha384: "c8c96e710f89b0d7990bca68bcdec8cf854062e54c73a7abc743fade9b242daacc1cea5670415b52849c",
        },
        HkdfCase {
            name: "an absent salt",
            salt: None,
            ikm: vec![0x0b; 40],
            info: b"hello".to_vec(),
            sha256: "17fd36c2b9c46c5be870979e505ffeab95720ff4eb9bffcd1271a1997cb38e03dba97914b0d7151e1fe909f28cdf5650f74424e93dbbf6e6271e56694039dcf287fd4174be7f2bcefa648f3c7a59dd11786189890ba9e00bf7909818398fa303",
            sha384: "d545dd3aff5b1946d486fdb8d8882ee01cc1a548b60575e4d75d0f5f2340ee6c9e7c65d0ee79dbb2071d66a550c48aa393868b7c69416b3e614498b8c2fc8282aecd46cfb147dcd0690d19ade66c70fe879204b6822d977e46804ce57672b4b8",
        },
    ]
}

fn check_hkdf_cases(hkdf: &dyn Hkdf, hash: HashAlgorithm) -> Result<(), Error> {
    for case in hkdf_cases() {
        let expected = unhex(match hash {
            HashAlgorithm::SHA256 => case.sha256,
            _ => case.sha384,
        });
        let expander = hkdf.extract_from_secret(case.salt.as_deref(), &case.ikm);
        let (head, tail) = case.info.split_at(case.info.len() / 2);
        for info in [&[&case.info[..]][..], &[head, tail][..]] {
            let mut output = vec![0u8; expected.len()];
            expander
                .expand_slice(info, &mut output)
                .map_err(|_| Error::from(format!("HKDF expand_slice failed for {}", case.name)))?;
            Error::assert_eq(
                output.as_slice(),
                expected.as_slice(),
                &format!("HKDF gave wrong output for {}", case.name),
            )?;
        }
    }
    Ok(())
}

fn check_hmac(hkdf: &dyn Hkdf, hash: HashAlgorithm) -> Result<(), Error> {
    for case in HMAC_CASES {
        let expected = match hash {
            HashAlgorithm::SHA256 => case.sha256,
            HashAlgorithm::SHA384 => case.sha384,
            _ => unreachable!(),
        };
        Error::assert_eq(
            hkdf.hmac_sign(&OkmBlock::new(case.key), case.message)
                .as_ref(),
            unhex(expected).as_slice(),
            &format!(
                "{hash:?} Hkdf::hmac_sign gave wrong output for {}",
                case.name
            ),
        )?;
    }
    Ok(())
}

/// Known answers for HMAC.
///
/// These are RFC 4231 test cases 1 to 4, then cases covering an empty key and message,
/// a key of a full SHA-256 block, and keys of the hash length as rustls uses them.  Keys
/// longer than [`OkmBlock::MAX_LEN`] cannot be expressed.  The answers were computed with
/// Python's `hmac` module, and agree with the published ones for RFC 4231.
struct HmacCase {
    name: &'static str,
    key: &'static [u8],
    message: &'static [u8],
    sha256: &'static str,
    sha384: &'static str,
}

const HMAC_CASES: &[HmacCase] = &[
    HmacCase {
        name: "RFC 4231 test case 1",
        key: &[0x0b; 20],
        message: b"Hi There",
        sha256: "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
        sha384: "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
    },
    HmacCase {
        name: "RFC 4231 test case 2",
        key: b"Jefe",
        message: b"what do ya want for nothing?",
        sha256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        sha384: "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
    },
    HmacCase {
        name: "RFC 4231 test case 3",
        key: &[0xaa; 20],
        message: &[0xdd; 50],
        sha256: "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
        sha384: "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
    },
    HmacCase {
        name: "RFC 4231 test case 4",
        key: &[
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
        ],
        message: &[0xcd; 50],
        sha256: "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
        sha384: "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
    },
    HmacCase {
        name: "an empty key and message",
        key: b"",
        message: b"",
        sha256: "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
        sha384: "6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8209cd4b792302840234adc",
    },
    HmacCase {
        name: "a 64-byte key",
        key: &[0x5a; 64],
        message: b"rustls",
        sha256: "8410931ad589fc2a6123433f0a0d8574c62682a6bafe9f68c2d6a21056356932",
        sha384: "3d184c3c60039f3821840a899ce845fc214be9e7067b91764de0d15e527eb6dfff56b6711a20d4d5c13c2f5f69ef82fe",
    },
    HmacCase {
        name: "a 32-byte key and multi-block message",
        key: &[0x33; 32],
        message: &[0x44; 200],
        sha256: "5034d49322d99677d1dc04a5b7dc53939f5e0f211dbfd7f79058eabfbbc3389a",
        sha384: "7f4d1378daed3693ffb5e77489dd95a19152cf5072033f3ef8c943f46103ad8da2862142eda89fef37757eba50f9332e",
    },
    HmacCase {
        name: "a 48-byte key and multi-block message",
        key: &[0x33; 48],
        message: &[0x44; 200],
        sha256: "b731070949b59c843f8be1553e8ecab592ea342f3241d36769b97763d664e23c",
        sha384: "20b098af508cfc5173f990b4c6dcffcce795232e82ebd9665e3813ce6e62a4e9fcc9e7e1bc387350892c8d547145ce14",
    },
];

/// Check `expander` yields `expected`, both when `info` is given whole and in pieces.
fn check_expand(expander: &dyn HkdfExpander, expected: &[u8], what: &str) -> Result<(), Error> {
    for info in [
        &[HKDF_INFO][..],
        &[&HKDF_INFO[..3], &[], &HKDF_INFO[3..]][..],
    ] {
        let mut output = vec![0u8; expected.len()];
        expander
            .expand_slice(info, &mut output)
            .map_err(|_| Error::from(format!("{what}: expand_slice failed")))?;
        Error::assert_eq(
            output.as_slice(),
            expected,
            &format!("{what}: expand_slice gave wrong output"),
        )?;
    }
    Ok(())
}

/// Known-answer TLS1.3 records, as `(seq, wire record)`.
///
/// Each protects [`RECORD_PLAINTEXT`] as a handshake message under the baseline's test key
/// and an IV of `0x5c` bytes.  The second record carries three bytes of padding.  These
/// were computed with Python's `cryptography` package.
fn record_known_answers(aead: &BaselineAead) -> [(u64, Vec<u8>); 2] {
    let (plain, padded) = match aead {
        BaselineAead::Aes128Gcm => (
            "17030300247bc7c98d972a3eb3fecc1540078673b08ef53d02430c1c40dbc229e48ca24d6012911bc8",
            "1703030027a4dcd829e3d7fec7b798857d3fcc381d5ebd773621b423d02a0016033d70b1d68139debf1324b2",
        ),
        BaselineAead::Aes256Gcm => (
            "170303002460856a64a1119ba0c4c095df094f54ee98fc88c841d104a204839b3da41b7bb95c4b3ac9",
            "1703030027a8669c305ceafca8748015e09f00fd45c4b9deebdbcb4cb5ea14b445cc5e7bfcc060590e839402",
        ),
        BaselineAead::Chacha20Poly1305 => (
            "17030300242c82c9dedd2fa7f9009d3f6ea5765c1a0b45e578f7f51ff25c76a0020bb0e7cf8bdceb6a",
            "1703030027a208563802c8d0e6ec02212f8e3f4d0444dc8af75c435f2304ad0cedacc00f1c2a7df5daa237cd",
        ),
    };
    [(3, unhex(plain)), (4, unhex(padded))]
}

const RECORD_PLAINTEXT: &[u8] = b"the quick brown fox";

fn check_aead(alg: &dyn Tls13AeadAlgorithm, aead: &BaselineAead) -> Result<(), Error> {
    Error::assert_eq(
        alg.key_len(),
        aead.key_len(),
        "wrong Tls13AeadAlgorithm::key_len",
    )?;
    Error::assert_eq(alg.iv_len(), 12, "wrong Tls13AeadAlgorithm::iv_len")?;

    let iv = || Iv::new(&[0x5c; 12]).expect("valid iv");
    let secrets = alg
        .extract_keys(aead.aead_key(), iv())
        .map_err(|err| Error::from_rustls(err.into(), "extract_keys failed"))?;
    aead.check_extracted_secrets(secrets, &[0x5c; 12])?;

    let [(seq, expected), (padded_seq, padded)] = record_known_answers(aead);
    let header_len = 5;

    for_each_plaintext_shape(RECORD_PLAINTEXT, |what, payload| {
        let sealed = seal_record(
            &mut *alg.encrypter(aead.aead_key(), iv()),
            Record::new(
                ContentType::Handshake,
                EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
                payload,
            ),
            seq,
            ContentType::ApplicationData,
        )?;
        Error::assert_eq(
            sealed.as_slice(),
            &expected[header_len..],
            &format!("TLS1.3 encrypt gave wrong output for {what}"),
        )
    })?;

    for (seq, record, what) in [
        (seq, &expected, "unpadded"),
        (padded_seq, &padded, "padded"),
    ] {
        let mut buffer = record[header_len..].to_vec();
        let opened = alg
            .decrypter(aead.aead_key(), iv())
            .decrypt(inbound(ContentType::ApplicationData, &mut buffer), seq)
            .map_err(|err| Error::from_rustls(err, &format!("decrypt of {what} record failed")))?;
        Error::assert_eq(
            opened.payload,
            RECORD_PLAINTEXT,
            &format!("decrypt of {what} record gave wrong plaintext"),
        )?;
        Error::assert_eq(
            opened.typ,
            ContentType::Handshake,
            &format!("decrypt of {what} record gave wrong inner content type"),
        )?;
    }

    let mut tampered = expected[header_len..].to_vec();
    *tampered.last_mut().unwrap() ^= 0x01;
    Error::assert(
        alg.decrypter(aead.aead_key(), iv())
            .decrypt(inbound(ContentType::ApplicationData, &mut tampered), seq)
            .is_err(),
        "TLS1.3 decrypt accepted a tampered authentication tag",
    )?;

    for len in 0..expected.len() - header_len {
        let mut short = expected[header_len..header_len + len].to_vec();
        Error::assert(
            alg.decrypter(aead.aead_key(), iv())
                .decrypt(inbound(ContentType::ApplicationData, &mut short), seq)
                .is_err(),
            &format!("TLS1.3 decrypt accepted a record truncated to {len} bytes"),
        )?;
    }

    let mut wrong_seq = expected[header_len..].to_vec();
    Error::assert(
        alg.decrypter(aead.aead_key(), iv())
            .decrypt(
                inbound(ContentType::ApplicationData, &mut wrong_seq),
                seq + 1,
            )
            .is_err(),
        "TLS1.3 decrypt accepted a record under the wrong sequence number",
    )?;

    let mut wrong_header = expected[header_len..].to_vec();
    Error::assert(
        alg.decrypter(aead.aead_key(), iv())
            .decrypt(inbound(ContentType::Handshake, &mut wrong_header), seq)
            .is_err(),
        "TLS1.3 decrypt accepted a record whose header was altered",
    )?;

    Ok(())
}

fn inbound(typ: ContentType, payload: &mut [u8]) -> Record<InboundOpaque<'_>> {
    Record::new(
        typ,
        EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        InboundOpaque(payload),
    )
}

/// A QUIC known answer test for one AEAD.
///
/// The ChaCha20-Poly1305 values, and the AES-128 header protection values, are from
/// RFC 9001 appendices A.5 and A.2.  The others were computed with Python's `cryptography`
/// package, which agrees with those appendices.
struct QuicKnownAnswer {
    key: &'static str,
    iv: &'static str,
    packet_number: u64,
    header: &'static str,
    payload: &'static str,
    sealed: &'static str,
    hp_key: &'static str,
    sample: &'static str,
    mask: &'static str,
}

fn quic_known_answer(aead: &BaselineAead) -> QuicKnownAnswer {
    match aead {
        BaselineAead::Aes128Gcm => QuicKnownAnswer {
            key: "2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a",
            iv: "5c5c5c5c5c5c5c5c5c5c5c5c",
            packet_number: 654360564,
            header: "4200bff4",
            payload: "010203",
            sealed: "ee0cfd2d8e13f27fd8ba65d74ad89c234b1c6b",
            hp_key: "9f50449e04a0e810283a1e9933adedd2",
            sample: "d1b1c98dd7689fb8ec11d242b123dc9b",
            mask: "437b9aec36",
        },
        BaselineAead::Aes256Gcm => QuicKnownAnswer {
            key: "2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f2f",
            iv: "5c5c5c5c5c5c5c5c5c5c5c5c",
            packet_number: 654360564,
            header: "4200bff4",
            payload: "010203",
            sealed: "c27fadc774842503189b7b6738d646e94a6386",
            hp_key: "7777777777777777777777777777777777777777777777777777777777777777",
            sample: "000102030405060708090a0b0c0d0e0f",
            mask: "4325880fa0",
        },
        BaselineAead::Chacha20Poly1305 => QuicKnownAnswer {
            key: "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8",
            iv: "e0459b3474bdd0e44a41c144",
            packet_number: 654360564,
            header: "4200bff4",
            payload: "01",
            sealed: "655e5cd55c41f69080575d7999c25a5bfb",
            hp_key: "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4",
            sample: "5e5cd55c41f69080575d7999c25a5bfb",
            mask: "aefefe7d03",
        },
    }
}

fn check_quic(alg: &dyn quic::Algorithm, aead: &BaselineAead) -> Result<(), Error> {
    let known = quic_known_answer(aead);
    Error::assert_eq(
        alg.aead_key_len(),
        aead.key_len(),
        "wrong quic::Algorithm::aead_key_len",
    )?;

    let packet_key = || {
        alg.packet_key(
            BaselineAead::key_from(&unhex(known.key)),
            Iv::new(&unhex(known.iv)).expect("valid iv"),
        )
    };
    let key = packet_key();
    Error::assert_eq(key.tag_len(), 16, "wrong quic::PacketKey::tag_len")?;
    let (max_confidentiality, max_integrity) = match aead {
        BaselineAead::Aes128Gcm | BaselineAead::Aes256Gcm => (1 << 23, 1 << 52),
        BaselineAead::Chacha20Poly1305 => (u64::MAX, 1 << 36),
    };
    Error::assert(
        key.confidentiality_limit() <= max_confidentiality,
        "excess quic::PacketKey::confidentiality_limit",
    )?;
    Error::assert(
        key.integrity_limit() <= max_integrity,
        "excess quic::PacketKey::integrity_limit",
    )?;

    let header = unhex(known.header);
    let payload = unhex(known.payload);
    let expected = unhex(known.sealed);

    let mut buffer = payload.clone();
    let tag = key
        .encrypt_in_place(known.packet_number, &header, &mut buffer, None)
        .map_err(|err| Error::from_rustls(err, "QUIC packet encrypt failed"))?;
    buffer.extend_from_slice(tag.as_ref());
    Error::assert_eq(
        buffer.as_slice(),
        expected.as_slice(),
        "QUIC packet encrypt gave wrong output",
    )?;

    let mut buffer = expected.clone();
    let opened = packet_key()
        .decrypt_in_place(known.packet_number, &header, &mut buffer, None)
        .map_err(|err| Error::from_rustls(err, "QUIC packet decrypt failed"))?;
    Error::assert_eq(
        opened,
        payload.as_slice(),
        "QUIC packet decrypt gave wrong output",
    )?;

    let mut tampered = expected.clone();
    *tampered.last_mut().unwrap() ^= 0x01;
    Error::assert(
        packet_key()
            .decrypt_in_place(known.packet_number, &header, &mut tampered, None)
            .is_err(),
        "QUIC packet decrypt accepted a tampered authentication tag",
    )?;

    let mut wrong_pn = expected.clone();
    Error::assert(
        packet_key()
            .decrypt_in_place(known.packet_number + 1, &header, &mut wrong_pn, None)
            .is_err(),
        "QUIC packet decrypt accepted the wrong packet number",
    )?;

    let mut wrong_header = expected.clone();
    Error::assert(
        packet_key()
            .decrypt_in_place(
                known.packet_number,
                &[0x43, 0x00, 0xbf, 0xf4],
                &mut wrong_header,
                None,
            )
            .is_err(),
        "QUIC packet decrypt accepted an altered header",
    )?;

    let mut multipath = payload.clone();
    let tag = key
        .encrypt_in_place(known.packet_number, &header, &mut multipath, Some(7))
        .map_err(|err| Error::from_rustls(err, "QUIC multipath packet encrypt failed"))?;
    multipath.extend_from_slice(tag.as_ref());
    Error::assert(multipath != expected, "QUIC packet encrypt ignored path_id")?;
    Error::assert_eq(
        packet_key()
            .decrypt_in_place(known.packet_number, &header, &mut multipath, Some(7))
            .map_err(|err| Error::from_rustls(err, "QUIC multipath packet decrypt failed"))?,
        payload.as_slice(),
        "QUIC multipath packet decrypt gave wrong output",
    )?;

    check_header_protection(
        &*alg.header_protection_key(BaselineAead::key_from(&unhex(known.hp_key))),
        &unhex(known.sample),
        &unhex(known.mask),
    )
}

/// Check published QUIC vectors, which exercise rustls's QUIC key schedule over the suite's
/// HKDF, packet protection and header protection together.
fn check_quic_vectors(
    suite: &'static Tls13CipherSuite,
    quic: &dyn quic::Algorithm,
    aead: &BaselineAead,
) -> Result<(), Error> {
    match aead {
        BaselineAead::Aes128Gcm => check_quic_multipath(suite, quic),
        BaselineAead::Chacha20Poly1305 => {
            for (version, protected) in [
                (
                    quic::Version::V1,
                    "4cfe4189655e5cd55c41f69080575d7999c25a5bfb",
                ),
                (
                    quic::Version::V2,
                    "5558b1c60ae7b6b932bc27d786f4bc2bb20f2162ba",
                ),
            ] {
                check_quic_short_packet(suite, quic, version, &unhex(protected))?;
            }
            Ok(())
        }
        BaselineAead::Aes256Gcm => Ok(()),
    }
}

/// Check that `initial` supplies working Initial packet protection.
///
/// This uses published Initial packets, which exercise rustls's Initial key schedule over the
/// HKDF, packet protection and header protection in [`QuicProvider::initial`].
fn check_quic_initial_suite(initial: quic::InitialSuite) -> Result<(), Error> {
    for (version, header, protected) in [
        (
            quic::Version::V1,
            "c1000000010008f067a5502a4262b50040750001",
            QUIC_V1_SERVER_INITIAL,
        ),
        (
            quic::Version::V2,
            "d16b3343cf0008f067a5502a4262b50040750001",
            QUIC_V2_SERVER_INITIAL,
        ),
    ] {
        check_quic_initial(initial, version, &unhex(header), &unhex(protected))?;
    }
    Ok(())
}

/// The server's initial packet from RFC 9001 appendix A.3, as protected for QUIC v1.
///
/// This was computed with Python's `cryptography` package, which reproduces both this
/// appendix and [`QUIC_V2_SERVER_INITIAL`].
const QUIC_V1_SERVER_INITIAL: &str = "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee";

/// The server's initial packet from RFC 9369 appendix A.3.
const QUIC_V2_SERVER_INITIAL: &str = "dc6b3343cf0008f067a5502a4262b5004075d92faaf16f05d8a4398c47089698baeea26b91eb761d9b89237bbf87263017915358230035f7fd3945d88965cf17f9af6e16886c61bfc703106fbaf3cb4cfa52382dd16a393e42757507698075b2c984c707f0a0812d8cd5a6881eaf21ceda98f4bd23f6fe1a3e2c43edd9ce7ca84bed8521e2e140";

/// The server's initial payload, shared by RFC 9001 and RFC 9369 appendix A.3.
const QUIC_SERVER_INITIAL_PAYLOAD: &str = "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304";

/// Protect the server's initial packet, and check the client can remove that protection.
fn check_quic_initial(
    initial: quic::InitialSuite,
    version: quic::Version,
    header: &[u8],
    expected: &[u8],
) -> Result<(), Error> {
    let client_dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let packet_number = 1;
    let pn_len = 2;
    let payload = unhex(QUIC_SERVER_INITIAL_PAYLOAD);

    let server = initial.keys(&client_dcid, quic::Side::Server, version);
    let mut sealed = payload.clone();
    let tag = server
        .local
        .packet
        .encrypt_in_place(packet_number, header, &mut sealed, None)
        .map_err(|err| Error::from_rustls(err, "QUIC initial packet encrypt failed"))?;
    sealed.extend_from_slice(tag.as_ref());

    let mut protected_header = header.to_vec();
    let (first, rest) = protected_header.split_at_mut(1);
    let pn_offset = rest.len() - pn_len;
    let sample_offset = 4 - pn_len;
    server
        .local
        .header
        .encrypt_in_place(
            &sealed[sample_offset..sample_offset + 16],
            &mut first[0],
            &mut rest[pn_offset..],
        )
        .map_err(|err| Error::from_rustls(err, "QUIC initial header protection failed"))?;

    let packet = [&protected_header[..], &sealed[..]].concat();
    Error::assert_eq(
        packet.as_slice(),
        expected,
        &format!("QUIC {version:?} server initial packet is wrong"),
    )?;

    let client = initial.keys(&client_dcid, quic::Side::Client, version);
    let (header_part, body) = packet.split_at(header.len());
    let mut unprotected_header = header_part.to_vec();
    let (first, rest) = unprotected_header.split_at_mut(1);
    client
        .remote
        .header
        .decrypt_in_place(
            &body[sample_offset..sample_offset + 16],
            &mut first[0],
            &mut rest[pn_offset..],
        )
        .map_err(|err| Error::from_rustls(err, "QUIC initial header unprotection failed"))?;
    Error::assert_eq(
        unprotected_header.as_slice(),
        header,
        &format!("QUIC {version:?} initial header unprotection is wrong"),
    )?;

    let mut body = body.to_vec();
    let opened = client
        .remote
        .packet
        .decrypt_in_place(packet_number, header, &mut body, None)
        .map_err(|err| Error::from_rustls(err, "QUIC initial packet decrypt failed"))?;
    Error::assert_eq(
        opened,
        payload.as_slice(),
        &format!("QUIC {version:?} initial packet decrypt is wrong"),
    )
}

/// Protect the short-header packet from RFC 9001 appendix A.5, or RFC 9369 appendix A.5.
fn check_quic_short_packet(
    suite: &Tls13CipherSuite,
    quic: &dyn quic::Algorithm,
    version: quic::Version,
    expected: &[u8],
) -> Result<(), Error> {
    let secret = OkmBlock::new(&unhex(
        "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b",
    ));
    let builder = quic::KeyBuilder::new(&secret, version, quic, suite.hkdf_provider);
    let packet_number = 654360564;
    let header = [0x42, 0x00, 0xbf, 0xf4];
    let payload = [0x01];

    let mut packet = payload.to_vec();
    let tag = builder
        .packet_key()
        .encrypt_in_place(packet_number, &header, &mut packet, None)
        .map_err(|err| Error::from_rustls(err, "QUIC short packet encrypt failed"))?;
    packet.extend_from_slice(tag.as_ref());

    let mut protected_header = header;
    let (first, rest) = protected_header.split_at_mut(1);
    builder
        .header_protection_key()
        .encrypt_in_place(&packet[1..17], &mut first[0], rest)
        .map_err(|err| Error::from_rustls(err, "QUIC short packet header protection failed"))?;

    Error::assert_eq(
        [&protected_header[..], &packet[..]]
            .concat()
            .as_slice(),
        expected,
        &format!("QUIC {version:?} short packet is wrong"),
    )
}

/// Check the multipath packet protection known answer from picoquic's `multipath_aead_test`.
///
/// See <https://github.com/private-octopus/picoquic/blob/be0d99e6d4f8759cb7920425351c06a1c6f4a958/picoquictest/multipath_test.c#L1537-L1606>.
/// The secret's 26th byte really is 35.
fn check_quic_multipath(suite: &Tls13CipherSuite, quic: &dyn quic::Algorithm) -> Result<(), Error> {
    let secret = OkmBlock::new(&unhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718231a1b1c1d1e1f",
    ));
    let key =
        quic::KeyBuilder::new(&secret, quic::Version::V1, quic, suite.hkdf_provider).packet_key();
    let payload = b"The quick brown fox jumps over the lazy dog";
    let mut sealed = payload.to_vec();
    let tag = key
        .encrypt_in_place(12345, b"This is a test", &mut sealed, Some(2))
        .map_err(|err| Error::from_rustls(err, "QUIC multipath packet encrypt failed"))?;
    sealed.extend_from_slice(tag.as_ref());
    Error::assert_eq(
        sealed.as_slice(),
        unhex("7b8be8348819c98ffa595727253f00d2dce3ba8cb7fb0dcb0674cc64a6402bb9ae55d4a3f28d18a63ee4bb89f81f987ef0974f33fd822b72adeafe").as_slice(),
        "QUIC multipath packet encrypt gave wrong output",
    )
}

fn check_header_protection(
    key: &dyn quic::HeaderProtectionKey,
    sample: &[u8],
    mask: &[u8],
) -> Result<(), Error> {
    Error::assert_eq(
        key.sample_len(),
        16,
        "wrong HeaderProtectionKey::sample_len",
    )?;

    for (first, first_mask, packet_number) in [
        (0x42u8, 0x1fu8, &[0x00u8, 0xbf, 0xf4][..]),
        (0xc3, 0x0f, &[0x00, 0x00, 0x00, 0x02][..]),
    ] {
        let mut protected_first = first;
        let mut protected_pn = packet_number.to_vec();
        key.encrypt_in_place(sample, &mut protected_first, &mut protected_pn)
            .map_err(|err| Error::from_rustls(err, "header protection encrypt failed"))?;

        let expected_pn = packet_number
            .iter()
            .zip(&mask[1..])
            .map(|(pn, m)| pn ^ m)
            .collect::<Vec<_>>();
        Error::assert_eq(
            protected_first,
            first ^ (mask[0] & first_mask),
            "header protection masked the first byte wrongly",
        )?;
        Error::assert_eq(
            protected_pn.as_slice(),
            expected_pn.as_slice(),
            "header protection masked the packet number wrongly",
        )?;

        key.decrypt_in_place(sample, &mut protected_first, &mut protected_pn)
            .map_err(|err| Error::from_rustls(err, "header protection decrypt failed"))?;
        Error::assert_eq(
            (protected_first, protected_pn.as_slice()),
            (first, packet_number),
            "header protection decrypt did not restore the header",
        )?;
    }

    let mut first = 0x42;
    let mut packet_number = [0x00, 0xbf, 0xf4];
    Error::assert(
        key.encrypt_in_place(&sample[..15], &mut first, &mut packet_number)
            .is_err(),
        "header protection accepted a short sample",
    )?;
    Error::assert_eq(
        (first, packet_number),
        (0x42, [0x00, 0xbf, 0xf4]),
        "header protection modified the header despite failing",
    )?;

    for decrypt in [false, true] {
        let mut first = 0xc3;
        let mut packet_number = [0x00, 0x00, 0x00, 0x02, 0x00];
        let outcome = match decrypt {
            false => key.encrypt_in_place(sample, &mut first, &mut packet_number),
            true => key.decrypt_in_place(sample, &mut first, &mut packet_number),
        };
        Error::assert(
            outcome.is_err(),
            &format!("header protection (decrypt: {decrypt}) accepted a 5-byte packet number"),
        )?;
        Error::assert_eq(
            (first, packet_number),
            (0xc3, [0x00, 0x00, 0x00, 0x02, 0x00]),
            "header protection modified the header despite failing",
        )?;
    }

    Ok(())
}
