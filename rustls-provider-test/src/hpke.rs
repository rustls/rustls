use core::fmt::Debug;

use rustls::crypto::hpke::{
    EncapsulatedSecret, Hpke, HpkeAead, HpkeKdf, HpkeKem, HpkePrivateKey, HpkePublicKey, HpkeSuite,
    HpkeSymmetricCipherSuite,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};

use super::{Error, Report, ReportItem};

impl Report {
    /// Tests the given HPKE suites, and their interoperation with `reference`.
    ///
    /// Each suite in `under_test` is checked against the known-answer vectors that apply
    /// to it, then for round trips with itself and with the suite in `reference` that
    /// has the same [`HpkeSuite`], if any.  A suite with no applicable known-answer
    /// vectors is reported as untested.
    ///
    /// Pass the same suites as `under_test` and `reference` if no independent reference
    /// is available.
    pub fn test_hpke(
        &mut self,
        under_test: &[&'static dyn Hpke],
        reference: &[&'static dyn Hpke],
    ) -> Result<(), Error> {
        let base_mode = parse::<Vec<BaseModeVector>>(BASE_MODE)?;
        let decrypt = parse::<Wycheproof<DecryptTest>>(WYCHEPROOF_DECRYPT)?;
        let encap = parse::<Wycheproof<EncapTest>>(WYCHEPROOF_ENCAP)?;
        let sequence = parse::<Wycheproof<SequenceTest>>(WYCHEPROOF_SEQUENCE)?;

        for hpke in under_test {
            let suite = hpke.suite();
            let mut known_answers = 0;

            for vector in base_mode
                .iter()
                .filter(|v| v.suite() == suite)
            {
                check_base_mode(*hpke, vector)?;
                known_answers += 1;
            }
            for test in decrypt.tests_for(suite) {
                check_decrypt(*hpke, test)?;
                known_answers += 1;
            }
            for test in encap.tests_for(suite) {
                check_encap(*hpke, test)?;
                known_answers += 1;
            }
            for test in sequence.tests_for(suite) {
                check_sequence(*hpke, test)?;
                known_answers += 1;
            }

            check_round_trip(*hpke, *hpke, "itself")?;
            check_rejections(*hpke)?;
            if suite.kem == HpkeKem::DHKEM_X25519_HKDF_SHA256 {
                check_x25519_high_bit(*hpke)?;
            }
            if let Some(other) = reference
                .iter()
                .find(|r| r.suite() == suite)
            {
                check_round_trip(*hpke, *other, "reference opener")?;
                check_round_trip(*other, *hpke, "reference sealer")?;
            }

            match known_answers {
                0 => self
                    .untested
                    .push(ReportItem::Hpke(*hpke)),
                _ => self
                    .passed
                    .push(ReportItem::Hpke(*hpke)),
            }
        }

        Ok(())
    }
}

/// Check `hpke` opens a base-mode vector, both as a single message and as a sequence.
///
/// Every vector has the same `info`, and its `i`th message is [`BASE_MODE_PLAINTEXT`]
/// sealed with the AAD `Count-i`.
fn check_base_mode(hpke: &dyn Hpke, vector: &BaseModeVector) -> Result<(), Error> {
    let suite = vector.suite();
    let sk_rm = HpkePrivateKey::from(vector.sk_rm.0.clone());
    let enc = EncapsulatedSecret(vector.enc.0.clone());

    let plaintext = hpke
        .open(&enc, BASE_MODE_INFO, b"Count-0", &vector.ct[0], &sk_rm)
        .map_err(|err| {
            Error::from_rustls(
                err,
                &format!("{suite:?} open of {} vector failed", vector.source),
            )
        })?;
    Error::assert_eq(
        plaintext.as_slice(),
        BASE_MODE_PLAINTEXT,
        &format!(
            "{suite:?} open of {} vector gave wrong plaintext",
            vector.source
        ),
    )?;

    let mut opener = hpke
        .setup_opener(&enc, BASE_MODE_INFO, &sk_rm)
        .map_err(|err| {
            Error::from_rustls(
                err,
                &format!("{suite:?} setup_opener for {} vector failed", vector.source),
            )
        })?;
    for (seq, ct) in vector.ct.iter().enumerate() {
        let plaintext = opener
            .open(format!("Count-{seq}").as_bytes(), ct)
            .map_err(|err| {
                Error::from_rustls(
                    err,
                    &format!("{suite:?} open of {} message {seq} failed", vector.source),
                )
            })?;
        Error::assert_eq(
            plaintext.as_slice(),
            BASE_MODE_PLAINTEXT,
            &format!(
                "{suite:?} open of {} message {seq} gave wrong plaintext",
                vector.source
            ),
        )?;
    }

    let (enc, ct) = hpke
        .seal(
            BASE_MODE_INFO,
            b"Count-0",
            BASE_MODE_PLAINTEXT,
            &HpkePublicKey(vector.pk_rm.0.clone()),
        )
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} seal to vector key failed")))?;
    Error::assert_eq(
        (enc.0.len(), ct.len()),
        (vector.enc.len(), vector.ct[0].len()),
        &format!("{suite:?} seal gave output of the wrong length"),
    )?;
    Error::assert_eq(
        hpke.open(&enc, BASE_MODE_INFO, b"Count-0", &ct, &sk_rm)
            .ok()
            .as_deref(),
        Some(BASE_MODE_PLAINTEXT),
        &format!("{suite:?} could not open its own seal to a vector key"),
    )
}

/// Check `hpke` accepts or rejects a single-shot Wycheproof decryption as it should.
fn check_decrypt(hpke: &dyn Hpke, test: &DecryptTest) -> Result<(), Error> {
    let sk_rm = HpkePrivateKey::from(test.sk_rm.0.clone());
    let enc = EncapsulatedSecret(test.enc.0.clone());
    let opener = hpke.setup_opener(&enc, &test.info, &sk_rm);
    if test
        .flags
        .iter()
        .any(|flag| WRONG_LENGTH_ENC_FLAGS.contains(&flag.as_str()))
    {
        Error::assert(
            opener.is_err(),
            &format!(
                "{:?} Wycheproof decrypt test {}: setup_opener accepted an enc of the wrong length",
                hpke.suite(),
                test.tc_id
            ),
        )?;
    }
    let outcome = opener.and_then(|mut opener| opener.open(&test.aad, &test.ct));
    if let Some(pt) = check(hpke, "decrypt", test.tc_id, test.result, outcome)? {
        Error::assert_eq(
            pt.as_slice(),
            &test.pt[..],
            &format!(
                "{:?} Wycheproof decrypt test {} gave wrong plaintext",
                hpke.suite(),
                test.tc_id
            ),
        )?;
    }
    Ok(())
}

/// Check `hpke` opens a Wycheproof encapsulation, and accepts or rejects its recipient
/// public key as it should.
fn check_encap(hpke: &dyn Hpke, test: &EncapTest) -> Result<(), Error> {
    let sk_rm = test
        .sk_rm
        .as_ref()
        .map(|sk_rm| HpkePrivateKey::from(sk_rm.0.clone()));
    if let Some(sk_rm) = &sk_rm {
        let pt = hpke
            .open(
                &EncapsulatedSecret(test.enc.0.clone()),
                &test.info,
                &test.aad,
                &test.ct,
                sk_rm,
            )
            .map_err(|err| {
                Error::from_rustls(
                    err,
                    &format!(
                        "{:?} Wycheproof encap test {}: open failed",
                        hpke.suite(),
                        test.tc_id
                    ),
                )
            })?;
        Error::assert_eq(
            pt.as_slice(),
            &test.pt[..],
            &format!(
                "{:?} Wycheproof encap test {} gave wrong plaintext",
                hpke.suite(),
                test.tc_id
            ),
        )?;
    }

    let outcome = hpke
        .setup_sealer(&test.info, &HpkePublicKey(test.pk_rm.0.clone()))
        .and_then(|(enc, mut sealer)| Ok((enc, sealer.seal(&test.aad, &test.pt)?)));
    let Some((enc, ct)) = check(hpke, "encap", test.tc_id, test.result, outcome)? else {
        return Ok(());
    };
    Error::assert_eq(
        (enc.0.len(), ct.len()),
        (test.enc.len(), test.ct.len()),
        &format!(
            "{:?} Wycheproof encap test {}: seal gave output of the wrong length",
            hpke.suite(),
            test.tc_id
        ),
    )?;
    if let Some(sk_rm) = &sk_rm {
        Error::assert_eq(
            hpke.open(&enc, &test.info, &test.aad, &ct, sk_rm)
                .ok()
                .as_deref(),
            Some(&test.pt[..]),
            &format!(
                "{:?} Wycheproof encap test {}: could not open own seal",
                hpke.suite(),
                test.tc_id
            ),
        )?;
    }
    Ok(())
}

/// Check `hpke` opens a Wycheproof sequence of messages with one context.
///
/// Each message must be accepted or rejected as the vector says.  The vectors include
/// replayed, reordered and retried messages, so a failed open must not advance the
/// sequence number.
fn check_sequence(hpke: &dyn Hpke, test: &SequenceTest) -> Result<(), Error> {
    let mut opener = hpke
        .setup_opener(
            &EncapsulatedSecret(test.enc.0.clone()),
            &test.info,
            &HpkePrivateKey::from(test.sk_rm.0.clone()),
        )
        .map_err(|err| {
            Error::from_rustls(
                err,
                &format!(
                    "{:?} Wycheproof sequence test {}: setup_opener failed",
                    hpke.suite(),
                    test.tc_id
                ),
            )
        })?;
    for decryption in &test.decryptions {
        let outcome = opener.open(&decryption.aad, &decryption.ct);
        if let Some(pt) = check(hpke, "sequence", test.tc_id, decryption.result, outcome)? {
            Error::assert_eq(
                pt.as_slice(),
                &decryption.pt[..],
                &format!(
                    "{:?} Wycheproof sequence test {} gave wrong plaintext for sequence number {}",
                    hpke.suite(),
                    test.tc_id,
                    decryption.sequence_number
                ),
            )?;
        }
    }
    Ok(())
}

/// Check messages sealed by `sealer` are opened by `opener`, singly and in sequence.
fn check_round_trip(sealer: &dyn Hpke, opener: &dyn Hpke, what: &str) -> Result<(), Error> {
    let suite = sealer.suite();
    let (pk, sk) = opener
        .generate_key_pair()
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} generate_key_pair failed")))?;
    let info = b"rustls-provider-test";

    let (enc, ct) = sealer
        .seal(info, b"aad", b"single", &pk)
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} seal for {what} failed")))?;
    Error::assert_eq(
        opener
            .open(&enc, info, b"aad", &ct, &sk)
            .ok()
            .as_deref(),
        Some(&b"single"[..]),
        &format!("{suite:?} open by {what} of a single message failed"),
    )?;

    let (enc, mut seal_ctx) = sealer
        .setup_sealer(info, &pk)
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} setup_sealer failed")))?;
    let mut open_ctx = opener
        .setup_opener(&enc, info, &sk)
        .map_err(|err| {
            Error::from_rustls(err, &format!("{suite:?} setup_opener by {what} failed"))
        })?;
    for (aad, pt) in [
        (&b"first"[..], &b""[..]),
        (b"", b"second"),
        (b"third", &[0x33; 1000]),
    ] {
        let ct = seal_ctx
            .seal(aad, pt)
            .map_err(|err| Error::from_rustls(err, &format!("{suite:?} seal failed")))?;
        Error::assert_eq(
            open_ctx.open(aad, &ct).ok().as_deref(),
            Some(pt),
            &format!("{suite:?} open by {what} of a message in sequence failed"),
        )?;
    }
    Ok(())
}

/// Check an X25519 suite either rejects a recipient public key with its high bit set, or
/// treats it as the same key.
///
/// RFC 7748 has X25519 ignore that bit, but a recipient never sets it in its own key, so
/// a sender may reasonably refuse such an encoding.
fn check_x25519_high_bit(hpke: &dyn Hpke) -> Result<(), Error> {
    let suite = hpke.suite();
    let info = b"rustls-provider-test";
    let (pk, sk) = hpke
        .generate_key_pair()
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} generate_key_pair failed")))?;
    let mut high_bit = pk.0;
    if let Some(last) = high_bit.last_mut() {
        *last |= 0x80;
    }

    let Ok((enc, ct)) = hpke.seal(info, b"aad", b"message", &HpkePublicKey(high_bit)) else {
        return Ok(());
    };
    Error::assert_eq(
        hpke.open(&enc, info, b"aad", &ct, &sk)
            .ok()
            .as_deref(),
        Some(&b"message"[..]),
        &format!("{suite:?} accepted a public key with its high bit set as a different key"),
    )
}

/// Check `hpke` rejects bad keys and messages, and that a failed open does not consume a
/// sequence number.
fn check_rejections(hpke: &dyn Hpke) -> Result<(), Error> {
    let suite = hpke.suite();
    let info = b"rustls-provider-test";
    let (pk, sk) = hpke
        .generate_key_pair()
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} generate_key_pair failed")))?;

    Error::assert(
        hpke.setup_sealer(info, &HpkePublicKey(Vec::new()))
            .is_err(),
        &format!("{suite:?} setup_sealer accepted an empty public key"),
    )?;

    let (enc, mut sealer) = hpke
        .setup_sealer(info, &pk)
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} setup_sealer failed")))?;
    let ct0 = sealer
        .seal(b"aad", b"message 0")
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} seal failed")))?;
    let ct1 = sealer
        .seal(b"aad", b"message 1")
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} seal failed")))?;

    Error::assert(
        hpke.setup_opener(&enc, info, &HpkePrivateKey::from(Vec::new()))
            .is_err(),
        &format!("{suite:?} setup_opener accepted an empty private key"),
    )?;

    let (_, other_sk) = hpke
        .generate_key_pair()
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} generate_key_pair failed")))?;
    Error::assert(
        hpke.setup_opener(&enc, info, &other_sk)
            .and_then(|mut opener| opener.open(b"aad", &ct0))
            .is_err(),
        &format!("{suite:?} opened a message with the wrong private key"),
    )?;

    let mut opener = hpke
        .setup_opener(&enc, info, &sk)
        .map_err(|err| Error::from_rustls(err, &format!("{suite:?} setup_opener failed")))?;
    Error::assert(
        opener.open(b"wrong aad", &ct0).is_err(),
        &format!("{suite:?} opened a message with the wrong AAD"),
    )?;
    for (ct, pt) in [(&ct0, &b"message 0"[..]), (&ct1, b"message 1")] {
        Error::assert_eq(
            opener.open(b"aad", ct).ok().as_deref(),
            Some(pt),
            &format!("{suite:?} failed open disturbed the sequence"),
        )?;
    }
    Ok(())
}

/// Check the `outcome` of a Wycheproof test against its expected `result`.
///
/// Returns the value of a successful outcome for further checks.  An `acceptable` result
/// is left to the implementation, so either outcome passes.
fn check<T: Debug>(
    hpke: &dyn Hpke,
    file: &str,
    tc_id: u32,
    result: TestResult,
    outcome: Result<T, rustls::Error>,
) -> Result<Option<T>, Error> {
    match (result, outcome) {
        (TestResult::Valid | TestResult::Acceptable, Ok(value)) => Ok(Some(value)),
        (TestResult::Invalid | TestResult::Acceptable, Err(_)) => Ok(None),
        (TestResult::Valid, Err(err)) => Err(Error::from_rustls(
            err,
            &format!("{:?} Wycheproof {file} test {tc_id} failed", hpke.suite()),
        )),
        (TestResult::Invalid, Ok(value)) => Err(Error::from_string(format!(
            "{:?} Wycheproof {file} test {tc_id} unexpectedly succeeded: {value:?}",
            hpke.suite()
        ))),
    }
}

fn parse<T: DeserializeOwned>(json: &str) -> Result<T, Error> {
    serde_json::from_str(json)
        .map_err(|err| Error::from_string(format!("embedded HPKE vectors are malformed: {err}")))
}

fn suite(kem: u16, kdf: u16, aead: u16) -> HpkeSuite {
    HpkeSuite {
        kem: HpkeKem::from(kem),
        sym: HpkeSymmetricCipherSuite {
            kdf_id: HpkeKdf::from(kdf),
            aead_id: HpkeAead::from(aead),
        },
    }
}

/// Base-mode vectors, as `{source, kem_id, kdf_id, aead_id, sk_rm, pk_rm, enc, ct}`.
///
/// Those with source `RFC 9180` are the base-mode vectors of RFC 9180 appendix A that
/// have encryptions, keeping only what opening needs.  RFC 9180 has no vectors for
/// DHKEM(P-384, HKDF-SHA384), so those with source `generated` were sealed by an
/// independent Python implementation of HPKE, which reproduces every RFC 9180 vector.
const BASE_MODE: &str = include_str!("testdata/hpke/base-mode.json");
const BASE_MODE_INFO: &[u8] = b"Ode on a Grecian Urn";
const BASE_MODE_PLAINTEXT: &[u8] = b"Beauty is truth, truth beauty";

const WYCHEPROOF_DECRYPT: &str =
    include_str!("testdata/hpke/wycheproof/hpke_x25519_decrypt_test.json");
const WYCHEPROOF_ENCAP: &str = include_str!("testdata/hpke/wycheproof/hpke_x25519_encap_test.json");
const WYCHEPROOF_SEQUENCE: &str =
    include_str!("testdata/hpke/wycheproof/hpke_x25519_sequence_test.json");

/// Flags of Wycheproof vectors whose `enc` is not `Nenc` bytes long.
///
/// RFC 9180 requires such an `enc` to be rejected when the opener is set up, rather than
/// when the first message fails to authenticate.
const WRONG_LENGTH_ENC_FLAGS: &[&str] = &["WrongLengthEnc", "EncTrailingByteInContext"];

#[derive(Deserialize)]
struct BaseModeVector {
    source: String,
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    sk_rm: HexBytes,
    pk_rm: HexBytes,
    enc: HexBytes,
    ct: Vec<HexBytes>,
}

impl BaseModeVector {
    fn suite(&self) -> HpkeSuite {
        suite(self.kem_id, self.kdf_id, self.aead_id)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Wycheproof<T> {
    test_groups: Vec<TestGroup<T>>,
}

impl<T> Wycheproof<T> {
    fn tests_for(&self, wanted: HpkeSuite) -> impl Iterator<Item = &T> {
        self.test_groups
            .iter()
            .filter(move |group| suite(group.kem_id, group.kdf_id, group.aead_id) == wanted)
            .flat_map(|group| group.tests.iter())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TestGroup<T> {
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    tests: Vec<T>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EncapTest {
    tc_id: u32,
    pk_rm: HexBytes,
    sk_rm: Option<HexBytes>,
    info: HexBytes,
    aad: HexBytes,
    pt: HexBytes,
    enc: HexBytes,
    ct: HexBytes,
    result: TestResult,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DecryptTest {
    tc_id: u32,
    sk_rm: HexBytes,
    info: HexBytes,
    aad: HexBytes,
    enc: HexBytes,
    ct: HexBytes,
    pt: HexBytes,
    result: TestResult,
    flags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SequenceTest {
    tc_id: u32,
    sk_rm: HexBytes,
    info: HexBytes,
    enc: HexBytes,
    decryptions: Vec<Decryption>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Decryption {
    sequence_number: u64,
    aad: HexBytes,
    ct: HexBytes,
    pt: HexBytes,
    result: TestResult,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum TestResult {
    Valid,
    Invalid,
    Acceptable,
}

/// A byte string, hex encoded in the vector files.
struct HexBytes(Vec<u8>);

impl<'de> Deserialize<'de> for HexBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        hex::decode(String::deserialize(deserializer)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

impl core::ops::Deref for HexBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}
