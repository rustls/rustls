use core::fmt;
use core::panic::Location;

use rustls::crypto::cipher::{AeadKey, KeyBlockShape, OutboundPlain, Record, RecordEncrypter};
use rustls::crypto::kx::{ActiveKeyExchange, NamedGroup, SharedSecret, SupportedKxGroup};
use rustls::crypto::{
    CryptoProvider, SecureRandom, SignatureScheme, TicketProducer, TicketerFactory,
};
use rustls::enums::ContentType;
use rustls::pki_types::SignatureVerificationAlgorithm;
use rustls::{ConnectionTrafficSecrets, SupportedCipherSuite};

mod hash;
mod tls12;
mod tls13;

/// Tests the given `CryptoProvider`.
///
/// Some of the tests run test the provider against itself.  If you can,
/// use `test_against` and provide an independent reference provider.
///
/// Returns `Ok(_)` if all attempted tests pass.
///
/// Returns `Err(_)` if any attempted test fails.  This means not all
/// tests will have run.
///
/// The returned report will detail any untested items in the provider
/// (and why).
pub fn test(provider: CryptoProvider) -> Result<Report, Error> {
    test_against(provider.clone(), provider)
}

/// Tests `under_test` and `reference` against each other.
///
/// This runs the same tests on `under_test` as [`test()`].  In addition, items offered
/// by both providers are checked to interoperate, in both directions.
///
/// The returned report covers `under_test` only.
pub fn test_against(
    under_test: CryptoProvider,
    reference: CryptoProvider,
) -> Result<Report, Error> {
    Report::for_provider(under_test, &reference)
}

#[derive(Debug, Default)]
#[non_exhaustive]
pub struct Report {
    /// Items that were present in the provider, but this library cannot test.
    pub untested: Vec<ReportItem>,

    /// Tested items that passed.
    pub passed: Vec<ReportItem>,

    /// Attempted tests that weren't supported by the provider.
    pub unsupported: Vec<UnsupportedItem>,
}

impl Report {
    /// Returns true if no items were left untested.
    ///
    /// If this library tests everything your provider offers, then
    /// you can assert this.
    pub fn everything_was_tested(&self) -> bool {
        self.untested.is_empty()
    }

    fn for_provider(under_test: CryptoProvider, reference: &CryptoProvider) -> Result<Self, Error> {
        let CryptoProvider {
            tls12_cipher_suites,
            tls13_cipher_suites,
            kx_groups,
            signature_verification_algorithms,
            secure_random,
            key_provider: _,
            ticketer_factory,
        } = under_test;

        let mut r = Self::default();

        let tls12_hashes = tls12_cipher_suites
            .iter()
            .map(|cs| cs.common.hash_provider);
        let tls13_hashes = tls13_cipher_suites
            .iter()
            .map(|cs| cs.common.hash_provider);
        for h in tls12_hashes.chain(tls13_hashes) {
            hash::test(h)?;
        }

        for cs in tls12_cipher_suites.as_ref() {
            tls12::test_cipher_suite(&mut r, cs, reference)?;
        }

        for cs in tls13_cipher_suites.as_ref() {
            tls13::test_cipher_suite(&mut r, cs)?;
        }

        for kxg in kx_groups.as_ref() {
            r.untested
                .push(ReportItem::KeyExchangeGroup(*kxg));
        }

        let mapped = signature_verification_algorithms
            .mapping()
            .iter()
            .flat_map(|(_, algs)| algs.iter());
        for alg in signature_verification_algorithms
            .chain_validation_algorithms()
            .iter()
            .chain(mapped)
        {
            r.untested
                .push(ReportItem::SignatureVerification(*alg));
        }

        r.test_ticketer_factory(ticketer_factory)?;
        check_random(secure_random)?;
        Ok(r)
    }

    fn test_ticketer_factory(
        &mut self,
        ticketer_factory: &'static dyn TicketerFactory,
    ) -> Result<(), Error> {
        let ticketers = ticketer_factory
            .ticketer()
            .and_then(|ticketer| Ok((ticketer, ticketer_factory.ticketer()?)));
        match ticketers {
            Ok((ticketer, other)) => self.test_ticketer(&*ticketer, &*other)?,
            Err(error) => self
                .unsupported
                .push(UnsupportedItem::TicketerProvider {
                    error: Error::from_rustls(error, "TicketerFactory::ticketer failed"),
                }),
        };
        Ok(())
    }

    /// Check `ticketer` round-trips a ticket, and rejects altered tickets and those of `other`.
    fn test_ticketer(
        &mut self,
        ticketer: &dyn TicketProducer,
        other: &dyn TicketProducer,
    ) -> Result<(), Error> {
        let message = b"hello world";
        let Some(ticket) = ticketer.encrypt(message) else {
            return Err(Error::from_string("ticketer encryption failed".to_string()));
        };
        Error::assert_eq(
            ticketer.decrypt(&ticket).as_deref(),
            Some(&message[..]),
            "ticketer not pair-wise consistent",
        )?;

        let reject = |what: &str, candidate: &[u8]| {
            Error::assert_eq(
                ticketer.decrypt(candidate),
                None,
                &format!("ticketer accepted {what}"),
            )
        };
        reject("an empty ticket", &[])?;
        reject("an extended ticket", &[&ticket[..], &[0]].concat())?;
        for len in 0..ticket.len() {
            reject(
                &format!("a ticket truncated to {len} bytes"),
                &ticket[..len],
            )?;
        }
        for i in 0..ticket.len() {
            let mut altered = ticket.clone();
            altered[i] ^= 0x01;
            reject(&format!("a ticket altered at byte {i}"), &altered)?;
        }
        Error::assert_eq(
            other.decrypt(&ticket),
            None,
            "a ticketer accepted a ticket from a different ticketer",
        )?;

        self.passed.push(ReportItem::Ticketer);
        Ok(())
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "PASSED:")?;
        if self.passed.is_empty() {
            writeln!(f, "  (nothing)")?;
        } else {
            for u in &self.passed {
                writeln!(f, " - {u:?}")?;
            }
        }
        writeln!(f)?;

        if !self.untested.is_empty() {
            writeln!(f, "NOT tested:")?;

            for u in &self.untested {
                writeln!(f, " - {u:?}")?;
            }
        }

        if !self.unsupported.is_empty() {
            writeln!(f, "Attempted but NOT supported:")?;

            for u in &self.unsupported {
                writeln!(f, " - {u:?}")?;
            }
        }

        Ok(())
    }
}

#[derive(Debug)]
pub enum ReportItem {
    CipherSuite(SupportedCipherSuite),
    KeyExchangeGroup(&'static dyn SupportedKxGroup),
    PrivateKeyCanComputePublicKey(String),
    PrivateKeyCanSignWith {
        format: String,
        scheme: SignatureScheme,
    },
    PrivateKeyFormat(String),
    SignatureVerification(&'static dyn SignatureVerificationAlgorithm),
    Ticketer,
}

#[derive(Debug)]
pub enum UnsupportedItem {
    PrivateKeyCanComputePublicKey(String),
    PrivateKeyCanSignWith {
        format: String,
        scheme: SignatureScheme,
    },
    PrivateKeyFormat {
        format: String,
        error: Error,
    },
    TicketerProvider {
        error: Error,
    },
}

enum BaselineAead {
    Aes128Gcm,
    Aes256Gcm,
    Chacha20Poly1305,
}

impl BaselineAead {
    fn check_key_block_shape(&self, kb: &KeyBlockShape) -> Result<(), Error> {
        let expected = match self {
            Self::Aes128Gcm => (16, 4, 8),
            Self::Aes256Gcm => (32, 4, 8),
            Self::Chacha20Poly1305 => (32, 12, 0),
        };
        Error::assert_eq(
            (kb.enc_key_len, kb.fixed_iv_len, kb.explicit_nonce_len),
            expected,
            "wrong KeyBlockShape",
        )
    }

    /// The most full-size records that may be protected under one key.
    ///
    /// See RFC 8446 section 5.5.
    fn max_records(&self) -> u64 {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm => 1 << 24,
            Self::Chacha20Poly1305 => u64::MAX,
        }
    }

    fn key_len(&self) -> usize {
        self.test_key().len()
    }

    fn test_key(&self) -> &'static [u8] {
        match self {
            Self::Aes128Gcm => &AES128_TEST_KEY,
            Self::Aes256Gcm => &AES256_TEST_KEY,
            Self::Chacha20Poly1305 => &CHACHA20_TEST_KEY,
        }
    }

    fn aead_key(&self) -> AeadKey {
        Self::key_from(self.test_key())
    }

    fn key_from(bytes: &[u8]) -> AeadKey {
        match bytes.len() {
            16 => AeadKey::from(<[u8; 16]>::try_from(bytes).unwrap()),
            32 => AeadKey::from(<[u8; 32]>::try_from(bytes).unwrap()),
            len => panic!("unsupported AEAD key length {len}"),
        }
    }

    fn check_extracted_secrets(
        &self,
        secrets: ConnectionTrafficSecrets,
        expected_iv: &[u8],
    ) -> Result<(), Error> {
        let ((Self::Aes128Gcm, ConnectionTrafficSecrets::Aes128Gcm { key, iv })
        | (Self::Aes256Gcm, ConnectionTrafficSecrets::Aes256Gcm { key, iv })
        | (Self::Chacha20Poly1305, ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })) =
            (self, secrets)
        else {
            return Err(Error::from_string(
                "extract_keys returned the wrong ConnectionTrafficSecrets variant".to_string(),
            ));
        };
        Error::assert_eq(
            key.as_ref(),
            self.test_key(),
            "extract_keys returned the wrong key",
        )?;
        Error::assert_eq(
            iv.as_ref(),
            expected_iv,
            "extract_keys returned the wrong iv",
        )
    }
}

const AES128_TEST_KEY: [u8; 16] = [0x2a; 16];
const AES256_TEST_KEY: [u8; 32] = [0x2f; 32];
const CHACHA20_TEST_KEY: [u8; 32] = [0x2c; 32];

/// Call `f` with `plaintext` in each shape of [`OutboundPlain`] that rustls may produce.
///
/// rustls presents a record's plaintext as one slice, or as a run of chunks.  When it
/// fragments a message, the run can start and end part-way through a chunk.
fn for_each_plaintext_shape(
    plaintext: &[u8],
    mut f: impl FnMut(&str, OutboundPlain<'_>) -> Result<(), Error>,
) -> Result<(), Error> {
    let (a, rest) = plaintext.split_at(plaintext.len() / 3);
    let (b, c) = rest.split_at(rest.len() / 2);
    let two = [a, rest];
    let many = [&b""[..], a, b"", b, c, b""];
    let excess = b"excess";
    let leading = [&excess[..], a].concat();
    let trailing = [c, &excess[..]].concat();
    let within = [&leading[..], b, &trailing[..]];
    let whole = [plaintext];

    for (what, shape) in [
        ("a single slice", OutboundPlain::Single(plaintext)),
        ("two chunks", OutboundPlain::new(&two)),
        ("many chunks, some empty", OutboundPlain::new(&many)),
        (
            "chunks with excess before and after",
            OutboundPlain::Multiple {
                chunks: &within,
                start: excess.len(),
                end: excess.len() + plaintext.len(),
            },
        ),
        (
            "one chunk as multiple",
            OutboundPlain::Multiple {
                chunks: &whole,
                start: 0,
                end: plaintext.len(),
            },
        ),
    ] {
        Error::assert_eq(
            shape.to_vec().as_slice(),
            plaintext,
            &format!("plaintext shape {what} is wrong"),
        )?;
        f(what, shape)?;
    }
    Ok(())
}

/// Seal `plain` with `encrypter`, check the record header it writes, and return the
/// record payload.
///
/// `outer_typ` is the content type expected in the header: this differs from the
/// plaintext's in TLS1.3.
fn seal_record(
    encrypter: &mut dyn RecordEncrypter,
    plain: Record<OutboundPlain<'_>>,
    seq: u64,
    outer_typ: ContentType,
) -> Result<Vec<u8>, Error> {
    let expected_len = encrypter.encrypted_payload_len(plain.payload.len());
    let version = plain.version.encode();

    let mut out = b"prefix".to_vec();
    encrypter
        .encrypt(plain, seq, &mut out)
        .map_err(|err| Error::from_rustls(err, "encrypt failed"))?;

    let Some(record) = out.strip_prefix(b"prefix") else {
        return Err(Error::from_string(
            "encrypt disturbed existing output".to_owned(),
        ));
    };
    let Some((header, payload)) = record.split_first_chunk::<5>() else {
        return Err(Error::from_string(
            "encrypt output is shorter than a record header".to_owned(),
        ));
    };
    Error::assert_eq(
        header[0],
        u8::from(outer_typ),
        "encrypt wrote the wrong content type",
    )?;
    Error::assert_eq(
        u16::from_be_bytes([header[1], header[2]]),
        u16::from(version),
        "encrypt wrote the wrong version",
    )?;
    Error::assert_eq(
        usize::from(u16::from_be_bytes([header[3], header[4]])),
        payload.len(),
        "encrypt wrote a record length that disagrees with its payload",
    )?;
    Error::assert_eq(
        expected_len,
        payload.len(),
        "encrypted_payload_len disagrees with encrypt output",
    )?;
    Ok(payload.to_vec())
}

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("valid hex in test vector")
}

struct InjectSharedSecret(&'static [u8]);

impl ActiveKeyExchange for InjectSharedSecret {
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        Ok(SharedSecret::from(self.0))
    }

    fn pub_key(&self) -> &[u8] {
        todo!()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup(0)
    }
}

fn check_random(rand: &dyn SecureRandom) -> Result<(), Error> {
    let mut buffer = [0u8; 256];
    rand.fill(&mut buffer)
        .map_err(|err| Error::from_rustls(err.into(), "SecureRandom::fill reported error"))?;

    Ok(())
}

#[derive(Debug)]
pub struct Error {
    rustls_error: Option<rustls::Error>,
    message: String,
}

impl Error {
    fn from_rustls(err: rustls::Error, why: &str) -> Self {
        Self {
            rustls_error: Some(err),
            message: why.to_owned(),
        }
    }

    fn from_string(message: String) -> Self {
        Self {
            rustls_error: None,
            message,
        }
    }

    #[track_caller]
    fn assert(pass: bool, why: &str) -> Result<(), Self> {
        match pass {
            true => Ok(()),
            false => Err(Self::from_string(format!(
                "{why}: assertion failed at {}",
                Location::caller()
            ))),
        }
    }

    #[track_caller]
    fn assert_eq<T: PartialEq + fmt::Debug>(a: T, b: T, why: &str) -> Result<(), Self> {
        match a == b {
            true => Ok(()),
            false => Err(Self::from_string(format!(
                "{why}: {a:?} != {b:?} at {}",
                Location::caller()
            ))),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Error: {}", self.message)?;
        if let Some(cause) = &self.rustls_error {
            write!(f, "\n  caused by {cause}")?;
        }
        Ok(())
    }
}
