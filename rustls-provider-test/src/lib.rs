use core::fmt;
use core::panic::Location;

use rustls::SupportedCipherSuite;
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{CryptoProvider, SecureRandom, SignatureScheme};
use rustls::pki_types::SignatureVerificationAlgorithm;

mod hash;

/// Tests the `CryptoProvider` `under_test`, using `reference` for some tests
///
/// If `under_test` and `reference` are different, the providers are checked to
/// interoperate, in both directions.  If they are the same, then this is a much
/// weaker check.
///
/// In addition, a set of built-in known-answer tests against `under_test`.
///
/// Returns `Ok(_)` if all attempted tests pass.
///
/// Returns `Err(_)` if any attempted test fails.  This means not all
/// tests will have run.
///
/// The returned report will detail any untested items in the provider
/// (and why).
pub fn test(under_test: &CryptoProvider, _reference: &CryptoProvider) -> Result<Report, Error> {
    let CryptoProvider {
        tls12_cipher_suites,
        tls13_cipher_suites,
        kx_groups,
        signature_verification_algorithms,
        secure_random,
        key_provider: _,
        ticketer_factory: _,
    } = under_test;

    let mut r = Report::default();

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
        r.untested
            .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls12(cs)));
    }

    for cs in tls13_cipher_suites.as_ref() {
        r.untested
            .push(ReportItem::CipherSuite(SupportedCipherSuite::Tls13(cs)));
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
        .algorithms()
        .iter()
        .chain(mapped)
    {
        r.untested
            .push(ReportItem::SignatureVerification(*alg));
    }

    check_random(*secure_random)?;
    Ok(r)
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

    #[track_caller]
    fn assert_eq<T: PartialEq + fmt::Debug>(a: T, b: T, why: &str) -> Result<(), Self> {
        match a == b {
            true => Ok(()),
            false => Err(Self::from(format!(
                "{why}: {a:?} != {b:?} at {}",
                Location::caller()
            ))),
        }
    }
}

impl From<String> for Error {
    fn from(message: String) -> Self {
        Self {
            rustls_error: None,
            message,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.rustls_error
            .as_ref()
            .map(|err| err as &(dyn core::error::Error + 'static))
    }
}
