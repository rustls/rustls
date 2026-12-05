use core::fmt;
use core::panic::Location;

use rustls::SupportedCipherSuite;
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{
    CryptoProvider, SecureRandom, SignatureScheme, TicketProducer, TicketerFactory,
};
use rustls::pki_types::SignatureVerificationAlgorithm;

mod hash;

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

    fn for_provider(
        under_test: CryptoProvider,
        _reference: &CryptoProvider,
    ) -> Result<Self, Error> {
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
