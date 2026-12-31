use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt::{self, Debug};
use core::hash::{Hash, Hasher};
use core::time::Duration;

use pki_types::{FipsStatus, PrivateKeyDer, SignatureVerificationAlgorithm};

use crate::common_state::Protocol;
use crate::crypto::kx::KeyExchangeAlgorithm;
use crate::enums::ProtocolVersion;
#[cfg(feature = "webpki")]
use crate::error::PeerMisbehaved;
use crate::error::{ApiMisuse, Error};
use crate::msgs::ALL_KEY_EXCHANGE_ALGORITHMS;
use crate::sync::Arc;
use crate::tls13::Tls13ProtocolSuite;
#[cfg(feature = "webpki")]
pub use crate::webpki::{verify_tls12_signature, verify_tls13_signature};
#[cfg(doc)]
use crate::{ClientConfig, ConfigBuilder, ServerConfig, client, crypto, server};
use crate::{SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite, quic};

/// TLS message encryption/decryption interfaces.
pub mod cipher;

mod enums;
pub use enums::{CipherSuite, HashAlgorithm, SignatureAlgorithm, SignatureScheme};

/// Hashing interfaces.
pub mod hash;

/// HMAC interfaces.
pub mod hmac;

/// Key exchange interfaces.
pub mod kx;
use kx::{NamedGroup, SupportedKxGroup};

/// Cryptography specific to TLS1.2.
pub mod tls12;

/// Cryptography specific to TLS1.3.
pub mod tls13;

/// Hybrid public key encryption (RFC 9180).
pub mod hpke;

#[cfg(test)]
pub(crate) mod test_provider;
#[cfg(test)]
pub(crate) use test_provider::{TEST_PROVIDER, TLS13_TEST_SUITE};

// Message signing interfaces.
mod signer;
pub use signer::{
    CertificateIdentity, Credentials, Identity, InconsistentKeys, SelectedCredential, Signer,
    SigningKey, SingleCredential, VerifiedIdentity, public_key_to_spki,
};

pub use crate::suites::CipherSuiteCommon;

/// Controls core cryptography used by rustls.
///
/// # Using a specific `CryptoProvider`
///
/// Supply the provider when constructing your [`ClientConfig`] or [`ServerConfig`]:
///
/// - [`ClientConfig::builder()`][crate::ClientConfig::builder()]
/// - [`ServerConfig::builder()`][crate::ServerConfig::builder()]
///
/// When creating and configuring a webpki-backed client or server certificate verifier, a choice of
/// provider is also needed to start the configuration process:
///
/// - [`WebPkiServerVerifier::builder()`][crate::client::WebPkiServerVerifier::builder()]
/// - [`WebPkiClientVerifier::builder()`][crate::server::WebPkiClientVerifier::builder()]
///
/// # Making a custom `CryptoProvider`
///
/// Your goal will be to populate an instance of this `CryptoProvider` struct.
///
/// ## Which elements are required?
///
/// There is no requirement that the individual elements ([`SupportedCipherSuite`], [`SupportedKxGroup`],
/// [`SigningKey`], etc.) come from the same crate.  It is allowed and expected that uninteresting
/// elements would be delegated back to one of the default providers (statically) or a parent
/// provider (dynamically).
///
/// For example, if we want to make a provider that just overrides key loading in the config builder
/// API (with [`ConfigBuilder::with_single_cert`], etc.), it might look like this:
///
/// ```
/// # use std::sync::Arc;
/// # mod fictitious_hsm_api { pub fn load_private_key(key_der: pki_types::PrivateKeyDer<'static>) -> ! { unreachable!(); } }
///
/// pub fn provider() -> rustls::crypto::CryptoProvider {
/// # let DEFAULT_PROVIDER = panic!();
///   rustls::crypto::CryptoProvider {
///     key_provider: &HsmKeyLoader,
///     ..DEFAULT_PROVIDER
///   }
/// }
///
/// #[derive(Debug)]
/// struct HsmKeyLoader;
///
/// impl rustls::crypto::KeyProvider for HsmKeyLoader {
///     fn load_private_key(&self, key_der: pki_types::PrivateKeyDer<'static>) -> Result<Box<dyn rustls::crypto::SigningKey>, rustls::Error> {
///          fictitious_hsm_api::load_private_key(key_der)
///     }
/// }
/// ```
///
/// ## References to the individual elements
///
/// The elements are documented separately:
///
/// - **Random** - see [`SecureRandom::fill()`].
/// - **Cipher suites** - see [`SupportedCipherSuite`], [`Tls12CipherSuite`], and
///   [`Tls13CipherSuite`].
/// - **QUIC** - see [`QuicProvider`].
/// - **Key exchange groups** - see [`SupportedKxGroup`].
/// - **Signature verification algorithms** - see [`WebPkiSupportedAlgorithms`].
/// - **Authentication key loading** - see [`KeyProvider::load_private_key()`] and
///   [`SigningKey`].
///
/// # FIPS-approved cryptography
///
/// Each element of a `CryptoProvider` may be implemented using FIPS-approved cryptography,
/// and the FIPS status of the overall provider is derived from the status of its elements.
/// Call [`CryptoProvider::fips()`] to determine the FIPS status of a given provider.
///
/// You can verify the configuration at runtime by checking
/// [`ServerConfig::fips()`]/[`ClientConfig::fips()`].
#[expect(clippy::exhaustive_structs)]
#[derive(Debug, Clone)]
pub struct CryptoProvider {
    /// List of supported TLS1.2 cipher suites, in preference order -- the first element
    /// is the highest priority.
    ///
    /// Note that the protocol version is negotiated before the cipher suite.
    ///
    /// The `Tls12CipherSuite` type carries both configuration and implementation.
    ///
    /// A valid `CryptoProvider` must ensure that all cipher suites are accompanied by at least
    /// one matching key exchange group in [`CryptoProvider::kx_groups`].
    pub tls12_cipher_suites: Cow<'static, [&'static Tls12CipherSuite]>,

    /// List of supported TLS1.3 cipher suites, in preference order -- the first element
    /// is the highest priority.
    ///
    /// Note that the protocol version is negotiated before the cipher suite.
    ///
    /// The `Tls13CipherSuite` type carries both configuration and implementation.
    pub tls13_cipher_suites: Cow<'static, [&'static Tls13CipherSuite]>,

    /// How this provider supports QUIC.
    ///
    /// Provide `None` to opt out of QUIC support.
    pub quic: Option<QuicProvider>,

    /// List of supported key exchange groups, in preference order -- the
    /// first element is the highest priority.
    ///
    /// In TLS1.3, a client sends key shares for the groups chosen from this list by
    /// [`ClientConfig::kx_selector`][crate::client::ClientConfig::kx_selector].
    ///
    /// The `SupportedKxGroup` type carries both configuration and implementation.
    pub kx_groups: Cow<'static, [&'static dyn SupportedKxGroup]>,

    /// List of signature verification algorithms for use with webpki.
    ///
    /// These are used for both certificate chain verification and handshake signature verification.
    ///
    /// This is called by [`ConfigBuilder::with_root_certificates()`],
    /// [`server::WebPkiClientVerifier::builder()`] and
    /// [`client::WebPkiServerVerifier::builder()`].
    pub signature_verification_algorithms: WebPkiSupportedAlgorithms,

    /// Source of cryptographically secure random numbers.
    pub secure_random: &'static dyn SecureRandom,

    /// Provider for loading private [`SigningKey`]s from [`PrivateKeyDer`].
    pub key_provider: &'static dyn KeyProvider,

    /// Provider for creating [`TicketProducer`]s for stateless session resumption.
    pub ticketer_factory: &'static dyn TicketerFactory,
}

impl CryptoProvider {
    /// Return the FIPS validation status for this `CryptoProvider`.
    ///
    /// This covers only the cryptographic parts of FIPS approval.  There are
    /// also TLS protocol-level recommendations made by NIST.  You should
    /// prefer to call [`ClientConfig::fips()`] or [`ServerConfig::fips()`]
    /// which take these into account.
    pub fn fips(&self) -> FipsStatus {
        let Self {
            tls12_cipher_suites,
            tls13_cipher_suites,
            quic,
            kx_groups,
            signature_verification_algorithms,
            secure_random,
            key_provider,
            ticketer_factory,
        } = self;

        let mut status = Ord::min(
            signature_verification_algorithms.fips(),
            secure_random.fips(),
        );
        status = Ord::min(status, key_provider.fips());
        status = Ord::min(status, ticketer_factory.fips());
        for cs in tls12_cipher_suites.iter() {
            status = Ord::min(status, cs.fips());
        }
        for cs in tls13_cipher_suites.iter() {
            status = Ord::min(status, cs.fips());
        }
        if let Some(quic) = quic {
            status = Ord::min(status, quic.fips());
        }
        for kx in kx_groups.iter() {
            status = Ord::min(status, kx.fips());
        }

        status
    }

    pub(crate) fn consistency_check(&self) -> Result<(), Error> {
        if self.tls12_cipher_suites.is_empty() && self.tls13_cipher_suites.is_empty() {
            return Err(ApiMisuse::NoCipherSuitesConfigured.into());
        }

        if self.kx_groups.is_empty() {
            return Err(ApiMisuse::NoKeyExchangeGroupsConfigured.into());
        }

        // verifying DHE kx groups return their actual group
        for group in self.kx_groups.iter() {
            if group.name().key_exchange_algorithm() == KeyExchangeAlgorithm::DHE
                && group.ffdhe_group().is_none()
            {
                return Err(Error::General(alloc::format!(
                    "SupportedKxGroup {group:?} must return Some() from `ffdhe_group()`"
                )));
            }
        }

        // verifying cipher suites have matching kx groups
        let mut supported_kx_algos = Vec::with_capacity(ALL_KEY_EXCHANGE_ALGORITHMS.len());
        for group in self.kx_groups.iter() {
            let kx = group.name().key_exchange_algorithm();
            if !supported_kx_algos.contains(&kx) {
                supported_kx_algos.push(kx);
            }
            // Small optimization. We don't need to go over other key exchange groups
            // if we already cover all supported key exchange algorithms
            if supported_kx_algos.len() == ALL_KEY_EXCHANGE_ALGORITHMS.len() {
                break;
            }
        }

        for cs in self.tls12_cipher_suites.iter() {
            if supported_kx_algos.contains(&cs.kx) {
                continue;
            }
            let suite_name = cs.common.suite;
            return Err(Error::General(alloc::format!(
                "TLS1.2 cipher suite {suite_name:?} requires {0:?} key exchange, but no {0:?}-compatible \
                key exchange groups were present in `CryptoProvider`'s `kx_groups` field",
                cs.kx,
            )));
        }

        Ok(())
    }

    pub(crate) fn iter_cipher_suites(&self) -> impl Iterator<Item = SupportedCipherSuite> + '_ {
        self.tls13_cipher_suites
            .iter()
            .copied()
            .map(SupportedCipherSuite::Tls13)
            .chain(
                self.tls12_cipher_suites
                    .iter()
                    .copied()
                    .map(SupportedCipherSuite::Tls12),
            )
    }

    /// Check that this provider can be used for QUIC connections.
    ///
    /// The provider has to support TLS1.3 with at least one cipher suite that supports QUIC.
    pub(crate) fn quic_initial(&self) -> Result<quic::InitialSuite, Error> {
        let suites = &self.tls13_cipher_suites;
        if suites.is_empty() {
            return Err(ApiMisuse::QuicRequiresTls13Support.into());
        }

        match &self.quic {
            Some(quic)
                if suites
                    .iter()
                    .any(|suite| self.quic_suite(suite).is_some()) =>
            {
                Ok(quic.initial)
            }
            _ => Err(ApiMisuse::NoQuicCompatibleCipherSuites.into()),
        }
    }

    /// Find the QUIC suite for the TLS1.3 cipher suite `suite`.
    pub(crate) fn quic_suite(&self, suite: &Tls13CipherSuite) -> Option<quic::Suite> {
        self.quic
            .as_ref()?
            .cipher_suites
            .iter()
            .find(|quic| quic.tls13 == suite)
            .map(|quic| **quic)
    }

    /// Pair up `suite` with what `protocol` needs from it.
    pub(crate) fn tls13_protocol_suite(
        &self,
        suite: &'static Tls13CipherSuite,
        protocol: Protocol,
    ) -> Result<Tls13ProtocolSuite, Error> {
        Ok(match protocol {
            Protocol::Tcp => Tls13ProtocolSuite::Tcp(suite),
            Protocol::Quic(_) => Tls13ProtocolSuite::Quic(
                self.quic_suite(suite)
                    .ok_or(ApiMisuse::NoQuicCompatibleCipherSuites)?,
            ),
        })
    }

    /// We support a given TLS version if at least one ciphersuite for the version
    /// is available.
    pub(crate) fn supports_version(&self, v: ProtocolVersion) -> bool {
        match v {
            ProtocolVersion::TLSv1_2 => !self.tls12_cipher_suites.is_empty(),
            ProtocolVersion::TLSv1_3 => !self.tls13_cipher_suites.is_empty(),
            _ => false,
        }
    }

    pub(crate) fn find_kx_group(
        &self,
        name: NamedGroup,
        version: ProtocolVersion,
    ) -> Option<&'static dyn SupportedKxGroup> {
        if !name.usable_for_version(version) {
            return None;
        }
        self.kx_groups
            .iter()
            .find(|skxg| skxg.name() == name)
            .copied()
    }
}

impl Borrow<[&'static Tls12CipherSuite]> for CryptoProvider {
    fn borrow(&self) -> &[&'static Tls12CipherSuite] {
        &self.tls12_cipher_suites
    }
}

impl Borrow<[&'static Tls13CipherSuite]> for CryptoProvider {
    fn borrow(&self) -> &[&'static Tls13CipherSuite] {
        &self.tls13_cipher_suites
    }
}

/// The QUIC-specific cryptography of a [`CryptoProvider`].
#[expect(clippy::exhaustive_structs)]
#[derive(Debug, Clone)]
pub struct QuicProvider {
    /// List of TLS1.3 cipher suites which can be used with QUIC.
    ///
    /// A QUIC connection negotiates only those [`CryptoProvider::tls13_cipher_suites`] which
    /// also appear here; the preference order is that of `tls13_cipher_suites`.
    pub cipher_suites: Cow<'static, [&'static quic::Suite]>,

    /// How to protect Initial packets.
    ///
    /// This is needed irrespective of which cipher suite is negotiated.  See
    /// <https://www.rfc-editor.org/info/rfc9001#name-initial-secrets>.
    pub initial: quic::InitialSuite,
}

impl QuicProvider {
    fn fips(&self) -> FipsStatus {
        let Self {
            cipher_suites,
            initial,
        } = self;

        let mut status = Ord::min(initial.aes_128.fips(), initial.hkdf_sha256.fips());
        for suite in cipher_suites.iter() {
            status = Ord::min(status, suite.fips());
        }
        status
    }
}

/// Describes which `webpki` signature verification algorithms are supported and
/// how they map to TLS [`SignatureScheme`]s.
///
/// Create one with [`WebPkiSupportedAlgorithms::new`], which can be done in const-context.
#[derive(Clone, Copy)]
pub struct WebPkiSupportedAlgorithms {
    /// A list of all supported signature verification algorithms.
    ///
    /// Used for verifying certificate chains.
    ///
    /// The order of this list is not significant.  It may be empty, but the default
    /// certificate verifier will reject all certificates so a custom verifier will be required.
    pub(crate) all: &'static [&'static dyn SignatureVerificationAlgorithm],

    /// A mapping from TLS `SignatureScheme`s to matching webpki signature verification algorithms.
    ///
    /// This field has invariants enforced by [`Self::new()`]:
    ///
    /// - The mappings must be non-empty.
    /// - The list of verification algorithms for each mapping must be non-empty.
    ///
    /// This is one (`SignatureScheme`) to many ([`SignatureVerificationAlgorithm`]) because
    /// (depending on the protocol version) there is not necessarily a 1-to-1 mapping.
    ///
    /// For TLS1.2, all `SignatureVerificationAlgorithm`s are tried in sequence.
    ///
    /// For TLS1.3, only the first is tried.
    ///
    /// The supported schemes in this mapping is communicated to the peer and the order is significant.
    /// The first mapping is our highest preference.
    pub(crate) mapping: &'static [(
        SignatureScheme,
        &'static [&'static dyn SignatureVerificationAlgorithm],
    )],
}

impl WebPkiSupportedAlgorithms {
    /// Creating a `WebPkiSupportedAlgorithms` and checking its consistency.
    ///
    /// This is intended to only be called in const context.
    pub const fn new(
        all: &'static [&'static dyn SignatureVerificationAlgorithm],
        mapping: &'static [(
            SignatureScheme,
            &'static [&'static dyn SignatureVerificationAlgorithm],
        )],
    ) -> Result<Self, ApiMisuse> {
        let s = Self { all, mapping };
        if mapping.is_empty() {
            return Err(ApiMisuse::NoSignatureVerificationAlgorithms);
        }

        // TODO: rewrite when feature(const_iter) and feature(const_for) are available
        let mut i = 0;
        while i < s.mapping.len() {
            if s.mapping[i].1.is_empty() {
                return Err(ApiMisuse::NoSignatureVerificationAlgorithms);
            }
            i += 1;
        }

        Ok(s)
    }

    /// Return all the `scheme` items in `mapping`, maintaining order.
    pub fn supported_schemes(&self) -> Vec<SignatureScheme> {
        self.mapping
            .iter()
            .map(|item| item.0)
            .collect()
    }

    /// Return the FIPS validation status of this implementation.
    pub fn fips(&self) -> FipsStatus {
        let algs = self
            .all
            .iter()
            .map(|alg| alg.fips_status())
            .min();
        let mapped = self
            .mapping
            .iter()
            .flat_map(|(_, algs)| algs.iter().map(|alg| alg.fips_status()))
            .min();

        match (algs, mapped) {
            (Some(algs), Some(mapped)) => Ord::min(algs, mapped),
            (Some(status), None) | (None, Some(status)) => status,
            (None, None) => FipsStatus::Unvalidated,
        }
    }

    /// Accessor for the `mapping` field.
    pub fn mapping(
        &self,
    ) -> &'static [(
        SignatureScheme,
        &'static [&'static dyn SignatureVerificationAlgorithm],
    )] {
        self.mapping
    }

    /// Return the first item in `mapping` that matches `scheme`.
    #[cfg(feature = "webpki")]
    pub(crate) fn convert_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Result<&[&'static dyn SignatureVerificationAlgorithm], Error> {
        self.mapping
            .iter()
            .filter_map(|item| if item.0 == scheme { Some(item.1) } else { None })
            .next()
            .ok_or_else(|| PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into())
    }

    /// Accessor for the `all` field.
    ///
    /// These verification algorithms are used for building and verifying a certificate
    /// chain.
    pub fn algorithms(&self) -> &[&'static dyn SignatureVerificationAlgorithm] {
        self.all
    }
}

impl Debug for WebPkiSupportedAlgorithms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebPkiSupportedAlgorithms {{ all: [ .. ], mapping: ")?;
        f.debug_list()
            .entries(self.mapping.iter().map(|item| item.0))
            .finish()?;
        write!(f, " }}")
    }
}

impl Hash for WebPkiSupportedAlgorithms {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let Self { all, mapping } = self;

        write_algs(state, all);
        state.write_usize(mapping.len());
        for (scheme, algs) in *mapping {
            state.write_u16(u16::from(*scheme));
            write_algs(state, algs);
        }

        fn write_algs<H: Hasher>(
            state: &mut H,
            algs: &[&'static dyn SignatureVerificationAlgorithm],
        ) {
            state.write_usize(algs.len());
            for alg in algs {
                state.write(alg.public_key_alg_id().as_ref());
                state.write(alg.signature_alg_id().as_ref());
            }
        }
    }
}

pub(crate) mod rand {
    use super::{GetRandomFailed, SecureRandom};

    /// Make an array of size `N` containing random material.
    pub(crate) fn random_array<const N: usize>(
        secure_random: &dyn SecureRandom,
    ) -> Result<[u8; N], GetRandomFailed> {
        let mut v = [0; N];
        secure_random.fill(&mut v)?;
        Ok(v)
    }

    /// Return a uniformly random [`u32`].
    pub(crate) fn random_u32(secure_random: &dyn SecureRandom) -> Result<u32, GetRandomFailed> {
        Ok(u32::from_be_bytes(random_array(secure_random)?))
    }

    /// Return a uniformly random [`u16`].
    pub(crate) fn random_u16(secure_random: &dyn SecureRandom) -> Result<u16, GetRandomFailed> {
        Ok(u16::from_be_bytes(random_array(secure_random)?))
    }
}

/// Random material generation failed.
#[expect(clippy::exhaustive_structs)]
#[derive(Debug)]
pub struct GetRandomFailed;

/// A source of cryptographically secure randomness.
pub trait SecureRandom: Send + Sync + Debug {
    /// Fill the given buffer with random bytes.
    ///
    /// The bytes must be sourced from a cryptographically secure random number
    /// generator seeded with good quality, secret entropy.
    ///
    /// This is used for all randomness required by rustls, but not necessarily
    /// randomness required by the underlying cryptography library.  For example:
    /// [`SupportedKxGroup::start()`] requires random material to generate
    /// an ephemeral key exchange key, but this is not included in the interface with
    /// rustls: it is assumed that the cryptography library provides for this itself.
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed>;

    /// Return the FIPS validation status of this implementation.
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

/// A mechanism for loading private [`SigningKey`]s from [`PrivateKeyDer`].
///
/// This trait is intended to be used with private key material that is sourced from DER,
/// such as a private-key that may be present on-disk. It is not intended to be used with
/// keys held in hardware security modules (HSMs) or physical tokens. For these use-cases
/// see the Rustls manual section on [customizing private key usage].
///
/// [customizing private key usage]: <https://docs.rs/rustls/latest/rustls/manual/_03_howto/index.html#customising-private-key-usage>
pub trait KeyProvider: Send + Sync + Debug {
    /// Decode and validate a private signing key from `key_der`.
    ///
    /// This is used by [`ConfigBuilder::with_client_auth_cert()`], [`ConfigBuilder::with_single_cert()`],
    /// and [`ConfigBuilder::with_single_cert_with_ocsp()`].  The key types and formats supported by this
    /// function directly defines the key types and formats supported in those APIs.
    ///
    /// Return an error if the key type encoding is not supported, or if the key fails validation.
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Box<dyn SigningKey>, Error>;

    /// Return the FIPS validation status for this key provider.
    ///
    /// The returned status must cover all possible key types supported by
    /// [`KeyProvider::load_private_key()`].
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

/// A factory that builds [`TicketProducer`]s.
///
/// These can be used in [`ServerConfig::ticketer`] to enable stateless resumption.
///
/// [`ServerConfig::ticketer`]: crate::server::ServerConfig::ticketer
pub trait TicketerFactory: Debug + Send + Sync {
    /// Build a new `TicketProducer`.
    fn ticketer(&self) -> Result<Arc<dyn TicketProducer>, Error>;

    /// Return the FIPS validation status of ticketers produced from here.
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

/// A trait for the ability to encrypt and decrypt tickets.
pub trait TicketProducer: Debug + Send + Sync {
    /// Encrypt and authenticate `plain`, returning the resulting ticket.
    ///
    /// Return None if `plain` cannot be encrypted for some reason: an empty
    /// ticket (in TLS1.2), or no ticket (in TLS1.3), will be sent and the
    /// connection will continue.
    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>>;

    /// Decrypt `cipher`, validating its authenticity protection and recovering the plaintext.
    ///
    /// `cipher` is fully attacker controlled, so this decryption must be side-channel free,
    /// panic free, and otherwise bullet-proof.  If the decryption fails, return None.
    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>>;

    /// Returns the lifetime of tickets produced now.
    ///
    /// The lifetime is provided as a hint to clients that the
    /// ticket will not be useful after the given time.
    ///
    /// This lifetime must be implemented by key rolling and
    /// erasure, *not* by storing a lifetime in the ticket.
    ///
    /// The objective is to limit damage to forward secrecy caused
    /// by tickets, not just limiting their lifetime.
    ///
    /// TLS 1.3 requires lifetimes to not exceed seven days.  Longer
    /// lifetimes are clamped to that value.
    fn lifetime(&self) -> Duration;
}

#[cfg(test)]
#[track_caller]
pub(crate) fn tls13_suite(
    suite: CipherSuite,
    provider: &CryptoProvider,
) -> &'static Tls13CipherSuite {
    provider
        .tls13_cipher_suites
        .iter()
        .find(|cs| cs.common.suite == suite)
        .unwrap()
}

#[cfg(test)]
#[track_caller]
pub(crate) fn tls12_suite(
    suite: CipherSuite,
    provider: &CryptoProvider,
) -> &'static Tls12CipherSuite {
    provider
        .tls12_cipher_suites
        .iter()
        .find(|cs| cs.common.suite == suite)
        .unwrap()
}

#[cfg(test)]
#[track_caller]
pub(crate) fn tls13_only(provider: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        tls12_cipher_suites: Cow::default(),
        ..provider
    }
}

#[cfg(test)]
#[track_caller]
pub(crate) fn tls12_only(provider: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        tls13_cipher_suites: Cow::default(),
        ..provider
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

    #[test]
    fn webpkisupportedalgorithms_construction() {
        assert_eq!(
            WebPkiSupportedAlgorithms::new(&[], &[]).err(),
            Some(ApiMisuse::NoSignatureVerificationAlgorithms)
        );
        assert_eq!(
            WebPkiSupportedAlgorithms::new(
                &[&DummySigVer],
                &[(SignatureScheme::ECDSA_NISTP256_SHA256, &[])]
            )
            .err(),
            Some(ApiMisuse::NoSignatureVerificationAlgorithms)
        );

        let v = WebPkiSupportedAlgorithms::new(
            &[&DummySigVer],
            &[(SignatureScheme::ECDSA_NISTP256_SHA256, &[&DummySigVer])],
        )
        .unwrap();
        assert_eq!(
            format!("{v:?}"),
            "WebPkiSupportedAlgorithms { all: [ .. ], mapping: [ECDSA_NISTP256_SHA256] }"
        );
        assert_eq!(
            v.supported_schemes(),
            vec![SignatureScheme::ECDSA_NISTP256_SHA256]
        );
        assert_eq!(v.mapping().len(), 1);
    }

    #[derive(Debug)]
    struct DummySigVer;

    impl SignatureVerificationAlgorithm for DummySigVer {
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn verify_signature(
            &self,
            _public_key: &[u8],
            _message: &[u8],
            _signature: &[u8],
        ) -> Result<(), pki_types::InvalidSignature> {
            todo!()
        }
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn public_key_alg_id(&self) -> pki_types::AlgorithmIdentifier {
            todo!()
        }
        #[cfg_attr(coverage_nightly, coverage(off))]
        fn signature_alg_id(&self) -> pki_types::AlgorithmIdentifier {
            todo!()
        }
    }
}
