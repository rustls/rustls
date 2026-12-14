use alloc::format;
use core::fmt;
use core::marker::PhantomData;

use crate::client::EchMode;
use crate::crypto::CryptoProvider;
use crate::sync::Arc;
use crate::time_provider::TimeProvider;
#[cfg(doc)]
use crate::{ClientConfig, ServerConfig};

/// A [builder] for [`ServerConfig`] or [`ClientConfig`] values.
///
/// Start with [`ClientConfig::builder()`] or [`ServerConfig::builder()`]. In `no_std`
/// environments, use [`ClientConfig::builder_with_details()`] or
/// [`ServerConfig::builder_with_details()`] to also supply a time provider.
///
/// `ConfigBuilder<Side, State>` uses the type state pattern to enforce this order:
///
/// 1. Pass a [`CryptoProvider`] to the constructor. The constructor determines `Side`
///    ([`ClientConfig`] or [`ServerConfig`]) and sets `State` to [`WantsVerifier`].
/// 2. Choose how to verify the peer's certificates. This changes `State` to
///    [`WantsClientCert`] for a [client](#clientconfig-certificate-configuration) or
///    [`WantsServerCert`] for a [server](#serverconfig-certificate-configuration).
/// 3. Choose what certificates, if any, to present to the peer. This returns
///    `Result<ClientConfig, Error>` or `Result<ServerConfig, Error>`.
///
/// The examples below show the types at each step. You can omit the type annotations
/// and chain the calls; the compiler will reject calls made in the wrong order.
///
/// For settings besides these, see the fields of [`ServerConfig`] and [`ClientConfig`].
///
/// The rustls project recommends the crypto provider based on aws-lc-rs for production use.
/// This can be selected by passing in `rustls_aws_lc_rs::DEFAULT_PROVIDER`,
/// which includes safe defaults for cipher suites and protocol versions.
///
/// To select protocol versions, configure the provider's [`tls12_cipher_suites`] and
/// [`tls13_cipher_suites`] before creating the builder. The final step checks the
/// configuration for consistency and returns an error if, for example, the provider
/// has no cipher suites.
///
/// # ClientConfig certificate configuration
///
/// In [`WantsVerifier`], choose how to verify server certificates:
/// - [`ConfigBuilder::with_root_certificates`] to trust a set of root certificates
/// - [`ConfigBuilder::with_webpki_verifier`] to use a configured webpki verifier
/// - [`ConfigBuilder::dangerous()`] followed by [`with_custom_certificate_verifier`]
///   to supply your own verifier
///
/// To enable Encrypted Client Hello, call [`ConfigBuilder::with_ech`] before choosing
/// a verifier. This leaves the builder in [`WantsVerifier`].
///
/// In [`WantsClientCert`], configure client authentication (also known as mutual TLS or mTLS):
/// - `with_no_client_auth` to not send a client certificate (most common)
/// - [`ConfigBuilder::with_client_auth_cert`] to send a specific certificate
/// - [`ConfigBuilder::with_client_credential_resolver`] to choose a certificate dynamically
///
/// For example:
///
/// ```no_run
/// # use std::sync::Arc;
/// # use rustls::client::WantsClientCert;
/// # use rustls::crypto::CryptoProvider;
/// # use rustls::{ClientConfig, ConfigBuilder, Error, RootCertStore, WantsVerifier};
/// # fn example(provider: Arc<CryptoProvider>, roots: RootCertStore) {
/// let builder: ConfigBuilder<ClientConfig, WantsVerifier> = ClientConfig::builder(provider);
/// let builder: ConfigBuilder<ClientConfig, WantsClientCert> =
///     builder.with_root_certificates(roots);
/// let config: Result<ClientConfig, Error> = builder.with_no_client_auth();
/// # }
/// ```
///
/// # ServerConfig certificate configuration
///
/// In [`WantsVerifier`], choose whether and how to verify client certificates:
/// - `with_no_client_auth` to not request a client certificate (most common)
/// - [`ConfigBuilder::with_client_cert_verifier`] to use a client certificate verifier
///
/// In [`WantsServerCert`], choose how to provide a server certificate:
/// - [`ConfigBuilder::with_single_cert`] to send a specific certificate
/// - [`ConfigBuilder::with_single_cert_with_ocsp`] to also staple an OCSP response
/// - [`ConfigBuilder::with_server_credential_resolver`] to choose a certificate dynamically
///
/// For example:
///
/// ```no_run
/// # use std::sync::Arc;
/// # use rustls::crypto::{CryptoProvider, Identity};
/// # use rustls::pki_types::PrivateKeyDer;
/// # use rustls::server::WantsServerCert;
/// # use rustls::{ConfigBuilder, Error, ServerConfig, WantsVerifier};
/// # fn example(provider: Arc<CryptoProvider>, identity: Arc<Identity<'static>>,
/// #            key: PrivateKeyDer<'static>) {
/// let builder: ConfigBuilder<ServerConfig, WantsVerifier> = ServerConfig::builder(provider);
/// let builder: ConfigBuilder<ServerConfig, WantsServerCert> = builder.with_no_client_auth();
/// let config: Result<ServerConfig, Error> = builder.with_single_cert(identity, key);
/// # }
/// ```
///
/// [builder]: https://rust-unofficial.github.io/patterns/patterns/creational/builder.html
/// [`tls12_cipher_suites`]: CryptoProvider::tls12_cipher_suites
/// [`tls13_cipher_suites`]: CryptoProvider::tls13_cipher_suites
/// [`WantsClientCert`]: crate::client::WantsClientCert
/// [`WantsServerCert`]: crate::server::WantsServerCert
/// [`with_custom_certificate_verifier`]:
///     crate::client::danger::DangerousClientConfigBuilder::with_custom_certificate_verifier
#[derive(Clone)]
pub struct ConfigBuilder<Side: ConfigSide, State> {
    pub(crate) state: State,
    pub(crate) provider: Arc<CryptoProvider>,
    pub(crate) time_provider: Arc<dyn TimeProvider>,
    pub(crate) side: PhantomData<Side>,
}

impl<Side: ConfigSide, State> ConfigBuilder<Side, State> {
    /// Return the crypto provider used to construct this builder.
    pub fn provider(&self) -> &Arc<CryptoProvider> {
        &self.provider
    }
}

impl<Side: ConfigSide, State: fmt::Debug> fmt::Debug for ConfigBuilder<Side, State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let side_name = core::any::type_name::<Side>();
        let (ty, _) = side_name
            .split_once('<')
            .unwrap_or((side_name, ""));
        let (_, name) = ty.rsplit_once("::").unwrap_or(("", ty));

        f.debug_struct(&format!("ConfigBuilder<{name}, _>",))
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

/// Initial [`ConfigBuilder`] state, before choosing how to verify the peer's certificates.
///
/// - With [`ClientConfig::builder()`], choose a server certificate verifier to advance
///   to [`WantsClientCert`](crate::client::WantsClientCert).
/// - With [`ServerConfig::builder()`], choose a client certificate verifier or disable
///   client authentication to advance to [`WantsServerCert`](crate::server::WantsServerCert).
#[derive(Clone, Debug)]
pub struct WantsVerifier {
    pub(crate) client_ech_mode: Option<EchMode>,
}

/// Helper trait to abstract [`ConfigBuilder`] over building a [`ClientConfig`] or [`ServerConfig`].
///
/// [`ClientConfig`]: crate::ClientConfig
/// [`ServerConfig`]: crate::ServerConfig
pub trait ConfigSide: crate::sealed::Sealed {}

impl ConfigSide for crate::ClientConfig {}
impl ConfigSide for crate::ServerConfig {}

impl crate::sealed::Sealed for crate::ClientConfig {}
impl crate::sealed::Sealed for crate::ServerConfig {}
