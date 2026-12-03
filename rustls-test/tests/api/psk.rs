//! Tests for external PSKs: imported per RFC 9258, and plain.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::borrow::Cow;
use std::sync::Arc;

use rustls::client::{EchConfig, EchMode};
use rustls::crypto::kx::{NamedGroup, SupportedKxGroup};
use rustls::crypto::{CryptoProvider, ExternalPsk, HashAlgorithm, SelectedCredential};
use rustls::enums::CertificateType;
use rustls::error::{ApiMisuse, Error, PeerMisbehaved};
use rustls::server::{ClientHello, KeyExchangeSelector, OfferedKxGroup, ServerCredentialResolver};
use rustls::{ClientConfig, HandshakeKind, ServerConfig, SupportedCipherSuite};
use rustls_aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
use rustls_test::{
    ClientConfigExt, ErrorFromPeer, KeyType, encoding, make_client_config,
    make_pair_for_arc_configs, make_pair_for_configs, make_server_config,
    make_server_config_with_mandatory_client_auth, provider_with_suites, server_name,
};

use super::provider;

#[test]
fn external_psk_authenticates_both_peers() {
    let tls13 = provider::DEFAULT_TLS13_PROVIDER;
    for &suite in tls13.tls13_cipher_suites.iter() {
        // Prefer `suite`, but keep the others so a PSK for either hash can be imported.
        let mut suites = vec![SupportedCipherSuite::Tls13(suite)];
        suites.extend(
            tls13
                .tls13_cipher_suites
                .iter()
                .filter(|other| other.common.suite != suite.common.suite)
                .map(|&other| SupportedCipherSuite::Tls13(other)),
        );
        let provider = provider_with_suites(&tls13, &suites);

        for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA384] {
            println!("testing {suite:?} with a PSK for {hash:?}");
            let psk = Arc::new(external_psk(b"key").with_hash(hash));
            let (client_config, server_config) = configs(&provider, &psk, &psk);
            let (mut client, mut server, mut buf) =
                make_pair_for_configs(client_config, server_config);
            buf.handshake(&mut client, &mut server);

            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(
                client.negotiated_cipher_suite(),
                Some(SupportedCipherSuite::Tls13(suite))
            );
            for (peer_identity, external_psk) in [
                (client.peer_identity(), client.external_psk()),
                (server.peer_identity(), server.external_psk()),
            ] {
                assert!(peer_identity.is_none());
                assert_eq!(external_psk.unwrap().identity(), psk.identity());
            }
        }
    }
}

#[test]
fn external_psk_with_hello_retry_request() {
    let psk = Arc::new(external_psk(b"key"));
    let (mut client_config, mut server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &psk, &psk);
    client_config = with_kx_groups(
        client_config,
        &[provider::kx_group::X25519, provider::kx_group::SECP256R1],
    );
    server_config.kx_selector = &OnlySecp256r1;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server
            .external_psk()
            .unwrap()
            .identity(),
        psk.identity()
    );
    assert_eq!(
        client
            .external_psk()
            .unwrap()
            .identity(),
        psk.identity()
    );
}

#[test]
fn external_psk_with_context() {
    let client_psk = Arc::new(
        external_psk(b"key")
            .with_context(b"context".to_vec())
            .unwrap(),
    );
    let server_psk = Arc::new(external_psk(b"key"));

    // The context is part of the imported identity, so it must match.
    let (client_config, server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &client_psk, &server_psk);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert!(client.external_psk().is_none());

    let (client_config, server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &client_psk, &client_psk);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert_eq!(client.external_psk().unwrap().context(), b"context");
}

#[test]
fn certificate_used_without_common_external_psk() {
    let client_psk = Arc::new(external_psk(b"key"));
    let server_psk = Arc::new(ExternalPsk::new(b"other".to_vec(), b"key".to_vec()).unwrap());
    let (client_config, server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &client_psk, &server_psk);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);

    assert!(client.external_psk().is_none());
    assert!(server.external_psk().is_none());
    assert!(client.peer_identity().is_some());
}

#[test]
fn external_psk_with_wrong_key_fails() {
    let client_psk = Arc::new(external_psk(b"key"));
    let server_psk = Arc::new(external_psk(b"wrong key"));
    let (client_config, server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &client_psk, &server_psk);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);

    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Server(
            PeerMisbehaved::IncorrectBinder.into()
        ))
    );
}

#[test]
fn external_psk_authenticates_client() {
    let psk = Arc::new(external_psk(b"key"));
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut client_config = make_client_config(KeyType::Rsa2048, &provider);
    client_config.external_psks = vec![psk.clone()];
    let mut server_config =
        make_server_config_with_mandatory_client_auth(KeyType::Rsa2048, &provider);
    server_config.external_psks = vec![psk.clone()];

    // The client has no certificate, and is not asked for one.
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert!(server.peer_identity().is_none());
    assert_eq!(
        server
            .external_psk()
            .unwrap()
            .identity(),
        psk.identity()
    );
}

#[test]
fn no_tickets_after_external_psk() {
    let psk = Arc::new(external_psk(b"key"));
    let (client_config, server_config) = configs(&provider::DEFAULT_TLS13_PROVIDER, &psk, &psk);
    let (client_config, server_config) = (Arc::new(client_config), Arc::new(server_config));

    for _ in 0..2 {
        let (mut client, mut server, mut buf) =
            make_pair_for_arc_configs(&client_config, &server_config);
        buf.handshake(&mut client, &mut server);

        assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
        assert!(client.external_psk().is_some());
        assert_eq!(client.tls13_tickets_received(), 0);
    }
}

#[test]
fn external_psk_preferred_to_resumption() {
    let psk = Arc::new(external_psk(b"key"));
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config(KeyType::Rsa2048, &provider));
    let mut server_config = make_server_config(KeyType::Rsa2048, &provider);

    // Get a ticket from a handshake authenticated with a certificate.
    let server_config_without_psk = Arc::new(server_config.clone());
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config_without_psk);
    buf.handshake(&mut client, &mut server);
    assert!(client.tls13_tickets_received() > 0);

    // The client offers the ticket first, then the PSK.
    let mut client_config = ClientConfig::clone(&client_config);
    client_config.external_psks = vec![psk.clone()];
    server_config.external_psks = vec![psk.clone()];
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);

    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert!(client.peer_identity().is_none());
    assert_eq!(
        client
            .external_psk()
            .unwrap()
            .identity(),
        psk.identity()
    );
}

#[test]
fn external_psk_only_server() {
    let psk = Arc::new(external_psk(b"key"));
    let provider = Arc::new(provider::DEFAULT_TLS13_PROVIDER);
    let mut server_config = ServerConfig::builder(provider.clone())
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(NoCertificate))
        .unwrap();
    server_config.external_psks = vec![psk.clone()];
    let server_config = Arc::new(server_config);

    let mut client_config = make_client_config(KeyType::Rsa2048, &provider);
    client_config.external_psks = vec![psk];
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&Arc::new(client_config), &server_config);
    buf.handshake(&mut client, &mut server);
    assert!(server.external_psk().is_some());

    // Without a PSK, the server cannot authenticate.
    let client_config = make_client_config(KeyType::Rsa2048, &provider);
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&Arc::new(client_config), &server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Server(Error::NoSuitableCertificate))
    );
}

#[test]
fn plain_psk_authenticates_both_peers() {
    let tls13 = provider::DEFAULT_TLS13_PROVIDER;
    for &preferred in tls13.tls13_cipher_suites.iter() {
        // Prefer `preferred`, but keep the others so a PSK for either hash can be used.
        let mut suites = vec![SupportedCipherSuite::Tls13(preferred)];
        suites.extend(
            tls13
                .tls13_cipher_suites
                .iter()
                .filter(|other| other.common.suite != preferred.common.suite)
                .map(|&other| SupportedCipherSuite::Tls13(other)),
        );
        let provider = provider_with_suites(&tls13, &suites);

        for hash in [HashAlgorithm::SHA256, HashAlgorithm::SHA384] {
            println!("testing preferred {preferred:?} with a plain PSK for {hash:?}");
            let psk = Arc::new(plain_psk(b"key").with_hash(hash));
            let (client_config, server_config) = configs(&provider, &psk, &psk);
            let (mut client, mut server, mut buf) =
                make_pair_for_configs(client_config, server_config);
            buf.handshake(&mut client, &mut server);

            assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));

            // The suite must have the PSK's hash, even if the server prefers another.
            let Some(SupportedCipherSuite::Tls13(negotiated)) = client.negotiated_cipher_suite()
            else {
                panic!("TLS1.3 not negotiated");
            };
            assert_eq!(
                negotiated
                    .common
                    .hash_provider
                    .algorithm(),
                hash
            );
            if preferred
                .common
                .hash_provider
                .algorithm()
                == hash
            {
                assert_eq!(negotiated.common.suite, preferred.common.suite);
            }

            for (peer_identity, external_psk) in [
                (client.peer_identity(), client.external_psk()),
                (server.peer_identity(), server.external_psk()),
            ] {
                assert!(peer_identity.is_none());
                let external_psk = external_psk.unwrap();
                assert_eq!(external_psk.identity(), psk.identity());
                assert!(!external_psk.is_imported());
            }
        }
    }
}

#[test]
fn plain_psk_offered_with_its_identity() {
    let psk = Arc::new(plain_psk(b"key"));
    let (client_config, _) = configs(&provider::DEFAULT_TLS13_PROVIDER, &psk, &psk);
    let mut client_hello = Vec::new();
    Arc::new(client_config)
        .connect(server_name("localhost"))
        .build(&mut client_hello)
        .unwrap();

    // The identity is offered as-is, followed by an obfuscated_ticket_age of zero,
    // rather than as an encoded `ImportedIdentity`.
    let identity = [
        &[0, psk.identity().len() as u8],
        psk.identity(),
        &[0, 0, 0, 0],
    ]
    .concat();
    assert!(
        client_hello
            .windows(identity.len())
            .any(|window| window == identity)
    );
}

#[test]
fn plain_psk_with_hello_retry_request() {
    let psk = Arc::new(plain_psk(b"key"));
    let (mut client_config, mut server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &psk, &psk);
    client_config = with_kx_groups(
        client_config,
        &[provider::kx_group::X25519, provider::kx_group::SECP256R1],
    );
    server_config.kx_selector = &OnlySecp256r1;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert!(
        !server
            .external_psk()
            .unwrap()
            .is_imported()
    );
    assert!(
        !client
            .external_psk()
            .unwrap()
            .is_imported()
    );
}

#[test]
fn plain_psk_with_wrong_key_fails() {
    let client_psk = Arc::new(plain_psk(b"key"));
    let server_psk = Arc::new(plain_psk(b"wrong key"));
    let (client_config, server_config) =
        configs(&provider::DEFAULT_TLS13_PROVIDER, &client_psk, &server_psk);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);

    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Server(
            PeerMisbehaved::IncorrectBinder.into()
        ))
    );
}

#[test]
fn plain_psk_does_not_match_imported_psk() {
    let plain = Arc::new(plain_psk(b"key"));
    let imported = Arc::new(external_psk(b"key"));
    for (client_psk, server_psk) in [(&plain, &imported), (&imported, &plain)] {
        let (client_config, server_config) =
            configs(&provider::DEFAULT_TLS13_PROVIDER, client_psk, server_psk);
        let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
        buf.handshake(&mut client, &mut server);

        assert!(client.external_psk().is_none());
        assert!(server.external_psk().is_none());
        assert!(client.peer_identity().is_some());
    }
}

#[test]
fn plain_psk_for_unoffered_hash_is_not_used() {
    // The client only offers SHA-256 suites, so cannot use a SHA-384 PSK.
    let tls13 = provider::DEFAULT_TLS13_PROVIDER;
    let sha256_suites = tls13
        .tls13_cipher_suites
        .iter()
        .filter(|suite| suite.common.hash_provider.algorithm() == HashAlgorithm::SHA256)
        .map(|&suite| SupportedCipherSuite::Tls13(suite))
        .collect::<Vec<_>>();
    let client_provider = provider_with_suites(&tls13, &sha256_suites);

    let psk = Arc::new(plain_psk(b"key").with_hash(HashAlgorithm::SHA384));
    let mut client_config = make_client_config(KeyType::Rsa2048, &client_provider);
    client_config.external_psks = vec![psk.clone()];
    let mut server_config = make_server_config(KeyType::Rsa2048, &tls13);
    server_config.external_psks = vec![psk];

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake(&mut client, &mut server);
    assert!(client.external_psk().is_none());
    assert!(server.external_psk().is_none());
}

#[test]
fn external_psks_not_supported_with_ech() {
    let suite = ALL_SUPPORTED_SUITES[0];
    let (public_key, _) = suite.generate_key_pair().unwrap();
    let ech_config = EchConfig::new(
        encoding::ech_config_list(suite.suite(), &public_key.0, "testserver.com"),
        &[suite],
    )
    .unwrap();

    let mut client_config = ClientConfig::builder(provider::DEFAULT_TLS13_PROVIDER.into())
        .with_ech(EchMode::Enable(ech_config))
        .finish(KeyType::default());
    client_config.external_psks = vec![Arc::new(external_psk(b"key"))];

    let err = Arc::new(client_config)
        .connect(server_name("localhost"))
        .build(&mut Vec::new())
        .unwrap_err();
    assert_eq!(err, Error::ApiMisuse(ApiMisuse::ExternalPsksWithEch));
}

fn configs(
    provider: &CryptoProvider,
    client_psk: &Arc<ExternalPsk>,
    server_psk: &Arc<ExternalPsk>,
) -> (ClientConfig, ServerConfig) {
    let mut client_config = make_client_config(KeyType::Rsa2048, provider);
    client_config.external_psks = vec![client_psk.clone()];
    let mut server_config = make_server_config(KeyType::Rsa2048, provider);
    server_config.external_psks = vec![server_psk.clone()];
    (client_config, server_config)
}

fn external_psk(key: &[u8]) -> ExternalPsk {
    ExternalPsk::new(b"psk identity".to_vec(), key.to_vec()).unwrap()
}

fn plain_psk(key: &[u8]) -> ExternalPsk {
    ExternalPsk::new_plain(b"psk identity".to_vec(), key.to_vec()).unwrap()
}

fn with_kx_groups(
    config: ClientConfig,
    kx_groups: &[&'static dyn SupportedKxGroup],
) -> ClientConfig {
    let mut new = ClientConfig::builder(
        CryptoProvider {
            kx_groups: Cow::Owned(kx_groups.to_vec()),
            ..CryptoProvider::clone(config.provider())
        }
        .into(),
    )
    .finish(KeyType::Rsa2048);
    new.external_psks = config.external_psks;
    new
}

#[derive(Debug)]
struct OnlySecp256r1;

impl KeyExchangeSelector for OnlySecp256r1 {
    fn select_key_exchange(
        &self,
        client: &mut dyn Iterator<Item = OfferedKxGroup>,
        _: &[&'static dyn SupportedKxGroup],
    ) -> Option<&'static dyn SupportedKxGroup> {
        client
            .map(|offered| offered.group)
            .find(|group| group.name() == NamedGroup::secp256r1)
    }
}

#[derive(Debug)]
struct NoCertificate;

impl ServerCredentialResolver for NoCertificate {
    fn resolve(&self, _: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        Err(Error::NoSuitableCertificate)
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        &[CertificateType::X509]
    }
}
