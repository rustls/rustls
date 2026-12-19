use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::hash::Hasher;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use std::sync::OnceLock;
use std::vec;

use pki_types::{CertificateDer, FipsStatus, ServerName, UnixTime};

use super::handy::FailResolveClientCert;
use super::{Tls12Session, Tls13ClientSessionInput, Tls13Session};
use crate::client::{
    ClientConfig, ClientCredentialResolver, ClientSessionKey, ClientSessionMemoryCache,
    ClientSessionStore, CredentialRequest, KeyShareSelection, KeyShareSelector, Resumption,
    Tls12Resumption,
};
use crate::crypto::cipher::{EncodableVersion, Payload, Record, RecordEncrypter};
use crate::crypto::kx::{self, NamedGroup, SharedSecret, StartedKeyExchange, SupportedKxGroup};
use crate::crypto::test_provider::{FakeKeyExchangeGroup, KEY_EXCHANGE_GROUP, TLS_TEST_SUITE};
use crate::crypto::tls13::OkmBlock;
use crate::crypto::{
    CipherSuite, Credentials, CryptoProvider, Identity, SelectedCredential, SignatureScheme,
    SingleCredential, TEST_PROVIDER, TLS13_TEST_SUITE, tls12_only, tls13_only, tls13_suite,
};
use crate::enums::{
    ApplicationProtocol, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::msgs::{
    CertificateChain, CertificateRequestExtensions, CertificateRequestPayloadTls13,
    ChangeCipherSpecPayload, ClientHelloPayload, Codec, Compression, ECCurveType, EcParameters,
    EncryptedExtensions, ExtensionType, HandshakeMessagePayload, HandshakePayload,
    HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry, LengthPrefixedBuffer,
    ListLength, MaybeEmpty, Message, MessagePayload, NewSessionTicketExtensions,
    NewSessionTicketPayloadTls13, Random, Reader, ServerEcdhParams, ServerExtensions,
    ServerHelloPayload, ServerKeyExchange, ServerKeyExchangeParams, ServerKeyExchangePayload,
    SessionId, SingleProtocolName, SizedPayload,
};
use crate::pki_types::PrivateKeyDer;
use crate::pki_types::pem::PemObject;
use crate::suites::Suite;
use crate::sync::Arc;
use crate::time_provider::{DefaultTimeProvider, TimeProvider};
use crate::tls13::Tls13ProtocolSuite;
use crate::tls13::key_schedule::{derive_traffic_iv, derive_traffic_key};
use crate::verify::{
    HandshakeSignatureValid, ServerIdentity, ServerVerifier, SignatureVerificationInput,
    VerifiedIdentity,
};
use crate::{
    ClientSide, Connection, DigitallySignedStruct, DistinguishedName, KeyLog, RootCertStore, Tcp,
    VecInput,
};

#[test]
fn tls12_client_session_value_roundtrip() {
    let session_id = SessionId::read(&mut Reader::new(&[
        32, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f, 0x20,
    ]))
    .unwrap();

    let peer_identity = VerifiedIdentity::assertion(
        Identity::X509(crate::crypto::CertificateIdentity {
            end_entity: CertificateDer::from(&b"test cert"[..]),
            intermediates: vec![],
        }),
        Some(UnixTime::since_unix_epoch(Duration::from_secs(1234570000))),
    );

    let session = Tls12Session::new(
        TEST_PROVIDER.tls12_cipher_suites[0],
        session_id,
        Arc::new(SizedPayload::from(vec![0xde, 0xad, 0xbe, 0xef])),
        &[0xab; 48],
        peer_identity.clone(),
        UnixTime::since_unix_epoch(Duration::from_secs(1234567890)),
        Duration::from_secs(3600),
        true, // extended_ms
    );

    let mut encoded = Vec::new();
    session.encode(&mut encoded);
    let decoded = Tls12Session::from_slice(&encoded, &TEST_PROVIDER).unwrap();

    assert_eq!(decoded.suite.common.suite, session.suite.common.suite);
    assert_eq!(decoded.session_id, session_id);
    assert_eq!(&*decoded.master_secret, &*session.master_secret);
    assert_eq!(decoded.extended_ms, session.extended_ms);
    assert_eq!(decoded.common.ticket(), session.common.ticket());
    assert_eq!(decoded.common.epoch, session.common.epoch);
    assert_eq!(decoded.common.lifetime, Duration::from_secs(2110));
    assert_eq!(*decoded.common.peer_identity(), peer_identity);
}

#[test]
fn tls13_client_session_value_roundtrip() {
    let age_add = 0x12345678_u32;
    let peer_identity = VerifiedIdentity::assertion(
        Identity::RawPublicKey(pki_types::SubjectPublicKeyInfoDer::from(
            &b"raw public key"[..],
        )),
        None,
    );

    let session = Tls13Session::new(
        &NewSessionTicketPayloadTls13 {
            lifetime: Duration::from_secs(1800),
            age_add,
            nonce: SizedPayload::empty(),
            ticket: Arc::new(SizedPayload::from(vec![0x11, 0x22, 0x33])),
            extensions: NewSessionTicketExtensions {
                max_early_data_size: Some(8192),
            },
        },
        Tls13ClientSessionInput {
            suite: Tls13ProtocolSuite::Tcp(TEST_PROVIDER.tls13_cipher_suites[0]),
            peer_identity: peer_identity.clone(),
            quic_params: Some(SizedPayload::<u16, MaybeEmpty>::from(vec![
                0xaa, 0xbb, 0xcc, 0xdd,
            ])),
            alpn: Some(ApplicationProtocol::Http2),
        },
        &[0x55; 48],
        UnixTime::since_unix_epoch(Duration::from_secs(9999999)),
    );

    let mut encoded = Vec::new();
    session.encode(&mut encoded);
    let decoded = Tls13Session::from_slice(&encoded, &TEST_PROVIDER).unwrap();

    assert_eq!(
        decoded.suite.suite().common.suite,
        session.suite.suite().common.suite
    );
    assert_eq!(decoded.secret.bytes(), session.secret.bytes());
    assert_eq!(decoded.age_add, age_add);
    assert_eq!(decoded.max_early_data_size, session.max_early_data_size);
    assert_eq!(decoded.quic_params.bytes(), session.quic_params.bytes());
    assert_eq!(decoded.alpn, session.alpn);
    assert_eq!(decoded.common.ticket(), session.common.ticket());
    assert_eq!(decoded.common.epoch, session.common.epoch);
    assert_eq!(*decoded.common.peer_identity(), peer_identity);
}

/// Tests that session_ticket(35) extension
/// is not sent if the client does not support TLS 1.2.
#[test]
fn test_no_session_ticket_request_on_tls_1_3() {
    let mut config = ClientConfig::builder(Arc::new(tls13_only(TEST_PROVIDER.clone())))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    config.resumption =
        Resumption::in_memory_sessions(128).tls12_resumption(Tls12Resumption::SessionIdOrTickets);
    let ch = client_hello_sent_for_config(config).unwrap();
    assert!(ch.extensions.session_ticket.is_none());
}

#[test]
fn test_no_renegotiation_scsv_on_tls_1_3() {
    let ch = client_hello_sent_for_config(
        ClientConfig::builder(Arc::new(tls13_only(TEST_PROVIDER.clone())))
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap(),
    )
    .unwrap();
    assert!(
        !ch.cipher_suites
            .contains(&CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV)
    );
}

#[test]
fn test_client_does_not_offer_sha1() {
    for provider in [
        tls12_only(TEST_PROVIDER.clone()),
        tls13_only(TEST_PROVIDER.clone()),
    ] {
        let config = ClientConfig::builder(Arc::new(provider))
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap();
        let ch = client_hello_sent_for_config(config).unwrap();
        assert!(
            !ch.extensions
                .signature_schemes
                .as_ref()
                .unwrap()
                .contains(&SignatureScheme::RSA_PKCS1_SHA1),
            "sha1 unexpectedly offered"
        );
    }
}

#[test]
fn test_client_rejects_hrr_with_varied_session_id() {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server replies with HRR, but does not echo `session_id` as required.
    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(SizedPayload::from(vec![1, 2, 3, 4])),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };

    let mut input = VecInput::default();
    input
        .read(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::IllegalHelloRetryRequestWithWrongSessionId.into()
    );
}

#[test]
fn test_client_rejects_hrr_selecting_tls12_cipher_suite() {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server replies with HRR, but selects a TLS 1.2 cipher suite.
    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: TLS_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(SizedPayload::from(vec![1, 2, 3, 4])),
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };

    let mut input = VecInput::default();
    input
        .read(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedCipherSuite.into()
    );
}

#[test]
fn test_client_rejects_hrr_with_cookie_and_offered_group() {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server replies with HRR carrying a cookie, but its key_share names the
    // group the client already sent a share for.
    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(SizedPayload::from(vec![1, 2, 3, 4])),
                    key_share: Some(KEY_EXCHANGE_GROUP.name()),
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };

    let mut input = VecInput::default();
    input
        .read(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup.into()
    );
}

#[test]
fn test_client_echoes_hrr_cookie_at_size_limit() {
    let retry = client_hello_after_hrr_with_cookie(1024).unwrap();
    assert_eq!(
        retry
            .cookie
            .as_ref()
            .unwrap()
            .bytes()
            .len(),
        1024
    );
}

#[test]
fn test_client_rejects_hrr_cookie_over_size_limit() {
    assert_eq!(
        client_hello_after_hrr_with_cookie(1025).unwrap_err(),
        InvalidMessage::HelloRetryRequestCookieTooLarge.into()
    );
}

/// Answer the client's first ClientHello with a HelloRetryRequest carrying a `len`-byte cookie,
/// and return the retried ClientHello.
fn client_hello_after_hrr_with_cookie(len: usize) -> Result<ClientHelloPayload, Error> {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(SizedPayload::from(vec![0xaa; len])),
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };

    let hrr = hrr.into_wire_bytes();
    let mut unread = hrr.as_slice();
    let mut input = VecInput::default();
    while !unread.is_empty() {
        input.read(&mut unread).unwrap();
    }
    let mut flight = Vec::new();
    conn.read_tls(&mut input, &mut flight)
        .handle_all(&mut Vec::new())?;

    let mut records = flight.as_slice();
    while ContentType::from(records[0]) != ContentType::Handshake {
        let len = usize::from(u16::from_be_bytes([records[3], records[4]]));
        records = &records[5 + len..];
    }
    Ok(client_hello_in(records))
}

#[test]
fn test_client_rejects_server_hello_with_varied_session_id() {
    let config = ClientConfig::builder(Arc::new(tls13_only(TEST_PROVIDER.clone())))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server replies with an otherwise-acceptable ServerHello, but does not
    // echo `session_id` as required.
    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry {
                        group: KEY_EXCHANGE_GROUP.name(),
                        payload: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };

    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::UnmatchedSessionId.into()
    );
}

#[test]
fn test_client_rejects_server_hello_with_tls13_legacy_version() {
    let config = ClientConfig::builder(Arc::new(tls13_only(TEST_PROVIDER.clone())))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server tries to select TLS1.3 with `legacy_version` instead of
    // the `supported_versions` extension.
    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_3,
                session_id: client_hello_in(&tls).session_id,
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry {
                        group: KEY_EXCHANGE_GROUP.name(),
                        payload: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };

    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::SelectedTls13UsingLegacyVersionField.into()
    );
}

#[test]
fn test_client_rejects_hrr_with_wrong_legacy_version() {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // server replies with an otherwise-acceptable HRR whose `legacy_version`
    // is not TLS1.2.
    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
                legacy_version: ProtocolVersion::TLSv1_3,
                session_id: client_hello_in(&tls).session_id,
                extensions: HelloRetryRequestExtensions {
                    cookie: Some(SizedPayload::from(vec![1, 2, 3, 4])),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };

    let mut input = VecInput::default();
    input
        .read(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::IllegalHelloRetryRequestWithWrongLegacyVersion.into()
    );
}

#[test]
fn test_client_rejects_tls12_server_hello_echoing_compatibility_session_id() {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let store = Arc::new(ClientSessionMemoryCache::new(256));
    let config = Arc::new(ClientConfig {
        resumption: Resumption::store(store.clone()),
        ..config
    });

    // a cached TLS 1.3 ticket is not a TLS 1.2 session, so the client still
    // sends a compatibility `session_id` a TLS 1.2 server cannot know.
    let server_name = ServerName::try_from("localhost").unwrap();
    store.insert_tls13_ticket(
        ClientSessionKey {
            config_hash: config.config_hash(),
            server_name: server_name.clone(),
        },
        Tls13Session::new(
            &NewSessionTicketPayloadTls13::new(
                Duration::from_secs(1800),
                0x1234_5678,
                [0u8; 32],
                b"ticket".to_vec(),
            ),
            Tls13ClientSessionInput {
                suite: Tls13ProtocolSuite::Tcp(TEST_PROVIDER.tls13_cipher_suites[0]),
                peer_identity: VerifiedIdentity::assertion(
                    Identity::RawPublicKey(pki_types::SubjectPublicKeyInfoDer::from(&b"spki"[..])),
                    None,
                ),
                quic_params: None,
                alpn: None,
            },
            &[0x55; 32],
            UnixTime::now(),
        ),
    );

    let mut tls = Vec::new();
    let mut conn = config
        .connect(server_name)
        .build(&mut tls)
        .unwrap();

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: Box::new(ServerExtensions {
                    extended_main_secret_ack: Some(()),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };

    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::ServerEchoedCompatibilitySessionId.into()
    );
}

#[test]
fn test_client_rejects_no_extended_main_secret_extension_when_require_ems_or_fips() {
    let mut config = ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    if !matches!(config.provider().fips(), FipsStatus::Unvalidated) {
        assert!(config.require_ems);
    } else {
        config.require_ems = true;
    }

    let config = Arc::new(config);
    let mut tls = Vec::new();
    let mut conn = config
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random::new(config.provider().secure_random).unwrap(),
                compression_method: Compression::Null,
                cipher_suite: CipherSuite(0xff12),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions::default()),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerIncompatible::ExtendedMainSecretExtensionRequired.into()
    );
}

#[test]
fn test_client_rejects_non_empty_renegotiation_info_in_initial_handshake() {
    let config = Arc::new(
        ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap(),
    );
    let mut tls = Vec::new();
    let mut conn = config
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // a TLS 1.2 server behaving as if it were renegotiating an existing
    // connection: `renegotiated_connection` carries verify_data values
    // instead of being empty.
    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random::new(config.provider().secure_random).unwrap(),
                session_id: SessionId::empty(),
                cipher_suite: TLS_TEST_SUITE.common.suite,
                compression_method: Compression::Null,
                extensions: Box::new(ServerExtensions {
                    extended_main_secret_ack: Some(()),
                    renegotiation_info: Some(SizedPayload::from(vec![0x55; 24])),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::NonEmptyRenegotiationInfo.into()
    );
}

#[test]
fn test_client_rejects_tls13_extension_in_tls12_server_hello() {
    let config = Arc::new(
        ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap(),
    );
    let mut tls = Vec::new();
    let mut conn = config
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // `key_share` was offered (TLS 1.3 is enabled), so it is not
    // unsolicited, but it is only specified for TLS 1.3.
    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                legacy_version: ProtocolVersion::TLSv1_2,
                random: Random::new(config.provider().secure_random).unwrap(),
                session_id: SessionId::empty(),
                cipher_suite: TLS_TEST_SUITE.common.suite,
                compression_method: Compression::Null,
                extensions: Box::new(ServerExtensions {
                    extended_main_secret_ack: Some(()),
                    key_share: Some(KeyShareEntry::new(
                        KEY_EXCHANGE_GROUP.name(),
                        vec![0xaa; 32],
                    )),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::UnsolicitedServerHelloExtension.into()
    );
}

#[test]
fn cas_extension_in_client_hello_if_server_verifier_requests_it() {
    let cas_sending_server_verifier =
        ServerVerifierWithAuthorityNames(Arc::from(vec![DistinguishedName::from(
            b"hello".to_vec(),
        )]));

    let tls12_provider = tls12_only(TEST_PROVIDER.clone());
    let tls13_provider = tls13_only(TEST_PROVIDER.clone());
    for (provider, cas_extension_expected) in [(tls12_provider, false), (tls13_provider, true)] {
        let client_hello = client_hello_sent_for_config(
            ClientConfig::builder(provider.into())
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(cas_sending_server_verifier.clone()))
                .with_no_client_auth()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            client_hello
                .extensions
                .certificate_authority_names
                .is_some(),
            cas_extension_expected
        );
    }
}

/// Regression test for <https://github.com/seanmonstar/reqwest/issues/2191>
#[test]
fn test_client_with_custom_verifier_can_accept_ecdsa_sha1_signatures() {
    let verifier = Arc::new(ExpectSha1EcdsaVerifier::default());
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER))
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth()
        .unwrap();

    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0u8; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: SessionId::empty(),
                extensions: Box::new(ServerExtensions {
                    extended_main_secret_ack: Some(()),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    let cert = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Certificate(
            CertificateChain(vec![CertificateDer::from(&b"does not matter"[..])]),
        ))),
    };
    input
        .read(&mut cert.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    let server_kx = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerKeyExchange(ServerKeyExchangePayload::Known(
                ServerKeyExchange {
                    dss: DigitallySignedStruct::new(
                        SignatureScheme::ECDSA_SHA1_Legacy,
                        b"also does not matter".to_vec(),
                    ),
                    params: ServerKeyExchangeParams::Ecdh(ServerEcdhParams {
                        curve_params: EcParameters {
                            curve_type: ECCurveType::NamedCurve,
                            named_group: KEY_EXCHANGE_GROUP.name(),
                        },
                        public: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                },
            )),
        )),
    };
    input
        .read(&mut server_kx.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    let server_done = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::ServerHelloDone,
        )),
    };
    input
        .read(&mut server_done.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    assert!(
        verifier
            .seen_sha1_signature
            .load(Ordering::SeqCst)
    );
}

#[derive(Debug, Default)]
struct ExpectSha1EcdsaVerifier {
    seen_sha1_signature: AtomicBool,
}

impl ServerVerifier for ExpectSha1EcdsaVerifier {
    fn verify_identity<'a>(
        &self,
        identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        Ok(VerifiedIdentity::assertion(identity.identity.clone(), None))
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        assert_eq!(input.signature.scheme, SignatureScheme::ECDSA_SHA1_Legacy);
        self.seen_sha1_signature
            .store(true, Ordering::SeqCst);
        Ok(HandshakeSignatureValid::assertion())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_tls13_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        todo!()
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_SHA1_Legacy]
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
}

#[test]
fn config_hash_includes_concrete_type_of_each_component() {
    fn config_hash(
        time_provider: Arc<dyn TimeProvider>,
        verifier: Arc<dyn ServerVerifier>,
        resolver: Arc<dyn ClientCredentialResolver>,
    ) -> [u8; 32] {
        ClientConfig::builder_with_details(Arc::new(TEST_PROVIDER), time_provider)
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_client_credential_resolver(resolver)
            .unwrap()
            .config_hash()
    }

    let base = || {
        config_hash(
            Arc::new(DefaultTimeProvider),
            Arc::new(ServerVerifierRequiringRpk),
            Arc::new(FailResolveClientCert {}),
        )
    };
    assert_eq!(base(), base());

    assert_ne!(
        base(),
        config_hash(
            Arc::new(FixedTimeProvider),
            Arc::new(ServerVerifierRequiringRpk),
            Arc::new(FailResolveClientCert {}),
        )
    );
    assert_ne!(
        base(),
        config_hash(
            Arc::new(DefaultTimeProvider),
            Arc::new(ExpectSha1EcdsaVerifier::default()),
            Arc::new(FailResolveClientCert {}),
        )
    );
    assert_ne!(
        base(),
        config_hash(
            Arc::new(DefaultTimeProvider),
            Arc::new(ServerVerifierRequiringRpk),
            Arc::new(NoCredentialResolver),
        )
    );
}

#[derive(Debug)]
struct FixedTimeProvider;

impl TimeProvider for FixedTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(1)))
    }
}

#[derive(Debug)]
struct NoCredentialResolver;

impl ClientCredentialResolver for NoCredentialResolver {
    fn resolve(&self, _: &CredentialRequest<'_>) -> Option<SelectedCredential> {
        None
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        &[]
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
}

#[test]
fn test_client_requiring_rpk_rejects_server_that_only_offers_x509_id_by_omission() {
    client_requiring_rpk_receives_server_ee(
        Err(PeerIncompatible::IncorrectCertificateTypeExtension.into()),
        EncryptedExtensions::default(),
        &TEST_PROVIDER,
    );
}

#[test]
fn test_client_requiring_rpk_rejects_server_that_only_offers_x509_id() {
    client_requiring_rpk_receives_server_ee(
        Err(PeerIncompatible::IncorrectCertificateTypeExtension.into()),
        EncryptedExtensions {
            server_certificate_type: Some(CertificateType::X509),
            ..EncryptedExtensions::default()
        },
        &TEST_PROVIDER,
    );
}

#[test]
fn test_client_requiring_rpk_accepts_server_that_omits_client_type_without_certificate_request() {
    client_requiring_rpk_receives_server_ee(
        Ok(()),
        EncryptedExtensions {
            server_certificate_type: Some(CertificateType::RawPublicKey),
            ..EncryptedExtensions::default()
        },
        &TEST_PROVIDER,
    );
}

#[test]
fn test_client_requiring_rpk_rejects_server_that_only_demands_x509_by_omission() {
    client_requiring_rpk_receives_encrypted(
        Err(PeerIncompatible::ClientCertificateTypeExtensionRequired.into()),
        vec![
            HandshakePayload::EncryptedExtensions(Box::new(EncryptedExtensions {
                server_certificate_type: Some(CertificateType::RawPublicKey),
                ..EncryptedExtensions::default()
            })),
            HandshakePayload::CertificateRequestTls13(CertificateRequestPayloadTls13 {
                context: SizedPayload::from(Vec::new()),
                extensions: CertificateRequestExtensions {
                    signature_algorithms: Some(vec![SignatureScheme::ECDSA_NISTP256_SHA256]),
                    ..CertificateRequestExtensions::default()
                },
            }),
        ],
        &TEST_PROVIDER,
    );
}

#[test]
fn test_client_requiring_rpk_rejects_server_that_only_demands_x509() {
    client_requiring_rpk_receives_server_ee(
        Err(PeerIncompatible::IncorrectCertificateTypeExtension.into()),
        EncryptedExtensions {
            client_certificate_type: Some(CertificateType::X509),
            server_certificate_type: Some(CertificateType::RawPublicKey),
            ..EncryptedExtensions::default()
        },
        &TEST_PROVIDER,
    );
}

#[test]
fn test_client_requiring_rpk_accepts_rpk_server() {
    client_requiring_rpk_receives_server_ee(
        Ok(()),
        EncryptedExtensions {
            client_certificate_type: Some(CertificateType::RawPublicKey),
            server_certificate_type: Some(CertificateType::RawPublicKey),
            ..EncryptedExtensions::default()
        },
        &TEST_PROVIDER,
    );
}

#[track_caller]
fn client_requiring_rpk_receives_server_ee(
    expected: Result<(), Error>,
    encrypted_extensions: EncryptedExtensions<'_>,
    provider: &CryptoProvider,
) {
    client_requiring_rpk_receives_encrypted(
        expected,
        vec![HandshakePayload::EncryptedExtensions(Box::new(
            encrypted_extensions,
        ))],
        provider,
    );
}

/// Feeds `ServerHello` and then each of `encrypted` to a client requiring RPKs.
///
/// Every message but the last must be accepted; the last must give `expected`.
fn client_requiring_rpk_receives_encrypted(
    expected: Result<(), Error>,
    encrypted: Vec<HandshakePayload<'_>>,
    provider: &CryptoProvider,
) {
    let provider = Arc::new(CryptoProvider {
        tls12_cipher_suites: Cow::default(),
        ..provider.clone()
    });

    let fake_server_crypto = Arc::new(FakeServerCrypto::new(provider.clone()));
    let credentials = client_credentials(&provider);
    let mut config = ClientConfig::builder(provider)
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ServerVerifierRequiringRpk))
        .with_client_credential_resolver(Arc::new(SingleCredential::from(credentials)))
        .unwrap();
    config.key_log = fake_server_crypto.clone();

    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry {
                        group: KEY_EXCHANGE_GROUP.name(),
                        payload: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    let mut encrypter = fake_server_crypto.server_handshake_encrypter();
    let count = encrypted.len();
    for (seq, payload) in encrypted.into_iter().enumerate() {
        let msg = Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::handshake(HandshakeMessagePayload(payload)),
        };
        let msg = Record::<Payload<'_>>::from(msg);
        let mut enc = Vec::new();
        encrypter
            .encrypt(msg.borrow_outbound(), seq as u64, &mut enc)
            .unwrap();
        input.read(&mut enc.as_slice()).unwrap();

        let result = process(&mut input, &mut conn);
        match seq + 1 == count {
            true => assert_eq!(result, expected),
            false => result.unwrap(),
        }
    }
}

#[test]
fn test_client_rejects_recognized_misplaced_extension_in_tls13_server_hello() {
    // `supported_groups` and `signature_algorithms` are offered by the
    // client, but not specified for the ServerHello.
    for misplaced in [
        ExtensionType::EllipticCurves,
        ExtensionType::SignatureAlgorithms,
    ] {
        assert_eq!(
            client_receives_tls13_server_hello_with_raw_extension(misplaced),
            Err(PeerMisbehaved::UnexpectedCleartextExtension.into())
        );
    }

    // Unrecognized extensions are rejected as unsolicited.
    assert_eq!(
        client_receives_tls13_server_hello_with_raw_extension(ExtensionType::from(0x04d2)),
        Err(PeerMisbehaved::UnsolicitedServerHelloExtension.into())
    );
}

fn client_receives_tls13_server_hello_with_raw_extension(
    extension_type: ExtensionType,
) -> Result<(), Error> {
    let config = ClientConfig::builder(Arc::new(TEST_PROVIDER))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ServerVerifierRequiringRpk))
        .with_no_client_auth()
        .unwrap();

    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    // `ServerExtensions` cannot encode an extension type it does not model,
    // so assemble the ServerHello body by hand and have
    // `HandshakePayload::Unknown` carry it: the handshake and record headers
    // are then computed by the usual encoding path.
    let mut body = Vec::new();
    ProtocolVersion::TLSv1_2.encode(&mut body);
    Random([0; 32]).encode(&mut body);
    SessionId::empty().encode(&mut body);
    TEST_PROVIDER.tls13_cipher_suites[0]
        .common
        .suite
        .encode(&mut body);
    Compression::Null.encode(&mut body);

    let extensions = LengthPrefixedBuffer::new(ListLength::U16, &mut body);
    ExtensionType::SupportedVersions.encode(extensions.buf);
    2u16.encode(extensions.buf);
    ProtocolVersion::TLSv1_3.encode(extensions.buf);
    ExtensionType::KeyShare.encode(extensions.buf);
    let key_share = LengthPrefixedBuffer::new(ListLength::U16, extensions.buf);
    KeyShareEntry::new(TEST_PROVIDER.kx_groups[0].name(), vec![0xaa; 32]).encode(key_share.buf);
    drop(key_share);
    extension_type.encode(extensions.buf);
    0u16.encode(extensions.buf);
    drop(extensions);

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Unknown((
            HandshakeType::ServerHello,
            Payload::new(body),
        )))),
    };

    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    conn.read_tls(&mut input, &mut tls)
        .handle_all(&mut Vec::new())
        .map(|_| ())
}

#[test]
fn test_client_rejects_protected_change_cipher_spec() {
    let provider = Arc::new(tls13_only(TEST_PROVIDER.clone()));
    let fake_server_crypto = Arc::new(FakeServerCrypto::new(provider.clone()));
    let mut config = ClientConfig::builder(provider)
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    config.key_log = fake_server_crypto.clone();

    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: client_hello_in(&tls).session_id,
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry {
                        group: KEY_EXCHANGE_GROUP.name(),
                        payload: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    // A change_cipher_spec protected under the handshake keys is not a
    // compatibility-mode CCS, and must not be dropped like one.
    let ccs = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload),
    };

    let mut encrypter = fake_server_crypto.server_handshake_encrypter();
    let ccs = Record::<Payload<'_>>::from(ccs);
    let ccs = ccs.borrow_outbound();
    let mut enc_ccs = Vec::new();
    encrypter
        .encrypt(ccs, 0, &mut enc_ccs)
        .unwrap();

    input
        .read(&mut enc_ccs.as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::IllegalMiddleboxChangeCipherSpec.into()
    );
}

#[test]
fn test_client_rejects_early_data_accepted_with_varied_alpn() {
    assert_eq!(
        client_receives_ee_accepting_early_data(Some(ApplicationProtocol::Http11)),
        Err(PeerMisbehaved::EarlyDataAcceptedWithVariedApplicationProtocol.into())
    );
    assert_eq!(
        client_receives_ee_accepting_early_data(None),
        Err(PeerMisbehaved::EarlyDataAcceptedWithVariedApplicationProtocol.into())
    );
    assert_eq!(
        client_receives_ee_accepting_early_data(Some(ApplicationProtocol::Http2)),
        Ok(())
    );
}

/// Resumes an h2 session with early data, offering h2 and http/1.1, and then
/// receives a ServerHello selecting the PSK and EncryptedExtensions accepting
/// early data with `selected_alpn`.
fn client_receives_ee_accepting_early_data(
    selected_alpn: Option<ApplicationProtocol<'static>>,
) -> Result<(), Error> {
    let provider = Arc::new(tls13_only(TEST_PROVIDER.clone()));
    let fake_server_crypto = Arc::new(FakeServerCrypto::new(provider.clone()));
    let store = Arc::new(ClientSessionMemoryCache::new(256));
    let mut config = ClientConfig::builder(provider)
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    config.key_log = fake_server_crypto.clone();
    config.enable_early_data = true;
    config.resumption = Resumption::store(store.clone());
    let config = Arc::new(config);

    let server_name = ServerName::try_from("localhost").unwrap();
    let mut ticket = NewSessionTicketPayloadTls13::new(
        Duration::from_secs(1800),
        0x1234_5678,
        [0u8; 32],
        b"ticket".to_vec(),
    );
    ticket.extensions.max_early_data_size = Some(1024);
    store.insert_tls13_ticket(
        ClientSessionKey {
            config_hash: config.config_hash(),
            server_name: server_name.clone(),
        },
        Tls13Session::new(
            &ticket,
            Tls13ClientSessionInput {
                suite: Tls13ProtocolSuite::Tcp(TLS13_TEST_SUITE),
                peer_identity: VerifiedIdentity::assertion(
                    Identity::RawPublicKey(pki_types::SubjectPublicKeyInfoDer::from(&b"spki"[..])),
                    None,
                ),
                quic_params: None,
                alpn: Some(ApplicationProtocol::Http2),
            },
            &[0x55; 32],
            UnixTime::now(),
        ),
    );

    let mut tls = Vec::new();
    let mut conn = config
        .connect(server_name)
        .with_alpn(vec![
            ApplicationProtocol::Http2,
            ApplicationProtocol::Http11,
        ])
        .build(&mut tls)
        .unwrap();
    let ch = client_hello_in(&tls);
    assert!(ch.early_data_request.is_some());

    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id: ch.session_id,
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry {
                        group: KEY_EXCHANGE_GROUP.name(),
                        payload: KEY_EXCHANGE_GROUP
                            .start()
                            .unwrap()
                            .pub_key()
                            .to_vec()
                            .into(),
                    }),
                    preshared_key: Some(0),
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    let ee = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::EncryptedExtensions(Box::new(EncryptedExtensions {
                selected_protocol: selected_alpn.map(SingleProtocolName::new),
                early_data_ack: Some(()),
                ..EncryptedExtensions::default()
            })),
        )),
    };

    let mut encrypter = fake_server_crypto.server_handshake_encrypter();
    let ee = Record::<Payload<'_>>::from(ee);
    let ee = ee.borrow_outbound();
    let mut enc_ee = Vec::new();
    encrypter
        .encrypt(ee, 0, &mut enc_ee)
        .unwrap();

    input
        .read(&mut enc_ee.as_slice())
        .unwrap();
    process(&mut input, &mut conn)
}

fn client_credentials(provider: &CryptoProvider) -> Credentials {
    let key = provider
        .key_provider
        .load_private_key(client_key())
        .unwrap();
    let identity = Arc::from(Identity::RawPublicKey(
        key.public_key().unwrap().into_owned(),
    ));
    Credentials::new_unchecked(identity, key)
}

fn client_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_reader(
        &mut include_bytes!("../../../test-ca/rsa-2048/client.key").as_slice(),
    )
    .unwrap()
}

#[derive(Clone, Debug)]
struct ServerVerifierWithAuthorityNames(Arc<[DistinguishedName]>);

impl ServerVerifier for ServerVerifierWithAuthorityNames {
    fn root_hint_subjects(&self) -> Option<Arc<[DistinguishedName]>> {
        Some(self.0.clone())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_identity<'a>(
        &self,
        _identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        unreachable!()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_tls12_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_tls13_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::RSA_PKCS1_SHA1]
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
}

#[derive(Debug)]
struct ServerVerifierRequiringRpk;

impl ServerVerifier for ServerVerifierRequiringRpk {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_identity<'a>(
        &self,
        _identity: &ServerIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        todo!()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_tls12_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        todo!()
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn verify_tls13_signature(
        &self,
        _input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        todo!()
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::RSA_PKCS1_SHA1]
    }

    fn request_ocsp_response(&self) -> bool {
        false
    }

    fn supported_certificate_types(&self) -> &'static [CertificateType] {
        &[CertificateType::RawPublicKey]
    }

    fn hash_config(&self, _: &mut dyn Hasher) {}
}

#[derive(Debug)]
struct FakeServerCrypto {
    server_handshake_secret: OnceLock<Vec<u8>>,
    provider: Arc<CryptoProvider>,
}

impl FakeServerCrypto {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self {
            server_handshake_secret: OnceLock::new(),
            provider,
        }
    }

    fn server_handshake_encrypter(&self) -> Box<dyn RecordEncrypter> {
        let secret = self
            .server_handshake_secret
            .get()
            .unwrap();

        let cipher_suite = tls13_suite(TLS13_TEST_SUITE.suite(), &self.provider);
        let expander = cipher_suite
            .hkdf_provider
            .expander_for_okm(&OkmBlock::new(secret));

        // Derive Encrypter
        let key = derive_traffic_key(expander.as_ref(), cipher_suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref(), cipher_suite.aead_alg.iv_len());
        cipher_suite.aead_alg.encrypter(key, iv)
    }
}

impl KeyLog for FakeServerCrypto {
    fn will_log(&self, _label: &str) -> bool {
        true
    }

    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        if label == "SERVER_HANDSHAKE_TRAFFIC_SECRET" {
            self.server_handshake_secret
                .set(secret.to_vec())
                .unwrap();
        }
    }
}

#[test]
fn hybrid_kx_component_share_not_offered_by_default() {
    let ch = client_hello_sent_for_config(
        ClientConfig::builder(Arc::new(HYBRID_PROVIDER.clone()))
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap(),
    )
    .unwrap();

    let key_shares = ch
        .extensions
        .key_shares
        .as_ref()
        .unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, NamedGroup(0xfe00));
}

#[test]
fn hybrid_kx_component_share_not_offered_unless_supported_separately() {
    let provider = CryptoProvider {
        kx_groups: Cow::Owned(vec![FAKE_HYBRID as _]),
        ..HYBRID_PROVIDER
    };
    let ch = client_hello_sent_for_config(
        ClientConfig::builder(provider.into())
            .with_root_certificates(roots())
            .with_no_client_auth()
            .unwrap(),
    )
    .unwrap();

    let key_shares = ch
        .extensions
        .key_shares
        .as_ref()
        .unwrap();
    assert_eq!(key_shares.len(), 1);
    assert_eq!(key_shares[0].group, NamedGroup(0xfe00));
}

#[test]
fn hybrid_kx_component_not_offered_after_hrr_but_server_chooses_it() {
    // The hybrid group is not the first preference, so the initial hello
    // carries only the classical group's share.
    let provider = CryptoProvider {
        kx_groups: Cow::Owned(vec![FAKE_KX_GROUP, FAKE_HYBRID as _]),
        ..HYBRID_PROVIDER
    };
    let config = ClientConfig::builder(provider.into())
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap();
    let mut tls = Vec::new();
    let mut conn = Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut tls)
        .unwrap();
    let session_id = client_hello_in(&tls).session_id;

    // The server asks for the hybrid group, so the retry hello offers only
    // that share, and not the component the initial hello would have added.
    let hrr = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::HelloRetryRequest(HelloRetryRequest {
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id,
                extensions: HelloRetryRequestExtensions {
                    key_share: Some(FAKE_HYBRID.name()),
                    supported_versions: Some(ProtocolVersion::TLSv1_3),
                    ..HelloRetryRequestExtensions::default()
                },
            }),
        )),
    };
    let mut input = VecInput::default();
    input
        .read(&mut hrr.into_wire_bytes().as_slice())
        .unwrap();
    process(&mut input, &mut conn).unwrap();

    // The server then selects the component group, which the retry hello
    // did not offer.
    let sh = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ServerHello(
            ServerHelloPayload {
                random: Random([0; 32]),
                compression_method: Compression::Null,
                cipher_suite: TLS13_TEST_SUITE.suite(),
                legacy_version: ProtocolVersion::TLSv1_2,
                session_id,
                extensions: Box::new(ServerExtensions {
                    key_share: Some(KeyShareEntry::new(
                        FAKE_KX_GROUP.name(),
                        KX_PEER_SHARE.to_vec(),
                    )),
                    selected_version: Some(ProtocolVersion::TLSv1_3),
                    ..ServerExtensions::default()
                }),
            },
        ))),
    };
    input
        .read(&mut sh.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        process(&mut input, &mut conn).unwrap_err(),
        PeerMisbehaved::WrongGroupForKeyShare.into()
    );
}

#[test]
fn selected_key_shares_are_sent_in_supported_groups_order() {
    for (selector, expected) in [
        (&const { fixed(&[]) }, &[][..]),
        (&const { fixed(&[2]) }, &[0xfe02]),
        (&const { fixed(&[0]) }, &[0xfe00]),
        (&const { fixed(&[2, 0]) }, &[0xfe00, 0xfe02]),
        (&const { fixed(&[1, 2]) }, &[0xfe01, 0xfe02]),
        (&const { fixed(&[0, 1]) }, &[0xfe00, 0xfe01]),
        (&const { fixed(&[3, 2]) }, &[0xfe02]),
        (
            &const { fixed(&[KeyShareSelection::CAPACITY, 2]) },
            &[0xfe02],
        ),
    ] {
        assert_eq!(
            key_shares_sent(&[FAKE_HYBRID as _, FAKE_KX_GROUP, OTHER_KX_GROUP], selector),
            expected
        );
    }
}

#[test]
fn hybrid_component_share_not_repeated_when_selected_first() {
    assert_eq!(
        key_shares_sent(
            &[FAKE_KX_GROUP, FAKE_HYBRID as _],
            &const { fixed(&[0, 1]) }
        ),
        &[0xfe01, 0xfe00]
    );
}

#[test]
fn test_key_share_selection() {
    let last = KeyShareSelection::CAPACITY - 1;
    let mut selection = KeyShareSelection::new()
        .with(0)
        .with(last)
        .with(KeyShareSelection::CAPACITY);
    selection.insert(usize::MAX);
    assert_eq!(selection.len(), 2);
    assert!(selection.contains(0));
    assert!(selection.contains(last));
    assert!(!selection.contains(1));
    assert!(!selection.contains(KeyShareSelection::CAPACITY));
    assert!(
        KeyShareSelection::default()
            .iter()
            .next()
            .is_none()
    );
}

fn key_shares_sent(
    groups: &[&'static dyn SupportedKxGroup],
    selector: &'static dyn KeyShareSelector,
) -> Vec<u16> {
    let config = ClientConfig {
        kx_selector: selector,
        ..ClientConfig::builder(Arc::new(CryptoProvider {
            kx_groups: Cow::Owned(groups.to_vec()),
            ..HYBRID_PROVIDER
        }))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap()
    };

    client_hello_sent_for_config(config)
        .unwrap()
        .extensions
        .key_shares
        .as_ref()
        .unwrap()
        .iter()
        .map(|share| share.group.0)
        .collect()
}

const fn fixed(selected: &[usize]) -> FixedKeyShares {
    let mut selection = KeyShareSelection::new();
    let mut i = 0;
    while i < selected.len() {
        selection = selection.with(selected[i]);
        i += 1;
    }
    FixedKeyShares(selection)
}

#[derive(Debug)]
struct FixedKeyShares(KeyShareSelection);

impl KeyShareSelector for FixedKeyShares {
    fn select_key_shares(
        &self,
        _hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        self.0
    }
}

const OTHER_KX_GROUP: &dyn SupportedKxGroup = &FakeKeyExchangeGroup(NamedGroup(0xfe02));

fn client_hello_sent_for_config(config: ClientConfig) -> Result<ClientHelloPayload, Error> {
    let mut bytes = Vec::new();
    Arc::new(config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut bytes)?;
    Ok(client_hello_in(&bytes))
}

fn client_hello_in(flight: &[u8]) -> ClientHelloPayload {
    let record = Record::<Payload<'_>>::read(&mut Reader::new(flight))
        .unwrap()
        .into_owned();
    match Message::try_from(&record).unwrap() {
        Message {
            payload:
                MessagePayload::Handshake {
                    parsed: HandshakeMessagePayload(HandshakePayload::ClientHello(ch)),
                    ..
                },
            ..
        } => ch,
        other => panic!("unexpected message {other:?}"),
    }
}

const HYBRID_PROVIDER: CryptoProvider = CryptoProvider {
    kx_groups: Cow::Borrowed(&[FAKE_HYBRID, FAKE_KX_GROUP]),
    ..TEST_PROVIDER
};

const FAKE_HYBRID: &FakeHybrid = &FakeHybrid {
    name: NamedGroup(0xfe00),
    classical: NamedGroup(0xfe01),
};
const FAKE_KX_GROUP: &dyn SupportedKxGroup = &FakeKeyExchangeGroup(NamedGroup(0xfe01));

#[derive(Clone, Copy, Debug)]
pub(crate) struct FakeHybrid {
    name: NamedGroup,
    classical: NamedGroup,
}

impl SupportedKxGroup for FakeHybrid {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        Ok(StartedKeyExchange::Hybrid(Box::new(*self)))
    }

    fn name(&self) -> NamedGroup {
        self.name
    }
}

impl kx::HybridKeyExchange for FakeHybrid {
    fn component(&self) -> (NamedGroup, &[u8]) {
        (self.classical, KX_PEER_SHARE)
    }

    fn complete_component(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        match peer_pub_key {
            KX_PEER_SHARE => Ok(SharedSecret::from(KX_SHARED_SECRET)),
            _ => Err(Error::from(PeerMisbehaved::InvalidKeyShare)),
        }
    }

    fn as_key_exchange(&self) -> &(dyn kx::ActiveKeyExchange + 'static) {
        FAKE_HYBRID
    }

    fn into_key_exchange(self: Box<Self>) -> Box<dyn kx::ActiveKeyExchange> {
        self
    }
}

impl kx::ActiveKeyExchange for FakeHybrid {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        match peer {
            KX_PEER_SHARE => Ok(SharedSecret::from(KX_SHARED_SECRET)),
            _ => Err(Error::from(PeerMisbehaved::InvalidKeyShare)),
        }
    }

    fn pub_key(&self) -> &[u8] {
        KX_PEER_SHARE
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}

const KX_PEER_SHARE: &[u8] = b"KxPeerShareKxPeerShareKxPeerShare";
const KX_SHARED_SECRET: &[u8] = b"KxSharedSecretKxSharedSecret";

fn roots() -> RootCertStore {
    let mut r = RootCertStore::empty();
    r.add(CertificateDer::from_slice(include_bytes!(
        "../../../test-ca/rsa-2048/ca.der"
    )))
    .unwrap();
    r
}

fn process(input: &mut VecInput, conn: &mut Connection<ClientSide, Tcp>) -> Result<(), Error> {
    conn.read_tls(input, &mut Vec::new())
        .handle_all(&mut Vec::new())?;
    Ok(())
}

fn base_client_config() -> ClientConfig {
    ClientConfig::builder(Arc::new(TEST_PROVIDER.clone()))
        .with_root_certificates(roots())
        .with_no_client_auth()
        .unwrap()
}

#[test]
fn rejects_invalid_alpn_protocol_lengths() {
    let mut config = base_client_config();
    config.alpn_protocols = vec![ApplicationProtocol::from(Vec::new())];
    assert_eq!(
        client_hello_sent_for_config(config).unwrap_err(),
        Error::ApiMisuse(ApiMisuse::InvalidAlpnProtocol)
    );

    let mut config = base_client_config();
    config.alpn_protocols = vec![ApplicationProtocol::from(vec![b'a'; 256])];
    assert_eq!(
        client_hello_sent_for_config(config).unwrap_err(),
        Error::ApiMisuse(ApiMisuse::InvalidAlpnProtocol)
    );

    let mut config = base_client_config();
    config.alpn_protocols = vec![ApplicationProtocol::from(vec![b'a'; 255])];
    assert!(client_hello_sent_for_config(config).is_ok());
}

#[test]
fn rejects_alpn_list_exceeding_u16_max() {
    let mut config = base_client_config();
    // 257 * (1 + 255) = 65792 > u16::MAX (65535)
    config.alpn_protocols = vec![ApplicationProtocol::from(vec![b'a'; 255]); 257];
    assert_eq!(
        client_hello_sent_for_config(config).unwrap_err(),
        Error::ApiMisuse(ApiMisuse::ClientHelloTooLarge)
    );
}

fn read_fragmented_client_hello(flight: &[u8]) -> ClientHelloPayload {
    let mut reader = Reader::new(flight);
    let mut handshake_bytes = Vec::new();
    while reader.any_left() {
        let record = Record::<Payload<'_>>::read(&mut reader)
            .unwrap()
            .into_owned();
        assert_eq!(record.typ, ContentType::Handshake);
        handshake_bytes.extend_from_slice(record.payload.bytes());
    }
    let mut hs_reader = Reader::new(&handshake_bytes);
    let hmp = HandshakeMessagePayload::read(&mut hs_reader).unwrap();
    assert!(!hs_reader.any_left());
    match hmp {
        HandshakeMessagePayload(HandshakePayload::ClientHello(ch)) => ch,
        other => panic!("expected ClientHello, got {other:?}"),
    }
}

#[test]
fn rejects_client_extensions_exceeding_u16_max() {
    // ALPN list alone fits in u16 (255 * 256 + 251 = 65531 <= 65535),
    // but combined with the other ClientHello extensions it exceeds u16::MAX.
    let mut config = base_client_config();
    let mut protocols = vec![ApplicationProtocol::from(vec![b'a'; 255]); 255];
    protocols.push(ApplicationProtocol::from(vec![b'b'; 250]));
    config.alpn_protocols = protocols;
    assert_eq!(
        client_hello_sent_for_config(config).unwrap_err(),
        Error::ApiMisuse(ApiMisuse::ClientHelloTooLarge)
    );
}

#[test]
fn client_extensions_boundary_at_u16_max() {
    let baseline = client_hello_sent_for_config(base_client_config()).unwrap();
    let mut base_exts = Vec::new();
    baseline
        .extensions
        .encode(&mut base_exts);
    // Subtract the 2 byte outer extensions length prefix.
    let base_body_len = base_exts.len() - 2;
    // ALPN extension overhead: 2 (type) + 2 (ext len) + 2 (list len) = 6 bytes.
    let remaining = u16::MAX as usize - base_body_len - 6;

    let make_protocols = |mut target_list_len: usize| {
        let mut protos = Vec::new();
        while target_list_len > 256 {
            protos.push(ApplicationProtocol::from(vec![b'p'; 255]));
            target_list_len -= 256;
        }
        assert!(target_list_len >= 2);
        protos.push(ApplicationProtocol::from(vec![b'q'; target_list_len - 1]));
        protos
    };

    let mut exact_config = base_client_config();
    exact_config.alpn_protocols = make_protocols(remaining);
    let mut bytes = Vec::new();
    Arc::new(exact_config)
        .connect(ServerName::try_from("localhost").unwrap())
        .build(&mut bytes)
        .unwrap();
    let ch = read_fragmented_client_hello(&bytes);
    let mut encoded_exts = Vec::new();
    ch.extensions.encode(&mut encoded_exts);
    assert_eq!(encoded_exts.len() - 2, u16::MAX as usize);

    let mut over_config = base_client_config();
    over_config.alpn_protocols = make_protocols(remaining + 1);
    assert_eq!(
        client_hello_sent_for_config(over_config).unwrap_err(),
        Error::ApiMisuse(ApiMisuse::ClientHelloTooLarge)
    );
}

#[test]
fn rejects_oversized_quic_transport_parameters() {
    let exts = crate::msgs::ClientExtensions {
        transport_parameters: Some(Payload::new(vec![0u8; u16::MAX as usize + 1])),
        ..Default::default()
    };
    assert_eq!(
        exts.check_encoding_lengths()
            .unwrap_err(),
        Error::ApiMisuse(ApiMisuse::ClientHelloTooLarge)
    );
}
