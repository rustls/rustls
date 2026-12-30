use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::time::Duration;
use std::{error, vec};

use pki_types::UnixTime;

use super::hs::ClientHelloInput;
use super::{
    ClientHello, CommonServerSessionValue, ServerConfig, ServerCredentialResolver, ServerHandshake,
    ServerSessionKey, ServerSessionValue, Tls13ServerSessionValue,
};
use crate::conn::{Input, VecInput};
use crate::crypto::cipher::{EncodableVersion, FakeAead, InboundOpaque, Record, RecordDecrypter};
use crate::crypto::kx::ffdhe::{FFDHE2048, FfdheGroup};
use crate::crypto::kx::{
    ActiveKeyExchange, KeyExchangeAlgorithm, NamedGroup, SharedSecret, StartedKeyExchange,
    SupportedKxGroup,
};
use crate::crypto::test_provider::{
    HMAC_SHA256, KEY_EXCHANGE_GROUP, SHA256, TLS_TEST_SUITE, TLS13_TEST_SUITE_ALT, Tls13Cipher,
};
use crate::crypto::{
    CertificateIdentity, CipherSuite, Credentials, CryptoProvider, Identity, SelectedCredential,
    SignatureScheme, SingleCredential, TEST_PROVIDER, TLS13_TEST_SUITE, tls12, tls12_only,
};
use crate::enums::{ApplicationProtocol, CertificateType, ContentType, ProtocolVersion};
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::msgs::{
    ClientExtensions, ClientHelloPayload, Codec, Compression, EncryptedExtensions, HEADER_SIZE,
    HandshakeMessagePayload, HandshakePayload, KeyShareEntry, Message, MessagePayload,
    NewSessionTicketPayloadTls13, PresharedKeyBinder, PresharedKeyIdentity, PresharedKeyOffer,
    PskKeyExchangeModes, Random, Reader, SessionId, SizedPayload, SupportedProtocolVersions,
};
use crate::pki_types::pem::PemObject;
use crate::pki_types::{CertificateDer, FipsStatus, PrivateKeyDer};
use crate::suites::{CipherSuiteCommon, Suite};
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;
use crate::tls13::key_schedule::KeyScheduleEarlyServer;
use crate::tls13::{Tls13CipherSuite, Tls13ProtocolSuite};
use crate::verify::{
    ClientIdentity, ClientVerifier, DistinguishedName, HandshakeSignatureValid,
    SignatureVerificationInput, VerifiedIdentity,
};
use crate::version::TLS12_VERSION;
use crate::{NeedsInput, ServerSide, Tcp};

#[test]
fn serversessionvalue_no_sni() {
    let bytes = [
        0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x69, 0x7a, 0x4a, 0xdf, 0x00, 0x00, 0x00, 0x00, 0x69,
        0x7a, 0x4b, 0x1b, 0x00, 0x13, 0x01, 0x00, 0x00, 0x00, 0x03, 0x04, 0x05, 0x06, 0x03, 0x01,
        0x02, 0x03, 0x12, 0x34, 0x56, 0x78,
    ];
    let mut rd = Reader::new(&bytes);
    let ssv = ServerSessionValue::read(&mut rd).unwrap();
    assert_eq!(ssv.encoding(), bytes);
}

#[test]
fn serversessionvalue_with_cert() {
    std::eprintln!(
        "{:#04x?}",
        ServerSessionValue::Tls13(Tls13ServerSessionValue::new(
            CommonServerSessionValue::new(
                None,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                Some(VerifiedIdentity::assertion(
                    Identity::X509(CertificateIdentity {
                        end_entity: CertificateDer::from(&[10, 11, 12][..]),
                        intermediates: alloc::vec![],
                    }),
                    None
                )),
                None,
                alloc::vec![4, 5, 6],
                UnixTime::now(),
                Duration::from_secs(60),
            ),
            &[1, 2, 3],
            0x12345678,
        ))
        .encoding()
    );

    let bytes = [
        0x03, 0x04, 0x00, 0x00, 0x00, 0x00, 0x69, 0x7a, 0x4b, 0x06, 0x00, 0x00, 0x00, 0x00, 0x69,
        0x7a, 0x4b, 0x42, 0x00, 0x13, 0x01, 0x01, 0x00, 0x00, 0x00, 0x03, 0x0a, 0x0b, 0x0c, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x04, 0x05, 0x06, 0x03, 0x01, 0x02, 0x03, 0x12, 0x34,
        0x56, 0x78,
    ];
    let mut rd = Reader::new(&bytes);
    let ssv = ServerSessionValue::read(&mut rd).unwrap();
    assert_eq!(ssv.encoding(), bytes);
}

#[test]
fn null_compression_required() {
    assert_eq!(
        test_process_client_hello(ClientHelloPayload {
            compression_methods: vec![],
            ..minimal_client_hello()
        }),
        Err(PeerIncompatible::NullCompressionRequired.into()),
    );
}

fn test_process_client_hello(hello: ClientHelloPayload) -> Result<(), Error> {
    let m = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            hello,
        ))),
    };

    ClientHelloInput::from_input(&Input {
        message: m,
        aligned_handshake: None,
    })
    .map(|_| ())
}

#[test]
fn test_server_preference_cipher_suite_selection() {
    // Configure a server to use the default CipherSuiteSelector.
    let mut provider = ffdhe_provider(TEST_PROVIDER);
    static SERVER_CIPHERS_TLS13: &[&Tls13CipherSuite] = &[];
    static SERVER_CIPHERS_TLS12: &[&Tls12CipherSuite] = &[
        &TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        &TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    ];
    provider.tls13_cipher_suites = Cow::Borrowed(SERVER_CIPHERS_TLS13);
    provider.tls12_cipher_suites = Cow::Borrowed(SERVER_CIPHERS_TLS12);
    let config = ServerConfig::builder(provider.into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();

    // The server should choose the first cipher suite in its supported list that is
    // also supported by the client.
    let mut ch = minimal_client_hello();
    ch.cipher_suites.clear();
    ch.cipher_suites.extend([
        CipherSuite::TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
    ]);
    let selected_suite = select_cipher_suite(TestServer::new(config.into()), ch);
    assert_eq!(
        selected_suite.unwrap(),
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
    );
}

// Process the `ClientHelloPayload` and return the `CipherSuite` from the resulting ServerHello.
fn select_cipher_suite(
    mut conn: TestServer,
    client_hello: ClientHelloPayload,
) -> Result<CipherSuite, Box<dyn error::Error>> {
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            client_hello,
        ))),
    };

    let mut input = VecInput::default();
    input.read(&mut ch.into_wire_bytes().as_slice())?;
    let mut flight = vec![];
    conn.process(&mut input, &mut flight)?;
    let mut r = Reader::new(&flight[HEADER_SIZE..]);
    let HandshakeMessagePayload(HandshakePayload::ServerHello(server_hello)) =
        HandshakeMessagePayload::read(&mut r).unwrap()
    else {
        panic!("expected ServerHello");
    };
    Ok(server_hello.cipher_suite)
}

#[test]
fn test_server_rejects_no_extended_main_secret_extension_when_require_ems_or_fips() {
    let provider = tls12_only(TEST_PROVIDER.clone());
    let mut config = ServerConfig::builder(provider.into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();

    if !matches!(config.provider.fips(), FipsStatus::Unvalidated) {
        assert!(config.require_ems);
    } else {
        config.require_ems = true;
    }
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    let mut ch = minimal_client_hello();
    ch.extensions
        .extended_main_secret_request
        .take();
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        Error::PeerIncompatible(PeerIncompatible::ExtendedMainSecretExtensionRequired)
    );
}

#[test]
fn test_server_rejects_non_empty_renegotiation_info_in_initial_handshake() {
    let provider = tls12_only(TEST_PROVIDER.clone());
    let config = ServerConfig::builder(provider.into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    // a client behaving as if it were renegotiating an existing connection:
    // `renegotiated_connection` carries its verify_data instead of being empty.
    let mut ch = minimal_client_hello();
    ch.extensions.renegotiation_info = Some(SizedPayload::from(vec![0x55; 12]));
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        Error::PeerMisbehaved(PeerMisbehaved::NonEmptyRenegotiationInfo)
    );
}

#[test]
fn server_rejects_oversized_plaintext_record() {
    let config = ServerConfig::builder(TEST_PROVIDER.into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    // pad the ClientHello with a key share for an unknown group, so that
    // the whole message is sent in one unprotected record over 2^14 bytes
    let mut ch = minimal_client_hello();
    ch.extensions
        .key_shares
        .as_mut()
        .unwrap()
        .push(KeyShareEntry {
            group: NamedGroup::from(0xfe01),
            payload: vec![0; 16_384].into(),
        });
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };
    let bytes = ch.into_wire_bytes();
    let mut rd = bytes.as_slice();
    while !rd.is_empty() {
        input.read(&mut rd).unwrap();
    }

    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        Error::PeerSentOversizedRecord
    );
}

#[test]
fn server_picks_ffdhe_group_when_clienthello_has_no_ffdhe_group_in_groups_ext() {
    let config = ServerConfig::builder(Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::default(),
        ..ffdhe_provider(TEST_PROVIDER.clone())
    }))
    .with_no_client_auth()
    .with_single_cert(server_identity(), server_key())
    .unwrap();

    let mut ch = minimal_client_hello();
    ch.cipher_suites.push(
        TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            .common
            .suite,
    );

    server_chooses_ffdhe_group_for_client_hello(TestServer::new(config.into()), ch);
}

#[test]
fn server_picks_ffdhe_group_when_clienthello_has_no_groups_ext() {
    let config = ServerConfig::builder(Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::default(),
        ..ffdhe_provider(TEST_PROVIDER.clone())
    }))
    .with_no_client_auth()
    .with_single_cert(server_identity(), server_key())
    .unwrap();

    let mut ch = minimal_client_hello();
    ch.cipher_suites.push(
        TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            .common
            .suite,
    );
    ch.extensions.named_groups.take();

    server_chooses_ffdhe_group_for_client_hello(TestServer::new(config.into()), ch);
}

#[test]
fn server_accepts_client_with_no_ecpoints_extension_and_only_ffdhe_cipher_suites() {
    let config = ServerConfig::builder(Arc::new(CryptoProvider {
        tls13_cipher_suites: Cow::default(),
        ..ffdhe_provider(TEST_PROVIDER.clone())
    }))
    .with_no_client_auth()
    .with_single_cert(server_identity(), server_key())
    .unwrap();

    let mut ch = minimal_client_hello();
    ch.cipher_suites.push(
        TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
            .common
            .suite,
    );
    ch.extensions.ec_point_formats.take();

    server_chooses_ffdhe_group_for_client_hello(TestServer::new(config.into()), ch);
}

fn server_chooses_ffdhe_group_for_client_hello(
    mut conn: TestServer,
    client_hello: ClientHelloPayload,
) {
    let mut input = VecInput::default();
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            client_hello,
        ))),
    };
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();
    let mut flight = vec![];
    conn.process(&mut input, &mut flight)
        .unwrap();

    let mut r = Reader::new(&flight[HEADER_SIZE..]);
    assert!(matches!(
        HandshakeMessagePayload::read(&mut r).unwrap(),
        HandshakeMessagePayload(HandshakePayload::ServerHello(_))
    ));
    assert!(matches!(
        HandshakeMessagePayload::read(&mut r).unwrap(),
        HandshakeMessagePayload(HandshakePayload::Certificate(_))
    ));

    let HandshakeMessagePayload(HandshakePayload::ServerKeyExchange(skx)) =
        HandshakeMessagePayload::read(&mut r).unwrap()
    else {
        panic!("unexpected third message");
    };

    skx.unwrap_given_kxa(KeyExchangeAlgorithm::DHE)
        .expect("DHE not used");
}

/// RFC 9846 section 4.2.2 lets the second `ClientHello` remove any PSKs incompatible
/// with the retried cipher suite, which can leave none to offer, so the server must
/// tolerate the "pre_shared_key" extension being withdrawn.
#[test]
fn second_client_hello_can_withdraw_psk_offer() {
    let config = ServerConfig::builder(TEST_PROVIDER.clone().into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    let encode = |hello| {
        Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(hello),
            )),
        }
        .into_wire_bytes()
    };

    let mut first = minimal_client_hello();
    first.extensions.key_shares = Some(vec![]);
    first.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
        psk_dhe: true,
        psk: false,
    });
    first.extensions.preshared_key_offer = Some(PresharedKeyOffer::new(
        PresharedKeyIdentity::new(vec![0u8; 16], 0),
        vec![0u8; 32],
    ));
    input
        .read(&mut encode(first).as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
        .unwrap();

    let mut second = minimal_client_hello();
    second.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
        psk_dhe: true,
        psk: false,
    });
    input
        .read(&mut encode(second).as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
        .unwrap();
}

#[test]
fn second_client_hello_cannot_change_cipher_suite() {
    // RFC 9846 section 4.2.4 requires the server to negotiate the same cipher suite it
    // named in its HelloRetryRequest, and section 4.2.2 does not let the client vary its
    // offer, so a second hello that withdraws the retried suite cannot be honoured.
    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Borrowed(&[TLS13_TEST_SUITE, TLS13_TEST_SUITE_ALT]),
        ..TEST_PROVIDER.clone()
    };
    let config = ServerConfig::builder(provider.into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    let encode = |hello| {
        Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(hello),
            )),
        }
        .into_wire_bytes()
    };

    // this hello has no key share for a group we support, so it draws a
    // HelloRetryRequest naming `TLS13_TEST_SUITE`.
    let mut first = minimal_client_hello();
    first.cipher_suites = vec![TLS13_TEST_SUITE.common.suite];
    first.extensions.key_shares = Some(vec![]);
    input
        .read(&mut encode(first).as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
        .unwrap();

    // the second hello follows the retry, but offers only a different suite. It shares
    // the retried suite's hash, so the transcript stays valid and nothing else objects.
    let mut second = minimal_client_hello();
    second.cipher_suites = vec![TLS13_TEST_SUITE_ALT.common.suite];
    input
        .read(&mut encode(second).as_slice())
        .unwrap();

    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        PeerMisbehaved::CipherSuiteDifferedOnRetry.into(),
    );
}

/// RFC 9846 section 4.2.2 does not allow the second `ClientHello` to change its ALPN
/// offer, so the server negotiates ALPN from the first `ClientHello` and ignores the second.
#[test]
fn second_client_hello_cannot_change_alpn() {
    let mut config = ServerConfig::builder(TEST_PROVIDER.clone().into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    config.alpn_protocols = vec![ApplicationProtocol::from(b"h2")];
    let mut conn = TestServer::new(config.into());
    let mut input = VecInput::default();

    let encode = |hello| {
        Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ClientHello(hello),
            )),
        }
        .into_wire_bytes()
    };

    let mut first = minimal_client_hello();
    first.extensions.protocols = Some(vec![ApplicationProtocol::from(b"h2")]);
    first.extensions.key_shares = Some(vec![]);
    input
        .read(&mut encode(first).as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
        .unwrap();

    let mut second = minimal_client_hello();
    second.extensions.protocols = Some(vec![ApplicationProtocol::from(b"http/1.1")]);
    input
        .read(&mut encode(second).as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
        .unwrap();
}

#[test]
fn early_data_accepted_for_first_psk_identity() {
    let (selected, early_data_accepted) = resume_with_early_data(b"resumable ticket", 0);
    assert_eq!(selected, Some(0));
    assert!(early_data_accepted);
}

#[test]
fn early_data_rejected_for_later_psk_identity() {
    // RFC 9846 section 4.3.10: "In order to accept early data, the server MUST have
    // accepted a PSK cipher suite and selected the first key offered in the client's
    // "pre_shared_key" extension." The server may still resume with a later PSK.
    let (selected, early_data_accepted) = resume_with_early_data(b"resumable ticket", 1);
    assert_eq!(selected, Some(1));
    assert!(!early_data_accepted);
}

#[test]
fn psk_identity_at_size_limit_is_resumed() {
    let ticket = vec![0xaa; NewSessionTicketPayloadTls13::MAX_TICKET_LEN];
    assert_eq!(resume_with_early_data(&ticket, 0).0, Some(0));
}

#[test]
fn psk_identity_over_size_limit_is_ignored() {
    let ticket = vec![0xaa; NewSessionTicketPayloadTls13::MAX_TICKET_LEN + 1];
    assert_eq!(resume_with_early_data(&ticket, 0).0, None);
}

/// Offer a resumable PSK with identity `ticket` at `index` (preceded by unknown identities)
/// along with an early data request, returning the selected PSK index and whether early data
/// was accepted.
fn resume_with_early_data(ticket: &[u8], index: usize) -> (Option<u16>, bool) {
    let mut config = ServerConfig::builder(TEST_PROVIDER.clone().into())
        .with_no_client_auth()
        .with_single_cert(server_identity(), server_key())
        .unwrap();
    config.max_early_data_size = 1024;

    let (flight, conn) = resume(config, ticket, index, |_| {});

    let mut r = Reader::new(&flight[HEADER_SIZE..]);
    let HandshakeMessagePayload(HandshakePayload::ServerHello(server_hello)) =
        HandshakeMessagePayload::read(&mut r).unwrap()
    else {
        panic!("expected ServerHello");
    };

    (
        server_hello.extensions.preshared_key,
        conn.handshake
            .unwrap()
            .early_exporter()
            .is_ok(),
    )
}

/// Offer a resumable PSK with identity `ticket` at `index` (preceded by unknown identities)
/// along with an early data request, after applying `edit` to the `ClientHello`.
///
/// Returns the server's first flight and the connection.
fn resume(
    config: ServerConfig,
    ticket: &[u8],
    index: usize,
    edit: impl FnOnce(&mut ClientHelloPayload),
) -> (Vec<u8>, TestServer) {
    let secret = [0x42u8; 32];
    let session = ServerSessionValue::Tls13(Tls13ServerSessionValue::new(
        CommonServerSessionValue::new(
            None,
            TLS13_TEST_SUITE.common.suite,
            None,
            None,
            vec![],
            config.current_time().unwrap(),
            Duration::from_secs(60),
        ),
        &secret,
        0,
    ));
    assert!(
        config
            .session_storage
            .put(ServerSessionKey::new(ticket), session.encoding())
    );

    let binder_len = TLS13_TEST_SUITE
        .common
        .hash_provider
        .output_len();
    let mut identities = vec![PresharedKeyIdentity::new(b"unknown ticket".to_vec(), 0); index];
    identities.push(PresharedKeyIdentity::new(ticket.to_vec(), 0));
    let binders = vec![PresharedKeyBinder::from(vec![0u8; binder_len]); identities.len()];

    let mut ch = minimal_client_hello();
    ch.cipher_suites = vec![TLS13_TEST_SUITE.common.suite];
    ch.extensions.preshared_key_modes = Some(PskKeyExchangeModes {
        psk_dhe: true,
        psk: false,
    });
    ch.extensions.early_data_request = Some(());
    ch.extensions.preshared_key_offer = Some(PresharedKeyOffer {
        identities,
        binders,
    });
    edit(&mut ch);
    let mut hmp = HandshakeMessagePayload(HandshakePayload::ClientHello(ch));

    // compute a genuine binder for the resumable PSK over the final ClientHello
    let key_schedule =
        KeyScheduleEarlyServer::new(Tls13ProtocolSuite::Tcp(TLS13_TEST_SUITE), &secret).unwrap();
    let encoded = hmp.encoding();
    let handshake_hash = TLS13_TEST_SUITE
        .common
        .hash_provider
        .hash(&encoded[..encoded.len() - hmp.total_binder_length()]);
    let binder = key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash);
    let HandshakePayload::ClientHello(ch) = &mut hmp.0 else {
        unreachable!();
    };
    ch.preshared_key_offer
        .as_mut()
        .unwrap()
        .binders[index] = PresharedKeyBinder::from(binder.as_ref().to_vec());

    let mut records = Vec::new();
    for fragment in hmp.encoding().chunks(16_384) {
        records.extend_from_slice(&[0x16, 0x03, 0x03]);
        records.extend_from_slice(&(fragment.len() as u16).to_be_bytes());
        records.extend_from_slice(fragment);
    }
    let mut unread = records.as_slice();
    let mut input = VecInput::default();
    while !unread.is_empty() {
        input.read(&mut unread).unwrap();
    }

    let mut conn = TestServer::new(config.into());
    let mut flight = vec![];
    conn.process(&mut input, &mut flight)
        .unwrap();

    (flight, conn)
}

#[test]
fn test_server_acks_client_certificate_type_in_full_handshake() {
    let mut ch = minimal_client_hello();
    ch.cipher_suites = vec![TLS13_TEST_SUITE.common.suite];
    offer_certificate_types(&mut ch);
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();

    let mut conn = TestServer::new(Arc::new(server_config_with_rpk_client_auth()));
    let mut flight = vec![];
    conn.process(&mut input, &mut flight)
        .unwrap();

    let ee = first_encrypted_extensions(&mut flight);
    assert_eq!(
        ee.client_certificate_type,
        Some(CertificateType::RawPublicKey)
    );
    assert_eq!(ee.server_certificate_type, Some(CertificateType::X509));
}

#[test]
fn test_server_omits_client_certificate_type_on_resumption() {
    let (mut flight, _) = resume(
        server_config_with_rpk_client_auth(),
        b"resumable ticket",
        0,
        offer_certificate_types,
    );

    let ee = first_encrypted_extensions(&mut flight);
    assert_eq!(ee.client_certificate_type, None);
    assert_eq!(ee.server_certificate_type, Some(CertificateType::X509));
}

fn offer_certificate_types(ch: &mut ClientHelloPayload) {
    ch.extensions.client_certificate_types =
        Some(vec![CertificateType::RawPublicKey, CertificateType::X509]);
    ch.extensions.server_certificate_types =
        Some(vec![CertificateType::RawPublicKey, CertificateType::X509]);
}

fn server_config_with_rpk_client_auth() -> ServerConfig {
    ServerConfig::builder(TEST_PROVIDER.clone().into())
        .with_client_cert_verifier(Arc::new(RpkClientVerifier))
        .with_single_cert(server_identity(), server_key())
        .unwrap()
}

/// Decrypts the first encrypted record of a server's first flight, made with
/// [`TLS13_TEST_SUITE`], and parses the `EncryptedExtensions` at its start.
fn first_encrypted_extensions(flight: &mut [u8]) -> EncryptedExtensions<'static> {
    let mut offset = 0;
    loop {
        let typ = ContentType::from(flight[offset]);
        let len = u16::from_be_bytes([flight[offset + 3], flight[offset + 4]]) as usize;
        let payload = &mut flight[offset + HEADER_SIZE..offset + HEADER_SIZE + len];
        offset += HEADER_SIZE + len;
        if typ != ContentType::ApplicationData {
            continue;
        }

        let record = Tls13Cipher
            .decrypt(
                Record {
                    typ,
                    version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
                    payload: InboundOpaque(payload),
                },
                0,
            )
            .unwrap();
        let mut r = Reader::new(record.payload);
        let HandshakeMessagePayload(HandshakePayload::EncryptedExtensions(ee)) =
            HandshakeMessagePayload::read(&mut r).unwrap()
        else {
            panic!("expected EncryptedExtensions");
        };
        return ee.into_owned();
    }
}

#[derive(Debug)]
struct RpkClientVerifier;

impl ClientVerifier for RpkClientVerifier {
    fn verify_identity<'a>(
        &self,
        _: &ClientIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        unreachable!()
    }

    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    fn verify_tls13_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
        Arc::from(Vec::new())
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }

    fn choose_certificate_type(&self, offered: &[CertificateType]) -> Option<CertificateType> {
        offered
            .contains(&CertificateType::RawPublicKey)
            .then_some(CertificateType::RawPublicKey)
    }
}

#[test]
fn test_server_requiring_rpk_client_rejects_x509_client() {
    let server_config = server_config_for_rpk(TEST_PROVIDER.clone());

    let ch = minimal_client_hello();
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };

    let mut conn = TestServer::new(Arc::new(server_config));
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();
    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        PeerIncompatible::IncorrectCertificateTypeExtension.into(),
    );
}

#[test]
fn test_rpk_only_server_rejects_x509_only_client() {
    let server_config = server_config_for_rpk(TEST_PROVIDER.clone());

    let ch = minimal_client_hello();
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };

    let mut conn = TestServer::new(Arc::new(server_config));
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();

    assert_eq!(
        conn.process(&mut input, &mut Vec::new())
            .unwrap_err(),
        PeerIncompatible::IncorrectCertificateTypeExtension.into(),
    );
}

#[test]
fn test_server_rejects_x509_only_client_certificate_types() {
    let mut ch = minimal_client_hello();
    ch.extensions.client_certificate_types = Some(vec![CertificateType::X509]);
    assert_eq!(
        process_client_hello(TEST_PROVIDER.clone(), ch),
        Err(InvalidMessage::IllegalX509OnlyCertificateTypesExtension.into()),
    );
}

#[test]
fn test_server_rejects_x509_only_server_certificate_types() {
    let mut ch = minimal_client_hello();
    ch.extensions.server_certificate_types = Some(vec![CertificateType::X509]);
    assert_eq!(
        process_client_hello(TEST_PROVIDER.clone(), ch),
        Err(InvalidMessage::IllegalX509OnlyCertificateTypesExtension.into()),
    );
}

#[test]
fn test_tls12_server_rejects_x509_only_server_certificate_types() {
    let mut ch = minimal_client_hello();
    ch.extensions.server_certificate_types = Some(vec![CertificateType::X509]);
    assert_eq!(
        process_client_hello(tls12_only(TEST_PROVIDER.clone()), ch),
        Err(InvalidMessage::IllegalX509OnlyCertificateTypesExtension.into()),
    );
}

#[test]
fn test_server_accepts_x509_among_other_certificate_types() {
    let mut ch = minimal_client_hello();
    ch.extensions.server_certificate_types =
        Some(vec![CertificateType::X509, CertificateType::RawPublicKey]);
    ch.extensions.client_certificate_types =
        Some(vec![CertificateType::X509, CertificateType::RawPublicKey]);
    assert_eq!(process_client_hello(TEST_PROVIDER.clone(), ch), Ok(()));
}

fn process_client_hello(provider: CryptoProvider, ch: ClientHelloPayload) -> Result<(), Error> {
    let config = server_config_for_rpk(provider);
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };

    let mut conn = TestServer::new(Arc::new(config));
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();
    conn.process(&mut input, &mut Vec::new())
}

#[test]
fn test_resolver_sees_offered_server_cert_types() {
    let (seen, result) = resolve_with_offered_server_cert_types(
        TEST_PROVIDER.clone(),
        Some(vec![CertificateType::RawPublicKey, CertificateType::X509]),
    );
    assert_eq!(
        seen,
        vec![CertificateType::RawPublicKey, CertificateType::X509]
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn test_resolver_sees_x509_server_cert_type_without_extension() {
    let (seen, _) = resolve_with_offered_server_cert_types(TEST_PROVIDER.clone(), None);
    assert_eq!(seen, vec![CertificateType::X509]);
}

#[test]
fn test_resolver_sees_x509_server_cert_type_in_tls12() {
    let (seen, _) = resolve_with_offered_server_cert_types(
        tls12_only(TEST_PROVIDER.clone()),
        Some(vec![CertificateType::RawPublicKey]),
    );
    assert_eq!(seen, vec![CertificateType::X509]);
}

#[test]
fn test_resolver_returning_unoffered_cert_type_is_api_misuse() {
    let (_, result) = resolve_with_offered_server_cert_types(TEST_PROVIDER.clone(), None);
    assert_eq!(result, Err(ApiMisuse::UnofferedCertificateType.into()));
}

fn resolve_with_offered_server_cert_types(
    provider: CryptoProvider,
    offered: Option<Vec<CertificateType>>,
) -> (Vec<CertificateType>, Result<(), Error>) {
    let resolver = Arc::new(RecordingResolver {
        credentials: server_credentials(&provider),
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let config = ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_server_credential_resolver(resolver.clone())
        .unwrap();

    let mut ch = minimal_client_hello();
    ch.extensions.server_certificate_types = offered;
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };

    let mut conn = TestServer::new(Arc::new(config));
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();
    let result = conn.process(&mut input, &mut Vec::new());

    let seen = resolver.seen.lock().unwrap().clone();
    (seen, result)
}

#[derive(Debug)]
struct RecordingResolver {
    credentials: Credentials,
    seen: std::sync::Mutex<Vec<CertificateType>>,
}

impl ServerCredentialResolver for RecordingResolver {
    fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        *self.seen.lock().unwrap() = client_hello
            .server_cert_types()
            .to_vec();
        self.credentials
            .signer(client_hello.signature_schemes())
            .ok_or_else(|| PeerIncompatible::NoSignatureSchemesInCommon.into())
    }
}

#[test]
fn test_verifier_sees_offered_client_cert_types() {
    let (seen, result) = choose_client_cert_type(
        Some(vec![CertificateType::RawPublicKey, CertificateType::X509]),
        Some(CertificateType::X509),
    );
    assert_eq!(
        seen,
        vec![CertificateType::RawPublicKey, CertificateType::X509]
    );
    assert_eq!(result, Ok(()));
}

#[test]
fn test_verifier_sees_x509_client_cert_type_without_extension() {
    let (seen, result) = choose_client_cert_type(None, Some(CertificateType::X509));
    assert_eq!(seen, vec![CertificateType::X509]);
    assert_eq!(result, Ok(()));
}

#[test]
fn test_verifier_choosing_no_client_cert_type_is_incompatible() {
    let (_, result) = choose_client_cert_type(Some(vec![CertificateType::RawPublicKey]), None);
    assert_eq!(
        result,
        Err(PeerIncompatible::IncorrectCertificateTypeExtension.into())
    );
}

#[test]
fn test_verifier_choosing_unoffered_client_cert_type_is_api_misuse() {
    let (_, result) = choose_client_cert_type(None, Some(CertificateType::RawPublicKey));
    assert_eq!(result, Err(ApiMisuse::UnofferedCertificateType.into()));
}

fn choose_client_cert_type(
    offered: Option<Vec<CertificateType>>,
    choice: Option<CertificateType>,
) -> (Vec<CertificateType>, Result<(), Error>) {
    let verifier = Arc::new(ChoosingClientVerifier {
        choice,
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let provider = TEST_PROVIDER.clone();
    let credentials = SingleCredential::from(server_credentials(&provider));
    let config = ServerConfig::builder(Arc::new(provider))
        .with_client_cert_verifier(verifier.clone())
        .with_server_credential_resolver(Arc::new(credentials))
        .unwrap();

    let mut ch = minimal_client_hello();
    ch.extensions.server_certificate_types = Some(vec![CertificateType::RawPublicKey]);
    ch.extensions.client_certificate_types = offered;
    let ch = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
            ch,
        ))),
    };

    let mut conn = TestServer::new(Arc::new(config));
    let mut input = VecInput::default();
    input
        .read(&mut ch.into_wire_bytes().as_slice())
        .unwrap();
    let result = conn.process(&mut input, &mut Vec::new());

    let seen = verifier.seen.lock().unwrap().clone();
    (seen, result)
}

#[derive(Debug)]
struct ChoosingClientVerifier {
    choice: Option<CertificateType>,
    seen: std::sync::Mutex<Vec<CertificateType>>,
}

impl ClientVerifier for ChoosingClientVerifier {
    fn verify_identity<'a>(
        &self,
        _: &ClientIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        unreachable!()
    }

    fn verify_tls12_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    fn verify_tls13_signature(
        &self,
        _: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        unreachable!()
    }

    fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
        Arc::from(Vec::new())
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }

    fn choose_certificate_type(&self, offered: &[CertificateType]) -> Option<CertificateType> {
        *self.seen.lock().unwrap() = offered.to_vec();
        self.choice
    }
}

fn server_config_for_rpk(provider: CryptoProvider) -> ServerConfig {
    let credentials = SingleCredential::from(server_credentials(&provider));
    ServerConfig::builder(Arc::new(provider))
        .with_no_client_auth()
        .with_server_credential_resolver(Arc::new(credentials))
        .unwrap()
}

fn server_credentials(provider: &CryptoProvider) -> Credentials {
    let key = provider
        .key_provider
        .load_private_key(server_key())
        .unwrap();
    let identity = Arc::from(Identity::RawPublicKey(
        key.public_key().unwrap().into_owned(),
    ));
    Credentials::new_unchecked(identity, key)
}

fn server_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_reader(
        &mut include_bytes!("../../../test-ca/ecdsa-p256/end.key").as_slice(),
    )
    .unwrap()
}

fn server_identity() -> Arc<Identity<'static>> {
    Arc::new(
        Identity::from_cert_chain(vec![
            CertificateDer::from(&include_bytes!("../../../test-ca/ecdsa-p256/end.der")[..]),
            CertificateDer::from(&include_bytes!("../../../test-ca/ecdsa-p256/inter.der")[..]),
        ])
        .unwrap(),
    )
}

fn ffdhe_provider(provider: CryptoProvider) -> CryptoProvider {
    CryptoProvider {
        kx_groups: Cow::Owned(vec![FAKE_FFDHE_GROUP]),
        tls12_cipher_suites: Cow::Owned(vec![&TLS_DHE_RSA_WITH_AES_128_GCM_SHA256]),
        ..provider
    }
}

static FAKE_FFDHE_GROUP: &'static dyn SupportedKxGroup = &FakeFfdheGroup;

#[derive(Debug)]
struct FakeFfdheGroup;

impl SupportedKxGroup for FakeFfdheGroup {
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FFDHE2048)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::FFDHE2048
    }

    fn start(&self) -> Result<StartedKeyExchange, Error> {
        Ok(StartedKeyExchange::Single(Box::new(ActiveFakeFfdhe)))
    }
}

#[derive(Debug)]
struct ActiveFakeFfdhe;

impl ActiveKeyExchange for ActiveFakeFfdhe {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        todo!()
    }

    fn pub_key(&self) -> &[u8] {
        b"ActiveFakeFfdhe pub key"
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        Some(FFDHE2048)
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::FFDHE2048
    }
}

static TLS_DHE_RSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: SHA256,
        confidentiality_limit: 1,
    },
    kx: KeyExchangeAlgorithm::DHE,
    protocol_version: TLS12_VERSION,
    prf_provider: &tls12::PrfUsingHmac(HMAC_SHA256),
    sign: &[SignatureScheme::ECDSA_NISTP256_SHA256],
    aead_alg: &FakeAead,
};

static TLS_DHE_RSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: SHA256,
        confidentiality_limit: 0,
    },
    kx: KeyExchangeAlgorithm::DHE,
    protocol_version: TLS12_VERSION,
    prf_provider: &tls12::PrfUsingHmac(HMAC_SHA256),
    sign: &[SignatureScheme::ECDSA_NISTP256_SHA256],
    aead_alg: &FakeAead,
};

fn minimal_client_hello() -> ClientHelloPayload {
    ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_3,
        random: Random::from([0u8; 32]),
        session_id: SessionId::empty(),
        cipher_suites: vec![TLS13_TEST_SUITE.suite(), TLS_TEST_SUITE.suite()],
        compression_methods: vec![Compression::Null],
        extensions: Box::new(ClientExtensions {
            signature_schemes: Some(vec![SignatureScheme::ECDSA_NISTP256_SHA256]),
            named_groups: Some(vec![NamedGroup::from(0xfe00)]),
            supported_versions: Some(SupportedProtocolVersions {
                tls12: true,
                tls13: true,
            }),
            key_shares: Some(vec![KeyShareEntry {
                group: KEY_EXCHANGE_GROUP.name(),
                payload: KEY_EXCHANGE_GROUP
                    .start()
                    .unwrap()
                    .pub_key()
                    .to_vec()
                    .into(),
            }]),
            extended_main_secret_request: Some(()),
            ..ClientExtensions::default()
        }),
    }
}

/// A server handshake that uses the same configuration for any client.
struct TestServer {
    config: Arc<ServerConfig>,
    handshake: Option<NeedsInput<ServerSide, Tcp>>,
}

impl TestServer {
    fn new(config: Arc<ServerConfig>) -> Self {
        Self {
            config,
            handshake: Some(ServerHandshake::start()),
        }
    }

    fn process(&mut self, input: &mut VecInput, output: &mut Vec<u8>) -> Result<(), Error> {
        let mut conn = self.handshake.take().unwrap();
        loop {
            let next = match conn.process(input, output)? {
                ServerHandshake::NeedsInput(conn) => {
                    self.handshake = Some(conn);
                    return Ok(());
                }
                ServerHandshake::Accepted(accepted) => {
                    accepted.choose_config(self.config.clone(), output)?
                }
                ServerHandshake::VerifyClientIdentity(verify) => verify.with_config(output)?,
                next => next,
            };

            conn = match next {
                ServerHandshake::NeedsInput(conn) => conn,
                next => panic!("unexpected handshake state {next:?}"),
            };
        }
    }
}
