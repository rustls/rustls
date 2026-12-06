//! Tests for QUIC

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::crypto::cipher::{AeadKey, Iv};
use rustls::crypto::tls13::{HkdfExpander, OkmBlock, expand};
use rustls::crypto::{CipherSuite, CryptoProvider};
use rustls::enums::{HandshakeType, ProtocolVersion};
use rustls::error::{
    AlertDescription, ApiMisuse, CertificateError, Error, InvalidMessage, PeerIncompatible,
    PeerMisbehaved,
};
use rustls::quic::{
    self, ClientHandshake, NeedsInput, Quic, QuicEvent, ServerHandshake, Side, Space,
};
use rustls::server::{Accepted, Tls13Tickets};
use rustls::{
    CipherSuiteCommon, ClientConfig, ClientSide, Connection, HandshakeKind, KeyLog, ServerConfig,
    ServerSide, SideData, SliceInput, SupportedCipherSuite, Tls13CipherSuite,
};
use rustls_test::{
    ClientStorage, ClientStorageOp, KeyType, MultiTest, encoding, make_client_config,
    make_client_config_with_kx_groups, make_pair_for_arc_configs, make_server_config,
    make_server_config_with_kx_groups, server_name,
};

use super::provider;

fn equal_packet_keys(x: &dyn quic::PacketKey, y: &dyn quic::PacketKey) -> bool {
    let mut buf = [0; 32];
    let (header, payload_tag) = buf.split_at_mut(8);
    let (payload, tag_buf) = payload_tag.split_at_mut(8);
    let tag = x
        .encrypt_in_place(42, header, payload, None)
        .unwrap();
    tag_buf.copy_from_slice(tag.as_ref());

    match y.decrypt_in_place(42, header, payload_tag, None) {
        Ok(payload) => payload == [0; 8],
        Err(_) => false,
    }
}

fn key_change_keys(change: &quic::KeyChange) -> &quic::Keys {
    match change {
        quic::KeyChange::Handshake { keys } | quic::KeyChange::OneRtt { keys, .. } => keys,
    }
}

fn compatible_keys(x: &quic::KeyChange, y: &quic::KeyChange) -> bool {
    let (x, y) = (key_change_keys(x), key_change_keys(y));
    equal_packet_keys(x.local.packet.as_ref(), y.remote.packet.as_ref())
        && equal_packet_keys(x.remote.packet.as_ref(), y.local.packet.as_ref())
}

#[test]
fn test_quic_handshake() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut client_config = make_client_config(kt, &provider);
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);
    let mut server_config = make_server_config(kt, &provider);
    server_config.max_early_data_size = 0xffffffff;
    let server_config = Arc::new(server_config);
    let client_params = &b"client params"[..];
    let server_params = &b"server params"[..];

    // full handshake
    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();
    assert_eq!(client.fips(), client_config.fips());

    let mut server = Connection::new_quic(
        server_config.clone(),
        quic::Version::V1,
        server_params.into(),
    )
    .unwrap();
    assert_eq!(server.fips(), server_config.fips());

    let client_keys = quic_transfer(&mut client, &mut server).unwrap();
    assert!(client_keys.handshake.is_none() && client_keys.one_rtt.is_none());
    assert!(client.zero_rtt_keys().is_none());

    assert_eq!(server.quic_transport_parameters(), Some(client_params));
    let server_keys = quic_transfer(&mut server, &mut client).unwrap();
    assert!(server_keys.handshake.is_some());
    assert!(server.zero_rtt_keys().is_none());

    let client_keys = quic_transfer(&mut client, &mut server).unwrap();
    assert!(compatible_keys(
        server_keys.handshake.as_ref().unwrap(),
        client_keys.handshake.as_ref().unwrap()
    ));

    assert!(!client.is_handshaking());
    assert_eq!(client.quic_transport_parameters(), Some(server_params));

    assert!(!server.is_handshaking());
    assert!(compatible_keys(
        server_keys.one_rtt.as_ref().unwrap(),
        client_keys.one_rtt.as_ref().unwrap()
    ));
    assert!(!compatible_keys(
        server_keys.handshake.as_ref().unwrap(),
        server_keys.one_rtt.as_ref().unwrap()
    ));

    quic_transfer(&mut client, &mut server).unwrap();
    quic_transfer(&mut server, &mut client).unwrap();
    assert_eq!(client.tls13_tickets_received(), 2);

    // 0-RTT handshake
    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();
    assert!(
        client
            .negotiated_cipher_suite()
            .is_some()
    );

    let mut server = Connection::new_quic(
        server_config.clone(),
        quic::Version::V1,
        server_params.into(),
    )
    .unwrap();

    quic_transfer(&mut client, &mut server).unwrap();
    assert_eq!(client.quic_transport_parameters(), Some(server_params));
    {
        let client_early = client.zero_rtt_keys().unwrap();
        let server_early = server.zero_rtt_keys().unwrap();
        assert!(equal_packet_keys(
            client_early.packet.as_ref(),
            server_early.packet.as_ref()
        ));
    }
    quic_transfer(&mut server, &mut client).unwrap();
    quic_transfer(&mut client, &mut server).unwrap();
    quic_transfer(&mut server, &mut client).unwrap();
    assert!(client.side().is_early_data_accepted());

    // failed handshake
    let mut client = client_config
        .connect(server_name("example.com"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, server_params.into()).unwrap();

    quic_transfer(&mut client, &mut server).unwrap();
    let err = quic_transfer(&mut server, &mut client)
        .err()
        .unwrap();
    assert_eq!(
        AlertDescription::try_from(&err).ok(),
        Some(AlertDescription::BadCertificate)
    );

    // Key updates

    let (
        Some(quic::KeyChange::OneRtt {
            next: mut client_secrets,
            ..
        }),
        Some(quic::KeyChange::OneRtt {
            next: mut server_secrets,
            ..
        }),
    ) = (client_keys.one_rtt, server_keys.one_rtt)
    else {
        unreachable!();
    };

    let mut client_next = client_secrets.next_packet_keys();
    let mut server_next = server_secrets.next_packet_keys();
    assert!(equal_packet_keys(
        client_next.local.as_ref(),
        server_next.remote.as_ref()
    ));
    assert!(equal_packet_keys(
        server_next.local.as_ref(),
        client_next.remote.as_ref()
    ));

    client_next = client_secrets.next_packet_keys();
    server_next = server_secrets.next_packet_keys();
    assert!(equal_packet_keys(
        client_next.local.as_ref(),
        server_next.remote.as_ref()
    ));
    assert!(equal_packet_keys(
        server_next.local.as_ref(),
        client_next.remote.as_ref()
    ));
}

#[test]
fn test_quic_handshake_with_hello_retry_request() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1, provider::kx_group::X25519],
        &provider,
    );
    let server_config = make_server_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519],
        &provider,
    );

    let mut client = Arc::new(client_config)
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, b"client params".to_vec())
        .unwrap();
    let mut server = Connection::new_quic(
        Arc::new(server_config),
        quic::Version::V1,
        b"server params".to_vec(),
    )
    .unwrap();

    quic_transfer(&mut client, &mut server).unwrap();
    quic_transfer(&mut server, &mut client).unwrap();

    let client_retry_flight = client.events().collect::<Vec<_>>();
    assert!(matches!(
        client_retry_flight.as_slice(),
        [QuicEvent::Message(_)]
    ));
    quic_insert(client_retry_flight, &mut server).unwrap();

    do_quic_handshake(&mut client, &mut server);

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[test]
fn test_quic_compatible_version_handshake() {
    let aes256 = provider::cipher_suite::TLS13_AES_256_GCM_SHA384;
    let aes128 = provider::cipher_suite::TLS13_AES_128_GCM_SHA256;
    let initial_suite = quic::Suite::try_from(aes128).unwrap();
    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![aes256]),
        ..provider::DEFAULT_TLS13_PROVIDER
    };
    let client_params = b"client parameters";
    let server_params = b"selected server parameters";

    for (original, selected) in [
        (quic::Version::V1, quic::Version::V2),
        (quic::Version::V2, quic::Version::V1),
    ] {
        for retry in [false, true] {
            let (mut client_config, server_config) = make_quic_retry_configs(&provider, retry);
            let key_log = Arc::new(QuicKeyLog::default());
            client_config.key_log = key_log.clone();
            let mut client = Arc::new(client_config)
                .connect(server_name("localhost"))
                .build_quic_with_initial_suite(original, client_params.to_vec(), initial_suite)
                .unwrap();
            assert!(
                client
                    .select_quic_version(selected)
                    .is_err()
            );

            let accepted = accept_initial(&mut client, original);
            assert_eq!(
                accepted.quic_transport_parameters(),
                Some(client_params.as_slice())
            );
            let mut server_flight = vec![];
            let ServerHandshake::NeedsInput(mut server) = accepted
                .choose_config_with_version_and_initial_suite(
                    Arc::new(server_config),
                    selected,
                    server_params.to_vec(),
                    initial_suite,
                    &mut server_flight,
                )
                .unwrap()
            else {
                panic!("server should await further handshake input");
            };

            client
                .select_quic_version(selected)
                .unwrap();
            assert!(
                client
                    .select_quic_version(original)
                    .is_err()
            );
            if retry {
                assert!(matches!(server_flight.as_slice(), [QuicEvent::Message(_)]));
                quic_insert(core::mem::take(&mut server_flight), &mut client).unwrap();
                let ServerHandshake::NeedsInput(next) = server
                    .process(
                        &mut SliceInput::new(&mut flatten_events(&mut client)),
                        &mut server_flight,
                        Space::Initial,
                    )
                    .unwrap()
                else {
                    panic!("server should await client Finished");
                };
                server = next;
            }

            let server_keys = quic_insert(server_flight, &mut client).unwrap();
            let (server, client_keys) = complete_selected_server(server, &mut client);

            let kind = if retry {
                HandshakeKind::FullWithHelloRetryRequest
            } else {
                HandshakeKind::Full
            };
            assert_eq!(client.handshake_kind(), Some(kind));
            assert_eq!(server.handshake_kind(), Some(kind));
            assert_eq!(
                client.quic_transport_parameters(),
                Some(server_params.as_slice())
            );
            assert_eq!(
                server.quic_transport_parameters(),
                Some(client_params.as_slice())
            );
            assert_eq!(
                client.negotiated_cipher_suite(),
                Some(SupportedCipherSuite::Tls13(aes256))
            );

            let secrets = key_log.0.lock().unwrap();
            for (client_change, server_change, client_label, server_label) in [
                (
                    client_keys.handshake.unwrap(),
                    server_keys.handshake.unwrap(),
                    "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
                    "SERVER_HANDSHAKE_TRAFFIC_SECRET",
                ),
                (
                    client_keys.one_rtt.unwrap(),
                    server_keys.one_rtt.unwrap(),
                    "CLIENT_TRAFFIC_SECRET_0",
                    "SERVER_TRAFFIC_SECRET_0",
                ),
            ] {
                assert!(compatible_keys(&client_change, &server_change));
                let keys = key_change_keys(&client_change);
                for (key, label) in [
                    (keys.local.packet.as_ref(), client_label),
                    (keys.remote.packet.as_ref(), server_label),
                ] {
                    let (_, secret) = secrets
                        .iter()
                        .find(|(name, _)| name == label)
                        .unwrap();
                    assert!(equal_packet_keys(
                        key,
                        packet_key_for(aes256, secret, selected).as_ref()
                    ));
                    assert!(!equal_packet_keys(
                        key,
                        packet_key_for(aes256, secret, original).as_ref()
                    ));
                }
            }
        }
    }
}

#[test]
fn test_quic_version_selection_freezes_on_fragmented_input() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let kt = KeyType::default();
    let client_config = Arc::new(make_client_config(kt, &provider));
    let server_config = Arc::new(make_server_config(kt, &provider));
    let mut client_initial = vec![];
    let client = client_config
        .connect(server_name("localhost"))
        .start_quic_handshake(quic::Version::V1, vec![], &mut client_initial)
        .unwrap();
    let mut server = Connection::new_quic(server_config, quic::Version::V1, vec![]).unwrap();
    quic_insert(client_initial, &mut server).unwrap();

    let Some(QuicEvent::Message(first_reply)) = server.events().next() else {
        panic!("expected ServerHello");
    };
    let ClientHandshake::NeedsInput(mut client) = client
        .process(
            &mut SliceInput::new(&mut [first_reply[0]]),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("a partial ServerHello should need more input");
    };
    assert!(
        client
            .select_quic_version(quic::Version::V2)
            .is_err()
    );
}

#[test]
fn test_quic_rejects_changed_transport_parameters_on_hello_retry() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let (client_config, server_config) = make_quic_retry_configs(&provider, true);
    let params = b"client transport parameters for retry";
    let mut client = Arc::new(client_config)
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, params.to_vec())
        .unwrap();
    let accepted = accept_initial(&mut client, quic::Version::V1);
    let mut flight = vec![];
    let ServerHandshake::NeedsInput(server) = accepted
        .choose_config_with_version(
            Arc::new(server_config),
            quic::Version::V2,
            vec![],
            &mut flight,
        )
        .unwrap()
    else {
        panic!("expected HelloRetryRequest");
    };
    assert!(matches!(flight.as_slice(), [QuicEvent::Message(_)]));
    client
        .select_quic_version(quic::Version::V2)
        .unwrap();
    quic_insert(flight, &mut client).unwrap();

    let mut second_hello = flatten_events(&mut client);
    let offset = second_hello
        .windows(params.len())
        .position(|bytes| bytes == params)
        .unwrap();
    second_hello[offset] ^= 1;
    let error = server
        .process(
            &mut SliceInput::new(&mut second_hello),
            &mut vec![],
            Space::Initial,
        )
        .unwrap_err();
    assert_eq!(
        error,
        PeerMisbehaved::QuicTransportParametersDifferedOnRetry.into()
    );
    assert_eq!(
        AlertDescription::try_from(&error).ok(),
        Some(AlertDescription::IllegalParameter)
    );
}

#[test]
fn test_quic_compatible_version_tickets_and_early_keys() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let kt = KeyType::default();

    for stateless in [false, true] {
        let mut client_config = make_client_config(kt, &provider);
        client_config.enable_early_data = true;
        let session_store = Arc::new(ClientStorage::new());
        client_config.resumption = Resumption::store(session_store.clone());
        let client_config = Arc::new(client_config);
        let mut server_config = make_server_config(kt, &provider);
        server_config.send_tls13_tickets = Tls13Tickets { default: 3, max: 3 };
        if stateless {
            server_config.ticketer = Some(
                provider
                    .ticketer_factory
                    .ticketer()
                    .unwrap(),
            );
        } else {
            server_config.max_early_data_size = u32::MAX;
        }
        let server_config = Arc::new(server_config);
        let client = |version| {
            client_config
                .connect(server_name("localhost"))
                .build_quic(version, vec![])
                .unwrap()
        };

        // Seed a shared cache with tickets issued by the V1 to V2 handshake.
        let mut seed = client(quic::Version::V1);
        let accepted = accept_initial(&mut seed, quic::Version::V1);
        let mut flight = vec![];
        let ServerHandshake::NeedsInput(server) = accepted
            .choose_config_with_version(
                server_config.clone(),
                quic::Version::V2,
                vec![],
                &mut flight,
            )
            .unwrap()
        else {
            panic!("expected ServerHello");
        };
        seed.select_quic_version(quic::Version::V2)
            .unwrap();
        quic_insert(flight, &mut seed).unwrap();
        complete_selected_server(server, &mut seed);
        assert_eq!(seed.tls13_tickets_received(), 3);

        // The same V2 ticket cannot be offered by a V1 client or accepted by a V1 server.
        session_store.ops_and_reset();
        let mut wrong_client = client(quic::Version::V1);
        assert!(
            session_store
                .ops_and_reset()
                .iter()
                .any(|op| matches!(op, ClientStorageOp::TakeTls13Ticket(_, false)))
        );
        let mut server =
            Connection::new_quic(server_config.clone(), quic::Version::V1, vec![]).unwrap();
        assert!(wrong_client.zero_rtt_keys().is_none());
        quic_transfer(&mut wrong_client, &mut server).unwrap();
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
        let mut matching_client = client(quic::Version::V2);
        assert!(
            session_store
                .ops_and_reset()
                .iter()
                .any(|op| matches!(op, ClientStorageOp::TakeTls13Ticket(_, true)))
        );
        let mut server =
            Connection::new_quic(server_config.clone(), quic::Version::V1, vec![]).unwrap();
        quic_transfer(&mut matching_client, &mut server).unwrap();
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
        assert!(server.zero_rtt_keys().is_none());

        // On the reverse switch, resumption uses the initial V2 while handshake keys use V1.
        let mut resumed = client(quic::Version::V2);
        let before = resumed.zero_rtt_keys();
        let accepted = accept_initial(&mut resumed, quic::Version::V2);
        let mut flight = vec![];
        let ServerHandshake::NeedsInput(server) = accepted
            .choose_config_with_version(server_config, quic::Version::V1, vec![], &mut flight)
            .unwrap()
        else {
            panic!("expected resumed ServerHello");
        };
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
        resumed
            .select_quic_version(quic::Version::V1)
            .unwrap();
        if stateless {
            assert!(before.is_none());
            assert!(server.zero_rtt_keys().is_none());
        } else {
            let before = before.unwrap();
            let after = resumed.zero_rtt_keys().unwrap();
            let server_early = server.zero_rtt_keys().unwrap();
            assert!(equal_packet_keys(
                before.packet.as_ref(),
                after.packet.as_ref()
            ));
            assert!(equal_packet_keys(
                before.packet.as_ref(),
                server_early.packet.as_ref()
            ));
        }
        quic_insert(flight, &mut resumed).unwrap();
        complete_selected_server(server, &mut resumed);
        assert_eq!(resumed.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(resumed.side().is_early_data_accepted(), !stateless);
    }
}

#[test]
fn test_quic_rejects_non_aes128_initial_suite() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config(kt, &provider));
    let server_config = Arc::new(make_server_config(kt, &provider));
    let wrong_suite =
        quic::Suite::try_from(provider::cipher_suite::TLS13_AES_256_GCM_SHA384).unwrap();

    assert_eq!(
        client_config
            .connect(server_name("localhost"))
            .start_quic_handshake_with_initial_suite(
                quic::Version::V1,
                vec![],
                wrong_suite,
                &mut vec![]
            )
            .unwrap_err(),
        ApiMisuse::NoQuicInitialCipherSuite.into()
    );
    assert_eq!(
        Connection::new_quic_with_initial_suite(
            server_config.clone(),
            quic::Version::V1,
            vec![],
            wrong_suite
        )
        .unwrap_err(),
        ApiMisuse::NoQuicInitialCipherSuite.into()
    );

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, vec![])
        .unwrap();
    let accepted = accept_initial(&mut client, quic::Version::V1);
    assert_eq!(
        accepted
            .choose_config_with_version_and_initial_suite(
                server_config,
                quic::Version::V2,
                vec![],
                wrong_suite,
                &mut vec![]
            )
            .unwrap_err(),
        ApiMisuse::NoQuicInitialCipherSuite.into()
    );
}

fn make_quic_retry_configs(provider: &CryptoProvider, retry: bool) -> (ClientConfig, ServerConfig) {
    let kt = KeyType::default();
    let groups = vec![provider::kx_group::SECP256R1, provider::kx_group::SECP384R1];
    let client = make_client_config_with_kx_groups(kt, groups.clone(), provider);
    let server = make_server_config_with_kx_groups(
        kt,
        if retry {
            vec![provider::kx_group::SECP384R1]
        } else {
            groups
        },
        provider,
    );
    (client, server)
}

fn accept_initial(
    client: &mut Connection<ClientSide, Quic>,
    version: quic::Version,
) -> Accepted<Quic> {
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start(version)
        .process(
            &mut SliceInput::new(&mut flatten_events(client)),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("expected complete ClientHello");
    };
    accepted
}

fn complete_selected_server(
    server: NeedsInput<ServerSide>,
    client: &mut Connection<ClientSide, Quic>,
) -> (Connection<ServerSide, Quic>, KeyChanges) {
    let mut finished = vec![];
    let client_keys = insert_quic_events(client.events(), |message| {
        assert_eq!(space(message), Space::Handshake);
        finished.extend_from_slice(message);
        Ok(())
    })
    .unwrap();
    let mut tickets = vec![];
    let ServerHandshake::Complete(server) = server
        .process(
            &mut SliceInput::new(&mut finished),
            &mut tickets,
            Space::Handshake,
        )
        .unwrap()
    else {
        panic!("expected server handshake completion");
    };
    quic_insert(tickets, client).unwrap();
    assert!(!client.is_handshaking());
    (server, client_keys)
}

#[derive(Debug, Default)]
struct QuicKeyLog(Mutex<Vec<(String, Vec<u8>)>>);

impl KeyLog for QuicKeyLog {
    fn log(&self, label: &str, _: &[u8], secret: &[u8]) {
        self.0
            .lock()
            .unwrap()
            .push((label.into(), secret.into()));
    }
}

fn packet_key_for(
    suite: &Tls13CipherSuite,
    secret: &[u8],
    version: quic::Version,
) -> Box<dyn quic::PacketKey> {
    let (packet_label, iv_label): (&[u8], &[u8]) = match version {
        quic::Version::V1 => (b"quic key", b"quic iv"),
        quic::Version::V2 => (b"quicv2 key", b"quicv2 iv"),
        _ => unreachable!(),
    };
    let expander = suite
        .hkdf_provider
        .expander_for_okm(&OkmBlock::new(secret));
    suite.quic.unwrap().packet_key(
        expand_quic_label::<AeadKey, 32>(&*expander, packet_label),
        expand_quic_label::<Iv, 12>(&*expander, iv_label),
    )
}

fn expand_quic_label<T: From<[u8; N]>, const N: usize>(
    expander: &dyn HkdfExpander,
    label: &[u8],
) -> T {
    expand(
        expander,
        &[
            &(N as u16).to_be_bytes(),
            &[(b"tls13 ".len() + label.len()) as u8],
            b"tls13 ",
            label,
            &[0],
        ],
    )
}

#[test]
fn test_quic_acceptor() {
    for (client_config, server_config, expect) in MultiTest::new(provider::DEFAULT_TLS13_PROVIDER) {
        let mut client_config = Arc::unwrap_or_clone(client_config);
        client_config.alpn_protocols = vec![b"h3".into()];
        let client_config = Arc::new(client_config);

        let mut server_config = Arc::unwrap_or_clone(server_config);
        server_config.alpn_protocols = vec![b"h3".into()];
        let server_config = Arc::new(server_config);

        let client_fips = client_config.fips();
        let server_fips = server_config.fips();
        let client_params = &b"client params"[..];
        let server_params = &b"server params"[..];

        let mut client = client_config
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V1, client_params.into())
            .unwrap();
        assert_eq!(client.fips(), client_fips);

        let needs_input = ServerHandshake::start(quic::Version::V1);

        let mut client_initial = flatten_events(&mut client);
        assert!(client_initial.len() > 8);
        println!("client_initial: {client_initial:x?}");

        let ServerHandshake::NeedsInput(needs_input) = needs_input
            .process(
                &mut SliceInput::new(&mut client_initial[..8]),
                &mut vec![],
                Space::Initial,
            )
            .unwrap()
        else {
            panic!("unexpected state after partial hello");
        };

        let ServerHandshake::Accepted(accepted) = needs_input
            .process(
                &mut SliceInput::new(&mut client_initial),
                &mut vec![],
                Space::Initial,
            )
            .unwrap()
        else {
            panic!("unexpected state after full hello");
        };

        let client_hello = accepted.client_hello();
        assert_eq!(
            client_hello
                .server_name()
                .unwrap()
                .as_ref(),
            "localhost"
        );
        assert_eq!(
            client_hello
                .alpn()
                .unwrap()
                .collect::<Vec<_>>(),
            vec![b"h3".as_slice()]
        );

        let mut server_flight = vec![];
        let Ok(ServerHandshake::NeedsInput(server)) =
            accepted.choose_config(server_config, server_params.into(), &mut server_flight)
        else {
            panic!("unexpected state");
        };
        assert_eq!(server.quic_transport_parameters(), Some(client_params));
        assert!(server.zero_rtt_keys().is_none());
        assert_eq!(
            server
                .side()
                .server_name()
                .map(AsRef::as_ref),
            Some("localhost")
        );
        assert_eq!(
            server
                .alpn_protocol()
                .map(AsRef::as_ref),
            Some(b"h3".as_slice())
        );
        assert_eq!(server.protocol_version(), Some(ProtocolVersion::TLSv1_3));
        assert!(
            server
                .negotiated_cipher_suite()
                .is_some()
        );
        assert!(
            server
                .negotiated_key_exchange_group()
                .is_some()
        );
        quic_insert(server_flight, &mut client).unwrap();

        let mut server_flight = vec![];
        let mut data = flatten_events(&mut client);
        let mut server_input = SliceInput::new(&mut data);
        let server = server
            .process(&mut server_input, &mut server_flight, Space::Handshake)
            .unwrap();

        let mut server = match server {
            ServerHandshake::Complete(server) => {
                assert!(!expect.client_auth);
                server
            }

            ServerHandshake::VerifyClientIdentity(verify) => {
                assert!(expect.client_auth);
                println!("{verify:?}");
                println!("identity: {:?}", verify.presented_identity());
                let ServerHandshake::NeedsInput(server) = verify
                    .with_config(&mut server_flight)
                    .unwrap()
                else {
                    panic!("unexpected state");
                };
                let ServerHandshake::Complete(server) = server
                    .process(&mut server_input, &mut server_flight, Space::Handshake)
                    .unwrap()
                else {
                    panic!("unexpected state");
                };
                server
            }

            _ => panic!("unexpected state"),
        };

        assert_eq!(server.fips(), server_fips);
        assert_eq!(server.quic_transport_parameters(), Some(client_params));

        quic_transfer(&mut server, &mut client).unwrap();
        quic_transfer(&mut client, &mut server).unwrap();

        assert!(!client.is_handshaking());
        assert!(!server.is_handshaking());
        assert_eq!(client.quic_transport_parameters(), Some(server_params));
    }
}

#[test]
fn test_quic_client_handshake() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config(kt, &provider));
    let client_fips = client_config.fips();
    let server_config = Arc::new(make_server_config(kt, &provider));
    let client_params = &b"client params"[..];
    let server_params = &b"server params"[..];

    let mut client_initial = vec![];
    let needs_input = client_config
        .connect(server_name("localhost"))
        .start_quic_handshake(quic::Version::V1, client_params.into(), &mut client_initial)
        .unwrap();
    assert!(
        needs_input
            .quic_transport_parameters()
            .is_none()
    );
    assert!(needs_input.zero_rtt_keys().is_none());

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, server_params.into()).unwrap();
    quic_insert(client_initial, &mut server).unwrap();

    let mut client_flight = vec![];
    let mut state = ClientHandshake::NeedsInput(needs_input);
    let mut verified = false;
    for event in server.events() {
        let QuicEvent::Message(mut message) = event else {
            continue;
        };
        let ClientHandshake::NeedsInput(needs_input) = state else {
            panic!("unexpected state {state:?}");
        };
        let space = space(&message);
        let mut input = SliceInput::new(&mut message);
        state = needs_input
            .process(&mut input, &mut client_flight, space)
            .unwrap();

        if let ClientHandshake::VerifyServerIdentity(verify) = state {
            verify.presented_identity().unwrap();
            verified = true;
            state = match verify
                .with_config(&mut client_flight)
                .unwrap()
            {
                ClientHandshake::NeedsInput(needs_input) => needs_input
                    .process(&mut input, &mut client_flight, space)
                    .unwrap(),
                other => other,
            };
        }
    }
    assert!(verified);

    let ClientHandshake::Complete(mut client) = state else {
        panic!("unexpected state {state:?}");
    };
    assert_eq!(client.fips(), client_fips);
    assert_eq!(client.quic_transport_parameters(), Some(server_params));
    assert!(
        client_flight
            .iter()
            .any(|ev| matches!(ev, QuicEvent::KeyChange(quic::KeyChange::OneRtt { .. })))
    );

    quic_insert(client_flight, &mut server).unwrap();
    quic_transfer(&mut server, &mut client).unwrap();

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(server.quic_transport_parameters(), Some(client_params));
}

#[test]
fn test_quic_acceptor_exposes_zero_rtt_keys_before_completion() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;

    let mut client_config = make_client_config(kt, &provider);
    client_config.enable_early_data = true;
    let client_config = Arc::new(client_config);

    let mut server_config = make_server_config(kt, &provider);
    server_config.max_early_data_size = 0xffff_ffff;
    let server_config = Arc::new(server_config);

    let client_params: &[u8] = b"client params";
    let server_params: &[u8] = b"server params";

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();
    let mut server = Connection::new_quic(
        server_config.clone(),
        quic::Version::V1,
        server_params.to_vec(),
    )
    .unwrap();
    do_quic_handshake(&mut client, &mut server);
    quic_transfer(&mut server, &mut client).unwrap();
    quic_transfer(&mut client, &mut server).unwrap();
    assert!(client.tls13_tickets_received() > 0);

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    let mut client_initial = flatten_events(&mut client);
    assert!(client.zero_rtt_keys().is_some());
    let ServerHandshake::Accepted(accepted) = ServerHandshake::start(quic::Version::V1)
        .process(
            &mut SliceInput::new(&mut client_initial),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("unexpected state after ClientHello");
    };

    let ServerHandshake::NeedsInput(server) = accepted
        .choose_config(server_config, server_params.to_vec(), &mut vec![])
        .unwrap()
    else {
        panic!("unexpected state after choosing config");
    };
    assert_eq!(server.quic_transport_parameters(), Some(client_params));
    assert!(server.zero_rtt_keys().is_some());
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn test_quic_acceptor_external_verifier_rejects_client_cert() {
    for (client_config, server_config, _) in
        MultiTest::new(provider::DEFAULT_TLS13_PROVIDER).require_client_auth()
    {
        let mut client = client_config
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V1, b"client params".into())
            .unwrap();

        let needs_input = ServerHandshake::start(quic::Version::V1);

        let mut client_initial = flatten_events(&mut client);

        let ServerHandshake::Accepted(accepted) = needs_input
            .process(
                &mut SliceInput::new(&mut client_initial),
                &mut vec![],
                Space::Initial,
            )
            .unwrap()
        else {
            panic!("unexpected state after full hello");
        };

        let mut server_flight = vec![];
        let Ok(ServerHandshake::NeedsInput(server)) =
            accepted.choose_config(server_config, b"server params".into(), &mut server_flight)
        else {
            panic!("unexpected state");
        };
        quic_insert(server_flight, &mut client).unwrap();

        let mut server_flight = vec![];
        let mut data = flatten_events(&mut client);
        let mut server_input = SliceInput::new(&mut data);
        let ServerHandshake::VerifyClientIdentity(verify_client) = server
            .process(&mut server_input, &mut server_flight, Space::Handshake)
            .unwrap()
        else {
            panic!("unexpected state");
        };

        let err = verify_client
            .continue_with(
                Err(CertificateError::UnknownIssuer.into()),
                &mut server_flight,
            )
            .unwrap_err();
        assert_eq!(err, CertificateError::UnknownIssuer.into());
        assert_eq!(
            AlertDescription::try_from(&err),
            Ok(AlertDescription::UnknownCa)
        );
    }
}

#[test]
fn test_quic_acceptor_continues_with_server_config_chosen_from_client_hello() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut client_config = make_client_config(kt, &provider);
    client_config.alpn_protocols = vec![b"h3".into()];
    let client_config = Arc::new(client_config);

    let mut h3_server_config = make_server_config(kt, &provider);
    h3_server_config.alpn_protocols = vec![b"h3".into()];
    let h3_server_config = Arc::new(h3_server_config);

    let mut incompatible_server_config = make_server_config(kt, &provider);
    incompatible_server_config.alpn_protocols = vec![b"hq-interop".into()];
    let incompatible_server_config = Arc::new(incompatible_server_config);

    let client_params = &b"client params"[..];
    let server_params = &b"server params"[..];

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    let needs_input = ServerHandshake::start(quic::Version::V1);
    let mut client_initial = flatten_events(&mut client);

    let ServerHandshake::Accepted(accepted) = needs_input
        .process(
            &mut SliceInput::new(&mut client_initial),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("unexpected state after full hello");
    };

    let selected_config = {
        let client_hello = accepted.client_hello();
        assert_eq!(
            client_hello
                .server_name()
                .map(|name| name.as_ref()),
            Some("localhost")
        );
        assert_eq!(
            client_hello
                .alpn()
                .unwrap()
                .collect::<Vec<_>>(),
            vec![b"h3".as_slice()]
        );

        match client_hello
            .server_name()
            .map(|name| name.as_ref())
        {
            Some("localhost") => h3_server_config,
            _ => incompatible_server_config,
        }
    };

    let mut server_flight = vec![];
    let Ok(ServerHandshake::NeedsInput(server)) =
        accepted.choose_config(selected_config, server_params.into(), &mut server_flight)
    else {
        panic!("unexpected state");
    };
    quic_insert(server_flight, &mut client).unwrap();

    let mut server_flight = vec![];
    let ServerHandshake::Complete(mut server) = server
        .process(
            &mut SliceInput::new(&mut flatten_events(&mut client)),
            &mut server_flight,
            Space::Handshake,
        )
        .unwrap()
    else {
        panic!("unexpected state");
    };

    quic_transfer(&mut server, &mut client).unwrap();
    quic_transfer(&mut client, &mut server).unwrap();
    quic_transfer(&mut server, &mut client).unwrap();
    quic_transfer(&mut client, &mut server).unwrap();

    assert!(!client.is_handshaking());
    assert!(!server.is_handshaking());
    assert_eq!(client.quic_transport_parameters(), Some(server_params));
    assert_eq!(server.quic_transport_parameters(), Some(client_params));
}

#[test]
fn test_quic_acceptor_invalid_early_data_size() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config(kt, &provider));
    let mut server_config = make_server_config(kt, &provider);
    server_config.max_early_data_size = 5;
    let client_params = &b"client params"[..];

    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    let needs_input = ServerHandshake::start(quic::Version::V1);
    let mut client_initial = flatten_events(&mut client);

    let ServerHandshake::Accepted(accepted) = needs_input
        .process(
            &mut SliceInput::new(&mut client_initial),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("unexpected state after hello");
    };

    assert_eq!(
        accepted
            .choose_config(
                Arc::new(server_config),
                b"server params".to_vec(),
                &mut vec![]
            )
            .err(),
        Some(ApiMisuse::QuicRestrictsMaxEarlyDataSize.into())
    );
}

#[test]
fn test_quic_acceptor_read_error_is_terminal() {
    let needs_input = ServerHandshake::start(quic::Version::V1);

    let err = needs_input
        .process(
            &mut SliceInput::new(&mut encoding::handshake_framing(
                HandshakeType::ClientHello,
                vec![0x00; 32],
            )),
            &mut vec![],
            Space::Initial,
        )
        .err()
        .unwrap();
    assert_eq!(err, InvalidMessage::MissingData("Random").into());

    // impossible:
    // drop(needs_input);
}

#[test]
fn test_quic_rejects_missing_alpn() {
    let client_params = &b"client params"[..];
    let server_params = &b"server params"[..];
    let provider = provider::DEFAULT_TLS13_PROVIDER;

    for &kt in KeyType::all_for_provider(&provider) {
        let client_config = make_client_config(kt, &provider);
        let client_config = Arc::new(client_config);

        let mut server_config = make_server_config(kt, &provider);
        server_config.alpn_protocols = vec![b"foo".into()];
        let server_config = Arc::new(server_config);

        let mut client = client_config
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V1, client_params.into())
            .unwrap();
        let mut server =
            Connection::new_quic(server_config, quic::Version::V1, server_params.into()).unwrap();

        let err = quic_transfer(&mut client, &mut server)
            .err()
            .unwrap();
        assert_eq!(err, Error::NoApplicationProtocol);
        assert_eq!(
            AlertDescription::try_from(&err).ok(),
            Some(AlertDescription::NoApplicationProtocol)
        );
    }
}

#[test]
fn test_quic_no_tls13_error() {
    let provider = provider::DEFAULT_TLS12_PROVIDER;
    let mut client_config = make_client_config(KeyType::default(), &provider);
    client_config.alpn_protocols = vec![b"foo".into()];
    let client_config = Arc::new(client_config);

    assert_eq!(
        client_config
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V1, b"client params".into(),)
            .err(),
        Some(ApiMisuse::QuicRequiresTls13Support.into())
    );

    let mut server_config = make_server_config(KeyType::default(), &provider);
    server_config.alpn_protocols = vec![b"foo".into()];
    let server_config = Arc::new(server_config);

    assert_eq!(
        Connection::new_quic(server_config, quic::Version::V1, b"server params".to_vec(),).err(),
        Some(ApiMisuse::QuicRequiresTls13Support.into())
    );
}

#[test]
fn test_quic_invalid_early_data_size() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut server_config = make_server_config(KeyType::default(), &provider);
    server_config.alpn_protocols = vec![b"foo".into()];

    let cases = [
        (None, true),
        (Some(0u32), true),
        (Some(5), false),
        (Some(0xffff_ffff), true),
    ];

    for &(size, ok) in cases.iter() {
        println!("early data size case: {size:?}");
        if let Some(new) = size {
            server_config.max_early_data_size = new;
        }

        let wrapped = Arc::new(server_config.clone());
        assert_eq!(
            Connection::new_quic(wrapped, quic::Version::V1, b"server params".to_vec(),).is_ok(),
            ok
        );
    }
}

#[test]
fn test_quic_server_config_check() {
    let kt = KeyType::default();
    make_server_config(kt, &provider::DEFAULT_TLS13_PROVIDER)
        .check_quic()
        .unwrap();

    assert_eq!(
        make_server_config(kt, &provider::DEFAULT_TLS12_PROVIDER)
            .check_quic()
            .unwrap_err(),
        ApiMisuse::QuicRequiresTls13Support.into()
    );

    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![TLS13_AES_128_GCM_SHA256_WITHOUT_QUIC]),
        ..provider::DEFAULT_PROVIDER
    };
    assert_eq!(
        make_server_config(kt, &provider)
            .check_quic()
            .unwrap_err(),
        ApiMisuse::NoQuicCompatibleCipherSuites.into()
    );

    let provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![provider::cipher_suite::TLS13_AES_256_GCM_SHA384]),
        ..provider::DEFAULT_PROVIDER
    };
    assert_eq!(
        make_server_config(kt, &provider)
            .check_quic()
            .unwrap_err(),
        ApiMisuse::NoQuicInitialCipherSuite.into()
    );

    let mut server_config = make_server_config(kt, &provider::DEFAULT_TLS13_PROVIDER);
    server_config.max_early_data_size = 5;
    assert_eq!(
        server_config.check_quic().unwrap_err(),
        ApiMisuse::QuicRestrictsMaxEarlyDataSize.into()
    );
}

#[test]
fn test_quic_read_deframer_failure() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let server_config = make_server_config(KeyType::default(), &provider);
    let server_config = Arc::new(server_config);

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, b"server params".to_vec()).unwrap();

    let err = server
        .read_hs(
            &mut SliceInput::new(&mut encoding::handshake_framing(
                HandshakeType::ClientHello,
                vec![0x00; 32],
            )),
            Space::Initial,
        )
        .err()
        .unwrap();
    assert_eq!(err, InvalidMessage::MissingData("Random").into());
    assert_eq!(
        AlertDescription::try_from(&err).ok(),
        Some(AlertDescription::DecodeError)
    );
}

#[test]
fn test_quic_server_no_params_received() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let server_config = make_server_config(KeyType::default(), &provider);
    let server_config = Arc::new(server_config);

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, b"server params".to_vec()).unwrap();

    let mut buf = encoding::basic_client_hello(vec![]);
    let err = server
        .read_hs(&mut SliceInput::new(&mut buf), Space::Initial)
        .err()
        .unwrap();
    assert_eq!(
        err,
        Error::PeerMisbehaved(PeerMisbehaved::MissingQuicTransportParameters)
    );
    assert_eq!(
        AlertDescription::try_from(&err).ok(),
        Some(AlertDescription::MissingExtension)
    );
}

#[test]
fn test_quic_server_no_tls12() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut server_config = make_server_config(KeyType::default(), &provider);
    server_config.alpn_protocols = vec![b"foo".into()];
    let server_config = Arc::new(server_config);

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, b"server params".to_vec()).unwrap();

    let mut buf = encoding::client_hello_with_extensions(vec![
        encoding::Extension::new_sig_algs(),
        encoding::Extension::new_dummy_key_share(),
        encoding::Extension::new_kx_groups(),
    ]);
    let err = server
        .read_hs(&mut SliceInput::new(&mut buf), Space::Initial)
        .err()
        .unwrap();
    assert_eq!(
        err,
        Error::PeerIncompatible(PeerIncompatible::Tls13RequiredForQuic),
    );
    assert_eq!(
        AlertDescription::try_from(&err).ok(),
        Some(AlertDescription::ProtocolVersion)
    );
}

#[test]
fn test_quic_server_rejects_tls12_hello() {
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::EcdsaP256,
            &provider::DEFAULT_PROVIDER,
        )),
        quic::Version::V2,
        vec![],
    )
    .unwrap();
    assert_eq!(
        server
            .read_hs(
                &mut SliceInput::new(&mut encoding::client_hello(
                    ProtocolVersion::TLSv1_2,
                    &[0x12; 32],
                    &[0x00],
                    vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256],
                    vec![encoding::Extension::new_sig_algs()],
                )),
                Space::Initial
            )
            .err(),
        Some(PeerIncompatible::Tls13RequiredForQuic.into())
    );
}

#[test]
fn test_quic_server_rejects_non_empty_session_id() {
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::EcdsaP256,
            &provider::DEFAULT_PROVIDER,
        )),
        quic::Version::V2,
        vec![],
    )
    .unwrap();
    assert_eq!(
        server
            .read_hs(
                &mut SliceInput::new(&mut encoding::client_hello(
                    ProtocolVersion::TLSv1_2,
                    &[0x12; 32],
                    &[0x01, 0xaa],
                    vec![CipherSuite::TLS13_AES_128_GCM_SHA256],
                    vec![
                        encoding::Extension::new_sig_algs(),
                        encoding::Extension::new_versions(),
                        encoding::Extension::new_dummy_key_share(),
                        encoding::Extension::new_kx_groups(),
                        encoding::Extension::new_quic_transport_params(b"blurgh"),
                    ],
                )),
                Space::Initial
            )
            .err(),
        Some(PeerMisbehaved::NonEmptySessionIdInQuic.into())
    );
}

#[test]
fn test_quic_client_rejects_tls12_server() {
    let mut client = Arc::new(make_client_config(
        KeyType::EcdsaP256,
        &provider::DEFAULT_PROVIDER,
    ))
    .connect("hello.com".try_into().unwrap())
    .build_quic(quic::Version::V2, vec![])
    .unwrap();
    let _ = client.events();
    assert_eq!(
        client
            .read_hs(
                &mut SliceInput::new(&mut encoding::server_hello(
                    ProtocolVersion::TLSv1_2,
                    &[0x12; 32],
                    &[0],
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    vec![]
                )),
                Space::Initial
            )
            .err(),
        Some(PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig.into()),
    );
}

fn do_quic_handshake(
    client: &mut Connection<ClientSide, Quic>,
    server: &mut Connection<ServerSide, Quic>,
) {
    while client.is_handshaking() || server.is_handshaking() {
        quic_transfer(client, server).unwrap();
        quic_transfer(server, client).unwrap();
    }
}

fn quic_transfer(
    sender: &mut Connection<impl SideData, Quic>,
    receiver: &mut Connection<impl SideData, Quic>,
) -> Result<KeyChanges, Error> {
    let events = sender.events().collect();
    println!("{sender:?}: events {events:?}");
    quic_insert(events, receiver)
}

fn quic_insert(
    events: Vec<QuicEvent>,
    receiver: &mut Connection<impl SideData, Quic>,
) -> Result<KeyChanges, Error> {
    insert_quic_events(events, |message| {
        let space = space(message);
        receiver.read_hs(&mut SliceInput::new(message), space)
    })
}

fn insert_quic_events(
    events: impl IntoIterator<Item = QuicEvent>,
    mut receive: impl FnMut(&mut [u8]) -> Result<(), Error>,
) -> Result<KeyChanges, Error> {
    let mut changes = KeyChanges::default();

    for e in events {
        match e {
            QuicEvent::Message(mut m) => receive(&mut m)?,

            // In a real QUIC implementation, we would handle key changes here
            QuicEvent::KeyChange(kc @ quic::KeyChange::Handshake { .. }) => {
                changes.handshake = Some(kc)
            }

            QuicEvent::KeyChange(kc @ quic::KeyChange::OneRtt { .. }) => changes.one_rtt = Some(kc),

            _ => todo!("{e:?}"),
        }
    }

    Ok(changes)
}

/// The packet number space in which the handshake message(s) in `message` are sent
fn space(message: &[u8]) -> Space {
    match HandshakeType(message[0]) {
        HandshakeType::ClientHello | HandshakeType::ServerHello => Space::Initial,
        HandshakeType::NewSessionTicket => Space::ApplicationData,
        _ => Space::Handshake,
    }
}

#[derive(Default)]
struct KeyChanges {
    handshake: Option<quic::KeyChange>,
    one_rtt: Option<quic::KeyChange>,
}

// Obtains and concatenates all messages from `send`
fn flatten_events(send: &mut Connection<impl SideData, Quic>) -> Vec<u8> {
    let mut out = vec![];
    for e in send.events() {
        match e {
            QuicEvent::Message(m) => out.extend(m),
            QuicEvent::KeyChange(..) => {}
            _ => todo!("{e:?}"),
        }
    }
    out
}

#[test]
fn test_quic_resumption_data_basic() {
    let server_params = b"server params";
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;

    let mut server_config = make_server_config(kt, &provider);
    server_config.alpn_protocols = vec![b"foo".into()];
    server_config.max_early_data_size = 0xffff_ffff;
    server_config.ticketer = Some(
        provider
            .ticketer_factory
            .ticketer()
            .unwrap(),
    );
    server_config.send_tls13_tickets = Tls13Tickets { default: 2, max: 2 };
    let server_config = Arc::new(server_config);

    let mut server =
        Connection::new_quic(server_config, quic::Version::V1, server_params.to_vec()).unwrap();

    // Initially, no resumption data should be received
    assert_eq!(server.side().received_resumption_data(), None);

    // Set resumption data
    let test_data1 = b"test resumption data 1";
    server
        .set_resumption_data(test_data1)
        .unwrap();
    // Still no received data (server has set data, but hasn't received any from client)
    assert_eq!(server.side().received_resumption_data(), None);

    // Update resumption data with different content
    let test_data2 = b"test resumption data 2";
    server
        .set_resumption_data(test_data2)
        .unwrap();
    // Still no received data
    assert_eq!(server.side().received_resumption_data(), None);

    // Test empty resumption data
    server.set_resumption_data(b"").unwrap();
    assert_eq!(server.side().received_resumption_data(), None);
}

#[test]
fn test_quic_resumption_data_0rtt() {
    let client_params = b"client params";
    let server_params = b"server params";
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;

    let mut client_config = make_client_config(kt, &provider);
    client_config.alpn_protocols = vec![b"foo".into()];
    client_config.enable_early_data = true;
    client_config.resumption = Resumption::store(Arc::new(ClientStorage::new()));
    let client_config = Arc::new(client_config);

    let mut server_config = make_server_config(kt, &provider);
    server_config.alpn_protocols = vec![b"foo".into()];
    server_config.max_early_data_size = 0xffff_ffff;
    server_config.ticketer = Some(
        provider
            .ticketer_factory
            .ticketer()
            .unwrap(),
    );
    server_config.send_tls13_tickets = Tls13Tickets { default: 2, max: 2 };
    let server_config = Arc::new(server_config);

    // QUIC 0-RTT parameters to store in resumption data
    let quic_0rtt_params = b"active_connection_id_limit=2,initial_max_data=1048576,initial_max_stream_data_bidi_local=262144,initial_max_stream_data_bidi_remote=262144,initial_max_stream_data_uni=262144,initial_max_streams_bidi=100,initial_max_streams_uni=100,max_datagram_frame_size=1500";

    // First connection: establish session with 0-RTT parameters
    let mut server1 = Connection::new_quic(
        server_config.clone(),
        quic::Version::V1,
        server_params.to_vec(),
    )
    .unwrap();

    server1
        .set_resumption_data(quic_0rtt_params)
        .unwrap();
    assert_eq!(
        server1
            .side()
            .received_resumption_data(),
        None
    );

    let mut client1 = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    do_quic_handshake(&mut client1, &mut server1);

    // Verify initial connection
    assert_eq!(client1.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server1.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(
        server1
            .side()
            .received_resumption_data(),
        None
    );

    // Second connection: attempt 0-RTT resumption
    let mut server2 =
        Connection::new_quic(server_config, quic::Version::V1, server_params.to_vec()).unwrap();

    let mut client2 = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, client_params.into())
        .unwrap();

    // Check negotiated cipher suite for potential 0-RTT
    assert!(
        client2
            .negotiated_cipher_suite()
            .is_some()
    );

    // Start handshake and check transport parameters early
    quic_transfer(&mut client2, &mut server2).unwrap();
    assert_eq!(
        client2.quic_transport_parameters(),
        Some(server_params.as_slice())
    );

    // Complete the handshake (whether 0-RTT or regular resumption)
    do_quic_handshake(&mut client2, &mut server2);

    // Verify resumption worked and parameters were received
    assert_eq!(client2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(server2.handshake_kind(), Some(HandshakeKind::Resumed));
    assert_eq!(
        server2
            .side()
            .received_resumption_data(),
        Some(quic_0rtt_params.as_slice()),
        "Server should receive QUIC 0-RTT parameters from resumption data"
    );

    // Verify server can parse and use the received 0-RTT parameters
    if let Some(received_params) = server2
        .side()
        .received_resumption_data()
    {
        let params_str = core::str::from_utf8(received_params).unwrap();
        assert!(params_str.contains("active_connection_id_limit=2"));
        assert!(params_str.contains("initial_max_data=1048576"));
        assert!(params_str.contains("initial_max_stream_data_bidi_local=262144"));
        assert!(params_str.contains("initial_max_stream_data_bidi_remote=262144"));
        assert!(params_str.contains("initial_max_stream_data_uni=262144"));
        assert!(params_str.contains("initial_max_streams_bidi=100"));
        assert!(params_str.contains("initial_max_streams_uni=100"));
        assert!(params_str.contains("max_datagram_frame_size=1500"));
    }
}

#[test]
fn packet_key_api() {
    use provider::cipher_suite::TLS13_AES_128_GCM_SHA256;
    use rustls::quic::{Keys, Version};

    // Test vectors: https://www.rfc-editor.org/info/rfc9001#name-client-initial
    const CONNECTION_ID: &[u8] = &[0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    const PACKET_NUMBER: u64 = 2;
    const PLAIN_HEADER: &[u8] = &[
        0xc3, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x44, 0x9e, 0x00, 0x00, 0x00, 0x02,
    ];

    const PAYLOAD: &[u8] = &[
        0x06, 0x00, 0x40, 0xf1, 0x01, 0x00, 0x00, 0xed, 0x03, 0x03, 0xeb, 0xf8, 0xfa, 0x56, 0xf1,
        0x29, 0x39, 0xb9, 0x58, 0x4a, 0x38, 0x96, 0x47, 0x2e, 0xc4, 0x0b, 0xb8, 0x63, 0xcf, 0xd3,
        0xe8, 0x68, 0x04, 0xfe, 0x3a, 0x47, 0xf0, 0x6a, 0x2b, 0x69, 0x48, 0x4c, 0x00, 0x00, 0x04,
        0x13, 0x01, 0x13, 0x02, 0x01, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x10, 0x00, 0x0e, 0x00,
        0x00, 0x0b, 0x65, 0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d, 0xff, 0x01,
        0x00, 0x01, 0x00, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18,
        0x00, 0x10, 0x00, 0x07, 0x00, 0x05, 0x04, 0x61, 0x6c, 0x70, 0x6e, 0x00, 0x05, 0x00, 0x05,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x00, 0x26, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20,
        0x93, 0x70, 0xb2, 0xc9, 0xca, 0xa4, 0x7f, 0xba, 0xba, 0xf4, 0x55, 0x9f, 0xed, 0xba, 0x75,
        0x3d, 0xe1, 0x71, 0xfa, 0x71, 0xf5, 0x0f, 0x1c, 0xe1, 0x5d, 0x43, 0xe9, 0x94, 0xec, 0x74,
        0xd7, 0x48, 0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04, 0x00, 0x0d, 0x00, 0x10, 0x00, 0x0e,
        0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x00,
        0x2d, 0x00, 0x02, 0x01, 0x01, 0x00, 0x1c, 0x00, 0x02, 0x40, 0x01, 0x00, 0x39, 0x00, 0x32,
        0x04, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x05, 0x04, 0x80, 0x00, 0xff,
        0xff, 0x07, 0x04, 0x80, 0x00, 0xff, 0xff, 0x08, 0x01, 0x10, 0x01, 0x04, 0x80, 0x00, 0x75,
        0x30, 0x09, 0x01, 0x10, 0x0f, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x06,
        0x04, 0x80, 0x00, 0xff, 0xff,
    ];

    let client_keys = Keys::initial(
        Version::V1,
        quic::Suite::try_from(TLS13_AES_128_GCM_SHA256).unwrap(),
        CONNECTION_ID,
        Side::Client,
    );
    assert_eq!(client_keys.local.packet.tag_len(), 16);

    let mut buf = Vec::new();
    buf.extend(PLAIN_HEADER);
    buf.extend(PAYLOAD);
    let header_len = PLAIN_HEADER.len();
    let tag_len = client_keys.local.packet.tag_len();
    let padding_len = 1200 - header_len - PAYLOAD.len() - tag_len;
    buf.extend(core::iter::repeat_n(0, padding_len));
    let (header, payload) = buf.split_at_mut(header_len);
    let tag = client_keys
        .local
        .packet
        .encrypt_in_place(PACKET_NUMBER, header, payload, None)
        .unwrap();

    let sample_len = client_keys.local.header.sample_len();
    let sample = &payload[..sample_len];
    let (first, rest) = header.split_at_mut(1);
    client_keys
        .local
        .header
        .encrypt_in_place(sample, &mut first[0], &mut rest[17..21])
        .unwrap();
    buf.extend_from_slice(tag.as_ref());

    const PROTECTED: &[u8] = &[
        0xc0, 0x00, 0x00, 0x00, 0x01, 0x08, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0x00,
        0x00, 0x44, 0x9e, 0x7b, 0x9a, 0xec, 0x34, 0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
        0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b, 0xd8, 0xba, 0xb9, 0x36, 0xb4, 0x7d, 0x92,
        0xec, 0x35, 0x6c, 0x0b, 0xab, 0x7d, 0xf5, 0x97, 0x6d, 0x27, 0xcd, 0x44, 0x9f, 0x63, 0x30,
        0x00, 0x99, 0xf3, 0x99, 0x1c, 0x26, 0x0e, 0xc4, 0xc6, 0x0d, 0x17, 0xb3, 0x1f, 0x84, 0x29,
        0x15, 0x7b, 0xb3, 0x5a, 0x12, 0x82, 0xa6, 0x43, 0xa8, 0xd2, 0x26, 0x2c, 0xad, 0x67, 0x50,
        0x0c, 0xad, 0xb8, 0xe7, 0x37, 0x8c, 0x8e, 0xb7, 0x53, 0x9e, 0xc4, 0xd4, 0x90, 0x5f, 0xed,
        0x1b, 0xee, 0x1f, 0xc8, 0xaa, 0xfb, 0xa1, 0x7c, 0x75, 0x0e, 0x2c, 0x7a, 0xce, 0x01, 0xe6,
        0x00, 0x5f, 0x80, 0xfc, 0xb7, 0xdf, 0x62, 0x12, 0x30, 0xc8, 0x37, 0x11, 0xb3, 0x93, 0x43,
        0xfa, 0x02, 0x8c, 0xea, 0x7f, 0x7f, 0xb5, 0xff, 0x89, 0xea, 0xc2, 0x30, 0x82, 0x49, 0xa0,
        0x22, 0x52, 0x15, 0x5e, 0x23, 0x47, 0xb6, 0x3d, 0x58, 0xc5, 0x45, 0x7a, 0xfd, 0x84, 0xd0,
        0x5d, 0xff, 0xfd, 0xb2, 0x03, 0x92, 0x84, 0x4a, 0xe8, 0x12, 0x15, 0x46, 0x82, 0xe9, 0xcf,
        0x01, 0x2f, 0x90, 0x21, 0xa6, 0xf0, 0xbe, 0x17, 0xdd, 0xd0, 0xc2, 0x08, 0x4d, 0xce, 0x25,
        0xff, 0x9b, 0x06, 0xcd, 0xe5, 0x35, 0xd0, 0xf9, 0x20, 0xa2, 0xdb, 0x1b, 0xf3, 0x62, 0xc2,
        0x3e, 0x59, 0x6d, 0x11, 0xa4, 0xf5, 0xa6, 0xcf, 0x39, 0x48, 0x83, 0x8a, 0x3a, 0xec, 0x4e,
        0x15, 0xda, 0xf8, 0x50, 0x0a, 0x6e, 0xf6, 0x9e, 0xc4, 0xe3, 0xfe, 0xb6, 0xb1, 0xd9, 0x8e,
        0x61, 0x0a, 0xc8, 0xb7, 0xec, 0x3f, 0xaf, 0x6a, 0xd7, 0x60, 0xb7, 0xba, 0xd1, 0xdb, 0x4b,
        0xa3, 0x48, 0x5e, 0x8a, 0x94, 0xdc, 0x25, 0x0a, 0xe3, 0xfd, 0xb4, 0x1e, 0xd1, 0x5f, 0xb6,
        0xa8, 0xe5, 0xeb, 0xa0, 0xfc, 0x3d, 0xd6, 0x0b, 0xc8, 0xe3, 0x0c, 0x5c, 0x42, 0x87, 0xe5,
        0x38, 0x05, 0xdb, 0x05, 0x9a, 0xe0, 0x64, 0x8d, 0xb2, 0xf6, 0x42, 0x64, 0xed, 0x5e, 0x39,
        0xbe, 0x2e, 0x20, 0xd8, 0x2d, 0xf5, 0x66, 0xda, 0x8d, 0xd5, 0x99, 0x8c, 0xca, 0xbd, 0xae,
        0x05, 0x30, 0x60, 0xae, 0x6c, 0x7b, 0x43, 0x78, 0xe8, 0x46, 0xd2, 0x9f, 0x37, 0xed, 0x7b,
        0x4e, 0xa9, 0xec, 0x5d, 0x82, 0xe7, 0x96, 0x1b, 0x7f, 0x25, 0xa9, 0x32, 0x38, 0x51, 0xf6,
        0x81, 0xd5, 0x82, 0x36, 0x3a, 0xa5, 0xf8, 0x99, 0x37, 0xf5, 0xa6, 0x72, 0x58, 0xbf, 0x63,
        0xad, 0x6f, 0x1a, 0x0b, 0x1d, 0x96, 0xdb, 0xd4, 0xfa, 0xdd, 0xfc, 0xef, 0xc5, 0x26, 0x6b,
        0xa6, 0x61, 0x17, 0x22, 0x39, 0x5c, 0x90, 0x65, 0x56, 0xbe, 0x52, 0xaf, 0xe3, 0xf5, 0x65,
        0x63, 0x6a, 0xd1, 0xb1, 0x7d, 0x50, 0x8b, 0x73, 0xd8, 0x74, 0x3e, 0xeb, 0x52, 0x4b, 0xe2,
        0x2b, 0x3d, 0xcb, 0xc2, 0xc7, 0x46, 0x8d, 0x54, 0x11, 0x9c, 0x74, 0x68, 0x44, 0x9a, 0x13,
        0xd8, 0xe3, 0xb9, 0x58, 0x11, 0xa1, 0x98, 0xf3, 0x49, 0x1d, 0xe3, 0xe7, 0xfe, 0x94, 0x2b,
        0x33, 0x04, 0x07, 0xab, 0xf8, 0x2a, 0x4e, 0xd7, 0xc1, 0xb3, 0x11, 0x66, 0x3a, 0xc6, 0x98,
        0x90, 0xf4, 0x15, 0x70, 0x15, 0x85, 0x3d, 0x91, 0xe9, 0x23, 0x03, 0x7c, 0x22, 0x7a, 0x33,
        0xcd, 0xd5, 0xec, 0x28, 0x1c, 0xa3, 0xf7, 0x9c, 0x44, 0x54, 0x6b, 0x9d, 0x90, 0xca, 0x00,
        0xf0, 0x64, 0xc9, 0x9e, 0x3d, 0xd9, 0x79, 0x11, 0xd3, 0x9f, 0xe9, 0xc5, 0xd0, 0xb2, 0x3a,
        0x22, 0x9a, 0x23, 0x4c, 0xb3, 0x61, 0x86, 0xc4, 0x81, 0x9e, 0x8b, 0x9c, 0x59, 0x27, 0x72,
        0x66, 0x32, 0x29, 0x1d, 0x6a, 0x41, 0x82, 0x11, 0xcc, 0x29, 0x62, 0xe2, 0x0f, 0xe4, 0x7f,
        0xeb, 0x3e, 0xdf, 0x33, 0x0f, 0x2c, 0x60, 0x3a, 0x9d, 0x48, 0xc0, 0xfc, 0xb5, 0x69, 0x9d,
        0xbf, 0xe5, 0x89, 0x64, 0x25, 0xc5, 0xba, 0xc4, 0xae, 0xe8, 0x2e, 0x57, 0xa8, 0x5a, 0xaf,
        0x4e, 0x25, 0x13, 0xe4, 0xf0, 0x57, 0x96, 0xb0, 0x7b, 0xa2, 0xee, 0x47, 0xd8, 0x05, 0x06,
        0xf8, 0xd2, 0xc2, 0x5e, 0x50, 0xfd, 0x14, 0xde, 0x71, 0xe6, 0xc4, 0x18, 0x55, 0x93, 0x02,
        0xf9, 0x39, 0xb0, 0xe1, 0xab, 0xd5, 0x76, 0xf2, 0x79, 0xc4, 0xb2, 0xe0, 0xfe, 0xb8, 0x5c,
        0x1f, 0x28, 0xff, 0x18, 0xf5, 0x88, 0x91, 0xff, 0xef, 0x13, 0x2e, 0xef, 0x2f, 0xa0, 0x93,
        0x46, 0xae, 0xe3, 0x3c, 0x28, 0xeb, 0x13, 0x0f, 0xf2, 0x8f, 0x5b, 0x76, 0x69, 0x53, 0x33,
        0x41, 0x13, 0x21, 0x19, 0x96, 0xd2, 0x00, 0x11, 0xa1, 0x98, 0xe3, 0xfc, 0x43, 0x3f, 0x9f,
        0x25, 0x41, 0x01, 0x0a, 0xe1, 0x7c, 0x1b, 0xf2, 0x02, 0x58, 0x0f, 0x60, 0x47, 0x47, 0x2f,
        0xb3, 0x68, 0x57, 0xfe, 0x84, 0x3b, 0x19, 0xf5, 0x98, 0x40, 0x09, 0xdd, 0xc3, 0x24, 0x04,
        0x4e, 0x84, 0x7a, 0x4f, 0x4a, 0x0a, 0xb3, 0x4f, 0x71, 0x95, 0x95, 0xde, 0x37, 0x25, 0x2d,
        0x62, 0x35, 0x36, 0x5e, 0x9b, 0x84, 0x39, 0x2b, 0x06, 0x10, 0x85, 0x34, 0x9d, 0x73, 0x20,
        0x3a, 0x4a, 0x13, 0xe9, 0x6f, 0x54, 0x32, 0xec, 0x0f, 0xd4, 0xa1, 0xee, 0x65, 0xac, 0xcd,
        0xd5, 0xe3, 0x90, 0x4d, 0xf5, 0x4c, 0x1d, 0xa5, 0x10, 0xb0, 0xff, 0x20, 0xdc, 0xc0, 0xc7,
        0x7f, 0xcb, 0x2c, 0x0e, 0x0e, 0xb6, 0x05, 0xcb, 0x05, 0x04, 0xdb, 0x87, 0x63, 0x2c, 0xf3,
        0xd8, 0xb4, 0xda, 0xe6, 0xe7, 0x05, 0x76, 0x9d, 0x1d, 0xe3, 0x54, 0x27, 0x01, 0x23, 0xcb,
        0x11, 0x45, 0x0e, 0xfc, 0x60, 0xac, 0x47, 0x68, 0x3d, 0x7b, 0x8d, 0x0f, 0x81, 0x13, 0x65,
        0x56, 0x5f, 0xd9, 0x8c, 0x4c, 0x8e, 0xb9, 0x36, 0xbc, 0xab, 0x8d, 0x06, 0x9f, 0xc3, 0x3b,
        0xd8, 0x01, 0xb0, 0x3a, 0xde, 0xa2, 0xe1, 0xfb, 0xc5, 0xaa, 0x46, 0x3d, 0x08, 0xca, 0x19,
        0x89, 0x6d, 0x2b, 0xf5, 0x9a, 0x07, 0x1b, 0x85, 0x1e, 0x6c, 0x23, 0x90, 0x52, 0x17, 0x2f,
        0x29, 0x6b, 0xfb, 0x5e, 0x72, 0x40, 0x47, 0x90, 0xa2, 0x18, 0x10, 0x14, 0xf3, 0xb9, 0x4a,
        0x4e, 0x97, 0xd1, 0x17, 0xb4, 0x38, 0x13, 0x03, 0x68, 0xcc, 0x39, 0xdb, 0xb2, 0xd1, 0x98,
        0x06, 0x5a, 0xe3, 0x98, 0x65, 0x47, 0x92, 0x6c, 0xd2, 0x16, 0x2f, 0x40, 0xa2, 0x9f, 0x0c,
        0x3c, 0x87, 0x45, 0xc0, 0xf5, 0x0f, 0xba, 0x38, 0x52, 0xe5, 0x66, 0xd4, 0x45, 0x75, 0xc2,
        0x9d, 0x39, 0xa0, 0x3f, 0x0c, 0xda, 0x72, 0x19, 0x84, 0xb6, 0xf4, 0x40, 0x59, 0x1f, 0x35,
        0x5e, 0x12, 0xd4, 0x39, 0xff, 0x15, 0x0a, 0xab, 0x76, 0x13, 0x49, 0x9d, 0xbd, 0x49, 0xad,
        0xab, 0xc8, 0x67, 0x6e, 0xef, 0x02, 0x3b, 0x15, 0xb6, 0x5b, 0xfc, 0x5c, 0xa0, 0x69, 0x48,
        0x10, 0x9f, 0x23, 0xf3, 0x50, 0xdb, 0x82, 0x12, 0x35, 0x35, 0xeb, 0x8a, 0x74, 0x33, 0xbd,
        0xab, 0xcb, 0x90, 0x92, 0x71, 0xa6, 0xec, 0xbc, 0xb5, 0x8b, 0x93, 0x6a, 0x88, 0xcd, 0x4e,
        0x8f, 0x2e, 0x6f, 0xf5, 0x80, 0x01, 0x75, 0xf1, 0x13, 0x25, 0x3d, 0x8f, 0xa9, 0xca, 0x88,
        0x85, 0xc2, 0xf5, 0x52, 0xe6, 0x57, 0xdc, 0x60, 0x3f, 0x25, 0x2e, 0x1a, 0x8e, 0x30, 0x8f,
        0x76, 0xf0, 0xbe, 0x79, 0xe2, 0xfb, 0x8f, 0x5d, 0x5f, 0xbb, 0xe2, 0xe3, 0x0e, 0xca, 0xdd,
        0x22, 0x07, 0x23, 0xc8, 0xc0, 0xae, 0xa8, 0x07, 0x8c, 0xdf, 0xcb, 0x38, 0x68, 0x26, 0x3f,
        0xf8, 0xf0, 0x94, 0x00, 0x54, 0xda, 0x48, 0x78, 0x18, 0x93, 0xa7, 0xe4, 0x9a, 0xd5, 0xaf,
        0xf4, 0xaf, 0x30, 0x0c, 0xd8, 0x04, 0xa6, 0xb6, 0x27, 0x9a, 0xb3, 0xff, 0x3a, 0xfb, 0x64,
        0x49, 0x1c, 0x85, 0x19, 0x4a, 0xab, 0x76, 0x0d, 0x58, 0xa6, 0x06, 0x65, 0x4f, 0x9f, 0x44,
        0x00, 0xe8, 0xb3, 0x85, 0x91, 0x35, 0x6f, 0xbf, 0x64, 0x25, 0xac, 0xa2, 0x6d, 0xc8, 0x52,
        0x44, 0x25, 0x9f, 0xf2, 0xb1, 0x9c, 0x41, 0xb9, 0xf9, 0x6f, 0x3c, 0xa9, 0xec, 0x1d, 0xde,
        0x43, 0x4d, 0xa7, 0xd2, 0xd3, 0x92, 0xb9, 0x05, 0xdd, 0xf3, 0xd1, 0xf9, 0xaf, 0x93, 0xd1,
        0xaf, 0x59, 0x50, 0xbd, 0x49, 0x3f, 0x5a, 0xa7, 0x31, 0xb4, 0x05, 0x6d, 0xf3, 0x1b, 0xd2,
        0x67, 0xb6, 0xb9, 0x0a, 0x07, 0x98, 0x31, 0xaa, 0xf5, 0x79, 0xbe, 0x0a, 0x39, 0x01, 0x31,
        0x37, 0xaa, 0xc6, 0xd4, 0x04, 0xf5, 0x18, 0xcf, 0xd4, 0x68, 0x40, 0x64, 0x7e, 0x78, 0xbf,
        0xe7, 0x06, 0xca, 0x4c, 0xf5, 0xe9, 0xc5, 0x45, 0x3e, 0x9f, 0x7c, 0xfd, 0x2b, 0x8b, 0x4c,
        0x8d, 0x16, 0x9a, 0x44, 0xe5, 0x5c, 0x88, 0xd4, 0xa9, 0xa7, 0xf9, 0x47, 0x42, 0x41, 0xe2,
        0x21, 0xaf, 0x44, 0x86, 0x00, 0x18, 0xab, 0x08, 0x56, 0x97, 0x2e, 0x19, 0x4c, 0xd9, 0x34,
    ];

    assert_eq!(&buf, PROTECTED);

    let (header, payload) = buf.split_at_mut(header_len);
    let (first, rest) = header.split_at_mut(1);
    let sample = &payload[..sample_len];

    let server_keys = Keys::initial(
        Version::V1,
        quic::Suite::try_from(TLS13_AES_128_GCM_SHA256).unwrap(),
        CONNECTION_ID,
        Side::Server,
    );
    server_keys
        .remote
        .header
        .decrypt_in_place(sample, &mut first[0], &mut rest[17..21])
        .unwrap();
    let payload = server_keys
        .remote
        .packet
        .decrypt_in_place(PACKET_NUMBER, header, payload, None)
        .unwrap();

    assert_eq!(&payload[..PAYLOAD.len()], PAYLOAD);
    assert_eq!(payload.len(), buf.len() - header_len - tag_len);
}

#[test]
fn test_quic_exporter() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    for &kt in KeyType::all_for_provider(&provider) {
        let client_config = make_client_config(kt, &provider);
        let server_config = make_server_config(kt, &provider);

        let mut server =
            Connection::new_quic(server_config.into(), quic::Version::V2, vec![]).unwrap();
        let mut client = Arc::new(client_config)
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V2, vec![])
            .unwrap();

        assert_eq!(Some(Error::HandshakeNotComplete), client.exporter().err());
        assert_eq!(Some(Error::HandshakeNotComplete), server.exporter().err());

        do_quic_handshake(&mut client, &mut server);

        let client_exporter = client.exporter().unwrap();
        let server_exporter = server.exporter().unwrap();

        assert_eq!(
            client.exporter().err(),
            Some(Error::ApiMisuse(ApiMisuse::ExporterNotAvailable)),
        );
        assert_eq!(
            server.exporter().err(),
            Some(Error::ApiMisuse(ApiMisuse::ExporterNotAvailable)),
        );

        let mut client_secret = [0u8; 64];
        let mut server_secret = [0u8; 64];
        client_exporter
            .derive(b"label", Some(b"context"), &mut client_secret)
            .unwrap();
        server_exporter
            .derive(b"label", Some(b"context"), &mut server_secret)
            .unwrap();
        assert_eq!(client_secret, server_secret);
    }
}

#[test]
fn test_fragmented_append() {
    // Create a QUIC client connection.
    let client_config = make_client_config(KeyType::default(), &provider::DEFAULT_TLS13_PROVIDER);
    let client_config = Arc::new(client_config);
    let mut client = client_config
        .connect(server_name("localhost"))
        .build_quic(quic::Version::V1, b"client params"[..].into())
        .unwrap();

    // Construct a message that is too large to fit in a single QUIC packet.
    // We want the partial pieces to be large enough to overflow the deframer's
    // 4096 byte buffer if mishandled.
    let mut out = vec![0; 4096];
    let len_bytes = u32::to_be_bytes(9266_u32);
    out[1..4].copy_from_slice(&len_bytes[1..]);

    // Read the message - this will put us into a joining handshake message state, buffering
    // 4096 bytes into the deframer buffer.
    client
        .read_hs(&mut SliceInput::new(&mut out), Space::Initial)
        .unwrap();

    // Read the message again - once more it isn't a complete message, so we'll try to
    // append another 4096 bytes into the deframer buffer.
    //
    // If the deframer mishandles writing into the used buffer space this will panic with
    // an index out of range error:
    //   range end index 8192 out of range for slice of length 4096
    client
        .read_hs(&mut SliceInput::new(&mut out), Space::Initial)
        .unwrap();
}

#[test]
fn server_rejects_client_hello_with_trailing_fragment() {
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::default(),
            &provider::DEFAULT_TLS13_PROVIDER,
        )),
        quic::Version::V2,
        b"server params".to_vec(),
    )
    .unwrap();

    // this is a trivial ClientHello, followed by a fragment of a ClientHello
    let mut hello =
        encoding::basic_client_hello(vec![encoding::Extension::new_quic_transport_params(
            b"client params",
        )]);
    hello.extend(&hello[..10].to_vec());

    assert_eq!(
        server
            .read_hs(&mut SliceInput::new(&mut hello), Space::Initial)
            .unwrap_err(),
        PeerMisbehaved::KeyEpochWithPendingFragment.into()
    );
}

#[test]
fn server_rejects_client_hello_spanning_spaces() {
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::default(),
            &provider::DEFAULT_TLS13_PROVIDER,
        )),
        quic::Version::V2,
        b"server params".to_vec(),
    )
    .unwrap();

    let mut hello =
        encoding::basic_client_hello(vec![encoding::Extension::new_quic_transport_params(
            b"client params",
        )]);
    server
        .read_hs(&mut SliceInput::new(&mut hello[..10]), Space::Initial)
        .unwrap();

    // the remainder of the ClientHello arrives in a different space
    assert_eq!(
        server
            .read_hs(&mut SliceInput::new(&mut hello), Space::Handshake)
            .unwrap_err(),
        PeerMisbehaved::KeyEpochWithPendingFragment.into()
    );
}

#[test]
fn test_quic_acceptor_rejects_client_hello_spanning_spaces() {
    let mut client = Arc::new(make_client_config(
        KeyType::default(),
        &provider::DEFAULT_TLS13_PROVIDER,
    ))
    .connect(server_name("localhost"))
    .build_quic(quic::Version::V1, b"client params".into())
    .unwrap();
    let mut client_initial = flatten_events(&mut client);

    let ServerHandshake::NeedsInput(needs_input) = ServerHandshake::start(quic::Version::V1)
        .process(
            &mut SliceInput::new(&mut client_initial[..8]),
            &mut vec![],
            Space::Initial,
        )
        .unwrap()
    else {
        panic!("unexpected state after partial hello");
    };

    // the remainder of the ClientHello arrives in a different space
    let err = needs_input
        .process(
            &mut SliceInput::new(&mut client_initial),
            &mut vec![],
            Space::Handshake,
        )
        .unwrap_err();
    assert_eq!(err, PeerMisbehaved::KeyEpochWithPendingFragment.into());
}

#[test]
fn client_rejects_server_choosing_non_quic_suite() {
    let mut client = Arc::new(make_client_config(
        KeyType::EcdsaP256,
        &NO_QUIC_256_PROVIDER,
    ))
    .connect("hello.com".try_into().unwrap())
    .build_quic(quic::Version::V2, vec![])
    .unwrap();
    let _ = client.events();
    assert_eq!(
        client
            .read_hs(
                &mut SliceInput::new(&mut encoding::server_hello(
                    ProtocolVersion::TLSv1_2,
                    &[0x12; 32],
                    &[0],
                    CipherSuite::TLS13_AES_256_GCM_SHA384,
                    vec![
                        encoding::Extension::new_versions_server_tls13(),
                        encoding::Extension::new_dummy_key_share_server()
                    ]
                )),
                Space::Initial
            )
            .err(),
        Some(PeerMisbehaved::SelectedUnofferedCipherSuite.into()),
    );
}

#[test]
fn server_rejects_client_choosing_non_quic_suite() {
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::EcdsaP256,
            &NO_QUIC_256_PROVIDER,
        )),
        quic::Version::V2,
        vec![],
    )
    .unwrap();
    assert_eq!(
        server
            .read_hs(
                &mut SliceInput::new(&mut encoding::client_hello(
                    ProtocolVersion::TLSv1_2,
                    &[0x12; 32],
                    &[0x00],
                    vec![CipherSuite::TLS13_AES_256_GCM_SHA384],
                    vec![
                        encoding::Extension::new_sig_algs(),
                        encoding::Extension::new_versions(),
                        encoding::Extension::new_dummy_key_share(),
                        encoding::Extension::new_kx_groups(),
                        encoding::Extension::new_quic_transport_params(b"blurgh")
                    ],
                )),
                Space::Initial
            )
            .err(),
        Some(PeerIncompatible::NoCipherSuitesInCommon.into())
    );
}

const NO_QUIC_256_PROVIDER: CryptoProvider = CryptoProvider {
    tls13_cipher_suites: Cow::Borrowed(&[
        provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384_WITHOUT_QUIC,
    ]),
    kx_groups: Cow::Borrowed(&[provider::kx_group::SECP256R1]),
    ..provider::DEFAULT_PROVIDER
};

#[test]
fn quic_client_rejects_ticket_with_invalid_max_early_data_size() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config(KeyType::default(), &provider));
    let server_config = Arc::new(make_server_config(KeyType::default(), &provider));

    for (max_early_data_size, expected) in [
        (0xffff_ffff_u32, Ok(())),
        (0, Err(PeerMisbehaved::InvalidMaxEarlyDataSize.into())),
        (16_384, Err(PeerMisbehaved::InvalidMaxEarlyDataSize.into())),
    ] {
        let mut client = client_config
            .connect(server_name("localhost"))
            .build_quic(quic::Version::V1, b"client params".to_vec())
            .unwrap();
        let mut server = Connection::new_quic(
            server_config.clone(),
            quic::Version::V1,
            b"server params".to_vec(),
        )
        .unwrap();
        do_quic_handshake(&mut client, &mut server);

        let mut body = vec![];
        body.extend_from_slice(&3600u32.to_be_bytes()); // ticket_lifetime
        body.extend_from_slice(&[0; 4]); // ticket_age_add
        body.extend(encoding::len_u8(vec![0])); // ticket_nonce
        body.extend(encoding::len_u16(vec![0x12; 32])); // ticket
        let mut exts = vec![];
        exts.extend_from_slice(&encoding::Extension::EARLY_DATA.to_be_bytes());
        exts.extend_from_slice(&4u16.to_be_bytes());
        exts.extend_from_slice(&max_early_data_size.to_be_bytes());
        body.extend(encoding::len_u16(exts));
        let mut ticket = encoding::handshake_framing(HandshakeType::NewSessionTicket, body);

        assert_eq!(
            client.read_hs(&mut SliceInput::new(&mut ticket), Space::Initial),
            expected,
            "max_early_data_size {max_early_data_size:#x}"
        );
    }
}

// A session stored from a TCP connection may name a cipher suite that cannot be
// used for QUIC.  Such a session is simply not resumable on a QUIC connection:
// it must not prevent the connection being made at all.
#[test]
fn quic_client_ignores_stored_session_with_non_quic_suite() {
    let tcp_provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![TLS13_AES_256_GCM_SHA384_WITHOUT_QUIC]),
        ..provider::DEFAULT_TLS13_PROVIDER
    };

    // Fill the session store over TCP, using the suite which does not support QUIC.
    let storage = Arc::new(ClientStorage::new());
    let mut client_config = make_client_config(KeyType::default(), &tcp_provider);
    client_config.resumption = Resumption::store(storage.clone());
    let (mut client, mut server, mut buf) = make_pair_for_arc_configs(
        &Arc::new(client_config),
        &Arc::new(make_server_config(KeyType::default(), &tcp_provider)),
    );
    buf.handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert!(
        storage
            .ops()
            .iter()
            .any(|op| matches!(op, ClientStorageOp::InsertTls13Ticket(_)))
    );

    // Now connect over QUIC, sharing the session store.  This provider _does_ offer a
    // QUIC-capable suite, so the connection is perfectly viable -- the stored session
    // just cannot be used for it.
    let quic_provider = CryptoProvider {
        tls13_cipher_suites: Cow::Owned(vec![
            provider::cipher_suite::TLS13_AES_128_GCM_SHA256,
            TLS13_AES_256_GCM_SHA384_WITHOUT_QUIC,
        ]),
        ..provider::DEFAULT_TLS13_PROVIDER
    };
    let mut client_config = make_client_config(KeyType::default(), &quic_provider);
    client_config.resumption = Resumption::store(storage);
    let mut client = Arc::new(client_config)
        .connect("localhost".try_into().unwrap())
        .build_quic(quic::Version::V2, vec![])
        .unwrap();
    let mut server = Connection::new_quic(
        Arc::new(make_server_config(
            KeyType::EcdsaP256,
            &provider::DEFAULT_TLS13_PROVIDER,
        )),
        quic::Version::V2,
        vec![],
    )
    .unwrap();

    do_quic_handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
}

/// TLS13_AES_128_GCM_SHA256 which doesn't support QUIC.
///
/// Once `clone` is const this can be more directly written.
const TLS13_AES_128_GCM_SHA256_WITHOUT_QUIC: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: provider::cipher_suite::TLS13_AES_128_GCM_SHA256
            .common
            .suite,
        hash_provider: provider::cipher_suite::TLS13_AES_128_GCM_SHA256
            .common
            .hash_provider,
        confidentiality_limit: provider::cipher_suite::TLS13_AES_128_GCM_SHA256
            .common
            .confidentiality_limit,
    },
    protocol_version: provider::cipher_suite::TLS13_AES_128_GCM_SHA256.protocol_version,
    hkdf_provider: provider::cipher_suite::TLS13_AES_128_GCM_SHA256.hkdf_provider,
    aead_alg: provider::cipher_suite::TLS13_AES_128_GCM_SHA256.aead_alg,
    quic: None,
};

/// TLS13_AES_256_GCM_SHA384 which doesn't support QUIC.
///
/// Once `clone` is const this can be more directly written.
const TLS13_AES_256_GCM_SHA384_WITHOUT_QUIC: &Tls13CipherSuite = &Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: provider::cipher_suite::TLS13_AES_256_GCM_SHA384
            .common
            .suite,
        hash_provider: provider::cipher_suite::TLS13_AES_256_GCM_SHA384
            .common
            .hash_provider,
        confidentiality_limit: provider::cipher_suite::TLS13_AES_256_GCM_SHA384
            .common
            .confidentiality_limit,
    },
    protocol_version: provider::cipher_suite::TLS13_AES_256_GCM_SHA384.protocol_version,
    hkdf_provider: provider::cipher_suite::TLS13_AES_256_GCM_SHA384.hkdf_provider,
    aead_alg: provider::cipher_suite::TLS13_AES_256_GCM_SHA384.aead_alg,
    quic: None,
};
