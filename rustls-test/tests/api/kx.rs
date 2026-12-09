//! Tests for key exchange and group negotiation.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::borrow::Cow;
use std::io::{IoSlice, Write};
use std::sync::Arc;

use rustls::client::{KeyShareSelection, KeyShareSelector, PostQuantumAndClassical, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::crypto::kx::{
    ActiveKeyExchange, HybridKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange,
    SupportedKxGroup,
};
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::error::{AlertDescription, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use rustls::server::{KeyExchangeSelector, OfferedKxGroup, PreferClientOrder, PreferServerOrder};
use rustls::{ClientConfig, HandshakeKind, ServerConfig, VecInput};
use rustls_test::{
    ClientConfigExt, ClientStorage, ClientStorageOp, ErrorFromPeer, KeyType, MultiTest,
    OtherSession, ServerConfigExt, encoding, make_client_config, make_client_config_with_kx_groups,
    make_pair, make_pair_for_configs, make_server_config, make_server_config_with_kx_groups,
    transfer,
};

use super::{provider, provider_is_fips};

#[test]
fn test_client_config_keyshare() {
    let provider = provider::DEFAULT_PROVIDER;
    let kx_groups = vec![provider::kx_group::SECP384R1];
    let client_config =
        make_client_config_with_kx_groups(KeyType::default(), kx_groups.clone(), &provider);
    let server_config = make_server_config_with_kx_groups(KeyType::default(), kx_groups, &provider);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
}

#[test]
fn test_client_config_keyshare_mismatch() {
    let provider = provider::DEFAULT_PROVIDER;
    let client_config = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1],
        &provider,
    );
    let server_config = make_server_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519],
        &provider,
    );
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    assert_eq!(
        buf.handshake_until_error(&mut client, &mut server)
            .err(),
        Some(ErrorFromPeer::Server(
            PeerIncompatible::NoKxGroupsInCommon.into()
        ))
    );
}

#[test]
fn exercise_all_key_exchange_methods() {
    let key_type = KeyType::default();

    for (version, provider) in [
        (ProtocolVersion::TLSv1_2, provider::DEFAULT_TLS12_PROVIDER),
        (ProtocolVersion::TLSv1_3, provider::DEFAULT_TLS13_PROVIDER),
    ] {
        for kx_group in provider::ALL_KX_GROUPS {
            if !kx_group
                .name()
                .usable_for_version(version)
            {
                continue;
            }

            let client_config =
                make_client_config_with_kx_groups(key_type, vec![*kx_group], &provider);
            let server_config =
                make_server_config_with_kx_groups(key_type, vec![*kx_group], &provider);
            let (mut client, mut server, mut buf) =
                make_pair_for_configs(client_config, server_config);
            buf.handshake_until_error(&mut client, &mut server)
                .unwrap();
            assert_eq!(client.protocol_version(), Some(version));
            assert_eq!(server.protocol_version(), Some(version));
            assert_eq!(
                client
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(kx_group.name())
            );
            assert_eq!(
                server
                    .negotiated_key_exchange_group()
                    .map(|g| g.name()),
                Some(kx_group.name())
            );
            println!("kx_group {:?} is self-consistent", kx_group.name());
        }
    }
}

#[test]
fn test_client_sends_helloretryrequest() {
    let provider = provider::DEFAULT_PROVIDER;
    // client sends a secp384r1 key share
    let mut client_config = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1, provider::kx_group::X25519],
        &provider,
    );

    let storage = Arc::new(ClientStorage::new());
    client_config.resumption = Resumption::store(storage.clone());

    // but server only accepts x25519, so a HRR is required
    let server_config = make_server_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519],
        &provider,
    );

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);

    assert_eq!(client.handshake_kind(), None);
    assert_eq!(server.handshake_kind(), None);

    // client sends hello
    {
        let mut pipe =
            OtherSession::new(&mut buf.server_input, &mut buf.server_output, &mut server);
        let wrlen = pipe
            .write_vectored(&[IoSlice::new(&buf.client_output)])
            .unwrap();
        buf.client_output.clear();
        assert!(wrlen > 200);
        assert_eq!(pipe.record_lengths().len(), 1);
    }

    assert_eq!(client.handshake_kind(), None);
    assert_eq!(server.handshake_kind(), None);

    // server sends HRR
    {
        let mut pipe =
            OtherSession::new(&mut buf.client_input, &mut buf.client_output, &mut client);
        let wrlen = pipe
            .write_vectored(&[IoSlice::new(&buf.server_output)])
            .unwrap();
        buf.server_output.clear();
        assert!(wrlen < 100); // just the hello retry request
        assert_eq!(pipe.record_lengths().len(), 2); // hello retry request and CCS
    }

    assert_eq!(client.handshake_kind(), None);
    assert_eq!(server.handshake_kind(), None);

    // client sends fixed hello
    {
        let mut pipe =
            OtherSession::new(&mut buf.server_input, &mut buf.server_output, &mut server);
        let wrlen = pipe
            .write_vectored(&[IoSlice::new(&buf.client_output)])
            .unwrap();
        buf.client_output.clear();
        assert!(wrlen > 200); // just the client hello retry
        assert_eq!(pipe.record_lengths().len(), 2); // only a CCS & client hello retry
    }

    // server completes handshake
    {
        let mut pipe =
            OtherSession::new(&mut buf.client_input, &mut buf.client_output, &mut client);
        let wrlen = pipe
            .write_vectored(&[IoSlice::new(&buf.server_output)])
            .unwrap();
        buf.server_output.clear();
        assert!(wrlen > 200);
        assert_eq!(pipe.record_lengths().len(), 2); // { server hello / encrypted exts / cert / cert-verify } / finished
    }

    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();

    // client only did following storage queries:
    println!("storage {:#?}", storage.ops());
    assert_eq!(storage.ops().len(), 7);
    assert!(matches!(
        storage.ops()[0],
        ClientStorageOp::TakeTls13Ticket(_, false)
    ));
    assert!(matches!(
        storage.ops()[1],
        ClientStorageOp::GetTls12Session(_, false)
    ));
    assert!(matches!(
        storage.ops()[2],
        ClientStorageOp::GetKxHint(_, None)
    ));
    assert!(matches!(
        storage.ops()[3],
        ClientStorageOp::SetKxHint(_, NamedGroup::X25519)
    ));
    assert!(matches!(
        storage.ops()[4],
        ClientStorageOp::RemoveTls12Session(_)
    ));
    // server sends 2 tickets by default
    assert!(matches!(
        storage.ops()[5],
        ClientStorageOp::InsertTls13Ticket(_)
    ));
    assert!(matches!(
        storage.ops()[6],
        ClientStorageOp::InsertTls13Ticket(_)
    ));
}

#[test]
fn test_client_attempts_to_use_unsupported_kx_group() {
    // common to both client configs
    let shared_storage = Arc::new(ClientStorage::new());
    let provider = provider::DEFAULT_PROVIDER;

    // first, client sends a secp-256 share and server agrees. secp-256 is inserted
    //   into kx group cache.
    let mut client_config_1 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP256R1],
        &provider,
    );
    client_config_1.resumption = Resumption::store(shared_storage.clone());

    // second, client only supports secp-384 and so kx group cache
    //   contains an unusable value.
    let mut client_config_2 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1],
        &provider,
    );
    client_config_2.resumption = Resumption::store(shared_storage.clone());

    let server_config = make_server_config(KeyType::default(), &provider);

    // first handshake
    let (mut client_1, mut server, mut buf) =
        make_pair_for_configs(client_config_1, server_config.clone());
    buf.handshake_until_error(&mut client_1, &mut server)
        .unwrap();

    let ops = shared_storage.ops();
    println!("storage {ops:#?}");
    assert_eq!(ops.len(), 7);
    assert!(matches!(
        ops[3],
        ClientStorageOp::SetKxHint(_, NamedGroup::secp256r1)
    ));

    // second handshake
    let (mut client_2, mut server, mut buf) = make_pair_for_configs(client_config_2, server_config);
    buf.handshake_until_error(&mut client_2, &mut server)
        .unwrap();

    let ops = shared_storage.ops();
    println!("storage {:?} {:#?}", ops.len(), ops);
    assert_eq!(ops.len(), 13);
    assert!(matches!(ops[7], ClientStorageOp::TakeTls13Ticket(_, true)));
    assert!(matches!(
        ops[8],
        ClientStorageOp::GetKxHint(_, Some(NamedGroup::secp256r1))
    ));
    assert!(matches!(
        ops[9],
        ClientStorageOp::SetKxHint(_, NamedGroup::secp384r1)
    ));
}

#[test]
fn test_client_sends_share_for_less_preferred_group() {
    // this is a test for the case described in:
    // https://datatracker.ietf.org/doc/draft-davidben-tls-key-share-prediction/

    // common to both client configs
    let shared_storage = Arc::new(ClientStorage::new());
    let provider = provider::DEFAULT_PROVIDER;

    // first, client sends a secp384r1 share and server agrees. secp384r1 is inserted
    //   into kx group cache.
    let mut client_config_1 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1],
        &provider,
    );
    client_config_1.resumption = Resumption::store(shared_storage.clone());

    // second, client supports (x25519, secp384r1) and so kx group cache
    //   contains a supported but less-preferred group.
    let mut client_config_2 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519, provider::kx_group::SECP384R1],
        &provider,
    );
    client_config_2.resumption = Resumption::store(shared_storage.clone());

    let mut server_config = make_server_config_with_kx_groups(
        KeyType::default(),
        provider::ALL_KX_GROUPS.to_vec(),
        &provider,
    );
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[
            MockKxSelectCall {
                client: &[OfferedKxGroup::new(provider::kx_group::SECP384R1, true)],
                server: provider::ALL_KX_GROUPS,
                return_value: Some(provider::kx_group::SECP384R1),
            },
            MockKxSelectCall {
                client: &[
                    OfferedKxGroup::new(provider::kx_group::X25519, false),
                    OfferedKxGroup::new(provider::kx_group::SECP384R1, true),
                ],
                server: provider::ALL_KX_GROUPS,
                return_value: Some(provider::kx_group::X25519),
            },
        ],
        count: AtomicUsize::new(0),
    };
    server_config.kx_selector = &KX_SELECTOR;

    // first handshake
    let (mut client_1, mut server, mut buf) =
        make_pair_for_configs(client_config_1, server_config.clone());
    buf.handshake_until_error(&mut client_1, &mut server)
        .unwrap();
    assert_eq!(
        client_1
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        Some(NamedGroup::secp384r1)
    );
    assert_eq!(client_1.handshake_kind(), Some(HandshakeKind::Full));

    let ops = shared_storage.ops();
    println!("storage {ops:#?}");
    assert_eq!(ops.len(), 7);
    assert!(matches!(
        ops[3],
        ClientStorageOp::SetKxHint(_, NamedGroup::secp384r1)
    ));

    // second handshake; HRR'd from secp384r1 to X25519
    // (but resuming is possible, since the session storage is shared)
    let (mut client_2, mut server, mut buf) = make_pair_for_configs(client_config_2, server_config);
    buf.handshake(&mut client_2, &mut server);
    assert_eq!(
        client_2
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        Some(NamedGroup::X25519)
    );
    assert_eq!(
        client_2.handshake_kind(),
        Some(HandshakeKind::ResumedWithHelloRetryRequest)
    );

    KX_SELECTOR.assert_exhausted();
}

#[test]
fn test_client_key_shares_with_default_provider() {
    let provider = provider::DEFAULT_PROVIDER;
    let client_config = make_client_config(KeyType::default(), &provider);
    let mut server_config = make_server_config(KeyType::default(), &provider);

    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: match provider_is_fips() {
                true => &[
                    OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
                    OfferedKxGroup::new(provider::kx_group::SECP384R1, true),
                    OfferedKxGroup::new(provider::kx_group::SECP256R1, false),
                ],
                false => &[
                    OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
                    OfferedKxGroup::new(provider::kx_group::SECP384R1, true),
                    OfferedKxGroup::new(provider::kx_group::X25519, false),
                    OfferedKxGroup::new(provider::kx_group::SECP256R1, false),
                ],
            },
            server: provider::DEFAULT_KX_GROUPS,
            return_value: Some(provider::kx_group::X25519MLKEM768),
        }],
        count: AtomicUsize::new(0),
    };
    server_config.kx_selector = &KX_SELECTOR;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
    KX_SELECTOR.assert_exhausted();
}

#[test]
fn test_default_key_shares_are_post_quantum_and_classical() {
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::SECP256R1, true),
                OfferedKxGroup::new(provider::kx_group::X25519, false),
                OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
                OfferedKxGroup::new(provider::kx_group::MLKEM768, false),
            ],
            server: &[
                provider::kx_group::SECP256R1,
                provider::kx_group::X25519,
                provider::kx_group::X25519MLKEM768,
                provider::kx_group::MLKEM768,
            ],
            return_value: Some(provider::kx_group::X25519MLKEM768),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&PostQuantumAndClassical, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_default_key_shares_without_post_quantum_groups() {
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519, true),
                OfferedKxGroup::new(provider::kx_group::SECP256R1, false),
            ],
            server: &[provider::kx_group::X25519, provider::kx_group::SECP256R1],
            return_value: Some(provider::kx_group::X25519),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&PostQuantumAndClassical, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_default_key_shares_with_only_post_quantum_groups() {
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::MLKEM768, true),
                OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, false),
            ],
            server: &[
                provider::kx_group::MLKEM768,
                provider::kx_group::X25519MLKEM768,
            ],
            return_value: Some(provider::kx_group::MLKEM768),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&PostQuantumAndClassical, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_client_sends_selected_key_shares() {
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0).with(1),
    };
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519, true),
                OfferedKxGroup::new(provider::kx_group::SECP256R1, true),
                OfferedKxGroup::new(provider::kx_group::SECP384R1, false),
            ],
            server: &[
                provider::kx_group::X25519,
                provider::kx_group::SECP256R1,
                provider::kx_group::SECP384R1,
            ],
            return_value: Some(provider::kx_group::SECP256R1),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&KEY_SHARE_SELECTOR, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_client_sends_no_key_shares() {
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new(),
    };
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519, false),
                OfferedKxGroup::new(provider::kx_group::SECP256R1, false),
                OfferedKxGroup::new(provider::kx_group::SECP384R1, false),
            ],
            server: &[
                provider::kx_group::X25519,
                provider::kx_group::SECP256R1,
                provider::kx_group::SECP384R1,
            ],
            return_value: Some(provider::kx_group::SECP384R1),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(
        &KEY_SHARE_SELECTOR,
        &KX_SELECTOR,
        HandshakeKind::FullWithHelloRetryRequest,
    );
}

#[test]
fn test_client_selects_hybrid_and_its_component() {
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0).with(1),
    };
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
                OfferedKxGroup::new(provider::kx_group::X25519, true),
            ],
            server: &[
                provider::kx_group::X25519MLKEM768,
                provider::kx_group::X25519,
            ],
            return_value: Some(provider::kx_group::X25519),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&KEY_SHARE_SELECTOR, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_client_selects_hybrid_without_its_component() {
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0),
    };
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
                OfferedKxGroup::new(provider::kx_group::X25519, false),
            ],
            server: &[
                provider::kx_group::X25519MLKEM768,
                provider::kx_group::X25519,
            ],
            return_value: Some(provider::kx_group::X25519MLKEM768),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&KEY_SHARE_SELECTOR, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_client_selects_component_before_hybrid() {
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0).with(1),
    };
    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519, true),
                OfferedKxGroup::new(provider::kx_group::X25519MLKEM768, true),
            ],
            server: &[
                provider::kx_group::X25519,
                provider::kx_group::X25519MLKEM768,
            ],
            return_value: Some(provider::kx_group::X25519),
        }],
        count: AtomicUsize::new(0),
    };
    check_key_shares(&KEY_SHARE_SELECTOR, &KX_SELECTOR, HandshakeKind::Full);
}

#[test]
fn test_client_key_share_selector_receives_hint() {
    let storage = Arc::new(ClientStorage::new());
    let provider = provider::DEFAULT_PROVIDER;

    let mut client_config_1 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1],
        &provider,
    );
    client_config_1.resumption = Resumption::store(storage.clone());
    static KEY_SHARE_SELECTOR_1: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0),
    };
    client_config_1.kx_selector = &KEY_SHARE_SELECTOR_1;

    let mut client_config_2 = make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519, provider::kx_group::SECP384R1],
        &provider,
    );
    client_config_2.resumption = Resumption::store(storage);
    static KEY_SHARE_SELECTOR_2: MockKeyShareSelector = MockKeyShareSelector {
        hint: Some(1),
        selection: KeyShareSelection::new().with(1),
    };
    client_config_2.kx_selector = &KEY_SHARE_SELECTOR_2;

    let server_config = make_server_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1],
        &provider,
    );

    for (client_config, expected_hs_kind) in [
        (client_config_1, HandshakeKind::Full),
        (client_config_2, HandshakeKind::Resumed),
    ] {
        let (mut client, mut server, mut buf) =
            make_pair_for_configs(client_config, server_config.clone());
        buf.handshake_until_error(&mut client, &mut server)
            .unwrap();
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(|kxg| kxg.name()),
            Some(NamedGroup::secp384r1)
        );
        assert_eq!(client.handshake_kind(), Some(expected_hs_kind));
    }
}

#[test]
fn test_client_rejects_hrr_for_any_offered_key_share() {
    let provider = provider::DEFAULT_PROVIDER;
    let groups = vec![provider::kx_group::X25519, provider::kx_group::SECP256R1];
    let mut client_config =
        make_client_config_with_kx_groups(KeyType::default(), groups.clone(), &provider);
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(0).with(1),
    };
    client_config.kx_selector = &KEY_SHARE_SELECTOR;

    // the other client sends only an X25519 share, so the server retries for secp256r1
    assert_eq!(
        reply_to_other_client_hello(
            client_config,
            make_client_config_with_kx_groups(KeyType::default(), groups, &provider),
            make_server_config_with_kx_groups(
                KeyType::default(),
                vec![provider::kx_group::SECP256R1],
                &provider,
            ),
        ),
        PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup.into()
    );
}

#[test]
fn test_client_rejects_server_hello_for_unoffered_key_share() {
    let provider = provider::DEFAULT_PROVIDER;
    let groups = vec![provider::kx_group::X25519, provider::kx_group::SECP256R1];
    let mut client_config =
        make_client_config_with_kx_groups(KeyType::default(), groups.clone(), &provider);
    static KEY_SHARE_SELECTOR: MockKeyShareSelector = MockKeyShareSelector {
        hint: None,
        selection: KeyShareSelection::new().with(1),
    };
    client_config.kx_selector = &KEY_SHARE_SELECTOR;

    // the other client sends an X25519 share, which the server accepts
    assert_eq!(
        reply_to_other_client_hello(
            client_config,
            make_client_config_with_kx_groups(KeyType::default(), groups.clone(), &provider),
            make_server_config_with_kx_groups(KeyType::default(), groups, &provider),
        ),
        PeerMisbehaved::WrongGroupForKeyShare.into()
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
    assert!(!selection.is_empty());
    assert!(KeyShareSelection::default().is_empty());
}

/// Handshakes with `selector` on the client and `kx_selector` on the server.
///
/// Both sides support the groups `kx_selector` expects as `server`, and it is called once.
fn check_key_shares(
    selector: &'static dyn KeyShareSelector,
    kx_selector: &'static MockKxSelector,
    expected_hs_kind: HandshakeKind,
) {
    let call = &kx_selector.calls[0];
    let provider = provider::DEFAULT_PROVIDER;
    let mut client_config =
        make_client_config_with_kx_groups(KeyType::default(), call.server.to_vec(), &provider);
    client_config.kx_selector = selector;
    let mut server_config =
        make_server_config_with_kx_groups(KeyType::default(), call.server.to_vec(), &provider);
    server_config.kx_selector = kx_selector;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        call.return_value.map(|kxg| kxg.name())
    );
    assert_eq!(client.handshake_kind(), Some(expected_hs_kind));
    kx_selector.assert_exhausted();
}

/// Gives `client_config`'s client the server's reply to `other_config`'s `ClientHello`.
fn reply_to_other_client_hello(
    client_config: ClientConfig,
    other_config: ClientConfig,
    server_config: ServerConfig,
) -> Error {
    let (mut client, mut server, mut client_io) =
        make_pair_for_configs(client_config, server_config.clone());
    let (_other, _, mut other_io) = make_pair_for_configs(other_config, server_config);

    let mut server_input = VecInput::default();
    let mut server_output = Vec::new();
    transfer(&mut other_io.client_output, &mut server_input);
    server
        .read_tls(&mut server_input, &mut server_output)
        .handle_all(&mut Vec::new())
        .unwrap();

    encoding::echo_session_id(&client_io.client_output, &mut server_output);
    let mut client_input = VecInput::default();
    transfer(&mut server_output, &mut client_input);
    client
        .read_tls(&mut client_input, &mut client_io.client_output)
        .handle_all(&mut Vec::new())
        .unwrap_err()
}

#[test]
fn test_kx_selector_can_force_hrr() {
    let provider = provider::DEFAULT_PROVIDER;

    static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
        provider::kx_group::X25519,
        provider::kx_group::SECP256R1,
        provider::kx_group::SECP384R1,
    ];
    let client_config =
        make_client_config_with_kx_groups(KeyType::default(), KX_GROUPS.to_vec(), &provider);
    let mut server_config =
        make_server_config_with_kx_groups(KeyType::default(), KX_GROUPS.to_vec(), &provider);

    static KX_SELECTOR: MockKxSelector = MockKxSelector {
        calls: &[MockKxSelectCall {
            client: &[
                OfferedKxGroup::new(provider::kx_group::X25519, true),
                OfferedKxGroup::new(provider::kx_group::SECP256R1, false),
                OfferedKxGroup::new(provider::kx_group::SECP384R1, false),
            ],
            server: KX_GROUPS,
            return_value: Some(provider::kx_group::SECP384R1),
        }],
        count: AtomicUsize::new(0),
    };
    server_config.kx_selector = &KX_SELECTOR;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        Some(NamedGroup::secp384r1)
    );
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );

    KX_SELECTOR.assert_exhausted();
}

#[test]
fn test_server_selector() {
    // base case.
    check(
        &PreferClientOrder,
        &[NamedGroup::X25519, NamedGroup::secp384r1],
        &[NamedGroup::secp384r1, NamedGroup::X25519],
        NamedGroup::X25519,
        HandshakeKind::Full,
    );

    // `PreferServerOrder` can be used to aggressively HRR.
    check(
        &PreferServerOrder,
        &[NamedGroup::X25519, NamedGroup::secp384r1],
        &[NamedGroup::secp384r1, NamedGroup::X25519],
        NamedGroup::secp384r1,
        HandshakeKind::FullWithHelloRetryRequest,
    );
    check(
        &PreferServerOrder,
        &[NamedGroup::secp384r1, NamedGroup::X25519],
        &[NamedGroup::secp384r1, NamedGroup::X25519],
        NamedGroup::secp384r1,
        HandshakeKind::Full,
    );
    check(
        &PreferServerOrder,
        &[NamedGroup::X25519, NamedGroup::secp384r1],
        &[
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
            NamedGroup::X25519,
        ],
        NamedGroup::secp384r1,
        HandshakeKind::FullWithHelloRetryRequest,
    );

    // this usage is also possible, outside the core crate.
    check(
        &FollowShare,
        &[NamedGroup::X25519, NamedGroup::secp384r1],
        &[NamedGroup::secp384r1, NamedGroup::X25519],
        NamedGroup::X25519,
        HandshakeKind::Full,
    );

    /// This is not provided in the public API as it has uncontrolled downgrade risk.
    #[derive(Debug)]
    struct FollowShare;

    impl KeyExchangeSelector for FollowShare {
        fn select_key_exchange(
            &self,
            client: &mut dyn Iterator<Item = OfferedKxGroup>,
            _server: &[&'static dyn SupportedKxGroup],
        ) -> Option<&'static dyn SupportedKxGroup> {
            let client = client.collect::<Vec<_>>();
            match client.iter().find(|c| c.has_key_share) {
                Some(key_share) => Some(key_share.group),
                None => client.first().map(|c| c.group),
            }
        }
    }
}

fn check(
    selector: &'static dyn KeyExchangeSelector,
    client_groups: &[NamedGroup],
    server_groups: &[NamedGroup],
    expected_group: NamedGroup,
    expected_hs_kind: HandshakeKind,
) {
    let provider = provider::DEFAULT_PROVIDER;

    let client_kx_groups = actual_groups(client_groups, provider::ALL_KX_GROUPS);
    let server_kx_groups = actual_groups(server_groups, provider::ALL_KX_GROUPS);

    let client_config =
        make_client_config_with_kx_groups(KeyType::default(), client_kx_groups, &provider);
    let mut server_config =
        make_server_config_with_kx_groups(KeyType::default(), server_kx_groups, &provider);
    server_config.kx_selector = selector;

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    buf.handshake_until_error(&mut client, &mut server)
        .unwrap();
    assert_eq!(
        client
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        Some(expected_group)
    );
    assert_eq!(client.handshake_kind(), Some(expected_hs_kind));
    assert_eq!(server.handshake_kind(), Some(expected_hs_kind));
}

fn actual_groups(
    request: &[NamedGroup],
    available: &[&'static dyn SupportedKxGroup],
) -> Vec<&'static dyn SupportedKxGroup> {
    request
        .iter()
        .map(|selected| {
            available
                .iter()
                .find(|skxg| skxg.name() == *selected)
                .unwrap()
        })
        .copied()
        .collect::<Vec<_>>()
}

#[test]
fn test_server_rejects_clients_without_any_kx_groups() {
    let mut server_output = Vec::new();
    let (_, mut server, _) = make_pair(KeyType::default(), &provider::DEFAULT_PROVIDER);
    let mut server_input = VecInput::default();
    server_input
        .read(
            &mut encoding::record_framing(
                ContentType::Handshake,
                ProtocolVersion::TLSv1_2,
                encoding::client_hello_with_extensions(vec![
                    encoding::Extension::new_sig_algs(),
                    encoding::Extension {
                        typ: encoding::Extension::ELLIPTIC_CURVES,
                        body: encoding::len_u16(vec![]),
                    },
                    encoding::Extension {
                        typ: encoding::Extension::KEY_SHARE,
                        body: encoding::len_u16(vec![]),
                    },
                ]),
            )
            .as_slice(),
        )
        .unwrap();

    assert_eq!(
        server
            .read_tls(&mut server_input, &mut server_output)
            .handle_all(&mut Vec::new())
            .unwrap_err(),
        Error::InvalidMessage(InvalidMessage::IllegalEmptyList("NamedGroups"))
    );
}

#[test]
fn test_server_rejects_clients_without_any_kx_group_overlap() {
    for (client_config, _, expect) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let base_provider = client_config.provider();
        let mut server_output = Vec::new();
        let (mut client, mut server, mut buf) = make_pair_for_configs(
            make_client_config_with_kx_groups(
                expect.key_type,
                vec![provider::kx_group::X25519],
                base_provider,
            ),
            ServerConfig::builder(
                CryptoProvider {
                    kx_groups: Cow::Owned(vec![provider::kx_group::SECP384R1]),
                    ..CryptoProvider::clone(base_provider)
                }
                .into(),
            )
            .finish(KeyType::default()),
        );

        let mut client_input = VecInput::default();
        let mut server_input = VecInput::default();
        transfer(&mut buf.client_output, &mut server_input);
        assert_eq!(
            server
                .read_tls(&mut server_input, &mut server_output)
                .handle_all(&mut Vec::new())
                .unwrap_err(),
            Error::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon),
        );

        transfer(&mut server_output, &mut client_input);
        assert_eq!(
            client
                .read_tls(&mut client_input, &mut buf.client_output)
                .handle_all(&mut Vec::new())
                .unwrap_err(),
            Error::AlertReceived(AlertDescription::HandshakeFailure),
        );
    }
}

#[test]
fn hybrid_kx_component_share_offered_but_server_chooses_something_else() {
    let kt = KeyType::default();
    let client_config = ClientConfig::builder(
        CryptoProvider {
            kx_groups: Cow::Owned(vec![&FakeHybrid, provider::kx_group::SECP256R1]),
            ..provider::DEFAULT_PROVIDER
        }
        .into(),
    )
    .finish(kt);
    let provider = provider::DEFAULT_PROVIDER;
    let server_config = make_server_config(kt, &provider);

    let mut server_output = Vec::new();
    let (mut client_1, mut server, mut client_1_io) =
        make_pair_for_configs(client_config, server_config);
    let (_client_2, _, mut client_2_io) = make_pair(kt, &provider);
    let mut client_1_input = VecInput::default();
    let mut server_input = VecInput::default();

    // client_2 supplies the ClientHello, client_1 receives the ServerHello
    transfer(&mut client_2_io.client_output, &mut server_input);
    server
        .read_tls(&mut server_input, &mut server_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    // client_1 requires its own `session_id` back, not client_2's
    encoding::echo_session_id(&client_1_io.client_output, &mut server_output);
    transfer(&mut server_output, &mut client_1_input);
    assert_eq!(
        client_1
            .read_tls(&mut client_1_input, &mut client_1_io.client_output)
            .handle_all(&mut Vec::new())
            .unwrap_err(),
        PeerMisbehaved::WrongGroupForKeyShare.into()
    );
}

#[derive(Debug)]
struct FakeHybrid;

impl SupportedKxGroup for FakeHybrid {
    fn start(&self) -> Result<StartedKeyExchange, Error> {
        Ok(StartedKeyExchange::Hybrid(Box::new(FakeHybridActive)))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::from(0x1234)
    }
}

struct FakeHybridActive;

impl ActiveKeyExchange for FakeHybridActive {
    fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        Err(PeerMisbehaved::InvalidKeyShare.into())
    }

    fn pub_key(&self) -> &[u8] {
        b"hybrid"
    }

    fn group(&self) -> NamedGroup {
        FakeHybrid.name()
    }
}

impl HybridKeyExchange for FakeHybridActive {
    fn component(&self) -> (NamedGroup, &[u8]) {
        (provider::kx_group::SECP384R1.name(), b"classical")
    }

    fn complete_component(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        unimplemented!()
    }

    fn as_key_exchange(&self) -> &(dyn ActiveKeyExchange + 'static) {
        self
    }

    fn into_key_exchange(self: Box<Self>) -> Box<dyn ActiveKeyExchange> {
        self
    }
}

#[derive(Debug)]
struct MockKxSelector {
    calls: &'static [MockKxSelectCall],
    count: AtomicUsize,
}

impl MockKxSelector {
    fn assert_exhausted(&self) {
        assert_eq!(self.calls.len(), self.count.load(Ordering::SeqCst));
    }
}

impl KeyExchangeSelector for MockKxSelector {
    fn select_key_exchange(
        &self,
        client: &mut dyn Iterator<Item = OfferedKxGroup>,
        server: &[&'static dyn SupportedKxGroup],
    ) -> Option<&'static dyn SupportedKxGroup> {
        let current = self
            .count
            .fetch_add(1, Ordering::SeqCst);
        self.calls
            .get(current)
            .expect("too many select_key_exchange() calls for mock")
            .dispatch(client, server)
    }
}

#[derive(Debug)]
struct MockKxSelectCall {
    client: &'static [OfferedKxGroup],
    server: &'static [&'static dyn SupportedKxGroup],
    return_value: Option<&'static dyn SupportedKxGroup>,
}

impl MockKxSelectCall {
    fn dispatch(
        &self,
        client: &mut dyn Iterator<Item = OfferedKxGroup>,
        server: &[&'static dyn SupportedKxGroup],
    ) -> Option<&'static dyn SupportedKxGroup> {
        fn flatten(offered: OfferedKxGroup) -> (NamedGroup, bool) {
            (offered.group.name(), offered.has_key_share)
        }

        assert_eq!(
            self.client
                .iter()
                .copied()
                .map(flatten)
                .collect::<Vec<_>>(),
            client.map(flatten).collect::<Vec<_>>(),
            "unexpected client parameter to select_key_exchange()"
        );
        assert_eq!(
            self.server
                .iter()
                .map(|kx| kx.name())
                .collect::<Vec<_>>(),
            server
                .iter()
                .map(|kx| kx.name())
                .collect::<Vec<_>>(),
            "unexpected server parameter to select_key_exchange()"
        );
        self.return_value
    }
}

#[derive(Debug)]
struct MockKeyShareSelector {
    hint: Option<usize>,
    selection: KeyShareSelection,
}

impl KeyShareSelector for MockKeyShareSelector {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        _supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        assert_eq!(hint, self.hint, "unexpected hint to select_key_shares()");
        self.selection
    }
}
