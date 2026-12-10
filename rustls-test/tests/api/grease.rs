//! Tests for RFC 8701 GREASE.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

use std::sync::Arc;

use rustls::crypto::CipherSuite;
use rustls::crypto::kx::NamedGroup;
use rustls::enums::{ContentType, HandshakeType, ProtocolVersion};
use rustls::error::PeerMisbehaved;
use rustls::{ClientSide, Connection, HandshakeKind, ServerSide, SliceInput, Tcp};
use rustls_test::{
    HandshakeBuffers, KeyType, encoding, make_client_config, make_client_config_with_auth,
    make_client_config_with_kx_groups, make_pair_for_arc_configs, make_pair_for_configs,
    make_server_config, make_server_config_with_kx_groups,
    make_server_config_with_mandatory_client_auth, transfer, unsafe_plaintext_crypto_provider,
};

use super::provider;

#[test]
fn grease_sent_by_default() {
    let provider = provider::DEFAULT_PROVIDER;
    let client_config = make_client_config(KeyType::default(), &provider);
    assert!(client_config.grease);

    let server_config = make_server_config(KeyType::default(), &provider);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    let hello = ClientHelloView::from_flight(&buf.client_output);

    assert!(is_grease(hello.cipher_suites[0]));
    let (first_type, first_body) = hello.extensions.first().unwrap();
    assert!(is_grease(*first_type));
    assert!(first_body.is_empty());
    let (last_type, last_body) = hello.extensions.last().unwrap();
    assert!(is_grease(*last_type));
    assert_eq!(last_body, &[0]);
    assert_ne!(first_type, last_type);
    let groups = hello.supported_groups();
    assert!(is_grease(groups[0]));
    assert_eq!(hello.key_shares()[0], (groups[0], 1));
    assert!(is_grease(hello.signature_algorithms()[0]));
    assert!(is_grease(hello.supported_versions()[0]));
    // one value in each of the seven positions, and nowhere else
    assert_eq!(hello.grease_values().len(), 7);

    // a rustls server ignores them all
    buf.handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Full));
}

#[test]
fn grease_not_sent_when_disabled() {
    let provider = provider::DEFAULT_PROVIDER;
    let mut client_config = make_client_config(KeyType::default(), &provider);
    client_config.grease = false;

    let server_config = make_server_config(KeyType::default(), &provider);
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    let hello = ClientHelloView::from_flight(&buf.client_output);
    assert_eq!(hello.grease_values(), Vec::<u16>::new());

    buf.handshake(&mut client, &mut server);
}

#[test]
fn grease_repeated_after_hello_retry_request() {
    let provider = provider::DEFAULT_PROVIDER;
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
    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);

    let first = ClientHelloView::from_flight(&buf.client_output);
    transfer(&mut buf.client_output, &mut buf.server_input);
    server
        .read_tls(&mut buf.server_input, &mut buf.server_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    transfer(&mut buf.server_output, &mut buf.client_input);
    client
        .read_tls(&mut buf.client_input, &mut buf.client_output)
        .handle_all(&mut Vec::new())
        .unwrap();

    let second = ClientHelloView::from_flight(&buf.client_output);
    assert_eq!(second.cipher_suites, first.cipher_suites);
    assert_eq!(second.extensions.first(), first.extensions.first());
    assert_eq!(second.extensions.last(), first.extensions.last());
    assert_eq!(second.supported_groups(), first.supported_groups());
    assert_eq!(second.signature_algorithms(), first.signature_algorithms());
    assert_eq!(second.supported_versions(), first.supported_versions());
    // the retry names X25519, so the GREASE key share is dropped
    assert!(is_grease(first.key_shares()[0].0));
    assert_eq!(
        second.key_shares(),
        vec![(u16::from(NamedGroup::X25519), 32)]
    );

    buf.handshake(&mut client, &mut server);
    assert_eq!(
        client.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
}

#[test]
fn grease_selected_or_echoed_by_server_is_rejected() {
    let provider = provider::DEFAULT_PROVIDER;

    let server_hello = |cipher_suite: CipherSuite, extra: Vec<encoding::Extension>| {
        let mut extensions = vec![
            encoding::Extension::new_versions_server_tls13(),
            encoding::Extension::new_dummy_key_share_server(),
        ];
        extensions.extend(extra);
        encoding::record_framing(
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            encoding::server_hello(
                ProtocolVersion::TLSv1_2,
                &[0x12; 32],
                &[0],
                cipher_suite,
                extensions,
            ),
        )
    };

    // the server selects the GREASE cipher suite
    let (mut client, _, buf) = make_pair_for_configs(
        make_client_config(KeyType::default(), &provider),
        make_server_config(KeyType::default(), &provider),
    );
    let hello = ClientHelloView::from_flight(&buf.client_output);
    let mut server_flight = server_hello(CipherSuite::from(hello.cipher_suites[0]), vec![]);
    encoding::echo_session_id(&buf.client_output, &mut server_flight);
    assert_eq!(
        client
            .read_tls(&mut SliceInput::new(&mut server_flight), &mut Vec::new())
            .handle_all(&mut Vec::new())
            .unwrap_err(),
        PeerMisbehaved::SelectedUnofferedCipherSuite.into()
    );

    // the server echoes the first GREASE extension
    let (mut client, _, buf) = make_pair_for_configs(
        make_client_config(KeyType::default(), &provider),
        make_server_config(KeyType::default(), &provider),
    );
    let hello = ClientHelloView::from_flight(&buf.client_output);
    let echo = encoding::Extension {
        typ: hello.extensions[0].0,
        body: vec![],
    };
    let mut server_flight = server_hello(CipherSuite::TLS13_AES_128_GCM_SHA256, vec![echo]);
    encoding::echo_session_id(&buf.client_output, &mut server_flight);
    assert_eq!(
        client
            .read_tls(&mut SliceInput::new(&mut server_flight), &mut Vec::new())
            .handle_all(&mut Vec::new())
            .unwrap_err(),
        PeerMisbehaved::UnsolicitedServerHelloExtension.into()
    );
}

#[test]
fn server_grease_sent_by_default() {
    // the plaintext suite lets us read the server's encrypted messages
    let provider = unsafe_plaintext_crypto_provider(provider::DEFAULT_PROVIDER);
    let server_config =
        make_server_config_with_mandatory_client_auth(KeyType::default(), &provider);
    assert!(server_config.grease);
    let server_config = Arc::new(server_config);
    let client_config = Arc::new(make_client_config_with_auth(KeyType::default(), &provider));

    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config);
    let messages = handshake_messages(&handshake_recording_server(
        &mut client,
        &mut server,
        &mut buf,
    ));

    let request = certificate_request_extensions(&messages);
    let (first_type, first_body) = &request[0];
    assert!(is_grease(*first_type));
    assert!(first_body.is_empty());
    let signature_algorithms = signature_algorithms(&request);
    assert!(is_grease(signature_algorithms[0]));
    assert_eq!(grease_values(&request, &signature_algorithms).len(), 2);

    let tickets = ticket_extensions(&messages);
    assert_eq!(tickets.len(), 2);
    for ticket in &tickets {
        let (first_type, first_body) = &ticket[0];
        assert!(is_grease(*first_type));
        assert!(first_body.is_empty());
        assert_eq!(grease_values(ticket, &[]).len(), 1);
    }

    // a rustls client ignores them all, and can use the tickets
    let (mut client, mut server, mut buf) =
        make_pair_for_arc_configs(&client_config, &server_config);
    buf.handshake(&mut client, &mut server);
    assert_eq!(client.handshake_kind(), Some(HandshakeKind::Resumed));
}

#[test]
fn server_grease_not_sent_when_disabled() {
    let provider = unsafe_plaintext_crypto_provider(provider::DEFAULT_PROVIDER);
    let mut server_config =
        make_server_config_with_mandatory_client_auth(KeyType::default(), &provider);
    server_config.grease = false;
    let client_config = make_client_config_with_auth(KeyType::default(), &provider);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    let messages = handshake_messages(&handshake_recording_server(
        &mut client,
        &mut server,
        &mut buf,
    ));

    let request = certificate_request_extensions(&messages);
    assert_eq!(
        grease_values(&request, &signature_algorithms(&request)),
        Vec::<u16>::new()
    );
    let tickets = ticket_extensions(&messages);
    assert_eq!(tickets.len(), 2);
    for ticket in &tickets {
        assert_eq!(grease_values(ticket, &[]), Vec::<u16>::new());
    }
}

/// Completes the handshake, returning everything the server sent.
fn handshake_recording_server(
    client: &mut Connection<ClientSide, Tcp>,
    server: &mut Connection<ServerSide, Tcp>,
    buf: &mut HandshakeBuffers,
) -> Vec<u8> {
    let mut server_output = Vec::new();
    while server.is_handshaking() || client.is_handshaking() {
        transfer(&mut buf.client_output, &mut buf.server_input);
        server
            .read_tls(&mut buf.server_input, &mut buf.server_output)
            .handle_all(&mut Vec::new())
            .unwrap();
        server_output.extend_from_slice(&buf.server_output);
        transfer(&mut buf.server_output, &mut buf.client_input);
        client
            .read_tls(&mut buf.client_input, &mut buf.client_output)
            .handle_all(&mut Vec::new())
            .unwrap();
    }
    server_output
}

/// The extensions of the CertificateRequest among `messages`.
fn certificate_request_extensions(messages: &[(HandshakeType, Vec<u8>)]) -> Vec<(u16, Vec<u8>)> {
    let (_, mut body) = messages
        .iter()
        .find(|(typ, _)| *typ == HandshakeType::CertificateRequest)
        .map(|(typ, body)| (typ, body.as_slice()))
        .unwrap();
    let context_len = take(&mut body, 1)[0] as usize;
    take(&mut body, context_len);
    extensions(take_u16_prefixed(&mut body))
}

/// The extensions of each NewSessionTicket among `messages`.
fn ticket_extensions(messages: &[(HandshakeType, Vec<u8>)]) -> Vec<Vec<(u16, Vec<u8>)>> {
    messages
        .iter()
        .filter(|(typ, _)| *typ == HandshakeType::NewSessionTicket)
        .map(|(_, body)| {
            let mut body = body.as_slice();
            take(&mut body, 4 + 4); // ticket_lifetime, ticket_age_add
            let nonce_len = take(&mut body, 1)[0] as usize;
            take(&mut body, nonce_len);
            take_u16_prefixed(&mut body);
            extensions(take_u16_prefixed(&mut body))
        })
        .collect()
}

fn signature_algorithms(extensions: &[(u16, Vec<u8>)]) -> Vec<u16> {
    let mut body = extensions
        .iter()
        .find(|(typ, _)| *typ == encoding::Extension::SIGNATURE_ALGORITHMS)
        .map(|(_, body)| body.as_slice())
        .unwrap();
    u16s(take_u16_prefixed(&mut body))
}

/// Every GREASE value among the types of `extensions` and `values`.
fn grease_values(extensions: &[(u16, Vec<u8>)], values: &[u16]) -> Vec<u16> {
    extensions
        .iter()
        .map(|(typ, _)| *typ)
        .chain(values.iter().copied())
        .filter(|v| is_grease(*v))
        .collect()
}

/// The positions of a ClientHello that may carry RFC 8701 GREASE values,
/// read from the encoding so unknown values are kept.
#[derive(Debug)]
struct ClientHelloView {
    cipher_suites: Vec<u16>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl ClientHelloView {
    /// Reads the ClientHello in `flight`, skipping a ChangeCipherSpec record.
    fn from_flight(flight: &[u8]) -> Self {
        let messages = handshake_messages(flight);
        let (_, mut rd) = messages
            .iter()
            .find(|(typ, _)| *typ == HandshakeType::ClientHello)
            .map(|(typ, body)| (typ, body.as_slice()))
            .unwrap();

        take(&mut rd, 2 + 32); // legacy_version, random
        let session_id_len = take(&mut rd, 1)[0] as usize;
        take(&mut rd, session_id_len);
        let cipher_suites = u16s(take_u16_prefixed(&mut rd));
        let compression_len = take(&mut rd, 1)[0] as usize;
        take(&mut rd, compression_len);

        Self {
            cipher_suites,
            extensions: extensions(take_u16_prefixed(&mut rd)),
        }
    }

    fn extension(&self, typ: u16) -> &[u8] {
        &self
            .extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .unwrap()
            .1
    }

    fn supported_groups(&self) -> Vec<u16> {
        let mut body = self.extension(encoding::Extension::ELLIPTIC_CURVES);
        u16s(take_u16_prefixed(&mut body))
    }

    fn signature_algorithms(&self) -> Vec<u16> {
        let mut body = self.extension(encoding::Extension::SIGNATURE_ALGORITHMS);
        u16s(take_u16_prefixed(&mut body))
    }

    /// The group and key length of each key share.
    fn key_shares(&self) -> Vec<(u16, usize)> {
        let mut body = self.extension(encoding::Extension::KEY_SHARE);
        let mut list = take_u16_prefixed(&mut body);
        let mut shares = Vec::new();
        while !list.is_empty() {
            let group = u16s(take(&mut list, 2))[0];
            shares.push((group, take_u16_prefixed(&mut list).len()));
        }
        shares
    }

    fn supported_versions(&self) -> Vec<u16> {
        let mut body = self.extension(encoding::Extension::SUPPORTED_VERSIONS);
        let len = take(&mut body, 1)[0] as usize;
        u16s(take(&mut body, len))
    }

    /// Every GREASE value, in any position.
    fn grease_values(&self) -> Vec<u16> {
        let mut values = self.cipher_suites.clone();
        values.extend(
            self.extensions
                .iter()
                .map(|(typ, _)| *typ),
        );
        values.extend(self.supported_groups());
        values.extend(self.signature_algorithms());
        values.extend(
            self.key_shares()
                .iter()
                .map(|(group, _)| *group),
        );
        values.extend(self.supported_versions());
        values.retain(|v| is_grease(*v));
        values
    }
}

/// The type and body of each handshake message in the records of `flight`.
///
/// This expects whole messages in each record, and skips anything after the last
/// one: with the plaintext suite, that is the inner content type of a TLS 1.3 record.
fn handshake_messages(mut flight: &[u8]) -> Vec<(HandshakeType, Vec<u8>)> {
    let mut messages = Vec::new();
    while !flight.is_empty() {
        let typ = ContentType::from(take(&mut flight, 1)[0]);
        take(&mut flight, 2); // legacy_record_version
        let mut fragment = take_u16_prefixed(&mut flight);
        if !matches!(typ, ContentType::Handshake | ContentType::ApplicationData) {
            continue;
        }

        while fragment.len() >= 4 {
            let typ = HandshakeType::from(fragment[0]);
            let len = u32::from_be_bytes([0, fragment[1], fragment[2], fragment[3]]) as usize;
            if fragment.len() < 4 + len {
                break;
            }
            take(&mut fragment, 4);
            messages.push((typ, take(&mut fragment, len).to_vec()));
        }
    }
    messages
}

/// The type and body of each extension in `list`.
fn extensions(mut list: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut extensions = Vec::new();
    while !list.is_empty() {
        let typ = u16s(take(&mut list, 2))[0];
        extensions.push((typ, take_u16_prefixed(&mut list).to_vec()));
    }
    extensions
}

/// One of the sixteen reserved `0x?A?A` values of RFC 8701.
fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn take<'a>(rd: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (head, tail) = rd.split_at(n);
    *rd = tail;
    head
}

fn take_u16_prefixed<'a>(rd: &mut &'a [u8]) -> &'a [u8] {
    let len = u16s(take(rd, 2))[0] as usize;
    take(rd, len)
}

fn u16s(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}
