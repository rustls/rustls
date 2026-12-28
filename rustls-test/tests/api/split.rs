#![allow(
    clippy::disallowed_types,
    clippy::duplicate_mod,
    clippy::std_instead_of_core
)]

use std::io::Cursor;

use pki_types::DnsName;
use rustls::client::EchStatus;
use rustls::crypto::cipher::OutboundPlain;
use rustls::error::{AlertDescription, ApiMisuse, InvalidMessage};
use rustls::server::ServerSide;
use rustls::split::{ReceiveTraffic, ReceiveTrafficState, SplitConnection};
use rustls::{Error, SideData, SliceInput};
use rustls_test::{
    KeyType, make_client_config, make_pair, make_pair_for_configs, make_server_config, transfer,
};

#[test]
fn split_pairwise() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let client_split = client.split().unwrap();
    println!("{client_split:?}");

    let SplitConnection {
        send: mut client_send,
        receive: mut client_recv,
        outputs: mut client_outputs,
        side_outputs: client_side_outputs,
    } = client_split;
    let SplitConnection {
        send: mut server_send,
        receive: mut server_recv,
        outputs: mut server_outputs,
        side_outputs: server_side_outputs,
    } = server.split().unwrap();

    println!("{client_side_outputs:?}");
    println!("{server_side_outputs:?}");

    assert_eq!(
        client_outputs.alpn_protocol(),
        server_outputs.alpn_protocol()
    );
    assert_eq!(
        client_outputs.handshake_kind(),
        server_outputs.handshake_kind()
    );
    assert_eq!(
        client_outputs.protocol_version(),
        server_outputs.protocol_version()
    );
    assert_eq!(
        client_outputs.negotiated_cipher_suite(),
        server_outputs.negotiated_cipher_suite()
    );
    assert_eq!(
        client_outputs
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
        server_outputs
            .negotiated_key_exchange_group()
            .map(|kxg| kxg.name()),
    );
    assert_eq!(
        client_outputs
            .exporter()
            .unwrap()
            .derive(b"label", Some(b"context"), [0u8; 32])
            .unwrap(),
        server_outputs
            .exporter()
            .unwrap()
            .derive(b"label", Some(b"context"), [0u8; 32])
            .unwrap(),
    );
    assert_eq!(
        client_outputs.exporter().unwrap_err(),
        ApiMisuse::ExporterNotAvailable.into()
    );
    assert_eq!(
        server_outputs.exporter().unwrap_err(),
        ApiMisuse::ExporterNotAvailable.into()
    );

    assert_eq!(client_side_outputs.ech_status(), EchStatus::NotOffered);
    assert!(!client_side_outputs.is_early_data_accepted());

    assert_eq!(server_side_outputs.received_resumption_data(), None);
    assert_eq!(
        server_side_outputs.server_name(),
        Some(&DnsName::try_from("localhost").unwrap())
    );

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    server_send
        .write(b"server to client".as_slice().into(), &mut flight)
        .unwrap();
    client_recv = check_receive_all(
        client_recv,
        flight,
        ExpectData {
            expected: b"server to client",
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    client_send.close(&mut flight).unwrap();
    check_receive_all(server_recv, flight, ExpectCloseNotify);
    let mut flight = Vec::new();
    server_send.close(&mut flight).unwrap();
    check_receive_all(client_recv, flight, ExpectCloseNotify);
}

#[test]
fn split_sender_refuses_data_after_close_notify() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    client
        .send_close_notify(&mut buf.client_output)
        .unwrap();
    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();

    let mut flight = Vec::new();
    assert_eq!(
        client_send.write(b"data".as_slice().into(), &mut flight),
        Err(ApiMisuse::WriteAfterSendPathClosed.into())
    );
    assert!(flight.is_empty());

    // Flushing pending data is still possible.
    client_send
        .write(OutboundPlain::new_empty(), &mut flight)
        .unwrap();
}

#[test]
fn split_incremental() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        receive: _,
        outputs: _,
        side_outputs: _,
    } = client.split().unwrap();
    let SplitConnection {
        send: _,
        receive: mut server_recv,
        outputs: _,
        side_outputs: _,
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();

    // messages are not consumed until they are fully provided.
    for ll in 1..flight.len() - 1 {
        let (_, cont_recv) = check_receive(server_recv, flight[..ll].to_vec(), ExpectReadMore);
        server_recv = cont_recv.unwrap();
    }

    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
}

#[test]
fn split_client_tickets_received() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    assert_eq!(
        client
            .split()
            .unwrap()
            .receive
            .tls13_tickets_received(),
        2
    );
}

#[test]
fn split_fails_during_handshake() {
    let (client, server, _) = make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    assert_eq!(
        client.split().err(),
        Some(Error::ApiMisuse(ApiMisuse::SplitDuringHandshake))
    );
    assert_eq!(
        server.split().err(),
        Some(Error::ApiMisuse(ApiMisuse::SplitDuringHandshake))
    );
}

#[test]
fn key_update() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        receive: client_recv,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        send: mut server_send,
        receive: mut server_recv,
        ..
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectFlushSender {
            then: ExpectReadMore,
        },
    )
    .unwrap();

    let mut flight = Vec::new();
    server_send
        .write(b"server to client".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        client_recv,
        flight,
        ExpectData {
            expected: b"server to client",
            then: ExpectReadMore,
        },
    );

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
}

#[test]
fn key_update_alongside_data() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        receive: server_recv,
        ..
    } = server.split().unwrap();

    // arrange a flight that contains a key-update followed by application data.
    // both the application data and `FlushSender` should be emitted.
    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectFlushSender {
                then: ExpectReadMore,
            },
        },
    );
}

#[test]
fn close_alongside_data() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        receive: server_recv,
        ..
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .write(b"client to server".as_slice().into(), &mut flight)
        .unwrap();
    client_send.close(&mut flight).unwrap();
    flight.extend(b"rubbish");

    // receive of appdata does not consume subsequent data
    let (flight, server_recv) = check_receive(
        server_recv,
        flight,
        ExpectData {
            expected: b"client to server",
            then: ExpectReadMore,
        },
    );
    // receive of close_notify also consumes and ignores remainder of buffer
    check_receive_all(server_recv.unwrap(), flight, ExpectCloseNotify);
}

#[test]
fn read_invalid_data_and_send_alert() {
    let (mut client, mut server, mut buf) =
        make_pair(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    buf.handshake(&mut client, &mut server);

    let SplitConnection { send, receive, .. } = client.split().unwrap();

    let err = receive
        .read(&mut SliceInput::new(&mut [0u8; 5]))
        .err()
        .unwrap();
    assert_eq!(
        err,
        Error::InvalidMessage(InvalidMessage::InvalidContentType)
    );

    buf.client_output.clear();
    send.close(&mut buf.client_output)
        .unwrap();

    buf.server_input
        .read(&mut Cursor::new(&mut buf.client_output))
        .unwrap();
    assert_eq!(
        server
            .read_tls(&mut buf.server_input, &mut buf.server_output)
            .handle_all(&mut Vec::new())
            .err(),
        Some(Error::AlertReceived(AlertDescription::DecodeError))
    );
}

#[test]
fn kernel_conversion_fails_with_pending_send_data() {
    // converting with a queued key-update response is refused: it would be
    // discarded, having already consumed a send sequence number
    let conn = split_server_with_queued_key_update();
    assert_eq!(
        conn.dangerous_into_kernel_connection()
            .err(),
        Some(ApiMisuse::KernelConnectionWithPendingSendData.into())
    );

    // flushing the send half first makes conversion possible
    let SplitConnection {
        send: mut server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    } = split_server_with_queued_key_update();
    let mut flight = Vec::new();
    server_send
        .write(OutboundPlain::new_empty(), &mut flight)
        .unwrap();
    assert!(!flight.is_empty());
    SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    }
    .dangerous_into_kernel_connection()
    .unwrap();
}

/// Handshake a pair, then deliver a `key_update` request to the server's
/// receive half.
///
/// This queues an encrypted response on the server's send half, awaiting the
/// next send-side operation.
fn split_server_with_queued_key_update() -> SplitConnection<ServerSide> {
    let mut server_config =
        make_server_config(KeyType::default(), &super::provider::DEFAULT_PROVIDER);
    server_config.enable_secret_extraction = true;
    let (mut client, mut server, mut buf) = make_pair_for_configs(
        make_client_config(KeyType::default(), &super::provider::DEFAULT_PROVIDER),
        server_config,
    );
    buf.handshake(&mut client, &mut server);

    let SplitConnection {
        send: mut client_send,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    } = server.split().unwrap();

    let mut flight = Vec::new();
    client_send
        .refresh_traffic_keys(&mut flight)
        .unwrap();
    let server_recv = check_receive_all(
        server_recv,
        flight,
        ExpectFlushSender {
            then: ExpectReadMore,
        },
    )
    .unwrap();

    SplitConnection {
        send: server_send,
        receive: server_recv,
        outputs: server_outputs,
        side_outputs,
    }
}

#[test]
fn split_fragmented_post_handshake_message() {
    let provider = &super::provider::DEFAULT_PROVIDER;
    let client_config = make_client_config(KeyType::default(), provider);
    let mut server_config = make_server_config(KeyType::default(), provider);
    server_config.max_fragment_size = Some(32);

    let (mut client, mut server, mut buf) = make_pair_for_configs(client_config, server_config);
    while client.is_handshaking() {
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
    }
    // Deliver client Finished to server so it emits fragmented NewSessionTickets
    // into `buf.server_output` without feeding them to `client` yet.
    transfer(&mut buf.client_output, &mut buf.server_input);
    server
        .read_tls(&mut buf.server_input, &mut buf.server_output)
        .handle_all(&mut Vec::new())
        .unwrap();
    let tickets = buf.server_output;
    assert!(tickets.len() > 64);

    let SplitConnection {
        receive: mut client_recv,
        ..
    } = client.split().unwrap();
    let SplitConnection {
        send: mut server_send,
        ..
    } = server.split().unwrap();

    // Feed the fragmented NewSessionTicket records one TLS record at a time into
    // a single growing buffer so the second read enters ReceiveTraffic::read with
    // an active deframer.
    let mut pending = Vec::new();
    let mut offset = 0;
    while offset < tickets.len() {
        let record_len = 5 + usize::from(u16::from_be_bytes([
            tickets[offset + 3],
            tickets[offset + 4],
        ]));
        pending.extend_from_slice(&tickets[offset..offset + record_len]);
        offset += record_len;
        let (rest, next_recv) = check_receive(client_recv, pending, ExpectReadMore);
        pending = rest;
        client_recv = next_recv.unwrap();
    }
    assert!(pending.is_empty());

    let mut flight = Vec::new();
    server_send
        .write(b"ok".as_slice().into(), &mut flight)
        .unwrap();
    check_receive_all(
        client_recv,
        flight,
        ExpectData {
            expected: b"ok",
            then: ExpectReadMore,
        },
    )
    .unwrap();
}

#[track_caller]
fn check_receive<Side: SideData>(
    recv: ReceiveTraffic<Side>,
    mut chunk: Vec<u8>,
    mut consume_state: impl ConsumeReceiveState,
) -> (Vec<u8>, Option<ReceiveTraffic<Side>>) {
    let mut inp = SliceInput::new(&mut chunk);
    let recv = consume_state.consume(dbg!(recv.read(&mut inp).unwrap()));
    let used = inp.into_used();
    chunk.drain(..used);
    (chunk, recv)
}

#[track_caller]
fn check_receive_all<Side: SideData>(
    recv: ReceiveTraffic<Side>,
    mut chunk: Vec<u8>,
    mut consume_state: impl ConsumeReceiveState,
) -> Option<ReceiveTraffic<Side>> {
    let mut inp = SliceInput::new(&mut chunk);
    let recv = consume_state.consume(dbg!(recv.read(&mut inp).unwrap()));
    assert_eq!(inp.into_used(), chunk.len());
    recv
}

trait ConsumeReceiveState {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>>;
}

struct ExpectData<'a, T: ConsumeReceiveState> {
    expected: &'a [u8],
    then: T,
}

impl<T: ConsumeReceiveState> ConsumeReceiveState for ExpectData<'_, T> {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::Available(mut received) => {
                assert_eq!(received.data(), self.expected);
                self.then.consume(received.into_next())
            }
            other => panic!("unexpected state for ExpectData: got {other:?}"),
        }
    }
}

struct ExpectFlushSender<T: ConsumeReceiveState> {
    then: T,
}

impl<T: ConsumeReceiveState> ConsumeReceiveState for ExpectFlushSender<T> {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::FlushSender(service_sender) => self
                .then
                .consume(service_sender.into_next()),
            other => panic!("unexpected state for ExpectFlushSender: got {other:?}"),
        }
    }
}

struct ExpectReadMore;

impl ConsumeReceiveState for ExpectReadMore {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::ReadMore(receive_traffic) => Some(receive_traffic),
            other => panic!("unexpected state for ExpectReadMore: got {other:?}"),
        }
    }
}

struct ExpectCloseNotify;

impl ConsumeReceiveState for ExpectCloseNotify {
    fn consume<'a, Side: SideData>(
        &mut self,
        state: ReceiveTrafficState<'a, Side>,
    ) -> Option<ReceiveTraffic<Side>> {
        match state {
            ReceiveTrafficState::CloseNotify => None,
            other => panic!("unexpected state for ExpectCloseNotify: got {other:?}"),
        }
    }
}
