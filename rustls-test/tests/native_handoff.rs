//! Synthetic loopback service for the native server handoff.
//! All certificate fixtures come from rustls-test.

#![cfg(all(target_os = "linux", not(feature = "fips")))]
#![forbid(unsafe_code)]

use core::time::Duration;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Instant;

use aws_lc_rs::digest::{SHA256, digest};
use rustls::crypto::{CertificateIdentity, CryptoProvider, Identity};
use rustls::pki_types::{DnsName, ServerName};
use rustls::server::handoff::{Error, Grant, Profile, Server, Worker};
use rustls::{ClientConfig, ClientSide, ServerConfig};
use rustls_aws_lc_rs::{DEFAULT_TLS13_PROVIDER, cipher_suite};
use rustls_test::{
    KeyType, make_client_config_with_auth, make_server_config,
    make_server_config_with_mandatory_client_auth,
};
use rustls_util::StreamOwned;

#[path = "native_handoff/workers.rs"]
mod workers;

const APPLICATION: KeyType = KeyType::EcdsaP256;
const CONTROL: KeyType = KeyType::Rsa2048;
const POLICY: [u8; 32] = [29; 32];
const TIMEOUT: Duration = Duration::from_secs(10);
type Client = StreamOwned<ClientSide, TcpStream>;

fn chain<'a>(identity: &'a Identity<'static>) -> &'a CertificateIdentity<'static> {
    let Identity::X509(chain) = identity else {
        panic!("expected X.509 test certificate")
    };
    chain
}

fn hash(data: &[u8]) -> [u8; 32] {
    digest(&SHA256, data)
        .as_ref()
        .try_into()
        .expect("SHA-256")
}

fn provider() -> CryptoProvider {
    CryptoProvider {
        tls13_cipher_suites: vec![cipher_suite::TLS13_AES_128_GCM_SHA256].into(),
        ..DEFAULT_TLS13_PROVIDER
    }
}

fn config(identity: KeyType) -> ServerConfig {
    let mut config = make_server_config_with_mandatory_client_auth(identity, &provider());
    config.alpn_protocols = vec![b"demo".into()];
    config
}

fn client_config(identity: KeyType) -> ClientConfig {
    let mut config = make_client_config_with_auth(identity, &provider());
    config.alpn_protocols = vec![b"demo".into()];
    config
}

fn profile(config: ServerConfig) -> Result<Profile, Error> {
    Profile::new(config, DnsName::try_from("localhost").expect("DNS"), POLICY)
}

fn loopback() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let socket = TcpStream::connect(listener.local_addr().expect("local")).expect("connect");
    let (server, _) = listener.accept().expect("accept");
    for tcp in [&server, &socket] {
        tcp.set_read_timeout(Some(TIMEOUT))
            .expect("read timeout");
        tcp.set_write_timeout(Some(TIMEOUT))
            .expect("write timeout");
        tcp.set_nodelay(true).expect("nodelay");
    }
    (socket, server)
}

fn sockets() -> (Client, TcpStream) {
    let (socket, server) = loopback();
    let mut output = Vec::new();
    let client = Arc::new(client_config(APPLICATION))
        .connect(ServerName::try_from("localhost").expect("name"))
        .build(&mut output)
        .expect("client");
    (StreamOwned::new(client, socket, output), server)
}

fn grant(socket_cookie: u64, operation: [u8; 32], source: Worker, successor: Worker) -> Grant {
    Grant {
        operation,
        policy: POLICY,
        socket_cookie,
        client_sha256: hash(&chain(&APPLICATION.client_identity()).end_entity),
        source,
        successor,
        deadline: Instant::now() + TIMEOUT,
    }
}

fn refuse(server: Server, expected: Error) -> Server {
    let worker = Worker {
        pid: std::process::id(),
        executable_sha256: [0; 32],
        certificate_sha256: [0; 32],
    };
    let (control, _peer) = UnixStream::pair().expect("pair");
    let grant = grant(server.socket_cookie(), [9; 32], worker, worker);
    let Err(failure) = server.prepare(control, config(CONTROL), grant) else {
        panic!("unexpected preparation")
    };
    assert_eq!(failure.reason, expected);
    failure.resume()
}

#[test]
fn refuses_early_data_no_client_auth_extraction_and_other_suites() {
    let mut early = config(APPLICATION);
    early.max_early_data_size = 1024;
    let mut extract = config(APPLICATION);
    extract.enable_secret_extraction = true;
    let mut no_auth = make_server_config(APPLICATION, &provider());
    no_auth.alpn_protocols = vec![b"demo".into()];
    let mut incompatible = make_server_config_with_mandatory_client_auth(
        APPLICATION,
        &CryptoProvider {
            tls13_cipher_suites: vec![cipher_suite::TLS13_AES_256_GCM_SHA384].into(),
            ..DEFAULT_TLS13_PROVIDER
        },
    );
    incompatible.alpn_protocols = vec![b"demo".into()];
    for failed in [early, extract, no_auth, incompatible] {
        assert!(matches!(profile(failed), Err(Error::Profile)));
    }
}

#[test]
fn multiple_suites_refuse_even_when_the_first_is_compatible() {
    let mut wrong =
        make_server_config_with_mandatory_client_auth(APPLICATION, &DEFAULT_TLS13_PROVIDER);
    wrong.alpn_protocols = vec![b"demo".into()];
    assert!(matches!(profile(wrong), Err(Error::Profile)));
}

#[test]
fn busy_refusal_preserves_unread_bytes_and_original_owner() {
    let (mut client, socket) = sockets();
    let server =
        Server::new(profile(config(APPLICATION)).expect("profile"), socket).expect("server");
    let mut server = refuse(server, Error::Busy);
    let client = std::thread::spawn(move || {
        client
            .write_all(b"before")
            .expect("client send");
        client.flush().expect("flush");
        let mut reply = [0; 5];
        client
            .read_exact(&mut reply)
            .expect("client response");
        assert_eq!(&reply, b"after");
    });
    let mut request = [0; 6];
    server
        .read_exact(&mut request[..1])
        .expect("first byte");
    let mut server = refuse(server, Error::Busy);
    server
        .read_exact(&mut request[1..])
        .expect("unread tail");
    assert_eq!(&request, b"before");
    // The socket is now eligible, but an unapproved local process is refused.
    let mut server = refuse(server, Error::Unauthorized);
    server
        .write_all(b"after")
        .expect("source resumes");
    let mut server = refuse(server, Error::Busy);
    server.flush().expect("source flush");
    server
        .send_close_notify()
        .expect("close");
    let _closing = refuse(server, Error::Busy);
    client.join().expect("client");
}

#[test]
fn pending_key_update_stays_with_the_serving_worker() {
    let (mut client, socket) = sockets();
    let mut server =
        Server::new(profile(config(APPLICATION)).expect("profile"), socket).expect("server");
    let peer = std::thread::spawn(move || {
        client
            .write_all(b"a")
            .expect("first request");
        client.flush().expect("request");
        let mut reply = [0];
        client
            .read_exact(&mut reply)
            .expect("first response");
        assert_eq!(&reply, b"b");
        client
            .conn
            .refresh_traffic_keys(&mut client.output)
            .expect("update");
        client
            .write_all(b"c")
            .expect("next request");
        client.flush().expect("request");
        client
            .read_exact(&mut reply)
            .expect("response after update");
        assert_eq!(&reply, b"d");
    });
    let mut request = [0];
    server
        .read_exact(&mut request)
        .expect("first request");
    assert_eq!(&request, b"a");
    server
        .write_all(b"b")
        .expect("first reply");
    server.flush().expect("first flush");
    server
        .read_exact(&mut request)
        .expect("request after update");
    assert_eq!(&request, b"c");
    let mut server = refuse(server, Error::Busy);
    server
        .write_all(b"d")
        .expect("serve after refusal");
    server.flush().expect("reply");
    let _idle = refuse(server, Error::Unauthorized);
    peer.join().expect("peer");
}

#[test]
fn zero_capacity_read_never_waits_for_another_record() {
    let (mut client, socket) = sockets();
    let flags = socket
        .try_clone()
        .expect("socket flags");
    let mut server =
        Server::new(profile(config(APPLICATION)).expect("profile"), socket).expect("server");
    let client = std::thread::spawn(move || {
        client.write_all(b"1").expect("send");
        client.flush().expect("sent");
        let mut reply = [0; 1];
        client
            .read_exact(&mut reply)
            .expect("receive");
        assert_eq!(reply, [b'2']);
    });
    let mut byte = [0; 1];
    server
        .read_exact(&mut byte)
        .expect("first record");
    flags
        .set_nonblocking(true)
        .expect("nonblocking");
    let outcome = server.read(&mut []);
    flags
        .set_nonblocking(false)
        .expect("blocking");
    server.write_all(b"2").expect("reply");
    server.flush().expect("flushed");
    client.join().expect("client");
    assert_eq!(outcome.expect("empty read must complete"), 0);
}

#[test]
fn partial_record_refuses_then_continues_in_order() {
    let (mut client, socket) = sockets();
    let mut server =
        Server::new(profile(config(APPLICATION)).expect("profile"), socket).expect("server");
    let (release, paused) = std::sync::mpsc::channel();
    let client = std::thread::spawn(move || {
        client.write_all(b"1").expect("send");
        client.flush().expect("flush");
        let mut reply = [0; 1];
        client
            .read_exact(&mut reply)
            .expect("ack");
        let mut record = Vec::new();
        client
            .conn
            .write(b"tail".as_slice().into(), &mut record)
            .expect("encode");
        client
            .sock
            .write_all(&record[..3])
            .expect("first part");
        paused
            .recv_timeout(TIMEOUT)
            .expect("release");
        client
            .sock
            .write_all(&record[3..])
            .expect("remainder");
        client
            .read_exact(&mut reply)
            .expect("ack");
        assert_eq!(reply, [b'3']);
    });
    let mut byte = [0; 1];
    server
        .read_exact(&mut byte)
        .expect("first");
    server.write_all(b"2").expect("ack");
    server.flush().expect("flush");
    let mut read = 0;
    while read < 3 {
        let (count, _) = server
            .complete_io()
            .expect("incomplete record");
        assert!(count > 0);
        read += count;
    }
    let mut server = refuse(server, Error::Busy);
    release.send(()).expect("release peer");
    let mut tail = [0; 4];
    server
        .read_exact(&mut tail)
        .expect("complete record");
    assert_eq!(&tail, b"tail");
    server.write_all(b"3").expect("reply");
    server.flush().expect("flush");
    client.join().expect("client");
}

#[test]
fn an_actual_early_offer_excludes_even_a_later_idle_full_handshake() {
    // The same test service previously allowed early data. Give its own client
    // a normal opportunity to offer it during a subsequent connection.
    let mut client = client_config(APPLICATION);
    client.enable_early_data = true;
    let client = client.into();
    let mut previous = config(APPLICATION);
    previous.max_early_data_size = 64;
    let (mut first, mut service, mut buffers) =
        rustls_test::make_pair_for_arc_configs(&client, &previous.into());
    buffers.handshake(&mut first, &mut service);
    drop((first, service));

    let (tcp, accepted) = loopback();
    let mut output = Vec::new();
    let mut client = client
        .connect(ServerName::try_from("localhost").expect("name"))
        .build(&mut output)
        .expect("client");
    client
        .early_data()
        .expect("offer early data")
        .write(b"old".as_slice().into(), &mut output)
        .expect("early");
    let peer = std::thread::spawn(move || {
        let mut stream = StreamOwned::new(client, tcp, output);
        stream
            .write_all(b"new")
            .expect("request");
        stream.flush().expect("flush");
        let mut response = [0; 2];
        stream
            .read_exact(&mut response)
            .expect("response");
        assert_eq!(&response, b"ok");
        assert!(
            !stream
                .conn
                .side()
                .is_early_data_accepted()
        );
    });
    let mut server =
        Server::new(profile(config(APPLICATION)).expect("profile"), accepted).expect("server");
    let mut request = [0; 3];
    server
        .read_exact(&mut request)
        .expect("normal request");
    assert_eq!(&request, b"new");
    assert_eq!(
        server.connection().handshake_kind(),
        Some(rustls::HandshakeKind::Full)
    );
    let mut server = refuse(server, Error::Busy);
    server.write_all(b"ok").expect("reply");
    server.flush().expect("flush");
    peer.join().expect("client");
}
