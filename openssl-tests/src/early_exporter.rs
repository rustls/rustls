use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::{str, thread};

use openssl::ssl::{SslConnector, SslMethod, SslSession, SslStream};
use rustls::crypto::Identity;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerHandshake;
use rustls::{ServerConfig, VecInput};
use rustls_aws_lc_rs as provider;
use rustls_util::{complete_handshake, complete_io};

use crate::utils::verify_openssl3_available;

#[test]
fn test_early_exporter() {
    verify_openssl3_available();

    // full handshake + one resumption
    const ITERS: usize = 2;

    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = thread::spawn(move || {
        let mut config = ServerConfig::builder(provider::DEFAULT_PROVIDER.into())
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(Identity::from_cert_chain(load_certs()).unwrap()),
                load_private_key(),
            )
            .unwrap();
        config.max_early_data_size = 8192;
        let config = Arc::new(config);

        let mut received_plaintext = Vec::new();
        for _ in 0..ITERS {
            let (mut tcp_stream, _addr) = listener.accept().unwrap();
            let mut input = VecInput::default();
            let mut output = Vec::new();

            // drive the handshake, collecting early data as it arrives
            let mut early_data = Vec::new();
            let mut secret = None;
            let mut handshake = ServerHandshake::start();
            let mut server = loop {
                let mut next =
                    complete_handshake(handshake, &mut tcp_stream, &mut input, &mut output)
                        .unwrap();
                if let ServerHandshake::Accepted(accepted) = next {
                    next = accepted
                        .choose_config(config.clone(), &mut output)
                        .unwrap();
                }

                handshake = match next {
                    ServerHandshake::NeedsInput(handshake) => handshake,
                    ServerHandshake::EarlyData(mut received) => {
                        if secret.is_none() {
                            secret = Some(
                                received
                                    .early_exporter()
                                    .unwrap()
                                    .derive(b"label", Some(b"context"), [0u8; 64])
                                    .unwrap(),
                            );
                        }

                        let (data, handshake) = received.into_next();
                        early_data.extend_from_slice(&data);
                        handshake
                    }
                    ServerHandshake::Complete(done) => break done.conn,
                    state => panic!("unexpected handshake state {state:?}"),
                };
            };

            let message = match secret {
                Some(secret) => {
                    let mut buf = b"early data: ".to_vec();
                    buf.extend_from_slice(&early_data);
                    buf.push(b'\n');
                    buf.extend_from_slice(b"exported: ");
                    buf.extend_from_slice(format!("{:02x?}", secret).as_bytes());
                    buf.push(b'\n');
                    buf
                }
                None => b"no early data\n".to_vec(),
            };

            server
                .write((&message).into(), &mut output)
                .unwrap();
            server
                .send_close_notify(&mut output)
                .unwrap();

            complete_io(
                &mut tcp_stream,
                &mut input,
                &mut received_plaintext,
                &mut output,
                &mut server,
            )
            .unwrap();

            tcp_stream.flush().unwrap();
        }
    });

    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .set_ca_file(CA_PEM_FILE)
        .unwrap();

    let connector = connector.build();

    let mut session: Option<SslSession> = None;
    let mut saw_early_data_at_least_once = false;

    for _iter in 0..ITERS {
        let stream = TcpStream::connect(("localhost", port)).unwrap();

        let mut config = connector.configure().unwrap();
        config.set_connect_state();

        if let Some(sess) = &session {
            unsafe { config.set_session(sess).unwrap() };
        }

        let mut stream = SslStream::new(
            config
                .into_ssl("testserver.com")
                .unwrap(),
            stream,
        )
        .unwrap();
        let _ = stream.write_early_data(b"early hello");

        stream.connect().unwrap();

        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).unwrap();
        let shutdown = stream.get_shutdown();
        assert!(shutdown.contains(openssl::ssl::ShutdownState::RECEIVED));
        let message = String::from_utf8(buf).unwrap();

        let mut secret = [0u8; 64];
        let expected_message = match stream
            .ssl()
            .export_keying_material_early(&mut secret, "label", b"context")
        {
            Ok(_) => {
                saw_early_data_at_least_once = true;
                format!("early data: early hello\nexported: {:02x?}\n", secret)
            }
            Err(_) => "no early data\n".to_string(),
        };

        assert_eq!(expected_message, message);

        let _ = stream.shutdown();

        session = stream
            .ssl()
            .session()
            .map(|sess| sess.to_owned());
    }

    assert!(saw_early_data_at_least_once);
    server_thread.join().unwrap();
}

fn load_certs() -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(CERT_CHAIN_FILE)
        .unwrap()
        .map(|c| c.unwrap())
        .collect()
}

fn load_private_key() -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(PRIV_KEY_FILE).unwrap()
}

const CERT_CHAIN_FILE: &str = "../test-ca/rsa-2048/end.fullchain";
const PRIV_KEY_FILE: &str = "../test-ca/rsa-2048/end.key";
const CA_PEM_FILE: &str = "../test-ca/rsa-2048/ca.cert";
