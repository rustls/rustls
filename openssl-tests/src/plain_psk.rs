//! Interoperability of plain external PSKs with OpenSSL.
//!
//! OpenSSL's PSK callbacks offer and accept the PSK as-is, without importing it, and
//! derive its binder key with the label "ext binder".  OpenSSL associates such a PSK
//! with SHA-256.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use openssl::ssl::{Ssl, SslContext, SslMethod, SslVersion};
use rustls::crypto::{ExternalPsk, Identity};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig, VecInput};
use rustls_aws_lc_rs as provider;
use rustls_util::Stream;

use crate::utils::verify_openssl3_available;

#[test]
fn rustls_client_with_openssl_server() {
    verify_openssl3_available();

    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = thread::spawn(move || {
        let mut ctx = SslContext::builder(SslMethod::tls_server()).unwrap();
        ctx.set_min_proto_version(Some(SslVersion::TLS1_3))
            .unwrap();
        ctx.set_psk_server_callback(|_, identity, psk| {
            assert_eq!(identity, Some(IDENTITY));
            psk[..KEY.len()].copy_from_slice(KEY);
            Ok(KEY.len())
        });
        let ctx = ctx.build();

        let (tcp_stream, _addr) = listener.accept().unwrap();
        let mut stream = Ssl::new(&ctx)
            .unwrap()
            .accept(tcp_stream)
            .unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.shutdown().unwrap();
    });

    let mut config = ClientConfig::builder(provider::DEFAULT_PROVIDER.into())
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth()
        .unwrap();
    config.external_psks = vec![plain_psk()];

    let mut output = Vec::new();
    let mut conn = Arc::new(config)
        .connect("localhost".try_into().unwrap())
        .build(&mut output)
        .unwrap();
    let mut sock = TcpStream::connect(("localhost", port)).unwrap();
    let (mut input, mut received_plaintext) = (VecInput::default(), Vec::new());
    let mut stream = Stream::new(
        &mut input,
        &mut received_plaintext,
        &mut output,
        &mut conn,
        &mut sock,
    );
    stream.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");

    assert_eq!(
        conn.external_psk().unwrap().identity(),
        IDENTITY,
        "rustls client did not authenticate with the PSK"
    );
    server_thread.join().unwrap();
}

#[test]
fn openssl_client_with_rustls_server() {
    verify_openssl3_available();

    let listener = TcpListener::bind(("localhost", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();

    let server_thread = thread::spawn(move || {
        // The certificate is not used, since the client offers the PSK.
        let mut config = ServerConfig::builder(provider::DEFAULT_PROVIDER.into())
            .with_no_client_auth()
            .with_single_cert(
                Arc::new(
                    Identity::from_cert_chain(
                        CertificateDer::pem_file_iter(CERT_CHAIN_FILE)
                            .unwrap()
                            .map(|c| c.unwrap())
                            .collect(),
                    )
                    .unwrap(),
                ),
                PrivateKeyDer::from_pem_file(PRIV_KEY_FILE).unwrap(),
            )
            .unwrap();
        config.external_psks = vec![plain_psk()];

        let mut conn = rustls::Connection::new(Arc::new(config)).unwrap();
        let (mut sock, _addr) = listener.accept().unwrap();
        let (mut input, mut received_plaintext, mut output) =
            (VecInput::default(), Vec::new(), Vec::new());
        let mut stream = Stream::new(
            &mut input,
            &mut received_plaintext,
            &mut output,
            &mut conn,
            &mut sock,
        );
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        stream.write_all(b"pong").unwrap();
        stream.flush().unwrap();

        assert_eq!(
            conn.external_psk().unwrap().identity(),
            IDENTITY,
            "rustls server did not authenticate with the PSK"
        );
    });

    let mut ctx = SslContext::builder(SslMethod::tls_client()).unwrap();
    ctx.set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    ctx.set_psk_client_callback(|_, _hint, identity, psk| {
        // OpenSSL takes the identity as a NUL-terminated string.
        identity[..IDENTITY.len()].copy_from_slice(IDENTITY);
        identity[IDENTITY.len()] = 0;
        psk[..KEY.len()].copy_from_slice(KEY);
        Ok(KEY.len())
    });
    let ctx = ctx.build();

    let sock = TcpStream::connect(("localhost", port)).unwrap();
    let mut stream = Ssl::new(&ctx)
        .unwrap()
        .connect(sock)
        .unwrap();
    stream.write_all(b"ping").unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"pong");
    assert!(
        stream
            .ssl()
            .peer_certificate()
            .is_none()
    );

    server_thread.join().unwrap();
}

fn plain_psk() -> Arc<ExternalPsk> {
    Arc::new(ExternalPsk::new_plain(IDENTITY.to_vec(), KEY.to_vec()).unwrap())
}

const IDENTITY: &[u8] = b"psk identity";
const KEY: &[u8] = b"0123456789abcdef0123456789abcdef";

const CERT_CHAIN_FILE: &str = "../test-ca/rsa-2048/end.fullchain";
const PRIV_KEY_FILE: &str = "../test-ca/rsa-2048/end.key";
