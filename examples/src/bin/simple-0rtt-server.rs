//! This is an example server that streams 0-RTT early data from the client.
//!
//! Usage: cargo r --bin simple-0rtt-server --package rustls-examples <path/to/cert.pem> <path/to/privatekey.pem>
//!
//! You can test interaction either with simple-0rtt-client or with OpenSSL:
//!
//! `openssl s_client -connect localhost:4443 -sess_out sess.pem`
//!
//! `openssl s_client -connect localhost:4443 -sess_in sess.pem -early_data early.txt`
//!
//!
//! Note that `unwrap()` is used to deal with networking errors; this is not something
//! that is sensible outside of example code.

use core::error::Error as StdError;
use std::env;
use std::net::TcpListener;
use std::sync::Arc;

use rustls::crypto::Identity;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::ServerHandshake;
use rustls::{ServerConfig, VecInput};
use rustls_aws_lc_rs::DEFAULT_PROVIDER;
use rustls_util::{complete_handshake, complete_io};

fn main() -> Result<(), Box<dyn StdError>> {
    let mut args = env::args();
    args.next();
    let cert_file = args
        .next()
        .expect("missing certificate file argument");
    let private_key_file = args
        .next()
        .expect("missing private key file argument");

    let certs = CertificateDer::pem_file_iter(cert_file)
        .expect("cannot open certificate file")
        .map(|cert| cert.unwrap())
        .collect();
    let private_key =
        PrivateKeyDer::from_pem_file(private_key_file).expect("cannot open private key file");

    let mut config = ServerConfig::builder(Arc::new(DEFAULT_PROVIDER))
        .with_no_client_auth()
        .with_single_cert(Arc::new(Identity::from_cert_chain(certs)?), private_key)?;
    config.max_early_data_size = 1000;
    let config = Arc::new(config);

    let listener = TcpListener::bind(format!("[::]:{}", 4443)).unwrap();

    loop {
        let (mut stream, _) = listener.accept()?;

        println!("Accepting connection");

        let mut input = VecInput::default();
        let mut output = Vec::new();
        let mut did_early_data = false;
        let mut handshake = ServerHandshake::start();
        let mut conn = loop {
            let mut next = complete_handshake(handshake, &mut stream, &mut input, &mut output)?;
            if let ServerHandshake::Accepted(accepted) = next {
                next = accepted.choose_config(config.clone(), &mut output)?;
            }

            handshake = match next {
                ServerHandshake::NeedsInput(handshake) => handshake,
                ServerHandshake::EarlyData(early_data) => {
                    if !did_early_data {
                        println!("Receiving early data from client");
                        did_early_data = true;
                    }

                    let (data, handshake) = early_data.into_next();
                    println!("Early data from client: {data:?}");
                    handshake
                }
                ServerHandshake::Complete(done) => break done.conn,
                state => return Err(format!("unexpected handshake state {state:?}").into()),
            };
        };

        if !did_early_data {
            println!("Did not receive early data from client");
        }

        println!("Handshake complete\n");

        conn.write(b"Hello from the server".into(), &mut output)?;
        conn.send_close_notify(&mut output)?;
        let mut buf = Vec::new();
        complete_io(&mut stream, &mut input, &mut buf, &mut output, &mut conn)?;
    }
}
