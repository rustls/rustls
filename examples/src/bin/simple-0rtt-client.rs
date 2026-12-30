//! This is an example client that uses rustls for TLS, and sends early 0-RTT data.
//!
//! Usage:
//!
//! ```
//! cargo r --bin simple-0rtt-client --package rustls-examples [domain name] [port] [path/to/ca.cert]
//! ```
//!
//! You may set the `SSLKEYLOGFILE` env var when using this example to write a
//! log file with key material (insecure) for debugging purposes. See [`rustls::KeyLog`]
//! for more information.
//!
//! Note that `unwrap()` is used to deal with networking errors; this is not something
//! that is sensible outside of example code.

use core::str::FromStr;
use std::env;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, CompletedHandshake, RootCertStore, VecInput};
use rustls_aws_lc_rs::DEFAULT_PROVIDER;
use rustls_util::{Stream, complete_handshake};

fn start_connection(config: &Arc<ClientConfig>, domain_name: &str, port: u16) {
    let server_name = ServerName::try_from(domain_name)
        .expect("invalid DNS name")
        .to_owned();
    let mut output = Vec::new();
    let mut handshake = config
        .connect(server_name)
        .start_handshake(&mut output)
        .unwrap();
    let mut sock = TcpStream::connect(format!("{domain_name}:{port}")).unwrap();
    sock.set_nodelay(true).unwrap();
    let request = format!(
        "GET / HTTP/1.1\r\n\
         Host: {domain_name}\r\n\
         Connection: close\r\n\
         Accept-Encoding: identity\r\n\
         \r\n"
    );

    // If early data is available with this server, then early_data()
    // will yield Some(WriteEarlyData).  Use this to encrypt the
    // request into TLS records right after the ClientHello.
    if let Some(mut early_data) = handshake.early_data() {
        let len = early_data
            .write(request.as_bytes().into(), &mut output)
            .unwrap();
        assert_eq!(len, request.len(), "request exceeds early data limit");
        println!("  * 0-RTT request sent");
    }

    let mut input = VecInput::default();
    let CompletedHandshake {
        mut conn,
        side_outputs,
        ..
    } = complete_handshake(handshake, &mut sock, &mut input, &mut output).unwrap();
    let early_data_accepted = side_outputs.is_early_data_accepted();

    let mut received_plaintext = Vec::new();
    let mut stream = Stream::new(
        &mut input,
        &mut received_plaintext,
        &mut output,
        &mut conn,
        &mut sock,
    );

    // If we didn't send early data, or the server didn't accept it,
    // then send the request as normal.
    if !early_data_accepted {
        stream
            .write_all(request.as_bytes())
            .unwrap();
        println!("  * Normal request sent");
    } else {
        println!("  * 0-RTT data accepted");
    }

    let mut first_response_line = String::new();
    BufReader::new(stream)
        .read_line(&mut first_response_line)
        .unwrap();
    println!("  * Server response: {first_response_line:?}");
}

fn main() {
    tracing_subscriber::fmt::init();

    let mut args = env::args();
    args.next();
    let domain_name = args
        .next()
        .unwrap_or_else(|| "jbp.io".to_owned());
    let port = args
        .next()
        .map(|port| u16::from_str(&port).expect("invalid port"))
        .unwrap_or(443);

    let mut root_store = RootCertStore::empty();
    if let Some(cafile) = args.next() {
        root_store.add_parsable_certificates(
            CertificateDer::pem_file_iter(cafile)
                .expect("Cannot open CA file")
                .map(|result| result.unwrap()),
        );
    } else {
        root_store.extend(
            webpki_roots::TLS_SERVER_ROOTS
                .iter()
                .cloned(),
        )
    }

    let mut config = ClientConfig::builder(Arc::new(DEFAULT_PROVIDER))
        .with_root_certificates(root_store)
        .with_no_client_auth()
        .unwrap();

    // Allow using SSLKEYLOGFILE in debug builds.
    #[cfg(debug_assertions)]
    {
        config.key_log = Arc::new(rustls_util::KeyLogFile::new());
    }

    // Enable early data.
    config.enable_early_data = true;
    let config = Arc::new(config);

    // Do two connections. The first will be a normal request, the
    // second will use early data if the server supports it.

    println!("* Sending first request:");
    start_connection(&config, &domain_name, port);
    println!("* Sending second request:");
    start_connection(&config, &domain_name, port);
}
