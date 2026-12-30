#![no_main]
#[macro_use]
extern crate libfuzzer_sys;
extern crate rustls;

use std::io;
use std::sync::Arc;

use rustls::client::ClientHandshake;
use rustls::{ClientConfig, ClientSide, Connection, Tcp, VecInput};

fuzz_target!(|data: &[u8]| {
    let config = Arc::new(
        ClientConfig::builder(rustls_fuzzing_provider::PROVIDER.into())
            .dangerous()
            .with_custom_certificate_verifier(rustls_fuzzing_provider::server_verifier())
            .with_no_client_auth()
            .unwrap(),
    );
    let hostname = "localhost".try_into().unwrap();
    let mut client = config
        .connect(hostname)
        .start_handshake(&mut Vec::new())
        .unwrap();

    let mut stream = io::Cursor::new(data);
    let mut input = VecInput::default();
    let mut output = Vec::new();
    loop {
        let rd = input.read(&mut stream).unwrap_or(0);

        let next = match client.process(&mut input, &mut output) {
            Ok(ClientHandshake::VerifyServerIdentity(verify)) => verify.with_config(&mut output),
            other => other,
        };

        client = match next {
            Ok(ClientHandshake::NeedsInput(next)) => next,
            Ok(ClientHandshake::Complete(done)) => {
                service_connection(&mut stream, &mut input, done.conn);
                break;
            }
            Ok(_) | Err(_) => break,
        };

        if rd == 0 {
            break;
        }
    }
});

fn service_connection(
    stream: &mut dyn io::Read,
    input: &mut VecInput,
    mut client: Connection<ClientSide, Tcp>,
) {
    loop {
        if client
            .read_tls(input, &mut Vec::new())
            .handle_all(&mut Vec::new())
            .is_err()
        {
            break;
        }

        if matches!(input.read(stream), Ok(0) | Err(_)) {
            break;
        }
    }
}
