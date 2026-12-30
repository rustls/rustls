#![no_main]
#[macro_use]
extern crate libfuzzer_sys;
extern crate rustls;

use std::io;
use std::sync::Arc;

use rustls::server::{ChooseConfig, ServerHandshake};
use rustls::{Connection, Error, Handshaking, ServerConfig, ServerSide, Tcp, VecInput};

fuzz_target!(|data: &[u8]| {
    // The first byte used to select an API; skip it to keep the corpus valid.
    if let Some((_, rest)) = data.split_first() {
        fuzz_handshake_api(rest);
    }
});

fn fuzz_handshake_api(data: &[u8]) {
    let mut server = ServerHandshake::start();
    let mut stream = io::Cursor::new(data);
    let mut input = VecInput::default();
    let mut output = vec![];

    loop {
        let rd = input.read(&mut stream).unwrap_or(0);

        let next = match server.process(&mut input, &mut output) {
            Ok(ServerHandshake::Accepted(accepted)) => choose_config(accepted, &mut output),
            other => other,
        };

        server = match next {
            Ok(ServerHandshake::NeedsInput(next)) => next,
            Ok(ServerHandshake::Complete(done)) => {
                service_connection(&mut stream, &mut input, done.conn);
                break;
            }
            // the handshake failed, or reached a state this configuration
            // cannot produce: nothing more to feed it.
            Ok(_) | Err(_) => break,
        };

        if rd == 0 {
            break;
        }
    }
}

fn choose_config(accepted: Handshaking<ChooseConfig, ServerSide, Tcp>, output: &mut Vec<u8>) -> Result<ServerHandshake, Error> {
    accepted.choose_config(
        Arc::new(
            ServerConfig::builder(rustls_fuzzing_provider::PROVIDER.into())
                .with_no_client_auth()
                .with_server_credential_resolver(rustls_fuzzing_provider::server_cert_resolver())
                .unwrap(),
        ),
        output,
    )
}

fn service_connection(
    stream: &mut dyn io::Read,
    input: &mut VecInput,
    mut server: Connection<ServerSide, Tcp>,
) {
    loop {
        if server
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
