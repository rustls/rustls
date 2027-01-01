//! Tests of the environment-based key log configuration in a dedicated child
//! process. The parent sets the child's environment before it starts, so these
//! tests do not mutate the environment of a running, multi-threaded process.
//!
//! These tests use local, synthetic protocol handshakes only. The parent
//! verifies that the isolated log is nonempty and removes it without reading it.

#![allow(clippy::duplicate_mod)]

use std::sync::Arc;

use rustls_test::{MultiTest, make_pair_for_arc_configs, transfer};
use rustls_util::KeyLogFile;

use super::{provider, with_key_log_file};

#[test]
fn exercise_key_log_file_for_client() {
    with_key_log_file(module_path!(), "exercise_key_log_file_for_client", || {
        for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
            let mut client_config = Arc::unwrap_or_clone(client_config);
            client_config.key_log = Arc::new(KeyLogFile::new());
            let client_config = Arc::new(client_config);

            let (mut client, mut server, mut buf) =
                make_pair_for_arc_configs(&client_config, &server_config);

            buf.handshake(&mut client, &mut server);
            client
                .write(b"hello".into(), &mut buf.client_output)
                .unwrap();
            transfer(&mut buf.client_output, &mut buf.server_input);
            server
                .read_tls(&mut buf.server_input, &mut buf.server_output)
                .handle_all(&mut Vec::new())
                .unwrap();
        }
    })
}

#[test]
fn exercise_key_log_file_for_server() {
    with_key_log_file(module_path!(), "exercise_key_log_file_for_server", || {
        for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
            let mut server_config = Arc::unwrap_or_clone(server_config);
            server_config.key_log = Arc::new(KeyLogFile::new());
            let server_config = Arc::new(server_config);

            let (mut client, mut server, mut buf) =
                make_pair_for_arc_configs(&client_config, &server_config);

            buf.handshake(&mut client, &mut server);
            client
                .write(b"hello".into(), &mut buf.client_output)
                .unwrap();
            transfer(&mut buf.client_output, &mut buf.server_input);
            server
                .read_tls(&mut buf.server_input, &mut buf.server_output)
                .handle_all(&mut Vec::new())
                .unwrap();
        }
    })
}
