//! Tests for producing the server's handshake signature outside the library.

#![allow(clippy::disallowed_types, clippy::duplicate_mod)]

#[cfg(feature = "zlib")]
use core::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use pki_types::SubjectPublicKeyInfoDer;
use rustls::client::Resumption;
#[cfg(feature = "zlib")]
use rustls::compress::{CertCompressor, CompressionFailed, CompressionLevel, ZLIB_COMPRESSOR};
use rustls::crypto::{
    Credentials, CryptoProvider, SignatureScheme, Signer, SigningKey, SingleCredential,
};
#[cfg(feature = "zlib")]
use rustls::enums::CertificateCompressionAlgorithm;
use rustls::enums::{ContentType, ProtocolVersion};
use rustls::error::{AlertDescription, CertificateError, Error};
use rustls::server::{ServerHandshake, ServerSide};
use rustls::{
    ClientConfig, ClientSide, Connection, HandshakeKind, ServerConfig, SignHandshake, Tcp, VecInput,
};
use rustls_test::{
    ClientStorage, ErrorFromPeer, HandshakeBuffers, KeyType, MultiTest, encoding,
    make_client_config, make_client_config_with_kx_groups, make_server_config,
    make_server_config_with_kx_groups, server_name, transfer,
};

use super::provider;

#[test]
fn with_config_completes_handshake() {
    for (client_config, server_config, expect) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut hs = Handshake::new(&client_config);
        let ServerHandshake::SignHandshake(sign) = hs.accept(server_config) else {
            panic!("expected SignHandshake");
        };
        assert_eq!(format!("{sign:?}"), "SignHandshake { .. }");
        assert_eq!(sign.identity(), &*expect.key_type.identity());

        match expect.version {
            ProtocolVersion::TLSv1_3 => {
                // RFC 9846 section 4.5.2: 64 spaces, a context string, and the transcript hash
                let message = sign.message();
                assert!(matches!(message.len() - 98, 32 | 48));
                assert_eq!(&message[..64], &[0x20; 64]);
                assert_eq!(&message[64..98], b"TLS 1.3, server CertificateVerify\0");
            }
            _ => {
                // client_random || server_random || params
                assert_eq!(&sign.message()[..32], &hs.client_hello[11..43]);
                assert!(sign.message().len() > 64);
            }
        }

        let server = sign
            .with_config(&mut hs.buf.server_output)
            .unwrap();
        hs.finish(server, |_, _| panic!("already signed"))
            .unwrap();
        assert!(!hs.client.is_handshaking());
    }
}

#[test]
fn external_signature_completes_handshake() {
    let provider = provider::DEFAULT_PROVIDER;
    for (client_config, server_config, expect) in MultiTest::new(provider.clone()) {
        let server_config = hold_key_elsewhere(server_config, expect.key_type, &provider);
        let key = expect.key_type.load_key(&provider);

        let mut hs = Handshake::new(&client_config);
        let server = hs.accept(server_config);
        let server = hs
            .finish(server, |sign, tls| sign_externally(&*key, sign, tls))
            .unwrap();

        assert!(!server.is_handshaking());
        assert!(!hs.client.is_handshaking());
        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    }
}

#[test]
fn client_auth_is_verified_after_signing() {
    let provider = provider::DEFAULT_PROVIDER;
    for (client_config, server_config, expect) in
        MultiTest::new(provider.clone()).require_client_auth()
    {
        let server_config = hold_key_elsewhere(server_config, expect.key_type, &provider);
        let key = expect.key_type.load_key(&provider);

        let mut hs = Handshake::new(&client_config);
        let server = hs.accept(server_config);
        hs.finish(server, |sign, tls| sign_externally(&*key, sign, tls))
            .unwrap();

        assert_eq!(
            hs.trace,
            [
                "SignHandshake",
                "NeedsInput",
                "VerifyClientIdentity",
                "NeedsInput",
                "Complete"
            ]
        );
    }
}

#[test]
fn configured_signer_error_is_fatal() {
    let provider = provider::DEFAULT_PROVIDER;
    for (client_config, server_config, expect) in MultiTest::new(provider.clone()) {
        let server_config = hold_key_elsewhere(server_config, expect.key_type, &provider);

        // via `SignHandshake::with_config()`
        let mut hs = Handshake::new(&client_config);
        let ServerHandshake::SignHandshake(sign) = hs.accept(server_config.clone()) else {
            panic!("expected SignHandshake");
        };
        let err = sign
            .with_config(&mut hs.buf.server_output)
            .unwrap_err();
        assert_eq!(err, Error::General("key is held elsewhere".into()));
        assert_eq!(
            hs.client_error(),
            Error::AlertReceived(AlertDescription::GeneralError)
        );

        // via a buffered `Connection`
        let mut hs = Handshake::new(&client_config);
        let mut server = Connection::new(server_config).unwrap();
        transfer(&mut hs.buf.client_output, &mut hs.buf.server_input);
        let err = server
            .read_tls(&mut hs.buf.server_input, &mut hs.buf.server_output)
            .handle_all(&mut Vec::new())
            .unwrap_err();
        assert_eq!(err, Error::General("key is held elsewhere".into()));
        assert_eq!(
            hs.client_error(),
            Error::AlertReceived(AlertDescription::GeneralError)
        );
    }
}

#[test]
fn external_signing_error_sends_alert() {
    for (client_config, server_config, expect) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut hs = Handshake::new(&client_config);
        let ServerHandshake::SignHandshake(sign) = hs.accept(server_config) else {
            panic!("expected SignHandshake");
        };

        let mut alert = Vec::new();
        let err = sign
            .continue_with(Err(CertificateError::Expired.into()), &mut alert)
            .unwrap_err();
        assert_eq!(err, CertificateError::Expired.into());

        // TLS1.3 alerts are encrypted by this point
        if expect.version == ProtocolVersion::TLSv1_2 {
            assert_eq!(
                alert,
                encoding::alert(AlertDescription::CertificateExpired, &[])
            );
        }

        hs.buf.server_output.extend(alert);
        assert_eq!(
            hs.client_error(),
            Error::AlertReceived(AlertDescription::CertificateExpired)
        );
    }
}

#[test]
fn bad_signature_is_rejected_by_client() {
    for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut hs = Handshake::new(&client_config);
        let ServerHandshake::SignHandshake(sign) = hs.accept(server_config) else {
            panic!("expected SignHandshake");
        };

        // the library does not look at the signature; the peer does
        let ServerHandshake::NeedsInput(server) = sign
            .continue_with(Ok(vec![0x55; 64]), &mut hs.buf.server_output)
            .unwrap()
        else {
            panic!("expected NeedsInput");
        };

        assert_eq!(
            hs.client_error(),
            Error::InvalidCertificate(CertificateError::BadSignature)
        );

        let err = server
            .process(&mut hs.buf.server_input, &mut hs.buf.server_output)
            .unwrap_err();
        assert!(matches!(err, Error::AlertReceived(_)), "{err:?}");
    }
}

#[test]
fn resumption_does_not_sign() {
    for (client_config, server_config, _) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut hs = Handshake::new(&client_config);
        let server = hs.accept(server_config.clone());
        hs.finish(server, |sign, tls| sign.with_config(tls))
            .unwrap();
        assert_eq!(hs.trace[0], "SignHandshake");

        let mut hs = Handshake::new(&client_config);
        let server = hs.accept(server_config);
        let server = hs
            .finish(server, |_, _| panic!("resumed handshakes are not signed"))
            .unwrap();

        assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
        assert_eq!(hs.client.handshake_kind(), Some(HandshakeKind::Resumed));
        assert!(!hs.trace.contains(&"SignHandshake"));
    }
}

#[test]
fn hello_retry_request_signs_after_second_client_hello() {
    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let client_config = Arc::new(make_client_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::SECP384R1, provider::kx_group::X25519],
        &provider,
    ));
    let server_config = Arc::new(make_server_config_with_kx_groups(
        KeyType::default(),
        vec![provider::kx_group::X25519],
        &provider,
    ));

    let mut hs = Handshake::new(&client_config);
    let server = hs.accept(server_config);
    assert_eq!(hs.trace, ["NeedsInput"]);

    let server = hs
        .finish(server, |sign, tls| sign.with_config(tls))
        .unwrap();
    assert_eq!(
        server.handshake_kind(),
        Some(HandshakeKind::FullWithHelloRetryRequest)
    );
    assert_eq!(
        hs.trace,
        ["NeedsInput", "SignHandshake", "NeedsInput", "Complete"]
    );
}

#[test]
fn rejected_early_data_is_skipped_across_signing() {
    let kt = KeyType::default();
    let provider = provider::DEFAULT_TLS13_PROVIDER;

    let mut client_config = make_client_config(kt, &provider);
    client_config.enable_early_data = true;
    client_config.resumption = Resumption::store(Arc::new(ClientStorage::new()));
    let client_config = Arc::new(client_config);

    let early_data_server = || {
        let mut server_config = make_server_config(kt, &provider);
        server_config.max_early_data_size = 1234;
        Arc::new(server_config)
    };

    // the client learns a session from one server ...
    let mut hs = Handshake::new(&client_config);
    let server = hs.accept(early_data_server());
    hs.finish(server, |sign, tls| sign.with_config(tls))
        .unwrap();

    // ... and offers it to another, which does not know it: this is a full handshake
    // but the client has sent early data anyway
    let mut hs = Handshake::new(&client_config);
    assert_eq!(
        hs.client
            .early_data()
            .unwrap()
            .write(b"early".into(), &mut hs.buf.client_output)
            .unwrap(),
        5
    );

    let server = hs.accept(early_data_server());
    assert_eq!(hs.trace, ["SignHandshake"]);
    let server = hs
        .finish(server, |sign, tls| sign.with_config(tls))
        .unwrap();

    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Full));
    assert!(
        !hs.client
            .side()
            .is_early_data_accepted()
    );
    assert!(hs.early_data.is_empty());
}

#[test]
fn flights_are_packed_as_in_buffered_path() {
    for (client_config, server_config, expect) in MultiTest::new(provider::DEFAULT_PROVIDER) {
        let mut hs = Handshake::new(&client_config);
        let client_hello = hs.client_hello.clone();
        let ServerHandshake::SignHandshake(sign) = hs.accept(server_config.clone()) else {
            panic!("expected SignHandshake");
        };
        sign.with_config(&mut hs.buf.server_output)
            .unwrap();

        let mut buffered = Connection::new(server_config).unwrap();
        let mut input = VecInput::default();
        let mut buffered_output = Vec::new();
        transfer(&mut client_hello.clone(), &mut input);
        buffered
            .read_tls(&mut input, &mut buffered_output)
            .handle_all(&mut Vec::new())
            .unwrap();

        let content_types = record_content_types(&hs.buf.server_output);
        assert_eq!(content_types, record_content_types(&buffered_output));
        match expect.version {
            // ServerHello, compatibility ChangeCipherSpec, then the whole encrypted flight
            ProtocolVersion::TLSv1_3 => assert_eq!(
                content_types,
                [
                    ContentType::Handshake,
                    ContentType::ChangeCipherSpec,
                    ContentType::ApplicationData
                ]
            ),
            // ServerHello up to ServerHelloDone
            _ => assert_eq!(content_types, [ContentType::Handshake]),
        }
    }
}

#[cfg(feature = "zlib")]
#[test]
fn compressed_certificate_is_cached_across_signing() {
    static COMPRESS_COUNT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug)]
    struct CountingCompressor;

    impl CertCompressor for CountingCompressor {
        fn compress(
            &self,
            input: Vec<u8>,
            level: CompressionLevel,
        ) -> Result<Vec<u8>, CompressionFailed> {
            COMPRESS_COUNT.fetch_add(1, Ordering::SeqCst);
            ZLIB_COMPRESSOR.compress(input, level)
        }

        fn algorithm(&self) -> CertificateCompressionAlgorithm {
            CertificateCompressionAlgorithm::Zlib
        }
    }

    let provider = provider::DEFAULT_TLS13_PROVIDER;
    let mut server_config = make_server_config(KeyType::default(), &provider);
    server_config.cert_compressors = vec![&CountingCompressor];
    let server_config = Arc::new(server_config);

    let mut client_config = make_client_config(KeyType::default(), &provider);
    client_config.resumption = Resumption::disabled();
    let client_config = Arc::new(client_config);

    for _ in 0..3 {
        let mut hs = Handshake::new(&client_config);
        let server = hs.accept(server_config.clone());
        hs.finish(server, |sign, tls| sign.with_config(tls))
            .unwrap();
        assert_eq!(hs.trace[0], "SignHandshake");
    }

    assert_eq!(COMPRESS_COUNT.load(Ordering::SeqCst), 1);
}

/// A client talking to a server that is driven via `ServerHandshake`.
struct Handshake {
    client: Connection<ClientSide, Tcp>,
    client_hello: Vec<u8>,
    buf: HandshakeBuffers,
    early_data: Vec<u8>,

    /// The names of the server states reached, in order.
    trace: Vec<&'static str>,
}

impl Handshake {
    fn new(client_config: &Arc<ClientConfig>) -> Self {
        let mut buf = HandshakeBuffers::default();
        let client = client_config
            .connect(server_name("localhost"))
            .build(&mut buf.client_output)
            .unwrap();

        Self {
            client,
            client_hello: buf.client_output.clone(),
            buf,
            early_data: Vec::new(),
            trace: Vec::new(),
        }
    }

    /// Process what the client has sent so far, and choose `server_config`.
    fn accept(&mut self, server_config: Arc<ServerConfig>) -> ServerHandshake {
        transfer(&mut self.buf.client_output, &mut self.buf.server_input);
        let ServerHandshake::Accepted(accepted) = ServerHandshake::start()
            .process(&mut self.buf.server_input, &mut self.buf.server_output)
            .unwrap()
        else {
            panic!("expected Accepted");
        };

        let server = accepted
            .choose_config(server_config, &mut self.buf.server_output)
            .unwrap();
        self.trace.push(state_name(&server));
        server
    }

    /// Run the server to completion, calling `sign` in each `SignHandshake` state.
    fn finish(
        &mut self,
        mut server: ServerHandshake,
        mut sign: impl FnMut(
            SignHandshake<ServerSide, Tcp>,
            &mut Vec<u8>,
        ) -> Result<ServerHandshake, Error>,
    ) -> Result<Connection<ServerSide, Tcp>, ErrorFromPeer> {
        for _ in 0..20 {
            server = match server {
                ServerHandshake::SignHandshake(handshake) => {
                    sign(handshake, &mut self.buf.server_output).map_err(ErrorFromPeer::Server)?
                }
                ServerHandshake::VerifyClientIdentity(verify) => verify
                    .with_config(&mut self.buf.server_output)
                    .map_err(ErrorFromPeer::Server)?,
                ServerHandshake::EarlyData(early_data) => {
                    let (data, next) = early_data.into_next();
                    self.early_data.extend(data);
                    ServerHandshake::NeedsInput(next)
                }
                ServerHandshake::NeedsInput(next) => {
                    self.client_turn()?;
                    next.process(&mut self.buf.server_input, &mut self.buf.server_output)
                        .map_err(ErrorFromPeer::Server)?
                }
                ServerHandshake::Complete(server) => {
                    self.client_turn()?;
                    return Ok(server);
                }
                other => panic!("unexpected state {other:?}"),
            };
            self.trace.push(state_name(&server));
        }

        panic!("handshake did not complete: {:?}", self.trace);
    }

    /// Deliver the server's output to the client, and the client's response to the server's input.
    fn client_turn(&mut self) -> Result<(), ErrorFromPeer> {
        transfer(&mut self.buf.server_output, &mut self.buf.client_input);
        let result = self
            .client
            .read_tls(&mut self.buf.client_input, &mut self.buf.client_output)
            .handle_all(&mut Vec::new());

        // an alert from the client reaches the server, too
        transfer(&mut self.buf.client_output, &mut self.buf.server_input);
        result
            .map(drop)
            .map_err(ErrorFromPeer::Client)
    }

    /// Deliver the server's output to the client, which must fail.
    fn client_error(&mut self) -> Error {
        match self.client_turn() {
            Err(ErrorFromPeer::Client(err)) => err,
            other => panic!("expected client error, got {other:?}"),
        }
    }
}

/// Sign what is asked for with `key`, as a signing service might do.
fn sign_externally(
    key: &dyn SigningKey,
    sign: SignHandshake<ServerSide, Tcp>,
    tls: &mut Vec<u8>,
) -> Result<ServerHandshake, Error> {
    let signer = key
        .choose_scheme(&[sign.scheme()])
        .unwrap();
    assert_eq!(signer.scheme(), sign.scheme());
    let signature = signer.sign(sign.message());
    sign.continue_with(signature, tls)
}

fn state_name(state: &ServerHandshake) -> &'static str {
    match state {
        ServerHandshake::NeedsInput(_) => "NeedsInput",
        ServerHandshake::Accepted(_) => "Accepted",
        ServerHandshake::SignHandshake(_) => "SignHandshake",
        ServerHandshake::VerifyClientIdentity(_) => "VerifyClientIdentity",
        ServerHandshake::EarlyData(_) => "EarlyData",
        ServerHandshake::Complete(_) => "Complete",
        other => panic!("unexpected state {other:?}"),
    }
}

fn record_content_types(mut tls: &[u8]) -> Vec<ContentType> {
    let mut types = Vec::new();
    while !tls.is_empty() {
        types.push(ContentType::from(tls[0]));
        tls = &tls[5 + usize::from(u16::from_be_bytes([tls[3], tls[4]]))..];
    }
    types
}

/// Replace the server's signer with one that cannot sign: the key is "held elsewhere".
fn hold_key_elsewhere(
    server_config: Arc<ServerConfig>,
    key_type: KeyType,
    provider: &CryptoProvider,
) -> Arc<ServerConfig> {
    let mut server_config = Arc::unwrap_or_clone(server_config);
    server_config.cert_resolver = Arc::new(SingleCredential::from(
        Credentials::new(
            key_type.identity(),
            Box::new(HeldElsewhere(key_type.load_key(provider))),
        )
        .unwrap(),
    ));
    Arc::new(server_config)
}

/// A signing key which knows its public key and schemes, but cannot sign.
#[derive(Debug)]
struct HeldElsewhere(Box<dyn SigningKey>);

impl SigningKey for HeldElsewhere {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        Some(Box::new(CannotSign(
            self.0.choose_scheme(offered)?.scheme(),
        )))
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.0.public_key()
    }
}

#[derive(Debug)]
struct CannotSign(SignatureScheme);

impl Signer for CannotSign {
    fn sign(self: Box<Self>, _message: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::General("key is held elsewhere".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.0
    }
}
