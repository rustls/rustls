// This is a test shim for the BoringSSL-Go ('bogo') TLS
// test suite. See bogo/ for this in action.
//
// https://boringssl.googlesource.com/boringssl/+/master/ssl/test
//

use core::any::Any;
use core::fmt::Debug;
use core::sync::atomic::{AtomicIsize, Ordering};
use std::borrow::Cow;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex};
use std::{env, net, process, thread, time};

#[cfg(unix)]
use nix::sys::signal::{self, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use rustls::client::{ClientConfig, EchStatus};
use rustls::crypto::hpke::Hpke;
use rustls::crypto::kx::SupportedKxGroup;
use rustls::crypto::{
    Credentials, CryptoProvider, HashAlgorithm, Identity, SignatureScheme, Signer, SigningKey,
    WebPkiSupportedAlgorithms,
};
use rustls::enums::{CertificateType, ProtocolVersion};
use rustls::error::{
    AlertDescription, ApiMisuse, CertificateError, Error, InvalidMessage, PeerIncompatible,
    PeerMisbehaved,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, SubjectPublicKeyInfoDer};
use rustls::server::ServerConfig;
use rustls::{
    ClientSide, Connection, DistinguishedName, HandshakeKind, IoState, RootCertStore, ServerSide,
    SideData, Tcp, TlsInputBuffer, VecInput,
};
use rustls_aws_lc_rs::{
    ECDSA_P256_SHA256, ECDSA_P256_SHA384, ECDSA_P256_SHA512, ECDSA_P384_SHA256, ECDSA_P384_SHA384,
    ECDSA_P384_SHA512, ECDSA_P521_SHA256, ECDSA_P521_SHA384, ECDSA_P521_SHA512, ED25519,
    RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA384, RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
    RSA_PKCS1_2048_8192_SHA512, RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
    RSA_PSS_2048_8192_SHA256_LEGACY_KEY, RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
    RSA_PSS_2048_8192_SHA512_LEGACY_KEY, hpke, kx_group,
};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, fmt};

pub(crate) mod client;
mod compress;
mod opts;
mod server;

use compress::CompressionAlgs;
use opts::Options;

pub fn main() {
    let mut args: Vec<_> = env::args().collect();
    tracing_subscriber::registry()
        .with(fmt::layer())
        .with(EnvFilter::from_default_env())
        .init();

    args.remove(0);

    if !args.is_empty() && args[0] == "-is-handshaker-supported" {
        println!("No");
        process::exit(0);
    }
    println!("options: {args:?}");

    let mut opts = Options::new();

    while !args.is_empty() {
        opts.parse_one(&mut args);
    }

    if opts.side == Side::Client
        && opts.on_initial_expect_curve_id != opts.on_resume_expect_curve_id
    {
        // expecting server to HRR us to its desired curve
        opts.expect_handshake_kind_resumed =
            Some(vec![HandshakeKind::ResumedWithHelloRetryRequest]);
    }

    println!("opts {opts:?}");

    #[cfg(unix)]
    if opts.wait_for_debugger {
        // On Unix systems when -wait-for-debugger is passed from the BoGo runner
        // we should SIGSTOP ourselves to allow a debugger to attach to the shim to
        // continue the testing process.
        signal::kill(Pid::from_raw(process::id() as i32), Signal::SIGSTOP).unwrap();
    }

    let key_log = Arc::new(KeyLogMemo::default());
    let choice = Arc::new(CredentialChoice::default());
    let mut config = match opts.side {
        Side::Client => SideConfig::Client(client::config(&opts, &key_log, &choice)),
        Side::Server => SideConfig::Server(server::config(&opts, &key_log, &choice)),
    };

    for i in 0..opts.resumes + 1 {
        assert!(opts.quic_transport_params.is_empty());
        assert!(
            opts.expect_quic_transport_params
                .is_empty()
        );

        match &config {
            SideConfig::Client(config) => {
                let server_name = ServerName::try_from(opts.host_name.as_str())
                    .unwrap()
                    .to_owned();
                let mut output = Vec::new();
                let sess = config
                    .connect(server_name)
                    .build(&mut output)
                    .unwrap();
                exec(&opts, sess, output, &key_log, &choice, i);
            }
            SideConfig::Server(config) => {
                let sess = Connection::new(config.clone()).unwrap();
                exec(&opts, sess, Vec::new(), &key_log, &choice, i);
            }
        }

        if opts.resume_with_tickets_disabled {
            opts.tickets = false;

            match &mut config {
                SideConfig::Server(server) => *server = server::config(&opts, &key_log, &choice),
                SideConfig::Client(client) => *client = client::config(&opts, &key_log, &choice),
            };
        }

        if opts.on_resume_ech_config_list.is_some() {
            opts.ech_config_list
                .clone_from(&opts.on_resume_ech_config_list);
            opts.expect_ech_accept = opts.on_resume_expect_ech_accept;
            if let SideConfig::Client(client_cfg) = &mut config {
                *client_cfg = client::config(&opts, &key_log, &choice);
            }
        }

        opts.expect_handshake_kind
            .clone_from(&opts.expect_handshake_kind_resumed);
    }
}

fn exec(
    opts: &Options,
    mut sess: Connection<impl SideData, Tcp>,
    mut output: Vec<u8>,
    key_log: &KeyLogMemo,
    choice: &CredentialChoice,
    count: usize,
) {
    choice.reset();
    let mut sent_message = false;

    let addrs = [
        net::SocketAddr::from((net::Ipv6Addr::LOCALHOST, opts.port)),
        net::SocketAddr::from((net::Ipv4Addr::LOCALHOST, opts.port)),
    ];
    let mut conn = net::TcpStream::connect(&addrs[..]).expect("cannot connect");
    let mut sent_shutdown = false;
    let mut sent_exporter = false;
    let mut sent_key_update = false;
    let mut quench_writes = false;
    let mut pending = Vec::new();

    conn.write_all(&opts.shim_id.to_le_bytes())
        .unwrap();

    let mut input = VecInput::default();
    loop {
        let mut buf = Vec::with_capacity(1024);
        let mut state = None;
        if !sent_message && (opts.queue_data || (opts.queue_data_on_resume && count > 0)) {
            if !opts
                .queue_early_data_after_received_messages
                .is_empty()
            {
                flush(&mut output, &mut conn);
                for message_size_estimate in &opts.queue_early_data_after_received_messages {
                    state = read_n_bytes(
                        &mut buf,
                        opts,
                        &mut input,
                        &mut output,
                        &mut pending,
                        &mut sess,
                        &mut conn,
                        *message_size_estimate,
                    );
                }
                println!("now ready for early data");
            }

            let (message, repeat) = opts.initial_write(count);

            if count > 0 && opts.enable_early_data {
                for _ in 0..repeat {
                    let len = client(&mut sess)
                        .early_data()
                        .expect("0rtt not available")
                        .write(message.into(), &mut output)
                        .unwrap();
                    write_or_queue(&mut sess, &message[len..], &mut pending, &mut output).unwrap();
                }
                sent_message = true;
            } else if !opts.only_write_one_byte_after_handshake {
                for _ in 0..repeat {
                    let _ = write_or_queue(&mut sess, message, &mut pending, &mut output);
                }
                sent_message = true;
            }
        }

        if !quench_writes {
            flush(&mut output, &mut conn);
        }

        if buf.is_empty() {
            state = read_all_bytes(
                &mut buf,
                opts,
                &mut input,
                &mut output,
                &mut pending,
                &mut sess,
                &mut conn,
            );
        }

        if let Some(state) = state {
            if state.peer_has_closed() {
                if opts.check_close_notify {
                    println!("close notify ok");
                }
                println!("EOF (tls)");
                return;
            } else if input.has_seen_eof() {
                if opts.check_close_notify {
                    quit_err(":CLOSE_WITHOUT_CLOSE_NOTIFY:");
                }
                println!("EOF (tcp)");
                return;
            }
        }

        if !sess.is_handshaking() && opts.export_keying_material > 0 && !sent_exporter {
            let mut export = vec![0; opts.export_keying_material];
            sess.exporter()
                .unwrap()
                .derive(
                    opts.export_keying_material_label
                        .as_bytes(),
                    if opts.export_keying_material_context_used {
                        Some(
                            opts.export_keying_material_context
                                .as_bytes(),
                        )
                    } else {
                        None
                    },
                    &mut export,
                )
                .unwrap();
            sess.write((&export).into(), &mut output)
                .unwrap();
            sent_exporter = true;
        }

        if !sess.is_handshaking() && opts.export_traffic_secrets && !sent_exporter {
            let secrets = key_log.clone_inner();
            assert_eq!(
                secrets.client_traffic_secret.len(),
                secrets.server_traffic_secret.len()
            );
            sess.write(
                (&(secrets.client_traffic_secret.len() as u16).to_le_bytes()).into(),
                &mut output,
            )
            .unwrap();
            sess.write((&secrets.server_traffic_secret).into(), &mut output)
                .unwrap();
            sess.write((&secrets.client_traffic_secret).into(), &mut output)
                .unwrap();
            sent_exporter = true;
        }

        if opts.send_key_update && !sent_key_update && !sess.is_handshaking() {
            sess.refresh_traffic_keys(&mut output)
                .unwrap();
            sent_key_update = true;
        }

        if !sess.is_handshaking() && opts.only_write_one_byte_after_handshake && !sent_message {
            println!("writing message and then only one byte of its tls frame");
            flush(&mut output, &mut conn);

            sess.write(b"hello".into(), &mut output)
                .unwrap();
            sent_message = true;

            conn.write_all(&output[..1])
                .expect("IO error");
            output.drain(..1);

            quench_writes = true;
        }

        if opts.enable_early_data
            && opts.side == Side::Client
            && !sess.is_handshaking()
            && count > 0
        {
            if opts.expect_accept_early_data
                && !client(&mut sess)
                    .side()
                    .is_early_data_accepted()
            {
                quit_err("Early data was not accepted, but we expect the opposite");
            } else if opts.expect_reject_early_data
                && client(&mut sess)
                    .side()
                    .is_early_data_accepted()
            {
                quit_err("Early data was accepted, but we expect the opposite");
            }
            if opts.expect_version == 0x0304 {
                match sess.protocol_version() {
                    Some(ProtocolVersion::TLSv1_3) | Some(ProtocolVersion(0x7f17)) => {}
                    _ => quit_err("wrong protocol version"),
                }
            }
        }

        if let (Some(expected_options), false) =
            (opts.expect_handshake_kind.as_ref(), sess.is_handshaking())
        {
            let actual = sess.handshake_kind().unwrap();
            assert!(
                expected_options.contains(&actual),
                "wanted to see {expected_options:?} but got {actual:?}"
            );
        }

        if let Some(curve_id) = &opts.expect_curve_id {
            // unlike openssl/boringssl's API, `negotiated_key_exchange_group`
            // works for the connection, not session.  this means TLS1.2
            // resumptions never have a value for `negotiated_key_exchange_group`
            let tls12_resumed = sess.protocol_version() == Some(ProtocolVersion::TLSv1_2)
                && sess.handshake_kind() == Some(HandshakeKind::Resumed);
            let negotiated_key_exchange_group_ready = !(sess.is_handshaking() || tls12_resumed);

            if negotiated_key_exchange_group_ready {
                let actual = sess
                    .negotiated_key_exchange_group()
                    .expect("no kx with -expect-curve-id");
                assert_eq!(curve_id, &actual.name());
            }
        }

        if let Some(curve_id) = &opts.on_initial_expect_curve_id
            && !sess.is_handshaking()
            && count == 0
        {
            assert_eq!(sess.handshake_kind().unwrap(), HandshakeKind::Full);
            assert_eq!(
                sess.negotiated_key_exchange_group()
                    .expect("no kx with -on-initial-expect-curve-id")
                    .name(),
                *curve_id
            );
        }

        if !sess.is_handshaking() {
            let expected = match count {
                0 => opts
                    .credentials
                    .on_initial_expect_selected
                    .or(opts.credentials.expect_selected),
                _ => opts.credentials.expect_selected,
            };
            if let Some(expected) = expected {
                assert_eq!(choice.get(), expected, "unexpected credential selected");
            }

            if let Some(expected) = opts.expect_peer_cert_type {
                let identity = &sess
                    .peer_identity()
                    .expect("no peer identity with -expect-peer-certificate-type")
                    .identity;
                let actual = match identity {
                    Identity::X509(_) => CertificateType::X509,
                    Identity::RawPublicKey(_) => CertificateType::RawPublicKey,
                    _ => panic!("unexpected peer identity {identity:?}"),
                };
                assert_eq!(actual, expected, "unexpected peer certificate type");
            }

            if let Some(expected) = &opts.expect_peer_rpk_sha256 {
                let identity = &sess
                    .peer_identity()
                    .expect("no peer identity with -expect-peer-rpk-sha256")
                    .identity;
                let Identity::RawPublicKey(spki) = identity else {
                    panic!("peer identity {identity:?} is not a raw public key");
                };
                let sha256 = opts
                    .provider()
                    .tls13_cipher_suites
                    .iter()
                    .map(|suite| suite.common.hash_provider)
                    .find(|hash| hash.algorithm() == HashAlgorithm::SHA256)
                    .expect("provider has no SHA-256");
                assert_eq!(
                    sha256.hash(spki.as_ref()).as_ref(),
                    &expected[..],
                    "unexpected peer raw public key"
                );
            }
        }

        if let Some(curve_id) = &opts.on_resume_expect_curve_id
            && !sess.is_handshaking()
            && count > 0
        {
            assert!(matches!(
                sess.handshake_kind().unwrap(),
                HandshakeKind::Resumed | HandshakeKind::ResumedWithHelloRetryRequest
            ));
            assert_eq!(
                sess.negotiated_key_exchange_group()
                    .expect("no kx with -on-resume-expect-curve-id")
                    .name(),
                *curve_id
            );
        }

        {
            let ech_accept_required =
                (count == 0 && opts.on_initial_expect_ech_accept) || opts.expect_ech_accept;
            if ech_accept_required
                && !sess.is_handshaking()
                && client(&mut sess).side().ech_status() != EchStatus::Accepted
            {
                quit_err("ECH was not accepted, but we expect the opposite");
            }
        }

        if opts.shut_down_after_handshake && !sent_shutdown && !sess.is_handshaking() {
            sess.send_close_notify(&mut output)
                .unwrap();
            sent_shutdown = true;
        }

        if quench_writes && !buf.is_empty() {
            println!("unquenching writes after {:?}", buf.len());
            quench_writes = false;
        }

        for b in buf.iter_mut() {
            *b ^= 0xff;
        }

        write_or_queue(&mut sess, &buf, &mut pending, &mut output).unwrap();
    }
}

enum SideConfig {
    Client(Arc<ClientConfig>),
    Server(Arc<ServerConfig>),
}

fn client(conn: &mut dyn Any) -> &mut Connection<ClientSide, Tcp> {
    conn.downcast_mut::<Connection<ClientSide, Tcp>>()
        .unwrap()
}

fn server(conn: &mut dyn Any) -> &mut Connection<ServerSide, Tcp> {
    conn.downcast_mut::<Connection<ServerSide, Tcp>>()
        .unwrap()
}

/// Encrypt `plaintext` into `output`, or queue it in `pending` if the handshake
/// is still in progress.
///
/// Queued plaintext is sent by `after_read()` once the handshake completes.
fn write_or_queue(
    sess: &mut Connection<impl SideData, Tcp>,
    plaintext: &[u8],
    pending: &mut Vec<u8>,
    output: &mut Vec<u8>,
) -> Result<(), Error> {
    if plaintext.is_empty() {
        return Ok(());
    }

    match sess.write(plaintext.into(), output) {
        Err(Error::ApiMisuse(ApiMisuse::WriteBeforeHandshakeComplete)) => {
            pending.extend_from_slice(plaintext);
            Ok(())
        }
        rc => rc,
    }
}

fn read_n_bytes(
    buf: &mut Vec<u8>,
    opts: &Options,
    input: &mut VecInput,
    output: &mut Vec<u8>,
    pending: &mut Vec<u8>,
    sess: &mut Connection<impl SideData, Tcp>,
    conn: &mut net::TcpStream,
    n: usize,
) -> Option<IoState> {
    let mut bytes = [0u8; MAX_MESSAGE_SIZE];
    match conn.read(&mut bytes[..n]) {
        Ok(count) => {
            println!("read {count:?} bytes");
            input
                .read(&mut io::Cursor::new(&mut bytes[..count]))
                .expect("failed reading from buffer");
        }
        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
        Err(err) => panic!("invalid read: {err}"),
    };

    after_read(buf, opts, input, output, pending, sess, conn)
}

fn read_all_bytes(
    buf: &mut Vec<u8>,
    opts: &Options,
    input: &mut VecInput,
    output: &mut Vec<u8>,
    pending: &mut Vec<u8>,
    sess: &mut Connection<impl SideData, Tcp>,
    conn: &mut net::TcpStream,
) -> Option<IoState> {
    match input.read(conn) {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::ConnectionReset => {}
        Err(err) => panic!("invalid read: {err}"),
    };

    after_read(buf, opts, input, output, pending, sess, conn)
}

fn after_read(
    buf: &mut Vec<u8>,
    opts: &Options,
    input: &mut VecInput,
    output: &mut Vec<u8>,
    pending: &mut Vec<u8>,
    sess: &mut Connection<impl SideData, Tcp>,
    conn: &mut net::TcpStream,
) -> Option<IoState> {
    let mut early_data = Vec::new();
    let result = if opts.side == Side::Server && opts.enable_early_data {
        let mut handler = server(sess).read_tls(input, output);
        while let Some(result) = handler.next_early_data() {
            match result {
                Ok(payload) => early_data.extend_from_slice(payload.bytes()),
                // the error is also yielded from `handle_all()` below
                Err(_) => break,
            }
        }
        handler.handle_all(buf)
    } else {
        sess.read_tls(input, output)
            .handle_all(buf)
    };

    let state = match result {
        Ok(state) => state,
        Err(error) => {
            // Send any alerts before exiting, but don't swallow `error` if we can't.
            let _ = conn.write_all(output);
            output.clear();
            orderly_close(conn);
            handle_err(opts, error);
        }
    };

    for b in early_data.iter_mut() {
        *b ^= 0xff;
    }
    write_or_queue(sess, &early_data, pending, output)
        .expect("cannot echo early_data in 1rtt data");

    if !pending.is_empty() {
        match sess.write(pending.as_slice().into(), output) {
            Ok(()) => pending.clear(),
            Err(Error::ApiMisuse(ApiMisuse::WriteBeforeHandshakeComplete)) => {}
            Err(err) => panic!("cannot send queued plaintext: {err:?}"),
        }
    }

    Some(state)
}

fn flush(output: &mut Vec<u8>, conn: &mut net::TcpStream) {
    if !output.is_empty() {
        if let Err(err) = conn.write_all(output) {
            println!("IO error: {err:?}");
            process::exit(0);
        }
        output.clear();
    }
    conn.flush().unwrap();
}

fn orderly_close(conn: &mut net::TcpStream) {
    // assuming we just flush()'d, we will write no more.
    let _ = conn.shutdown(net::Shutdown::Write);

    // wait for EOF
    let mut buf = [0u8; 32];
    while let Ok(p @ 1..) = conn.peek(&mut buf) {
        let _ = conn.read(&mut buf[..p]).unwrap();
    }

    let _ = conn.shutdown(net::Shutdown::Read);
}

#[derive(Debug, Default)]
struct CredentialSet {
    default: Credential,
    additional: Vec<Credential>,
    /// Some(-1) means `default`, otherwise index into `additional`
    expect_selected: Option<isize>,
    /// As `expect_selected`, but only checked for the first handshake.
    on_initial_expect_selected: Option<isize>,
}

/// Which credential a resolver chose for the current handshake.
///
/// Uses the same numbering as [`CredentialSet::expect_selected`], and is -1
/// when no credential from `additional` was chosen.
#[derive(Debug)]
struct CredentialChoice(AtomicIsize);

impl CredentialChoice {
    fn reset(&self) {
        self.set(-1);
    }

    fn set(&self, index: isize) {
        self.0.store(index, Ordering::SeqCst);
    }

    fn get(&self) -> isize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Default for CredentialChoice {
    fn default() -> Self {
        Self(AtomicIsize::new(-1))
    }
}

impl CredentialSet {
    fn last_mut(&mut self) -> &mut Credential {
        self.additional
            .last_mut()
            .unwrap_or(&mut self.default)
    }

    fn configured(&self) -> bool {
        self.default.configured()
            || self
                .additional
                .iter()
                .any(|cred| cred.configured())
    }

    fn last_key_file(&mut self, filename: String) {
        match self.last_mut() {
            Credential::X509(x) => x.key_file = filename,
            Credential::Rpk(x) => x.key_file = Some(filename),
        }
    }
}

#[derive(Clone, Debug)]
enum Credential {
    X509(X509Credential),
    Rpk(RpkCredential),
}

impl Credential {
    fn configured(&self) -> bool {
        match self {
            Self::X509(x) => x.configured(),
            Self::Rpk(x) => x.configured(),
        }
    }

    fn load_from_file(&self, provider: &CryptoProvider) -> Credentials {
        match self {
            Self::X509(x) => x.load_from_file(provider),
            Self::Rpk(x) => x.load_from_file(provider),
        }
    }

    fn signing_prefs(&self) -> &[u16] {
        match self {
            Self::X509(x) => &x.signing_prefs,
            Self::Rpk(x) => &x.signing_prefs,
        }
    }

    fn signing_prefs_mut(&mut self) -> &mut Vec<u16> {
        match self {
            Self::X509(x) => &mut x.signing_prefs,
            Self::Rpk(x) => &mut x.signing_prefs,
        }
    }

    fn must_match_issuer(&self) -> bool {
        match self {
            Self::X509(x) => x.must_match_issuer,
            Self::Rpk(_) => false,
        }
    }
}

/// A [`Credential`] loaded for use by a credential resolver.
#[derive(Debug)]
struct LoadedCredential {
    certkey: Credentials,
    issuer_names: Vec<DistinguishedName>,
    must_match_issuer: bool,
}

impl LoadedCredential {
    fn new(meta: &Credential, provider: &CryptoProvider) -> Self {
        let certkey = meta.load_from_file(provider);

        let mut issuer_names = Vec::new();
        if let Identity::X509(id) = &*certkey.identity {
            for cert in [&id.end_entity]
                .into_iter()
                .chain(id.intermediates.iter())
            {
                let parsed_cert = webpki::EndEntityCert::try_from(cert).unwrap();
                issuer_names.push(DistinguishedName::in_sequence(parsed_cert.issuer()));
            }
        }

        Self {
            certkey: FixedSignatureSchemesSigningKey::wrap(certkey, meta.signing_prefs()),
            issuer_names,
            must_match_issuer: meta.must_match_issuer(),
        }
    }

    fn cert_type(&self) -> CertificateType {
        match &*self.certkey.identity {
            Identity::X509(_) => CertificateType::X509,
            Identity::RawPublicKey(_) => CertificateType::RawPublicKey,
            other => panic!("unexpected identity {other:?}"),
        }
    }

    fn any_issuer_matches_hints(&self, hints: &[DistinguishedName]) -> bool {
        hints.iter().any(|dn| {
            self.issuer_names
                .iter()
                .any(|issuer| dn.as_ref() == issuer.as_ref())
        })
    }
}

/// The certificate types of `creds`, in order and without repeats.
fn certificate_types<'a>(
    creds: impl IntoIterator<Item = &'a LoadedCredential>,
) -> &'static [CertificateType] {
    let mut types = Vec::new();
    for cred in creds {
        let typ = cred.cert_type();
        if !types.contains(&typ) {
            types.push(typ);
        }
    }
    Vec::leak(types)
}

impl Default for Credential {
    fn default() -> Self {
        Self::X509(X509Credential::default())
    }
}

#[derive(Clone, Debug, Default)]
struct RpkCredential {
    key_file: Option<String>,
    signing_prefs: Vec<u16>,
}

impl RpkCredential {
    fn load_from_file(&self, provider: &CryptoProvider) -> Credentials {
        let key_file = self
            .key_file
            .as_ref()
            .expect("-new-rpk-credential needs -key-file");
        let key_der = PrivateKeyDer::from_pem_file(key_file).unwrap();
        let signing_key = provider
            .key_provider
            .load_private_key(key_der)
            .unwrap();
        Credentials::new(
            Arc::new(Identity::RawPublicKey(
                signing_key
                    .public_key()
                    .unwrap()
                    .into_owned(),
            )),
            signing_key,
        )
        .unwrap()
    }

    fn configured(&self) -> bool {
        self.key_file.is_some()
    }
}

#[derive(Clone, Debug, Default)]
struct X509Credential {
    key_file: String,
    cert_file: String,
    signing_prefs: Vec<u16>,
    must_match_issuer: bool,
}

impl X509Credential {
    fn load_from_file(&self, provider: &CryptoProvider) -> Credentials {
        let certs = CertificateDer::pem_file_iter(&self.cert_file)
            .unwrap()
            .map(|cert| cert.unwrap())
            .collect::<Vec<_>>();
        let key = PrivateKeyDer::from_pem_file(&self.key_file).unwrap();
        Credentials::from_der(
            Arc::from(Identity::from_cert_chain(certs).unwrap()),
            key,
            provider,
        )
        .unwrap()
    }

    fn configured(&self) -> bool {
        !self.cert_file.is_empty() && !self.key_file.is_empty()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum SelectedProvider {
    AwsLcRs,
    #[cfg_attr(not(feature = "fips"), allow(dead_code))]
    AwsLcRsFips,
}

impl SelectedProvider {
    fn provider(&self) -> CryptoProvider {
        match self {
            Self::AwsLcRs | Self::AwsLcRsFips => {
                // ensure all suites and kx groups are included (even in fips builds)
                // as non-fips test cases require them.  runner activates fips mode via -fips-202205 option
                // this includes rustls-post-quantum, which just returns an altered
                // version of `aws_lc_rs::default_provider()`
                CryptoProvider {
                    kx_groups: Cow::Borrowed(KX_GROUPS),
                    tls12_cipher_suites: Cow::Borrowed(rustls_aws_lc_rs::ALL_TLS12_CIPHER_SUITES),
                    tls13_cipher_suites: Cow::Borrowed(rustls_aws_lc_rs::ALL_TLS13_CIPHER_SUITES),
                    signature_verification_algorithms: SUPPORTED_SIG_ALGS,
                    ..rustls_aws_lc_rs::DEFAULT_PROVIDER
                }
            }
        }
    }

    fn supports_ech(&self) -> bool {
        match *self {
            Self::AwsLcRs | Self::AwsLcRsFips => true,
        }
    }
}

static KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1MLKEM1024,
    kx_group::X25519,
    kx_group::SECP384R1,
    kx_group::SECP256R1,
    kx_group::MLKEM768,
    kx_group::MLKEM1024,
];

// aws-lc-rs signature algorithms, with ML-DSA disabled
pub(crate) static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms =
    match WebPkiSupportedAlgorithms::new(
        &[
            ECDSA_P256_SHA256,
            ECDSA_P256_SHA384,
            ECDSA_P256_SHA512,
            ECDSA_P384_SHA256,
            ECDSA_P384_SHA384,
            ECDSA_P384_SHA512,
            ECDSA_P521_SHA256,
            ECDSA_P521_SHA384,
            ECDSA_P521_SHA512,
            ED25519,
            RSA_PSS_2048_8192_SHA256_LEGACY_KEY,
            RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            RSA_PKCS1_2048_8192_SHA256,
            RSA_PKCS1_2048_8192_SHA384,
            RSA_PKCS1_2048_8192_SHA512,
            RSA_PKCS1_2048_8192_SHA256_ABSENT_PARAMS,
            RSA_PKCS1_2048_8192_SHA384_ABSENT_PARAMS,
            RSA_PKCS1_2048_8192_SHA512_ABSENT_PARAMS,
        ],
        &[
            // Note: for TLS1.2 the curve is not fixed by SignatureScheme. For TLS1.3 it is.
            (
                SignatureScheme::ECDSA_NISTP384_SHA384,
                &[ECDSA_P384_SHA384, ECDSA_P256_SHA384, ECDSA_P521_SHA384],
            ),
            (
                SignatureScheme::ECDSA_NISTP256_SHA256,
                &[ECDSA_P256_SHA256, ECDSA_P384_SHA256, ECDSA_P521_SHA256],
            ),
            (
                SignatureScheme::ECDSA_NISTP521_SHA512,
                &[ECDSA_P521_SHA512, ECDSA_P384_SHA512, ECDSA_P256_SHA512],
            ),
            (SignatureScheme::ED25519, &[ED25519]),
            (
                SignatureScheme::RSA_PSS_SHA512,
                &[RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PSS_SHA384,
                &[RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PSS_SHA256,
                &[RSA_PSS_2048_8192_SHA256_LEGACY_KEY],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA512,
                &[RSA_PKCS1_2048_8192_SHA512],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA384,
                &[RSA_PKCS1_2048_8192_SHA384],
            ),
            (
                SignatureScheme::RSA_PKCS1_SHA256,
                &[RSA_PKCS1_2048_8192_SHA256],
            ),
        ],
    ) {
        Ok(algs) => algs,
        Err(_) => panic!("bad WebPkiSupportedAlgorithms"),
    };

fn load_root_certs(filename: &str) -> Arc<RootCertStore> {
    let mut roots = RootCertStore::empty();

    // -verify-peer can be used without specifying a root cert,
    // to test (eg) client auth without actually looking at the certs.
    //
    // but WebPkiClientVerifier requires a non-empty set of roots.
    //
    // use an unrelated cert we have lying around.
    let filename = match filename {
        "" => "../../../../../test-ca/rsa-2048/ca.cert",
        filename => filename,
    };

    roots.add_parsable_certificates(
        CertificateDer::pem_file_iter(filename)
            .unwrap()
            .map(|item| item.unwrap()),
    );
    Arc::new(roots)
}

/// Rejects a raw public key `identity` that is not a valid SubjectPublicKeyInfo.
///
/// rustls only parses a raw public key when verifying a signature with it, which
/// gives `CertificateError::BadEncoding`; BoGo expects a decode error, for example
/// when the peer sends an X.509 certificate after negotiating a raw public key.
fn check_raw_public_key(identity: &Identity<'_>) -> Result<(), Error> {
    match identity {
        Identity::RawPublicKey(spki) if webpki::RawPublicKeyEntity::try_from(spki).is_err() => {
            Err(InvalidMessage::MissingData("SubjectPublicKeyInfo").into())
        }
        _ => Ok(()),
    }
}

#[derive(Debug)]
struct FixedSignatureSchemesSigningKey {
    key: Box<dyn SigningKey>,
    schemes: Vec<SignatureScheme>,
}

impl FixedSignatureSchemesSigningKey {
    fn wrap(mut certkey: Credentials, prefs: &[u16]) -> Credentials {
        if !prefs.is_empty() {
            certkey.key = Box::new(Self {
                key: certkey.key,
                schemes: prefs
                    .iter()
                    .copied()
                    .map(lookup_scheme)
                    .collect(),
            });
        }
        certkey
    }
}

impl SigningKey for FixedSignatureSchemesSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let offered = offered
            .iter()
            .copied()
            .filter(|scheme| self.schemes.contains(scheme))
            .collect::<Vec<_>>();
        self.key.choose_scheme(&offered)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.key.public_key()
    }
}

fn lookup_scheme(scheme: u16) -> SignatureScheme {
    match scheme {
        0x0401 => SignatureScheme::RSA_PKCS1_SHA256,
        0x0501 => SignatureScheme::RSA_PKCS1_SHA384,
        0x0601 => SignatureScheme::RSA_PKCS1_SHA512,
        0x0403 => SignatureScheme::ECDSA_NISTP256_SHA256,
        0x0503 => SignatureScheme::ECDSA_NISTP384_SHA384,
        0x0603 => SignatureScheme::ECDSA_NISTP521_SHA512,
        0x0804 => SignatureScheme::RSA_PSS_SHA256,
        0x0805 => SignatureScheme::RSA_PSS_SHA384,
        0x0806 => SignatureScheme::RSA_PSS_SHA512,
        0x0807 => SignatureScheme::ED25519,
        0x0904 => SignatureScheme::ML_DSA_44,
        0x0905 => SignatureScheme::ML_DSA_65,
        0x0906 => SignatureScheme::ML_DSA_87,
        // TODO: add support for Ed448
        // 0x0808 => SignatureScheme::ED448,
        _ => {
            eprintln!("Unsupported signature scheme {:04x}", scheme);
            process::exit(BOGO_NACK);
        }
    }
}

fn align_time() {
    /* we don't have an injectable clock source in rustls' public api, and
     * resumption timing is in seconds resolution, so tests that use
     * resumption_delay tend to be flickery if the seconds time ticks
     * during this.
     *
     * this function delays until a fresh second ticks, which alleviates
     * this. gross!
     */
    fn sample() -> u64 {
        time::SystemTime::now()
            .duration_since(time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    let start_secs = sample();
    while start_secs == sample() {
        thread::sleep(time::Duration::from_millis(20));
    }
}

fn quit(why: &str) -> ! {
    eprintln!("{}", why);
    process::exit(0)
}

fn quit_err(why: &str) -> ! {
    eprintln!("{}", why);
    process::exit(1)
}

fn handle_err(opts: &Options, err: Error) -> ! {
    println!("TLS error: {err:?}");

    match err {
        Error::InappropriateHandshakeMessage { .. } | Error::InappropriateMessage { .. } => {
            quit(":UNEXPECTED_MESSAGE:")
        }
        Error::AlertReceived(AlertDescription::RecordOverflow) => {
            quit(":TLSV1_ALERT_RECORD_OVERFLOW:")
        }
        Error::AlertReceived(AlertDescription::HandshakeFailure) => quit(":HANDSHAKE_FAILURE:"),
        Error::AlertReceived(AlertDescription::ProtocolVersion) => quit(":WRONG_VERSION:"),
        Error::AlertReceived(AlertDescription::InternalError) => {
            quit(":PEER_ALERT_INTERNAL_ERROR:")
        }
        Error::InvalidMessage(
            InvalidMessage::MissingData("AlertDescription")
            | InvalidMessage::TrailingData("AlertMessagePayload"),
        ) => quit(":BAD_ALERT:"),
        Error::InvalidMessage(
            InvalidMessage::TrailingData("ChangeCipherSpecPayload") | InvalidMessage::InvalidCcs,
        ) => quit(":BAD_CHANGE_CIPHER_SPEC:"),
        Error::InvalidMessage(
            InvalidMessage::EmptyTicketValue
            | InvalidMessage::IllegalEmptyList(_)
            | InvalidMessage::MissingData("SubjectPublicKeyInfo"),
        ) => quit(":DECODE_ERROR:"),
        Error::InvalidMessage(
            InvalidMessage::InvalidKeyUpdate
            | InvalidMessage::MissingData(_)
            | InvalidMessage::TrailingData(_)
            | InvalidMessage::UnexpectedMessage("HelloRetryRequest")
            | InvalidMessage::NoSignatureSchemes,
        ) => quit(":BAD_HANDSHAKE_MSG:"),
        Error::InvalidMessage(InvalidMessage::UnsupportedCompression) => {
            quit(":UNSUPPORTED_COMPRESSION:")
        }
        Error::InvalidMessage(InvalidMessage::InvalidCertRequest)
        | Error::InvalidMessage(InvalidMessage::InvalidDhParams)
        | Error::InvalidMessage(InvalidMessage::MissingKeyExchange) => quit(":BAD_HANDSHAKE_MSG:"),
        Error::InvalidMessage(InvalidMessage::InvalidContentType)
        | Error::InvalidMessage(InvalidMessage::InvalidEmptyPayload)
        | Error::InvalidMessage(InvalidMessage::UnknownProtocolVersion)
        | Error::InvalidMessage(
            InvalidMessage::MessageTooLarge | InvalidMessage::CertificatePayloadTooLarge,
        ) => quit(":GARBAGE:"),
        Error::InvalidMessage(InvalidMessage::MessageTooShort)
            if opts.enable_ech_grease || opts.ech_config_list.is_some() =>
        {
            quit(":ERROR_PARSING_EXTENSION:")
        }
        Error::InvalidMessage(InvalidMessage::DuplicateExtension(_)) => {
            quit(":DUPLICATE_EXTENSION:")
        }
        Error::InvalidMessage(InvalidMessage::UnknownHelloRetryRequestExtension)
        | Error::InvalidMessage(InvalidMessage::UnknownCertificateExtension)
        | Error::InvalidMessage(InvalidMessage::MisplacedExtension(_)) => {
            quit(":UNEXPECTED_EXTENSION:")
        }
        Error::InvalidMessage(InvalidMessage::UnexpectedMessage(_)) => quit(":GARBAGE:"),
        Error::InvalidMessage(InvalidMessage::PreSharedKeyIsNotFinalExtension) => {
            quit(":PRE_SHARED_KEY_MUST_BE_LAST:")
        }
        Error::InvalidMessage(InvalidMessage::IllegalEmptyCertificateAuthoritiesExtension) => {
            quit(":ERROR_PARSING_EXTENSION:")
        }
        Error::InvalidMessage(InvalidMessage::IllegalX509OnlyCertificateTypesExtension) => {
            quit(":DECODE_ERROR:")
        }
        Error::DecryptError => quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:"),
        Error::NoApplicationProtocol => quit(":NO_APPLICATION_PROTOCOL:"),
        Error::NoSuitableCertificate => quit(":NO_MATCHING_ISSUER:"),
        Error::PeerIncompatible(
            PeerIncompatible::ServerSentHelloRetryRequestWithUnknownExtension,
        ) => quit(":UNEXPECTED_EXTENSION:"),
        Error::RejectedEch(rejected_err) => {
            if opts.expect_no_ech_retry_configs {
                assert_eq!(rejected_err.retry_configs(), None);
            }
            if let Some(expected_configs) = &opts.expect_ech_retry_configs {
                assert_eq!(
                    rejected_err.retry_configs().as_ref(),
                    Some(expected_configs)
                );
            }
            quit(":ECH_REJECTED:")
        }
        Error::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon) => {
            quit(":NO_SHARED_CIPHER:")
        }
        Error::PeerIncompatible(PeerIncompatible::KeyShareExtensionRequired) => {
            quit(":MISSING_KEY_SHARE:")
        }
        Error::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon) => {
            quit(":NO_COMMON_SIGNATURE_ALGORITHMS:")
        }
        Error::PeerIncompatible(PeerIncompatible::ClientCertificateTypeExtensionRequired) => {
            quit(":UNKNOWN_CERTIFICATE_TYPE:")
        }
        Error::PeerIncompatible(PeerIncompatible::IncorrectCertificateTypeExtension) => {
            quit(":UNSUPPORTED_CERTIFICATE:")
        }
        Error::PeerIncompatible(_) => quit(":INCOMPATIBLE:"),
        Error::PeerMisbehaved(
            PeerMisbehaved::MissingPskExtensionInSecondClientHello
            | PeerMisbehaved::MissingPskModesExtension,
        ) => quit(":MISSING_EXTENSION:"),
        Error::PeerMisbehaved(PeerMisbehaved::TooMuchEarlyDataReceived) => {
            quit(":TOO_MUCH_READ_EARLY_DATA:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)
        | Error::PeerMisbehaved(PeerMisbehaved::SignedKxWithWrongAlgorithm) => {
            quit(":WRONG_SIGNATURE_TYPE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedCertCompression) => {
            quit(":UNKNOWN_CERT_COMPRESSION_ALG:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::InvalidCertCompression) => {
            quit(":CERT_DECOMPRESSION_FAILED:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::OfferedDuplicateCertificateCompressions) => {
            quit(":ERROR_PARSING_EXTENSION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedCipherSuite) => {
            quit(":WRONG_CIPHER_RETURNED:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::TooManyWarningAlertsReceived) => {
            quit(":TOO_MANY_WARNING_ALERTS:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::TooManyConsecutiveHandshakeMessagesAfterHandshake,
        ) => quit(":TOO_MANY_KEY_UPDATES:"),
        Error::PeerMisbehaved(PeerMisbehaved::MissingKeyShare) => quit(":MISSING_KEY_SHARE:"),
        Error::PeerMisbehaved(PeerMisbehaved::OfferedDuplicateKeyShares) => {
            quit(":DUPLICATE_KEY_SHARE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalMiddleboxChangeCipherSpec) => {
            quit(":ILLEGAL_MIDDLEBOX_CHANGE_CIPHER_SPEC:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::EarlyDataExtensionWithoutResumption) => {
            quit(":UNEXPECTED_EXTENSION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::EarlyDataOfferedWithVariedCipherSuite) => {
            quit(":CIPHER_MISMATCH_ON_EARLY_DATA:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::EarlyDataAcceptedWithVariedApplicationProtocol) => {
            quit(":ALPN_MISMATCH_ON_EARLY_DATA:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::ServerEchoedCompatibilitySessionId | PeerMisbehaved::UnmatchedSessionId,
        ) => quit(":SERVER_ECHOED_INVALID_SESSION_ID:"),
        Error::PeerMisbehaved(PeerMisbehaved::TooManyEmptyFragments) => {
            quit(":TOO_MANY_EMPTY_FRAGMENTS:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::EchAcceptanceVariedAfterRetry) => {
            quit(":INCONSISTENT_ECH_NEGOTIATION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithInvalidEch)
        | Error::PeerMisbehaved(PeerMisbehaved::SelectedPskWithRejectedEch)
        | Error::PeerMisbehaved(PeerMisbehaved::UnsolicitedEchExtension) => {
            quit(":UNEXPECTED_EXTENSION:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::UnsolicitedEncryptedExtension
            | PeerMisbehaved::UnsolicitedServerHelloExtension
            | PeerMisbehaved::UnexpectedCleartextExtension
            | PeerMisbehaved::UnsolicitedCertExtension,
        ) => quit(":UNEXPECTED_EXTENSION:"),
        Error::PeerMisbehaved(PeerMisbehaved::DisallowedEncryptedExtension) => {
            quit(":ERROR_PARSING_EXTENSION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup) => {
            quit(":ILLEGAL_HELLO_RETRY_REQUEST_WITH_OFFERED_GROUP:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup) => {
            quit(":ILLEGAL_HELLO_RETRY_REQUEST_WITH_UNOFFERED_GROUP:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithNoChanges) => {
            quit(":EMPTY_HELLO_RETRY_REQUEST:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::DuplicateHelloRetryRequestExtensions) => {
            quit(":DUPLICATE_HELLO_RETRY_REQUEST_EXTENSIONS:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedTls12UsingTls13VersionExtension) => {
            quit(":SELECTED_TLS12_USING_TLS13_VERSION_EXTENSION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedTls13UsingLegacyVersionField) => {
            quit(":SELECTED_TLS13_USING_LEGACY_VERSION_FIELD:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::IllegalHelloRetryRequestWithWrongLegacyVersion) => {
            quit(":ILLEGAL_HELLO_RETRY_REQUEST_WITH_WRONG_LEGACY_VERSION:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::OfferedIncorrectCompressions) => {
            quit(":INVALID_COMPRESSION_LIST:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedCompression) => {
            quit(":UNSUPPORTED_COMPRESSION_ALGORITHM:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::WrongGroupForKeyShare) => quit(":WRONG_CURVE:"),
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedKxGroup) => quit(":WRONG_CURVE:"),
        Error::PeerMisbehaved(PeerMisbehaved::RefusedToFollowHelloRetryRequest) => {
            quit(":WRONG_CURVE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare) => quit(":BAD_ECPOINT:"),
        Error::PeerMisbehaved(PeerMisbehaved::MessageInterleavedWithHandshakeMessage) => {
            quit(":UNEXPECTED_MESSAGE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::KeyEpochWithPendingFragment) => {
            quit(":EXCESS_HANDSHAKE_DATA:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::NoCertificatesPresented) => quit(":NO_CERTS:"),
        Error::PeerMisbehaved(PeerMisbehaved::OfferedEarlyDataWithOldProtocolVersion) => {
            quit(":WRONG_VERSION_ON_EARLY_DATA:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedUnofferedApplicationProtocol) => {
            quit(":INVALID_ALPN_PROTOCOL:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry) => {
            quit(":SELECTED_DIFFERENT_CIPHERSUITE_AFTER_RETRY:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedDifferentProtocolVersionAfterRetry) => {
            quit(":SECOND_SERVERHELLO_VERSION_MISMATCH:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::ResumptionAttemptedWithVariedEms
            | PeerMisbehaved::ResumptionOfferedWithVariedEms,
        ) => quit(":RESUMED_SESSION_WITH_VARIED_EMS:"),
        Error::PeerMisbehaved(PeerMisbehaved::IllegalTlsInnerPlaintext) => {
            quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::SelectedInvalidPsk) => {
            quit(":PSK_IDENTITY_NOT_FOUND:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::PskExtensionWithMismatchedIdsAndBinders) => {
            quit(":PSK_IDENTITY_BINDER_COUNT_MISMATCH:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::ResumptionOfferedWithIncompatibleCipherSuite) => {
            quit(":OLD_SESSION_PRF_HASH_MISMATCH:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::PskExtensionMustBeLast) => {
            quit(":PRE_SHARED_KEY_MUST_BE_LAST:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::IncorrectBinder | PeerMisbehaved::IncorrectFinished,
        ) => quit(":DIGEST_CHECK_FAILED:"),
        Error::PeerMisbehaved(PeerMisbehaved::ServerHelloMustOfferUncompressedEcPoints) => {
            quit(":SERVER_HELLO_MUST_OFFER_UNCOMPRESSED_EC_POINTS:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::AttemptedDowngradeToTls12WhenTls13IsSupported) => {
            quit(":TLS13_DOWNGRADE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::RejectedEarlyDataInterleavedWithHandshakeMessage) => {
            quit(":DECRYPTION_FAILED_OR_BAD_RECORD_MAC:")
        }
        Error::PeerMisbehaved(
            PeerMisbehaved::IllegalAlertLevel(_, _) | PeerMisbehaved::IllegalWarningAlert(_),
        ) => quit(":BAD_ALERT:"),
        Error::PeerMisbehaved(PeerMisbehaved::IllegalTls13ContentType) => {
            quit(":INVALID_OUTER_RECORD_TYPE:")
        }
        Error::PeerMisbehaved(PeerMisbehaved::NonEmptyRenegotiationInfo) => {
            quit(":RENEGOTIATION_MISMATCH:")
        }
        Error::PeerMisbehaved(_) => panic!("!!! please add error mapping for {err:?}"),
        Error::AlertReceived(AlertDescription::UnexpectedMessage) => quit(":BAD_ALERT:"),
        Error::AlertReceived(AlertDescription::DecompressionFailure) => {
            quit_err(":SSLV3_ALERT_DECOMPRESSION_FAILURE:")
        }
        Error::InvalidCertificate(CertificateError::BadEncoding) => {
            quit(":CANNOT_PARSE_LEAF_CERT:")
        }
        Error::InvalidCertificate(CertificateError::BadSignature) => quit(":BAD_SIGNATURE:"),
        Error::InvalidCertificate(
            CertificateError::UnsupportedSignatureAlgorithm { .. }
            | CertificateError::UnsupportedSignatureAlgorithmForPublicKey { .. },
        ) => quit(":WRONG_SIGNATURE_TYPE:"),
        Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure) => {
            quit(":CERTIFICATE_VERIFY_FAILED:")
        }
        Error::InvalidCertificate(CertificateError::InvalidOcspResponse) => {
            // note: only use is in this file.
            quit(":OCSP_CB_ERROR:")
        }
        Error::InvalidCertificate(e) => quit(&format!(":BAD_CERT: ({e:?})")),
        Error::PeerSentOversizedRecord => quit(":DATA_LENGTH_TOO_LONG:"),
        _ => {
            eprintln!("unhandled error: {:?}", err);
            quit(":FIXME:")
        }
    }
}

#[derive(Debug, Default)]
struct KeyLogMemo(Mutex<KeyLogMemoInner>);

impl KeyLogMemo {
    fn clone_inner(&self) -> KeyLogMemoInner {
        self.0.lock().unwrap().clone()
    }
}

impl rustls::KeyLog for KeyLogMemo {
    fn log(&self, label: &str, _client_random: &[u8], secret: &[u8]) {
        match label {
            "CLIENT_TRAFFIC_SECRET_0" => {
                self.0
                    .lock()
                    .unwrap()
                    .client_traffic_secret = secret.to_vec()
            }
            "SERVER_TRAFFIC_SECRET_0" => {
                self.0
                    .lock()
                    .unwrap()
                    .server_traffic_secret = secret.to_vec()
            }
            _ => {}
        }
    }

    fn will_log(&self, _label: &str) -> bool {
        true
    }
}

#[derive(Clone, Debug, Default)]
struct KeyLogMemoInner {
    client_traffic_secret: Vec<u8>,
    server_traffic_secret: Vec<u8>,
}

#[derive(Debug, PartialEq)]
enum Side {
    Client,
    Server,
}

static GREASE_HPKE_SUITE: &dyn Hpke = hpke::DH_KEM_X25519_HKDF_SHA256_AES_128;

const GREASE_25519_PUBKEY: &[u8] = &[
    0x67, 0x35, 0xCA, 0x50, 0x21, 0xFC, 0x4F, 0xE6, 0x29, 0x3B, 0x31, 0x2C, 0xB5, 0xE0, 0x97, 0xD8,
    0xD0, 0x58, 0x97, 0xCF, 0x5C, 0x15, 0x12, 0x79, 0x4B, 0xEF, 0x1D, 0x98, 0x52, 0x74, 0xDC, 0x5E,
];

// nb. hpke::ALL_SUPPORTED_SUITES omits fips-incompatible options,
// this includes them. bogo fips tests are activated by -fips-202205
// (and no ech tests use that option)
static ALL_HPKE_SUITES: &[&dyn Hpke] = &[
    hpke::DH_KEM_P256_HKDF_SHA256_AES_128,
    hpke::DH_KEM_P256_HKDF_SHA256_AES_256,
    hpke::DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305,
    hpke::DH_KEM_P384_HKDF_SHA384_AES_128,
    hpke::DH_KEM_P384_HKDF_SHA384_AES_256,
    hpke::DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305,
    hpke::DH_KEM_P521_HKDF_SHA512_AES_128,
    hpke::DH_KEM_P521_HKDF_SHA512_AES_256,
    hpke::DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305,
    hpke::DH_KEM_X25519_HKDF_SHA256_AES_128,
    hpke::DH_KEM_X25519_HKDF_SHA256_AES_256,
    hpke::DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305,
];

static BOGO_NACK: i32 = 89;

const MAX_MESSAGE_SIZE: usize = 0xffff + 5;
