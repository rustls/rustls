//! This is an example server that uses rustls for TLS, and [mio] for I/O.
//!
//! It uses command line flags to demonstrate configuring a TLS server that may:
//!  * Specify supported TLS protocol versions
//!  * Customize cipher suite selection
//!  * Perform optional or mandatory client certificate authentication
//!  * Check client certificates for revocation status with CRLs
//!  * Support session tickets
//!  * Staple an OCSP response
//!
//! See `--help` output for more details.
//!
//! You may set the `SSLKEYLOGFILE` env var when using this example to write a
//! log file with key material (insecure) for debugging purposes. See [`rustls::KeyLog`]
//! for more information.
//!
//! Note that `unwrap()` is used to deal with networking errors; this is not something
//! that is sensible outside of example code.
//!
//! [mio]: https://docs.rs/mio/latest/mio/

use core::mem;
use std::collections::HashMap;
use std::io::{self, IsTerminal, Read, Write, stderr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::{fs, net};

use clap::{Parser, Subcommand};
use mio::net::{TcpListener, TcpStream};
use rustls::crypto::{CryptoProvider, Identity};
use rustls::enums::{ApplicationProtocol, ProtocolVersion};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, CertificateRevocationListDer, PrivateKeyDer};
use rustls::server::{NoServerSessionStorage, ServerHandshake, WebPkiClientVerifier};
use rustls::{Connection, NeedsInput, RootCertStore, ServerConfig, ServerSide, Tcp, VecInput};
use rustls_aws_lc_rs as provider;
use rustls_util::{HandshakeError, complete_handshake};
use tracing::{Level, debug, error};

// Token for our listening socket.
const LISTENER: mio::Token = mio::Token(0);

// Which mode the server operates in.
#[derive(Clone, Debug, Subcommand)]
enum ServerMode {
    /// Write back received bytes
    Echo,

    /// Do one read, then write a bodged HTTP response and
    /// cleanly close the connection.
    Http,

    /// Forward traffic to/from given port on localhost.
    Forward { port: u16 },
}

/// This binds together a TCP listening socket, some outstanding
/// connections, and a TLS server configuration.
struct TlsServer {
    server: TcpListener,
    connections: HashMap<mio::Token, OpenConnection>,
    next_id: usize,
    tls_config: Arc<ServerConfig>,
    mode: ServerMode,
}

impl TlsServer {
    fn new(server: TcpListener, mode: ServerMode, cfg: Arc<ServerConfig>) -> Self {
        Self {
            server,
            connections: HashMap::new(),
            next_id: 2,
            tls_config: cfg,
            mode,
        }
    }

    fn accept(&mut self, registry: &mio::Registry) -> Result<(), io::Error> {
        loop {
            match self.server.accept() {
                Ok((socket, addr)) => {
                    debug!("Accepting new connection from {addr:?}");

                    let tls_config = self.tls_config.clone();
                    let mode = self.mode.clone();

                    let token = mio::Token(self.next_id);
                    self.next_id += 1;

                    let mut connection = OpenConnection::new(socket, token, mode, tls_config);
                    connection.register(registry);
                    self.connections
                        .insert(token, connection);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(err) => {
                    println!("encountered error while accepting connection; err={err:?}");
                    return Err(err);
                }
            }
        }
    }

    fn conn_event(&mut self, registry: &mio::Registry, event: &mio::event::Event) {
        let token = event.token();

        if self.connections.contains_key(&token) {
            self.connections
                .get_mut(&token)
                .unwrap()
                .ready(registry, event);

            if self.connections[&token].is_closed() {
                self.connections.remove(&token);
            }
        }
    }
}

/// This is a connection which has been accepted by the server,
/// and is currently being served.
///
/// It has a TCP-level stream, a TLS-level connection state, and some
/// other state/metadata.
struct OpenConnection {
    socket: TcpStream,
    token: mio::Token,
    closing: bool,
    closed: bool,
    mode: ServerMode,
    tls_config: Arc<ServerConfig>,
    tls_state: TlsState,
    back: Option<TcpStream>,
    input: VecInput,
    output: Vec<u8>,
    pending: Vec<u8>,
    sent_http_response: bool,
}

/// The state of the TLS-level connection.
#[derive(Default)]
enum TlsState {
    Handshaking(NeedsInput<ServerSide, Tcp>),
    Connected(Connection<ServerSide, Tcp>),
    #[default]
    Failed,
}

/// Open a plaintext TCP-level connection for forwarded connections.
fn open_back(mode: &ServerMode) -> Option<TcpStream> {
    match *mode {
        ServerMode::Forward { port } => {
            let addr = net::SocketAddrV4::new(net::Ipv4Addr::new(127, 0, 0, 1), port);
            let conn = TcpStream::connect(net::SocketAddr::V4(addr)).unwrap();
            Some(conn)
        }
        _ => None,
    }
}

/// This used to be conveniently exposed by mio: map EWOULDBLOCK
/// errors to something less-errory.
fn try_read(r: io::Result<usize>) -> io::Result<Option<usize>> {
    match r {
        Ok(len) => Ok(Some(len)),
        Err(e) => {
            if e.kind() == io::ErrorKind::WouldBlock {
                Ok(None)
            } else {
                Err(e)
            }
        }
    }
}

impl OpenConnection {
    fn new(
        socket: TcpStream,
        token: mio::Token,
        mode: ServerMode,
        tls_config: Arc<ServerConfig>,
    ) -> Self {
        let back = open_back(&mode);
        Self {
            socket,
            token,
            closing: false,
            closed: false,
            mode,
            tls_config,
            tls_state: TlsState::Handshaking(ServerHandshake::start()),
            back,
            input: VecInput::default(),
            output: Vec::new(),
            pending: Vec::new(),
            sent_http_response: false,
        }
    }

    /// We're a connection, and we have something to do.
    fn ready(&mut self, registry: &mio::Registry, ev: &mio::event::Event) {
        // If we're readable: read some TLS, handle any plaintext it
        // yields, then see if the backend is readable too.
        if ev.is_readable() {
            self.do_tls_read();
            self.try_back_read();
            self.flush_pending();
        }

        if ev.is_writable() {
            self.do_tls_write_and_handle_error();
        }

        if self.closing {
            let _ = self
                .socket
                .shutdown(net::Shutdown::Both);
            self.close_back();
            self.closed = true;
            self.deregister(registry);
        } else {
            self.reregister(registry);
        }
    }

    /// Close the backend connection for forwarded sessions.
    fn close_back(&mut self) {
        if let Some(back) = self.back.take() {
            back.shutdown(net::Shutdown::Both)
                .unwrap();
        }
    }

    fn do_tls_read(&mut self) {
        if let TlsState::Handshaking(_) = self.tls_state {
            self.do_handshake();
            return;
        }

        // Read some TLS data.
        match self.input.read(&mut self.socket) {
            Err(err) => {
                if let io::ErrorKind::WouldBlock = err.kind() {
                    return;
                }

                error!("read error {err:?}");
                self.closing = true;
                return;
            }
            Ok(0) => {
                debug!("eof");
                self.closing = true;
                return;
            }
            Ok(_) => {}
        };

        self.process_input();
    }

    /// Progress the handshake as far as the socket allows.
    fn do_handshake(&mut self) {
        while let TlsState::Handshaking(handshake) = mem::take(&mut self.tls_state) {
            let result = complete_handshake(
                handshake,
                &mut self.socket,
                &mut self.input,
                &mut self.output,
            );

            let next = match result {
                Ok(ServerHandshake::Accepted(accepted)) => accepted
                    .choose_config(self.tls_config.clone(), &mut self.output)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err)),
                Ok(next) => Ok(next),
                Err(HandshakeError::WouldBlock(handshake)) => {
                    self.tls_state = TlsState::Handshaking(*handshake);
                    return;
                }
                Err(err) => Err(io::Error::from(err)),
            };

            match next {
                Ok(ServerHandshake::NeedsInput(handshake)) => {
                    self.tls_state = TlsState::Handshaking(handshake)
                }
                Ok(ServerHandshake::EarlyData(early_data)) => {
                    let (data, handshake) = early_data.into_next();
                    self.tls_state = TlsState::Handshaking(handshake);
                    debug!("early data read {:?}", data.len());
                    self.incoming_plaintext(&data);
                }
                Ok(ServerHandshake::Complete(done)) => {
                    self.tls_state = TlsState::Connected(done.conn);
                    break;
                }
                result => {
                    error!("handshake failed: {result:?}");
                    self.closing = true;
                    // An alert for the peer may be waiting to be sent.
                    let _ = self.tls_write();
                    return;
                }
            }
        }

        // Application data may have arrived along with the end of the handshake.
        self.process_input();
    }

    /// Process all complete TLS messages in our input buffer.
    fn process_input(&mut self) {
        let TlsState::Connected(conn) = &mut self.tls_state else {
            return;
        };

        let mut received_plaintext = Vec::new();
        let result = conn
            .read_tls(&mut self.input, &mut self.output)
            .handle_all(&mut received_plaintext);

        if let Err(error) = result {
            error!("cannot read plaintext: {error:?}");
            self.closing = true;
            return;
        }

        if !received_plaintext.is_empty() {
            self.incoming_plaintext(&received_plaintext);
        }
    }

    fn try_back_read(&mut self) {
        if self.back.is_none() {
            return;
        }

        // Try a non-blocking read.
        let mut buf = [0u8; 1024];
        let back = self.back.as_mut().unwrap();
        let rc = try_read(back.read(&mut buf));

        if rc.is_err() {
            error!("backend read failed: {rc:?}");
            self.closing = true;
            return;
        }

        let maybe_len = rc.unwrap();

        // If we have a successful but empty read, that's an EOF.
        // Otherwise, we shove the data into the TLS session.
        match maybe_len {
            Some(0) => {
                debug!("back eof");
                self.closing = true;
            }
            Some(len) => self.send_plaintext(&buf[..len]),
            None => {}
        };
    }

    /// Encrypt `plaintext` into `output`, or queue it if the handshake is
    /// still in progress (which can happen if plaintext arrives as early data).
    fn send_plaintext(&mut self, plaintext: &[u8]) {
        self.pending
            .extend_from_slice(plaintext);
        self.flush_pending();
    }

    /// Encrypt queued plaintext, unless the handshake is still in progress.
    fn flush_pending(&mut self) {
        let TlsState::Connected(conn) = &mut self.tls_state else {
            return;
        };

        if self.pending.is_empty() {
            return;
        }

        let pending = mem::take(&mut self.pending);
        conn.write((&pending).into(), &mut self.output)
            .unwrap();
        if let ServerMode::Http = self.mode {
            conn.send_close_notify(&mut self.output)
                .unwrap();
        }
    }

    /// Process some amount of received plaintext.
    fn incoming_plaintext(&mut self, buf: &[u8]) {
        match self.mode {
            ServerMode::Echo => self.send_plaintext(buf),
            ServerMode::Http => {
                self.send_http_response_once();
            }
            ServerMode::Forward { .. } => {
                self.back
                    .as_mut()
                    .unwrap()
                    .write_all(buf)
                    .unwrap();
            }
        }
    }

    fn send_http_response_once(&mut self) {
        let response =
            b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\nHello world from rustls tlsserver\r\n";
        if !self.sent_http_response {
            self.send_plaintext(response);
            self.sent_http_response = true;
        }
    }

    fn tls_write(&mut self) -> io::Result<usize> {
        let len = self.socket.write(&self.output)?;
        self.output.drain(..len);
        Ok(len)
    }

    fn do_tls_write_and_handle_error(&mut self) {
        let rc = self.tls_write();
        if rc.is_err() {
            error!("write failed {rc:?}");
            self.closing = true;
        }
    }

    fn register(&mut self, registry: &mio::Registry) {
        let event_set = self.event_set();
        registry
            .register(&mut self.socket, self.token, event_set)
            .unwrap();

        if let Some(back) = &mut self.back {
            registry
                .register(back, self.token, mio::Interest::READABLE)
                .unwrap();
        }
    }

    fn reregister(&mut self, registry: &mio::Registry) {
        let event_set = self.event_set();
        registry
            .reregister(&mut self.socket, self.token, event_set)
            .unwrap();
    }

    fn deregister(&mut self, registry: &mio::Registry) {
        registry
            .deregister(&mut self.socket)
            .unwrap();

        if let Some(back) = self.back.as_mut() {
            registry.deregister(back).unwrap();
        }
    }

    /// What IO events we're currently waiting for, based on buffered TLS output.
    fn event_set(&self) -> mio::Interest {
        let rd = true;
        let wr = !self.output.is_empty();

        if rd && wr {
            mio::Interest::READABLE | mio::Interest::WRITABLE
        } else if wr {
            mio::Interest::WRITABLE
        } else {
            mio::Interest::READABLE
        }
    }

    fn is_closed(&self) -> bool {
        self.closed
    }
}

/// Runs a TLS server on :PORT. The default PORT is 443.
///
/// `echo` mode means the server echoes received data on each connection.
///
/// `http` mode means the server blindly sends a HTTP response on each connection.
///
/// `forward` means the server forwards plaintext to a connection made to `localhost:fport`.
///
/// `--certs` names the full certificate chain, `--key` provides the private key.
#[derive(Debug, Parser)]
struct Args {
    #[command(subcommand)]
    mode: ServerMode,
    /// Listen on port.
    #[clap(short, long, default_value = "443")]
    port: u16,
    /// Emit log output.
    #[clap(short, long)]
    verbose: bool,
    /// Disable default TLS version list, and use the given versions instead.
    #[clap(long)]
    protover: Vec<String>,
    /// Disable default cipher suite list, and use the given suites instead.
    #[clap(long)]
    suite: Vec<String>,
    /// Negotiate the given protocols using ALPN.
    #[clap(long)]
    proto: Vec<Vec<u8>>,
    /// Read server certificates from the given file. This should contain PEM-format certificates
    /// in the right order (the first certificate should certify the end entity, matching the
    /// private key, the last should be a root CA).
    #[clap(long)]
    certs: PathBuf,
    /// Perform client certificate revocation checking using the DER-encoded CRLs from the given
    /// files.
    #[clap(long)]
    crl: Vec<PathBuf>,
    /// Read private key from the given file. This should be a private key in PEM format.
    #[clap(long)]
    key: PathBuf,
    /// Read DER-encoded OCSP response from the given file and staple to certificate.
    #[clap(long)]
    ocsp: Option<PathBuf>,
    /// Enable client authentication, and accept certificates signed by those roots provided in
    /// the given file.
    #[clap(long)]
    auth: Option<PathBuf>,
    /// Send a fatal alert if the client does not complete client authentication.
    #[clap(long)]
    require_auth: bool,
    /// Disable stateful session resumption.
    #[clap(long)]
    no_resumption: bool,
    /// Support tickets (stateless resumption).
    #[clap(long)]
    tickets: bool,
    /// Support receiving this many bytes with 0-RTT.
    #[clap(long, default_value = "0")]
    max_early_data: u32,
}

impl Args {
    fn provider(&self) -> (Vec<ProtocolVersion>, CryptoProvider) {
        let (versions, provider) = match lookup_versions(&self.protover).as_slice() {
            versions @ [ProtocolVersion::TLSv1_2] => {
                (versions.to_vec(), provider::DEFAULT_TLS12_PROVIDER)
            }
            versions @ [ProtocolVersion::TLSv1_3] => {
                (versions.to_vec(), provider::DEFAULT_TLS13_PROVIDER)
            }
            _ => (
                vec![ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3],
                provider::DEFAULT_PROVIDER,
            ),
        };

        let provider = match self.suite.as_slice() {
            [] => provider,
            _ => filter_suites(provider, &self.suite),
        };

        (versions, provider)
    }
}

/// Alter `provider` to reduce the set of ciphersuites to just `suites`
fn filter_suites(mut provider: CryptoProvider, suites: &[String]) -> CryptoProvider {
    // first, check `suites` all name known suites, and will have some effect
    let known_suites = provider
        .tls12_cipher_suites
        .iter()
        .map(|cs| cs.common.suite)
        .chain(
            provider
                .tls13_cipher_suites
                .iter()
                .map(|cs| cs.common.suite),
        )
        .map(|cs| format!("{:?}", cs).to_lowercase())
        .collect::<Vec<String>>();

    for s in suites {
        if !known_suites.contains(&s.to_lowercase()) {
            panic!(
                "unsupported ciphersuite '{s}'; should be one of {known_suites}",
                known_suites = known_suites.join(", ")
            );
        }
    }

    // now discard non-named suites
    provider
        .tls12_cipher_suites
        .to_mut()
        .retain(|cs| {
            let name = format!("{:?}", cs.common.suite).to_lowercase();
            suites
                .iter()
                .any(|s| s.to_lowercase() == name)
        });
    provider
        .tls13_cipher_suites
        .to_mut()
        .retain(|cs| {
            let name = format!("{:?}", cs.common.suite).to_lowercase();
            suites
                .iter()
                .any(|s| s.to_lowercase() == name)
        });

    provider
}

/// Make a vector of protocol versions named in `versions`
fn lookup_versions(versions: &[String]) -> Vec<ProtocolVersion> {
    let mut out = Vec::new();

    for vname in versions {
        let version = match vname.as_ref() {
            "1.2" => ProtocolVersion::TLSv1_2,
            "1.3" => ProtocolVersion::TLSv1_3,
            _ => panic!("cannot look up version '{vname}', valid are '1.2' and '1.3'"),
        };
        if !out.contains(&version) {
            out.push(version);
        }
    }

    out
}

fn load_certs(filename: &Path) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_file_iter(filename)
        .expect("cannot open certificate file")
        .map(|result| result.unwrap())
        .collect()
}

fn load_private_key(filename: &Path) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_file(filename).expect("cannot read private key file")
}

fn load_ocsp(filename: Option<&Path>) -> Vec<u8> {
    let mut ret = Vec::new();

    if let Some(name) = filename {
        fs::File::open(name)
            .expect("cannot open ocsp file")
            .read_to_end(&mut ret)
            .unwrap();
    }

    ret
}

fn load_crls(
    filenames: impl Iterator<Item = impl AsRef<Path>>,
) -> Vec<CertificateRevocationListDer<'static>> {
    filenames
        .map(|filename| {
            CertificateRevocationListDer::from_pem_file(filename).expect("cannot read CRL file")
        })
        .collect()
}

fn make_config(args: &Args) -> Arc<ServerConfig> {
    let (versions, provider) = args.provider();
    let client_auth = if let Some(auth) = &args.auth {
        let roots = load_certs(auth);
        let mut client_auth_roots = RootCertStore::empty();
        for root in roots {
            client_auth_roots.add(root).unwrap();
        }
        let crls = load_crls(args.crl.iter());
        if args.require_auth {
            Arc::new(
                WebPkiClientVerifier::builder(client_auth_roots.into(), &provider)
                    .with_crls(crls)
                    .build()
                    .unwrap(),
            )
        } else {
            Arc::new(
                WebPkiClientVerifier::builder(client_auth_roots.into(), &provider)
                    .with_crls(crls)
                    .allow_unauthenticated()
                    .build()
                    .unwrap(),
            )
        }
    } else {
        WebPkiClientVerifier::no_client_auth()
    };

    let certs = load_certs(&args.certs);
    let privkey = load_private_key(&args.key);
    let ocsp = load_ocsp(args.ocsp.as_deref());

    let mut config = ServerConfig::builder(provider.into())
        .with_client_cert_verifier(client_auth)
        .with_single_cert_with_ocsp(
            Arc::new(Identity::from_cert_chain(certs).unwrap()),
            privkey,
            Arc::from(ocsp),
        )
        .expect("bad certificates/private key");

    // Allow using SSLKEYLOGFILE in debug builds.
    #[cfg(debug_assertions)]
    {
        config.key_log = Arc::new(rustls_util::KeyLogFile::new());
    }

    if args.no_resumption {
        config.session_storage = Arc::new(NoServerSessionStorage {});
    }

    if args.tickets {
        config.ticketer = Some(
            provider::DEFAULT_PROVIDER
                .ticketer_factory
                .ticketer()
                .unwrap(),
        );
    }

    if args.max_early_data > 0 {
        if !versions.contains(&ProtocolVersion::TLSv1_3) {
            panic!("Early data is only available for servers supporting TLS1.3");
        }
        if args.no_resumption {
            panic!("Early data requires resumption.");
        }
        if args.tickets {
            panic!("Early data is not supported for stateless resumption (--tickets).");
        }
        config.max_early_data_size = args.max_early_data;
    }

    config.alpn_protocols = args
        .proto
        .iter()
        .map(|bytes| {
            ApplicationProtocol::try_from(bytes.clone()).expect("invalid ALPN protocol name")
        })
        .collect();

    Arc::new(config)
}

fn main() {
    let args = Args::parse();
    if args.verbose {
        tracing_subscriber::fmt()
            .with_max_level(Level::TRACE)
            .with_writer(stderr)
            .with_ansi(stderr().is_terminal())
            .init();
    }

    if !args.crl.is_empty() && args.auth.is_none() {
        println!("--crl can only be provided with --auth enabled");
        return;
    }

    let mut addr: net::SocketAddr = "[::]:443".parse().unwrap();
    addr.set_port(args.port);

    let config = make_config(&args);

    let mut listener = TcpListener::bind(addr).expect("cannot listen on port");
    println!("listening on {addr}");
    let mut poll = mio::Poll::new().unwrap();
    poll.registry()
        .register(&mut listener, LISTENER, mio::Interest::READABLE)
        .unwrap();

    let mut tlsserv = TlsServer::new(listener, args.mode, config);

    let mut events = mio::Events::with_capacity(256);
    loop {
        match poll.poll(&mut events, None) {
            Ok(_) => {}
            // Polling can be interrupted (e.g. by a debugger) - retry if so.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                panic!("poll failed: {e:?}")
            }
        }

        for event in events.iter() {
            match event.token() {
                LISTENER => {
                    tlsserv
                        .accept(poll.registry())
                        .expect("error accepting socket");
                }
                _ => tlsserv.conn_event(poll.registry(), event),
            }
        }
    }
}
