//! Opt-in, local upgrades for an established TLS 1.3 server.
//!
//! A trusted supervisor admits both executables and keeps a duplicate of the
//! accepted TCP socket. It gives the duplicate to the successor without doing
//! I/O on it. Both workers receive the same fresh [Grant] independently.
//! They connect a dedicated Unix stream directly to one another and authenticate
//! with separate control certificates. See the repository's native handoff guide
//! for the ownership contract and exclusions.
//!
//! Ordinary connections cannot be enrolled after the handshake. There is no
//! caller-readable snapshot, persistent ticket or API to replay a transfer.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use pki_types::{DnsName, FipsStatus, ServerName};

use super::{NoServerSessionStorage, ServerConfig, Tls13Tickets};
use crate::common_state::{ConnectionOutput, OutputEvent};
use crate::crypto::{CertificateIdentity, CipherSuite, CryptoProvider, Identity};
use crate::enums::{CertificateType, ProtocolVersion};
use crate::sync::Arc;
use crate::verify::{ClientIdentity, VerifiedIdentity};
use crate::{
    ClientConfig, Connection, HandshakeKind, NoKeyLog, ServerSide, SideData, Tcp, Tls13CipherSuite,
};

mod channel;
mod io_stream;
mod state;

use io_stream::Stream;
type ServerConnection = Connection<ServerSide, Tcp>;

pub(crate) use channel::TransportKey;
use channel::{Channel, digest};

// Constructed only after authenticating a continuation of a completed
// handshake. This is distinct from locally verifying a new Finished message.
pub(super) struct AuthenticatedHandoff(());

/// A supervisor-approved process with a dedicated mutual TLS identity.
#[derive(Clone, Copy)]
#[expect(clippy::exhaustive_structs)]
pub struct Worker {
    /// Linux process ID, in the same PID namespace as the other worker.
    pub pid: u32,
    /// SHA-256 of the approved executable file.
    pub executable_sha256: [u8; 32],
    /// SHA-256 of the DER leaf certificate for this worker's control channel.
    pub certificate_sha256: [u8; 32],
}

/// One approved transition, supplied by the trusted supervisor on both sides.
///
/// Never construct a grant from claims made by the other endpoint. The
/// supervisor must pin the process lifetimes and prevent exec, descriptor
/// forwarding and competing writers for the entire operation.
#[expect(clippy::exhaustive_structs)]
pub struct Grant {
    /// Unique, nonzero operation identifier. Never reuse it, even on retry.
    pub operation: [u8; 32],
    /// Digest of the service, tenant and compatible authorization policy.
    pub policy: [u8; 32],
    /// Linux socket cookie recorded by the supervisor at accept time.
    pub socket_cookie: u64,
    /// SHA-256 of the original, authorized application client's DER leaf.
    pub client_sha256: [u8; 32],
    /// Currently serving worker.
    pub source: Worker,
    /// Authorized replacement.
    pub successor: Worker,
    /// Local monotonic deadline for the entire operation, including exit.
    pub deadline: Instant,
}

/// Non-sensitive reason for declining or terminating an upgrade.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum Error {
    /// Unsupported profile, negotiation or provider.
    Profile,
    /// There is no empty record and application boundary.
    Busy,
    /// Worker, socket, grant or authorization mismatch.
    Unauthorized,
    /// The protected channel failed, timed out or closed before commit.
    Channel,
    /// Incompatible or damaged transfer.
    Invalid,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Self::Channel
    }
}

/// The service's explicit TLS and authorization profile.
#[derive(Clone)]
pub struct Profile {
    config: Arc<ServerConfig>,
    name: DnsName<'static>,
    policy: [u8; 32],
}

impl Profile {
    /// Configure a single SNI, ALPN and TLS 1.3 AES-128-GCM suite.
    ///
    /// The server must require X.509 client authentication. The private copy
    /// disables tickets, resumption and key logging. The policy digest must
    /// cover the exact crypto provider, tenant, local identity and authorization
    /// rules for this service.
    pub fn new(
        mut config: ServerConfig,
        name: DnsName<'static>,
        policy: [u8; 32],
    ) -> Result<Self, Error> {
        restrict(&mut config)?;
        if policy == [0; 32]
            || !matches!(config.alpn_protocols.as_slice(), [alpn] if (1..=255).contains(&alpn.as_ref().len()))
        {
            return Err(Error::Profile);
        }
        Ok(Self {
            config: Arc::new(config),
            name,
            policy,
        })
    }

    fn verify(
        &self,
        identity: &Identity<'static>,
        grant: &Grant,
        authorize: &impl Fn(&CertificateIdentity<'static>) -> bool,
    ) -> Result<VerifiedIdentity<'static>, Error> {
        grant.remaining()?;
        let chain = x509(identity)?;
        if digest(chain.end_entity.as_ref()) != grant.client_sha256 {
            return Err(Error::Unauthorized);
        }
        let verified = self
            .config
            .verifier
            .verify_identity(&ClientIdentity {
                identity,
                now: self
                    .config
                    .current_time()
                    .map_err(|_| Error::Unauthorized)?,
            })
            .map_err(|_| Error::Unauthorized)?;
        if verified.identity != *identity || !authorize(chain) {
            return Err(Error::Unauthorized);
        }
        grant.remaining()?;
        Ok(verified)
    }
}

fn restrict(config: &mut ServerConfig) -> Result<(), Error> {
    suite(config.provider())?;
    if !config.verifier.offer_client_auth()
        || !config.verifier.client_auth_mandatory()
        || config
            .verifier
            .choose_certificate_type(&[CertificateType::X509])
            != Some(CertificateType::X509)
        || config
            .verifier
            .choose_certificate_type(&[CertificateType::RawPublicKey])
            .is_some()
        || config.max_early_data_size != 0
        || config.enable_secret_extraction
        || config.send_half_rtt_data
        || !matches!(config.fips(), FipsStatus::Unvalidated)
    {
        return Err(Error::Profile);
    }
    config.key_log = Arc::new(NoKeyLog);
    config.send_tls13_tickets = Tls13Tickets { default: 0, max: 0 };
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.ticketer = None;
    Ok(())
}

fn suite(provider: &CryptoProvider) -> Result<&'static Tls13CipherSuite, Error> {
    match provider.tls13_cipher_suites.as_ref() {
        [suite]
            if provider.tls12_cipher_suites.is_empty()
                && suite.common.suite == CipherSuite::TLS13_AES_128_GCM_SHA256 =>
        {
            Ok(*suite)
        }
        _ => Err(Error::Profile),
    }
}

fn established(conn: &Connection<impl SideData, Tcp>) -> bool {
    conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
        && conn.handshake_kind() == Some(HandshakeKind::Full)
        && conn
            .negotiated_cipher_suite()
            .is_some_and(|s| s.suite() == CipherSuite::TLS13_AES_128_GCM_SHA256)
        && !conn.is_handshaking()
}

fn x509<'a>(identity: &'a Identity<'static>) -> Result<&'a CertificateIdentity<'static>, Error> {
    match identity {
        Identity::X509(chain) => Ok(chain),
        Identity::RawPublicKey(_) => Err(Error::Unauthorized),
    }
}

/// A server bound to its TCP socket from the beginning of the handshake.
///
/// Only this owner can drive TLS. Keep all other copies of the file descriptor
/// idle. Drain application work and flush writes before calling [Self::prepare].
pub struct Server {
    stream: Stream<ServerSide, TcpStream>,
    profile: Profile,
    cookie: u64,
}

impl Server {
    /// Start a fresh server handshake on an accepted TCP connection.
    pub fn new(profile: Profile, socket: TcpStream) -> Result<Self, Error> {
        let cookie = channel::cookie(&socket)?;
        let conn = ServerConnection::new(profile.config.clone()).map_err(|_| Error::Profile)?;
        Ok(Self {
            stream: Stream::new(conn, socket, Vec::new()),
            profile,
            cookie,
        })
    }

    /// Inspect the negotiation without granting separate access to TLS I/O.
    pub fn connection(&self) -> &Connection<ServerSide, Tcp> {
        &self.stream.conn
    }

    /// Kernel identity of this accepted socket.
    pub fn socket_cookie(&self) -> u64 {
        self.cookie
    }

    /// Whether the server has pending output that must be flushed.
    pub fn wants_write(&self) -> bool {
        !self.stream.output.is_empty()
    }

    /// Finish the pending handshake or process one round of I/O on this socket.
    pub fn complete_io(&mut self) -> io::Result<(usize, usize)> {
        let result = self.stream.complete_io()?;
        self.check_negotiation()?;
        Ok(result)
    }

    fn check_negotiation(&self) -> io::Result<()> {
        let conn = self.connection();
        if !established(conn)
            || conn.side().server_name() != Some(&self.profile.name)
            || conn.alpn_protocol()
                != self
                    .profile
                    .config
                    .alpn_protocols
                    .first()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    fn start_io(&mut self) -> io::Result<()> {
        if self.connection().is_handshaking() {
            self.complete_io()?;
        }
        self.check_negotiation()
    }

    /// Queue an orderly end to this connection. Flush to send the alert.
    pub fn send_close_notify(&mut self) -> io::Result<()> {
        self.stream
            .conn
            .send_close_notify(&mut self.stream.output)
            .map_err(io::Error::other)
    }

    /// Park the original server while its authorized replacement stages.
    ///
    /// On failure the caller retains the only usable connection. Once prepared,
    /// either roll back or commit and promptly exit the original process.
    pub fn prepare(
        mut self,
        control: UnixStream,
        authentication: ServerConfig,
        grant: Grant,
    ) -> Result<Prepared, Refused> {
        match self.offer(control, authentication, &grant) {
            Ok(channel) => Ok(Prepared {
                server: self,
                channel,
            }),
            Err(reason) => Err(Refused {
                reason,
                original: Box::new(self),
            }),
        }
    }

    fn offer(
        &mut self,
        control: UnixStream,
        authentication: ServerConfig,
        grant: &Grant,
    ) -> Result<Channel<ServerSide>, Error> {
        self.check_socket(grant)?;
        if !self.stream.is_idle() {
            return Err(Error::Busy);
        }
        let state = state::capture(self, grant)?;
        let mut channel = Channel::source(control, authentication, grant)?;
        channel.send(state)?;
        Ok(channel)
    }

    /// Stage a replacement and wait for explicit commit and original process exit.
    ///
    /// The socket must duplicate the one held by the source. This method performs
    /// no I/O on it. Supply a fresh control client identity and the source's
    /// authenticated DNS name. The current client verifier and the authorization
    /// callback must both accept the original chain before readiness and again
    /// at activation. On success the next write to the network starts with a
    /// TLS 1.3 KeyUpdate. Drive pending output even if the application is idle.
    /// An error never authorizes retry after an ambiguous commit.
    pub fn receive(
        profile: Profile,
        socket: TcpStream,
        control: UnixStream,
        authentication: ClientConfig,
        source_name: ServerName<'static>,
        grant: Grant,
        authorize: impl Fn(&CertificateIdentity<'static>) -> bool,
    ) -> Result<Self, Error> {
        let mut server = Self::new(profile, socket)?;
        server.check_socket(&grant)?;
        let mut channel = Channel::successor(control, authentication, source_name, &grant)?;
        channel.stage(&mut server, &grant, &authorize)?;
        channel.await_commit()?;
        server.check_socket(&grant)?;
        let identity = &server
            .connection()
            .peer_identity()
            .ok_or(Error::Unauthorized)?
            .identity;
        let verified = server
            .profile
            .verify(identity, &grant, &authorize)?;
        server
            .stream
            .conn
            .common
            .outputs
            .handle(OutputEvent::PeerIdentity(verified));
        // Use the inherited write position only for the protocol transition.
        // A fresh provider object cannot continue an arbitrary run of records
        // in the old epoch. Queue the update only after ownership is exclusive.
        server
            .stream
            .conn
            .refresh_traffic_keys(&mut server.stream.output)
            .map_err(|_| Error::Invalid)?;
        grant.remaining()?;
        Ok(server)
    }

    fn check_socket(&self, grant: &Grant) -> Result<(), Error> {
        grant.remaining()?;
        if self.cookie != grant.socket_cookie
            || self.cookie != channel::cookie(&self.stream.sock)?
            || self.profile.policy != grant.policy
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}

impl Read for Server {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // A capacity probe must not wait for or consume the next TLS record.
        if buf.is_empty() {
            return Ok(0);
        }
        self.start_io()?;
        self.stream.read(buf)
    }
}

impl Write for Server {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.start_io()?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// A pre-commit failure. The original connection is still owned here.
pub struct Refused {
    /// Non-sensitive refusal category.
    pub reason: Error,
    original: Box<Server>,
}

impl fmt::Debug for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.reason.fmt(f)
    }
}

impl Refused {
    /// Resume the original server without retrying any application I/O.
    pub fn resume(self) -> Server {
        *self.original
    }
}

/// A quiescent owner with a staged, inactive successor.
#[must_use = "commit or roll back the prepared server"]
pub struct Prepared {
    server: Server,
    channel: Channel<ServerSide>,
}

impl Prepared {
    /// Close the control connection and return the original owner to service.
    pub fn rollback(self) -> Server {
        self.server
    }

    /// Irrevocably give up the original connection, then signal commit.
    ///
    /// Exit the source process immediately after success. On error the commit
    /// may have reached the successor. Fail closed and never restart the source.
    pub fn commit(mut self) -> Result<(), Error> {
        drop(self.server);
        self.channel.commit()
    }
}
