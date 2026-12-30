use alloc::vec::Vec;
use core::fmt;

use pki_types::{DnsName, FipsStatus};

#[cfg(doc)]
use super::config::ServerConfig;
use crate::common_state::{Event, Side};
use crate::conn::private::SideOutput;
use crate::conn::{
    Accepted, CompletedHandshake, Context, DataKind, Handshaking, KeyingMaterialExporter,
    NeedsInput, Next, Processed, SendPath, ServerNext, SideData, Tcp, Transport,
    VerifyPeerIdentity,
};
use crate::crypto::cipher::OutboundPlain;
use crate::error::Error;
use crate::quic::ServerHandshake as QuicServerHandshake;
use crate::server::hs::{ApplicationState, PeerState, ReadClientHello, VerifyClientIdentity};
use crate::verify::ClientIdentity;

impl<T: Transport> Handshaking<PeerState, ServerSide, T> {
    pub(crate) fn for_acceptor(transport: T) -> Self {
        Self {
            state: PeerState::ReadClientHello(ReadClientHello::new(transport.protocol())),
            cx: Context::new(
                ServerSide::default(),
                Side::Server,
                FipsStatus::Unvalidated,
                transport,
            ),
        }
    }
}

/// An in-progress TLS server handshake.
#[non_exhaustive]
#[derive(Debug)]
pub enum ServerHandshake {
    /// More data needs to be received to make progress.
    NeedsInput(NeedsInput<ServerSide>),

    /// A complete `ClientHello` has been received.
    ///
    /// The handshake can be progressed by choosing a [`ServerConfig`] based on
    /// [`Accepted::client_hello()`] and providing it to [`Accepted::choose_config()`].
    Accepted(Accepted<Tcp>),

    /// The client's presented identity must be verified.
    ///
    /// See [`VerifyPeerIdentity`] for how to proceed.
    VerifyClientIdentity(VerifyPeerIdentity<ServerSide, Tcp>),

    /// A piece of TLS1.3 0RTT/"early" data has been received from the client.
    ///
    /// Read it via [`ReceivedEarlyData::into_next()`] to continue the handshake.
    EarlyData(ReceivedEarlyData),

    /// The handshake is complete.
    Complete(CompletedHandshake<ServerSide, Tcp>),
}

impl ServerHandshake {
    /// Creates a new [`ServerHandshake`] via the payload of the [`ServerHandshake::NeedsInput`] variant.
    ///
    /// It is a fundamental fact of server TLS connections that the server reads first; this is reflected
    /// in the returned type.
    ///
    /// You may wrap this in the [`ServerHandshake::NeedsInput`] variant to generalise the type to a
    /// [`ServerHandshake`].
    ///
    /// The returned object should be fed data from a single potential client.
    pub fn start() -> NeedsInput<ServerSide> {
        NeedsInput(Handshaking::for_acceptor(Tcp))
    }
}

impl TryFrom<Processed<ServerSide, Tcp>> for ServerHandshake {
    type Error = Error;

    fn try_from(processed: Processed<ServerSide, Tcp>) -> Result<Self, Error> {
        Ok(match processed {
            Processed::Progress(next) => Self::from(next),
            Processed::EarlyData { next, data } => {
                Self::EarlyData(ReceivedEarlyData { data, next })
            }
        })
    }
}

impl From<Handshaking<Next<ServerSide>, ServerSide, Tcp>> for ServerHandshake {
    fn from(handshaking: Handshaking<Next<ServerSide>, ServerSide, Tcp>) -> Self {
        match ServerNext::from(handshaking) {
            ServerNext::NeedsInput(next) => Self::NeedsInput(NeedsInput(next)),
            ServerNext::ChooseConfig(accepted) => Self::Accepted(accepted),
            ServerNext::VerifyClientIdentity(verify) => Self::VerifyClientIdentity(verify),
            ServerNext::Complete(conn) => Self::Complete(conn),
        }
    }
}

impl NeedsInput<ServerSide> {
    /// Returns an object you can use to send TLS1.3 half-RTT (a.k.a. "0.5-RTT") data to the client.
    ///
    /// This is application data sent before the client has completed the handshake.
    ///
    /// This returns `None` if half-RTT data cannot be sent, which is the case unless all of these
    /// are true:
    ///
    /// - [`ServerConfig::send_half_rtt_data`] is enabled.
    /// - TLS1.3 was negotiated.
    /// - Client authentication was not requested.
    /// - The server has sent its first flight of handshake messages.
    pub fn half_rtt_data(&mut self) -> Option<WriteHalfRttData<'_>> {
        let send = &mut self.0.cx.send;
        send.may_send_application_data
            .then_some(WriteHalfRttData { send })
    }
}

/// Allows writing of half-RTT data in TLS 1.3 connections.
///
/// Half-RTT data is also known as "0.5-RTT data".
///
/// **Beware** that the client's `Finished` message has not been received yet at this point; see
/// [`ServerConfig::send_half_rtt_data`] for the security implications.
///
/// Use [`Self::write()`] to encrypt half-RTT data into TLS records.
pub struct WriteHalfRttData<'a> {
    send: &'a mut SendPath,
}

impl WriteHalfRttData<'_> {
    /// Encrypt half-RTT data as TLS records and append them to `tls`.
    ///
    /// Any data appended to `tls` should be sent to the peer, after any data that was appended by
    /// earlier handshake steps.
    pub fn write(&mut self, plaintext: OutboundPlain<'_>, tls: &mut Vec<u8>) -> Result<(), Error> {
        self.send
            .send_appdata_encrypt(DataKind::Traffic(plaintext), tls)
            .map(|_| ())
    }
}

impl fmt::Debug for WriteHalfRttData<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteHalfRttData")
            .finish_non_exhaustive()
    }
}

/// State associated with a server connection.
#[derive(Default)]
pub struct ServerSide {
    sni: Option<DnsName<'static>>,
    received_resumption_data: Option<Vec<u8>>,
}

impl ServerSide {
    /// Retrieves the resumption data supplied by the client, if any.
    ///
    /// Returns `Some` if and only if a valid resumption ticket has been received from the client.
    pub fn received_resumption_data(&self) -> Option<&[u8]> {
        self.received_resumption_data.as_deref()
    }

    /// Retrieves the server name, if any, used to select the certificate and private key.
    ///
    /// This returns `None` until some time after the client's server name indication
    /// (SNI) extension value is processed during the handshake. It will never be
    /// `None` when the connection is ready to send or process application data,
    /// unless the client does not support SNI.
    ///
    /// This is useful for application protocols that need to enforce that the
    /// server name matches an application layer protocol hostname. For
    /// example, HTTP/1.1 servers commonly expect the `Host:` header field of
    /// every request on a connection to match the hostname in the SNI extension
    /// when the client provides the SNI extension.
    ///
    /// The server name is also used to match sessions during session resumption.
    pub fn server_name(&self) -> Option<&DnsName<'static>> {
        self.sni.as_ref()
    }
}

impl SideData for ServerSide {
    type Handshake = ServerHandshake;
    type QuicHandshake = QuicServerHandshake;

    type PeerIdentity<'a> = ClientIdentity<'static, 'a>;
}

impl SideOutput for ServerSide {
    fn emit(&mut self, ev: Event) {
        match ev {
            Event::ReceivedServerName(sni) => self.sni = sni,
            Event::ResumptionData(data) => self.received_resumption_data = Some(data),
            _ => unreachable!(),
        }
    }
}

impl crate::conn::private::Side for ServerSide {
    type PeerState = PeerState;
    type ApplicationState = ApplicationState;
    type VerifyState = VerifyClientIdentity;
}

impl fmt::Debug for ServerSide {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerSide")
            .field("sni", &self.sni)
            .finish_non_exhaustive()
    }
}

/// A piece of early data received from the client during the handshake.
///
/// "Early data" is also known as "0-RTT data".
///
/// **Beware** that early data is subject to replay by an attacker; see [RFC 9846
/// appendix F.5][] for more detail.
///
/// The data is received in arbitrary-sized pieces.  Avoid writing your application to be
/// sensitive to the boundaries.
///
/// [RFC 9846 appendix F.5]: https://www.rfc-editor.org/info/rfc9846#appendix-F.5
pub struct ReceivedEarlyData {
    data: Vec<u8>,
    next: Handshaking<PeerState, ServerSide, Tcp>,
}

impl ReceivedEarlyData {
    /// Obtain the received early data.
    ///
    /// The returned [`NeedsInput`] should be given the same input buffer: it may
    /// already contain further messages from the client.
    pub fn into_next(self) -> (Vec<u8>, NeedsInput<ServerSide>) {
        (self.data, NeedsInput(self.next))
    }

    #[doc = include_str!("../doc/early_exporter.md")]
    pub fn early_exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        self.next.cx.outputs.early_exporter()
    }
}

impl fmt::Debug for ReceivedEarlyData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedEarlyData")
            .finish_non_exhaustive()
    }
}
