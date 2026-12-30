use alloc::vec::Vec;
use core::fmt;

use pki_types::{DnsName, FipsStatus};

use super::config::{ClientHello, ServerConfig};
use super::{tls12, tls13};
use crate::common_state::{Event, Side};
use crate::conn::private::SideOutput;
use crate::conn::{
    CompletedHandshake, Context, DataKind, Handshaking, KeyingMaterialExporter, NeedsInput, Next,
    PeerInput, Processed, SendPath, ServerNext, SideData, Tcp, Transport, VerifyPeerIdentity,
};
use crate::crypto::cipher::OutboundPlain;
use crate::error::{ApiMisuse, Error};
use crate::msgs::ServerExtensionsInput;
use crate::quic::ServerHandshake as QuicServerHandshake;
use crate::server::hs::{ApplicationState, ChooseConfig, PeerState, ReadClientHello};
use crate::sync::Arc;
use crate::tracing::trace;
use crate::verify::ClientIdentity;

impl<T: Transport> Handshaking<ReadClientHello, ServerSide, T> {
    pub(crate) fn for_acceptor(transport: T) -> Self {
        Self {
            state: ReadClientHello::new(transport.protocol()),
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
    NeedsInput(NeedsInput<ServerSide, Tcp>),

    /// A complete `ClientHello` has been received.
    ///
    /// The handshake can be progressed by choosing a [`ServerConfig`] based on
    /// [`Handshaking::client_hello()`] and providing it to [`Handshaking::choose_config()`].
    Accepted(Handshaking<ChooseConfig, ServerSide, Tcp>),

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
    pub fn start() -> NeedsInput<ServerSide, Tcp> {
        NeedsInput::Initial(Handshaking::for_acceptor(Tcp))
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
            ServerNext::NeedsInput(next) => Self::NeedsInput(next),
            ServerNext::ChooseConfig(accepted) => Self::Accepted(accepted),
            ServerNext::VerifyClientIdentity(verify) => Self::VerifyClientIdentity(verify),
            ServerNext::Complete(conn) => Self::Complete(conn),
        }
    }
}

impl<T: Transport> Handshaking<ChooseConfig, ServerSide, T> {
    /// Get the [`ClientHello`] for this connection.
    pub fn client_hello(&self) -> ClientHello<'_> {
        let ch = self.state.client_hello();
        trace!("client_hello(): {ch:#?}");
        ch
    }

    /// Set the resumption data to embed in future resumption tickets supplied to the client.
    ///
    /// Defaults to the empty byte string. Must be less than 2^15 bytes to allow room for other
    /// data.
    ///
    /// Integrity will be assured by rustls, but the data will be visible to the client. If secrecy
    /// from the client is desired, encrypt the data separately.
    pub fn set_resumption_data(&mut self, data: &[u8]) -> Result<(), Error> {
        if data.len() >= (1 << 15) {
            return Err(ApiMisuse::ResumptionDataTooLarge.into());
        }

        self.state.set_resumption_data(data);
        Ok(())
    }

    pub(crate) fn partial_choose_config(
        self,
        config: Arc<ServerConfig>,
        exts: ServerExtensionsInput,
        tls: &mut Vec<u8>,
    ) -> Result<Handshaking<Next<ServerSide>, ServerSide, T>, Error> {
        let Handshaking { state, mut cx } = self;
        cx.outputs.fips = config.fips();
        let result = match cx
            .send
            .set_max_fragment_size(config.max_fragment_size)
        {
            Ok(()) => state.use_config(config, exts, &mut cx.output(tls)),
            Err(err) => Err(err),
        };
        cx.advance(result, tls)
    }
}

impl Handshaking<ChooseConfig, ServerSide, Tcp> {
    /// Choose a [`ServerConfig`] to progress the handshake.
    ///
    /// Output to send to the peer is appended to `tls`.  Typically, this is the `ServerHello`,
    /// but it may also be an `Alert` if an error is returned.
    ///
    /// Returns an error if configuration-dependent validation of the received `ClientHello` message fails.
    pub fn choose_config(
        self,
        config: Arc<ServerConfig>,
        tls: &mut Vec<u8>,
    ) -> Result<ServerHandshake, Error> {
        self.partial_choose_config(config, ServerExtensionsInput::default(), tls)
            .map(ServerHandshake::from)
    }
}

impl NeedsInput<ServerSide, Tcp> {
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
        WriteHalfRttData::new(&mut self.context_mut().send)
    }
}

#[expect(private_bounds)]
impl<St: Into<PeerState>> Handshaking<St, ServerSide, Tcp> {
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
        WriteHalfRttData::new(&mut self.cx.send)
    }
}

impl<T: Transport> From<Handshaking<PeerState, ServerSide, T>> for NeedsInput<ServerSide, T> {
    fn from(handshaking: Handshaking<PeerState, ServerSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            PeerState::ReadClientHello(state) => Self::Initial(Handshaking { state, cx }),
            PeerState::Tls12(state) => Self::Tls12(tls12::NeedsInput::new(state, cx)),
            PeerState::Tls13(state) => Self::Tls13(tls13::NeedsInput::new(state, cx)),
        }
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

impl<'a> WriteHalfRttData<'a> {
    fn new(send: &'a mut SendPath) -> Option<Self> {
        send.may_send_application_data
            .then_some(Self { send })
    }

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

    type InitialInput<T: Transport> = Handshaking<ReadClientHello, Self, T>;
    type Tls12Input<T: Transport> = tls12::NeedsInput<T>;
    type Tls13Input<T: Transport> = tls13::NeedsInput<T>;

    type Tls12VerifyState = tls12::AwaitClientIdentityVerification;
    type Tls13VerifyState = tls13::AwaitClientIdentityVerification;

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
    pub fn into_next(self) -> (Vec<u8>, NeedsInput<ServerSide, Tcp>) {
        (self.data, self.next.into())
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
