use alloc::vec::Vec;

use pki_types::ServerName;

use super::config::ClientConfig;
use super::hs::{
    ClientHelloInput, ExpectServerHello, ExpectServerHelloOrHelloRetryRequest, PeerState,
};
use super::{tls12, tls13};
use crate::client::EchStatus;
use crate::common_state::{EarlyDataEvent, Event, Side};
use crate::conn::private::SideOutput;
use crate::conn::{
    ClientNext, CompletedHandshake, Context, DataKind, Handshaking, NeedsInput, Next, PeerInput,
    Processed, SendPath, SideData, Tcp, Transport, VerifyPeerIdentity, VerifyState,
};
#[cfg(doc)]
use crate::crypto;
use crate::crypto::cipher::{OutboundPlain, Payload};
use crate::enums::ApplicationProtocol;
use crate::error::Error;
use crate::msgs::{ClientExtensionsInput, TransportParameters};
use crate::quic::{self, Quic};
use crate::sync::Arc;
use crate::tracing::trace;
use crate::verify::ServerIdentity;

/// Builder for client handshakes.
///
/// Create one with [`ClientConfig::connect()`].
pub struct ClientConnectionBuilder {
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) name: ServerName<'static>,
    pub(crate) alpn_protocols: Option<Vec<ApplicationProtocol<'static>>>,
}

impl ClientConnectionBuilder {
    /// Specify the ALPN protocols to use for this connection.
    pub fn with_alpn(mut self, alpn_protocols: Vec<ApplicationProtocol<'static>>) -> Self {
        self.alpn_protocols = Some(alpn_protocols);
        self
    }

    /// Finalize the builder and create a [`quic::ClientHandshake`].
    ///
    /// `params` contains the TLS-encoded transport parameters to send, and `version`
    /// specifies the QUIC protocol version.
    ///
    /// It is a fundamental fact of client TLS connections that the client writes first; the
    /// resulting events are appended to `output`.  The client then always reads the server's
    /// response, as represented by the [`NeedsInput`] return value.
    ///
    /// You may wrap this in the [`quic::ClientHandshake::NeedsInput`] variant to generalise the
    /// type to a [`quic::ClientHandshake`].
    ///
    /// The returned object should be fed data from a single server.
    pub fn start_quic_handshake(
        self,
        version: quic::Version,
        params: Vec<u8>,
        output: &mut Vec<quic::QuicEvent>,
    ) -> Result<NeedsInput<ClientSide, Quic>, Error> {
        self.config.check_quic()?;

        let exts = ClientExtensionsInput {
            transport_parameters: Some(match version {
                quic::Version::V1 | quic::Version::V2 => {
                    TransportParameters::Quic(Payload::new(params))
                }
            }),

            ..ClientExtensionsInput::from_alpn(
                self.alpn_protocols
                    .unwrap_or_else(|| self.config.alpn_protocols.clone()),
            )
        };

        let quic = Quic {
            version,
            ..Quic::default()
        };

        let mut tls = Vec::new();
        let mut handshaking =
            Handshaking::for_client(self.config, self.name, exts, quic, &mut tls)?;

        // In QUIC mode, handshake output is emitted via `QuicEvent`s, not `tls`.
        debug_assert!(tls.is_empty());
        output.extend(handshaking.cx.transport.events());
        Ok(handshaking.into())
    }

    /// Finalize the builder and create a [`ClientHandshake`].
    ///
    /// It is a fundamental fact of client TLS connections that the client writes first; this data
    /// is written to `tls`.  The client then always reads the server's response, as represented
    /// by the [`NeedsInput`] return value.
    ///
    /// You may wrap this in the [`ClientHandshake::NeedsInput`] variant to generalise the type to a
    /// [`ClientHandshake`].
    ///
    /// The returned object should be fed data from a single server.
    pub fn start_handshake(self, tls: &mut Vec<u8>) -> Result<NeedsInput<ClientSide, Tcp>, Error> {
        let Self {
            config,
            name,
            alpn_protocols,
        } = self;

        let alpn_protocols = alpn_protocols.unwrap_or_else(|| config.alpn_protocols.clone());
        Ok(Handshaking::for_client(
            config,
            name,
            ClientExtensionsInput::from_alpn(alpn_protocols),
            Tcp,
            tls,
        )?
        .into())
    }
}

/// An in-progress TLS client handshake.
///
/// Make one of these using [`ClientConnectionBuilder::start_handshake()`].
#[non_exhaustive]
#[derive(Debug)]
pub enum ClientHandshake {
    /// More data needs to be received to make progress.
    NeedsInput(NeedsInput<ClientSide, Tcp>),

    /// The server's presented identity must be verified.
    ///
    /// See [`VerifyPeerIdentity`] for how to proceed.
    VerifyServerIdentity(VerifyPeerIdentity<ClientSide, Tcp>),

    /// The handshake is complete.
    Complete(CompletedHandshake<ClientSide, Tcp>),
}

impl TryFrom<Processed<ClientSide, Tcp>> for ClientHandshake {
    type Error = Error;

    fn try_from(processed: Processed<ClientSide, Tcp>) -> Result<Self, Error> {
        Ok(Self::from(processed.into_progress()?))
    }
}

impl From<Handshaking<Next<ClientSide>, ClientSide, Tcp>> for ClientHandshake {
    fn from(handshaking: Handshaking<Next<ClientSide>, ClientSide, Tcp>) -> Self {
        match ClientNext::from(handshaking) {
            ClientNext::NeedsInput(next) => Self::NeedsInput(next),
            ClientNext::VerifyServerIdentity(verify) => Self::VerifyServerIdentity(verify),
            ClientNext::Complete(conn) => Self::Complete(conn),
        }
    }
}

impl NeedsInput<ClientSide, Tcp> {
    /// Returns an object you can use to send TLS1.3 early data (a.k.a. "0-RTT data")
    /// to the server.
    ///
    /// This returns None in many circumstances when the capability to
    /// send early data is not available, including but not limited to:
    ///
    /// - The server hasn't been talked to previously.
    /// - The server does not support resumption.
    /// - The server does not support early data.
    /// - The resumption data for the server has expired.
    ///
    /// The server specifies a maximum amount of early data.  You can
    /// learn this limit through the returned object, and writes through
    /// it will process only this many bytes.
    ///
    /// The server can choose not to accept any sent early data --
    /// in this case the data is lost but the connection continues.  You
    /// can tell this happened using [`ClientSide::is_early_data_accepted()`].
    pub fn early_data(&mut self) -> Option<WriteEarlyData<'_>> {
        let Context { side, send, .. } = self.context_mut();
        WriteEarlyData::new(&mut side.early_data, send)
    }
}

#[expect(private_bounds)]
impl<St: Into<PeerState>> Handshaking<St, ClientSide, Tcp> {
    /// Returns an object you can use to send TLS1.3 early data (a.k.a. "0-RTT data")
    /// to the server.
    ///
    /// This returns None in many circumstances when the capability to
    /// send early data is not available, including but not limited to:
    ///
    /// - The server hasn't been talked to previously.
    /// - The server does not support resumption.
    /// - The server does not support early data.
    /// - The resumption data for the server has expired.
    ///
    /// The server specifies a maximum amount of early data.  You can
    /// learn this limit through the returned object, and writes through
    /// it will process only this many bytes.
    ///
    /// The server can choose not to accept any sent early data --
    /// in this case the data is lost but the connection continues.  You
    /// can tell this happened using [`ClientSide::is_early_data_accepted()`].
    pub fn early_data(&mut self) -> Option<WriteEarlyData<'_>> {
        let Context { side, send, .. } = &mut self.cx;
        WriteEarlyData::new(&mut side.early_data, send)
    }
}

impl<T: Transport> From<Handshaking<PeerState, ClientSide, T>> for NeedsInput<ClientSide, T> {
    fn from(handshaking: Handshaking<PeerState, ClientSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            PeerState::ServerHello(state) => {
                Self::Initial(InitialInput::ServerHello(Handshaking { state, cx }))
            }
            PeerState::ServerHelloOrHelloRetryRequest(state) => {
                Self::Initial(InitialInput::ServerHelloOrHelloRetryRequest(Handshaking {
                    state,
                    cx,
                }))
            }
            PeerState::Tls12(state) => Self::Tls12(tls12::NeedsInput::new(state, cx)),
            PeerState::Tls13(state) => Self::Tls13(tls13::NeedsInput::new(state, cx)),
        }
    }
}

/// A handshake that needs input from the server, and has not negotiated a protocol version yet.
#[non_exhaustive]
#[derive(Debug)]
pub enum InitialInput<T: Transport> {
    /// See [`ExpectServerHello`].
    ServerHello(Handshaking<ExpectServerHello, ClientSide, T>),
    /// See [`ExpectServerHelloOrHelloRetryRequest`].
    ServerHelloOrHelloRetryRequest(
        Handshaking<ExpectServerHelloOrHelloRetryRequest, ClientSide, T>,
    ),
}

impl<T: Transport> PeerInput<ClientSide, T> for InitialInput<T> {
    fn into_handshaking(self) -> Handshaking<PeerState, ClientSide, T> {
        match self {
            Self::ServerHello(st) => st.into_handshaking(),
            Self::ServerHelloOrHelloRetryRequest(st) => st.into_handshaking(),
        }
    }

    fn context(&self) -> &Context<ClientSide, T> {
        match self {
            Self::ServerHello(st) => st.context(),
            Self::ServerHelloOrHelloRetryRequest(st) => st.context(),
        }
    }

    fn context_mut(&mut self) -> &mut Context<ClientSide, T> {
        match self {
            Self::ServerHello(st) => st.context_mut(),
            Self::ServerHelloOrHelloRetryRequest(st) => st.context_mut(),
        }
    }
}

/// Allows writing of early data in resumed TLS 1.3 connections.
///
/// "Early data" is also known as "0-RTT data".
///
/// Use [`Self::write()`] to encrypt early data into TLS records.
pub struct WriteEarlyData<'a> {
    early_data: &'a mut EarlyData,
    send: &'a mut SendPath,
}

impl<'a> WriteEarlyData<'a> {
    fn new(early_data: &'a mut Option<EarlyData>, send: &'a mut SendPath) -> Option<Self> {
        let early_data = early_data.as_mut()?;

        match early_data.state {
            EarlyDataState::Ready | EarlyDataState::Sending | EarlyDataState::Accepted => {
                Some(WriteEarlyData { early_data, send })
            }
            _ => None,
        }
    }

    /// Encrypt early data as TLS records and encode them into `tls`.
    ///
    /// Yields the number of bytes of `plaintext` that were consumed.  This may be less than
    /// the length of `plaintext` if the server has limited the amount of early data that
    /// may be sent.
    #[must_use]
    pub fn write(
        &mut self,
        plaintext: OutboundPlain<'_>,
        tls: &mut Vec<u8>,
    ) -> Result<usize, Error> {
        let state = &mut self.early_data;
        let plaintext = match state.state {
            EarlyDataState::Ready | EarlyDataState::Sending | EarlyDataState::Accepted => {
                let take = Ord::min(plaintext.len(), state.left);
                state.left -= take;
                plaintext.split_at(take).0
            }
            EarlyDataState::AcceptedFinished => return Ok(0),
        };

        self.send
            .send_appdata_encrypt(DataKind::Early(plaintext), tls)
    }

    /// How many bytes you may send.  Writes will become short
    /// once this reaches zero.
    pub fn bytes_left(&self) -> usize {
        self.early_data.left
    }
}

impl<T: Transport> Handshaking<PeerState, ClientSide, T> {
    fn for_client(
        config: Arc<ClientConfig>,
        name: ServerName<'static>,
        extra_exts: ClientExtensionsInput,
        transport: T,
        tls: &mut Vec<u8>,
    ) -> Result<Self, Error> {
        let mut cx = Context::new(
            ClientSide::default(),
            Side::Client,
            config.fips(),
            transport,
        );
        cx.send
            .set_max_fragment_size(config.max_fragment_size)?;

        let protocol = cx.transport.protocol();
        let mut output = cx.output(tls);
        let input = ClientHelloInput::new(name, &extra_exts, protocol, &mut output, config)?;
        let state = input.start_handshake(extra_exts, &mut output)?;
        Ok(Self { state, cx })
    }
}

/// TLS client-specific information determined during a connection.
#[derive(Debug, Default)]
pub struct ClientSide {
    early_data: Option<EarlyData>,
    ech_status: EchStatus,
}

impl ClientSide {
    /// Returns true if the server signalled it will process early data.
    ///
    /// If you sent early data and this returns false at the end of the
    /// handshake then the server will not process the data.  This
    /// is not an error, but you may wish to resend the data.
    pub fn is_early_data_accepted(&self) -> bool {
        matches!(
            &self.early_data,
            Some(EarlyData {
                state: EarlyDataState::Accepted | EarlyDataState::AcceptedFinished,
                ..
            })
        )
    }

    /// Return the connection's Encrypted Client Hello (ECH) status.
    pub fn ech_status(&self) -> EchStatus {
        self.ech_status
    }
}

impl SideData for ClientSide {
    type Handshake = ClientHandshake;
    type QuicHandshake = quic::ClientHandshake;

    type InitialInput<T: Transport> = InitialInput<T>;
    type Tls12Input<T: Transport> = tls12::NeedsInput<T>;
    type Tls13Input<T: Transport> = tls13::NeedsInput<T>;

    type Tls12VerifyState = tls12::AwaitServerIdentityVerification;
    type Tls13VerifyState = tls13::AwaitServerIdentityVerification;

    type PeerIdentity<'a> = ServerIdentity<'static, 'a>;
}

impl SideOutput for ClientSide {
    fn emit(&mut self, ev: Event) {
        match ev {
            Event::EchStatus(ech) => self.ech_status = ech,
            Event::EarlyData(event) => match (event, &mut self.early_data) {
                (EarlyDataEvent::Enable(sz), None) => self.early_data = Some(EarlyData::new(sz)),
                (EarlyDataEvent::Start, Some(early_data)) => {
                    assert_eq!(early_data.state, EarlyDataState::Ready);
                    early_data.state = EarlyDataState::Sending;
                }
                (EarlyDataEvent::Accepted, Some(early_data)) => {
                    trace!("EarlyData accepted");
                    assert_eq!(early_data.state, EarlyDataState::Sending);
                    early_data.state = EarlyDataState::Accepted;
                }
                (EarlyDataEvent::Rejected, _) => self.early_data = None,
                (EarlyDataEvent::Finished, Some(early_data)) => {
                    trace!("EarlyData finished");
                    early_data.state = match early_data.state {
                        EarlyDataState::Accepted => EarlyDataState::AcceptedFinished,
                        _ => panic!("bad EarlyData state"),
                    }
                }
                _ => unreachable!(),
            },
            _ => unreachable!(),
        }
    }
}

impl crate::conn::private::Side for ClientSide {
    type PeerState = PeerState;
    type ApplicationState = VerifyState<Self>;
}

#[derive(Debug)]
pub(super) struct EarlyData {
    state: EarlyDataState,
    left: usize,
}

impl EarlyData {
    fn new(left: usize) -> Self {
        Self {
            state: EarlyDataState::Ready,
            left,
        }
    }
}

#[derive(Debug, PartialEq)]
enum EarlyDataState {
    Ready,
    Sending,
    Accepted,
    AcceptedFinished,
}
