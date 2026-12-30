//! Transport-generic handshake machinery.
//!
//! [`Accepted`] and [`VerifyPeerIdentity`] are public and generic over [`Transport`].
//!
//! The remaining public handshake types (`rustls::{NeedsInput, ClientHandshake,
//! ServerHandshake}` and their `rustls::quic` counterparts) are thin shims over the types
//! in this module.  The shims own the public signatures and documentation; the shared
//! underlying logic lives here, parameterised by [`Transport`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::ops::ControlFlow;

use pki_types::FipsStatus;

use super::{
    Connection, JoinOutput, MessageIter, Next, ReceivePath, Received, SendPath, SideCommonOutput,
    SideData, TlsInputBuffer, TrafficState, VerifySidePeerIdentity,
};
use crate::client::{self, ClientSide};
use crate::common_state::{ConnectionOutputs, Protocol, UnborrowedPayload, maybe_send_fatal_alert};
use crate::crypto::VerifiedIdentity;
use crate::error::{ApiMisuse, Error};
use crate::msgs::{Delocator, ServerExtensionsInput};
use crate::quic::{Quic, QuicEvent, QuicOutput};
use crate::server::{
    self, ApplicationState, ChooseConfig, ClientHello, ServerConfig, ServerHandshake, ServerSide,
};
use crate::sync::Arc;
use crate::tracing::trace;

/// A handshake that is in state `St`.
pub(crate) struct Handshaking<St, Side: SideData, T: Transport> {
    pub(crate) state: St,
    pub(crate) cx: Context<Side, T>,
}

impl<Side: SideData, T: Transport> Handshaking<Side::PeerState, Side, T> {
    pub(crate) fn process(
        self,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Processed<Side, T>, Error> {
        let Self { state, mut cx } = self;
        let mut state = Ok(state);
        let mut iter = MessageIter {
            input,
            tls,
            recv: &mut cx.recv,
            state: &mut state,
            output: JoinOutput {
                outputs: Some(&mut cx.outputs),
                quic: cx.transport.quic(),
                send: &mut cx.send,
                side: Some(&mut cx.side),
            },
        };

        let result = match iter.next() {
            Some(Ok(Received::Output(next))) => Ok(Some(ControlFlow::Break(next))),
            Some(Ok(Received::Plaintext(UnborrowedPayload::Unborrowed(range)))) => {
                Ok(Some(ControlFlow::Continue(
                    Delocator::new(input.slice_mut())
                        .slice_from_range(&range)
                        .to_vec(),
                )))
            }
            Some(Ok(Received::Plaintext(UnborrowedPayload::Owned(_)))) => Err(Error::Unreachable(
                "decrypted early data should be borrowed",
            )),
            Some(Err(e)) => Err(e),
            None => Ok(None),
        };

        input.discard(cx.recv.deframer.take_discard());

        Ok(match result? {
            Some(ControlFlow::Break(state)) => Processed::Progress(Handshaking { state, cx }),
            Some(ControlFlow::Continue(data)) => Processed::EarlyData {
                next: Self { state: state?, cx },
                data,
            },
            None => Processed::Progress(Handshaking {
                state: Next::Peer(state?),
                cx,
            }),
        })
    }
}

/// Defines the handshake states of one protocol version that need input from the peer.
///
/// For each state, this takes the path to the field that has the negotiated cipher suite.
macro_rules! peer_states {
    (
        $version:ident, $side:ty, $suite:ty;
        $($variant:ident($state:ty): $($path:ident).+,)+
    ) => {
        /// Handshake states that need input from the peer.
        pub(crate) enum PeerState {
            $($variant($state),)+
        }

        impl PeerState {
            fn handle<'m>(
                self,
                input: Input<'m>,
                output: &mut dyn Output<'m>,
            ) -> Result<Next<$side>, Error> {
                match self {
                    $(Self::$variant(state) => state.handle(input, output),)+
                }
            }

            pub(super) fn suite(&self) -> $suite {
                match self {
                    $(Self::$variant(state) => state.$($path).+,)+
                }
            }
        }

        $(
            impl From<$state> for Next<$side> {
                fn from(state: $state) -> Self {
                    Self::Peer(super::hs::PeerState::$version(PeerState::$variant(state)))
                }
            }
        )+
    };
}

pub(crate) use peer_states;

/// The parts of a handshake that do not depend on its state.
pub(crate) struct Context<Side: SideData, T: Transport> {
    pub(crate) side: Side,
    pub(crate) outputs: ConnectionOutputs,
    pub(crate) send: SendPath,
    pub(crate) recv: ReceivePath,
    pub(crate) transport: T,
}

impl<Side: SideData, T: Transport> Context<Side, T> {
    pub(crate) fn new(
        side: Side,
        role: crate::common_state::Side,
        fips: FipsStatus,
        transport: T,
    ) -> Self {
        Self {
            side,
            outputs: ConnectionOutputs::new(fips),
            send: SendPath::default(),
            recv: ReceivePath::new(role),
            transport,
        }
    }

    /// Progress to `next`, sending an alert if it is an error that warrants one.
    fn advance<St>(
        mut self,
        next: Result<St, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Handshaking<St, Side, T>, Error> {
        match next {
            Ok(state) => Ok(Handshaking { state, cx: self }),
            Err(err) => {
                maybe_send_fatal_alert(&mut self.send, &err, tls)?;
                Err(err)
            }
        }
    }

    fn complete(self, state: Box<dyn TrafficState>) -> CompletedHandshake<Side, T> {
        let Self {
            side,
            outputs,
            send,
            recv,
            transport,
        } = self;

        CompletedHandshake {
            conn: Connection {
                state: Ok(state),
                send,
                recv,
                transport,
                suite: outputs.negotiated_cipher_suite(),
                side: PhantomData,
            },
            outputs,
            side_outputs: side,
        }
    }

    pub(crate) fn output<'a>(&'a mut self, tls: &'a mut Vec<u8>) -> SideCommonOutput<'a, 'a> {
        SideCommonOutput {
            side: &mut self.side,
            quic: self.transport.quic(),
            outputs: &mut self.outputs,
            recv: &mut self.recv,
            send: &mut self.send,
            tls,
        }
    }
}

/// The result of processing handshake input.
pub(crate) enum Processed<Side: SideData, T: Transport> {
    /// The handshake progressed as far as the available input allows.
    Progress(Handshaking<Next<Side>, Side, T>),

    /// A piece of early data was received.
    EarlyData {
        next: Handshaking<Side::PeerState, Side, T>,
        data: Vec<u8>,
    },
}

impl<Side: SideData, T: Transport> Processed<Side, T> {
    /// Returns the handshake, for transports or sides that never receive early data.
    pub(crate) fn into_progress(self) -> Result<Handshaking<Next<Side>, Side, T>, Error> {
        match self {
            Self::Progress(next) => Ok(next),
            Self::EarlyData { .. } => Err(Error::Unreachable("unexpected early data")),
        }
    }
}

/// The states a server handshake can be in, for any transport.
pub(crate) enum ServerNext<T: Transport> {
    NeedsInput(Handshaking<server::PeerState, ServerSide, T>),
    ChooseConfig(Accepted<T>),
    VerifyClientIdentity(VerifyPeerIdentity<ServerSide, T>),
    Complete(CompletedHandshake<ServerSide, T>),
}

impl<T: Transport> From<Handshaking<Next<ServerSide>, ServerSide, T>> for ServerNext<T> {
    fn from(handshaking: Handshaking<Next<ServerSide>, ServerSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            Next::Application(ApplicationState::ChooseConfig(state)) => {
                Self::ChooseConfig(Accepted(Handshaking { state, cx }))
            }
            Next::Application(ApplicationState::VerifyClientIdentity(state)) => {
                Self::VerifyClientIdentity(VerifyPeerIdentity(Handshaking { state, cx }))
            }
            Next::Traffic(state) => Self::Complete(cx.complete(state)),
            Next::Peer(state) => Self::NeedsInput(Handshaking { state, cx }),
        }
    }
}

/// The states a client handshake can be in, for any transport.
pub(crate) enum ClientNext<T: Transport> {
    NeedsInput(Handshaking<client::PeerState, ClientSide, T>),
    VerifyServerIdentity(VerifyPeerIdentity<ClientSide, T>),
    Complete(CompletedHandshake<ClientSide, T>),
}

impl<T: Transport> From<Handshaking<Next<ClientSide>, ClientSide, T>> for ClientNext<T> {
    fn from(handshaking: Handshaking<Next<ClientSide>, ClientSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            Next::Application(state) => {
                Self::VerifyServerIdentity(VerifyPeerIdentity(Handshaking { state, cx }))
            }
            Next::Traffic(state) => Self::Complete(cx.complete(state)),
            Next::Peer(state) => Self::NeedsInput(Handshaking { state, cx }),
        }
    }
}

/// Represents that a `ClientHello` message has been received.
///
/// The handshake can be progressed by choosing a [`ServerConfig`] based on
/// [`Self::client_hello()`] and providing it to [`Self::choose_config()`].
pub struct Accepted<T: Transport>(pub(crate) Handshaking<ChooseConfig, ServerSide, T>);

impl<T: Transport> Accepted<T> {
    /// Get the [`ClientHello`] for this connection.
    pub fn client_hello(&self) -> ClientHello<'_> {
        let ch = self.0.state.client_hello();
        trace!("Accepted::client_hello(): {ch:#?}");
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

        self.0.state.set_resumption_data(data);
        Ok(())
    }

    pub(crate) fn partial_choose_config(
        self,
        config: Arc<ServerConfig>,
        exts: ServerExtensionsInput,
        tls: &mut Vec<u8>,
    ) -> Result<Handshaking<Next<ServerSide>, ServerSide, T>, Error> {
        let Handshaking { state, mut cx } = self.0;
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

impl Accepted<Tcp> {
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

impl<T: Transport> fmt::Debug for Accepted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Accepted")
            .finish_non_exhaustive()
    }
}

/// The peer's presented identity must be verified.
///
/// The caller has three choices:
///
/// - Call [`Self::with_config()`].  This calls the configured verifier trait
///   ([`ClientVerifier::verify_identity()`][] or [`ServerVerifier::verify_identity()`][])
///   synchronously.
///
/// - Call [`Self::presented_identity()`] to obtain the peer's presented identity,
///   verify that outside the library (perhaps asynchronously), and then continue the handshake with
///   [`Self::continue_with()`].
///
///   Sessions established this way are stored for resumption exactly as if the configured verifier
///   had been used.  The external verification must therefore be equivalent to the configured verifier.
///   If it applies a different policy, use a separate config with separate resumption storage.
///
///   If the verification fails, the error can be passed into [`Self::continue_with()`] to follow
///   a uniform error handling path.
///
/// - Abandon the handshake by discarding this object.
///
/// The returned object is a further handshake state for this side.  Commonly this will
/// contain a [`ServerHandshake::NeedsInput`][], [`ClientHandshake::NeedsInput`][],
/// [`quic::ServerHandshake::NeedsInput`][] or [`quic::ClientHandshake::NeedsInput`][]
/// which will accept and process further data.
///
/// [`ClientVerifier::verify_identity()`]: crate::verify::ClientVerifier::verify_identity
/// [`ServerVerifier::verify_identity()`]: crate::verify::ServerVerifier::verify_identity
/// [`ServerHandshake::NeedsInput`]: crate::server::ServerHandshake::NeedsInput
/// [`ClientHandshake::NeedsInput`]: crate::client::ClientHandshake::NeedsInput
/// [`quic::ServerHandshake::NeedsInput`]: crate::quic::ServerHandshake::NeedsInput
/// [`quic::ClientHandshake::NeedsInput`]: crate::quic::ClientHandshake::NeedsInput
pub struct VerifyPeerIdentity<Side: SideData, T: Transport>(
    Handshaking<Side::VerifyState, Side, T>,
);

impl<Side: SideData, T: Transport> VerifyPeerIdentity<Side, T> {
    /// Inspect the identity that the peer has provided.
    pub fn presented_identity(&self) -> Result<Side::PeerIdentity<'_>, Error> {
        self.0.state.presented_identity()
    }
}

impl<Side: SideData> VerifyPeerIdentity<Side, Tcp> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, tls: &mut Vec<u8>) -> Result<Side::Handshake, Error> {
        let result = self.0.state.verify_with_config();
        self.continue_with(result, tls)
    }

    /// Progress the handshake by incorporating the result of an external verification.
    ///
    /// Further data to send to the peer may be appended to `tls`.
    ///
    /// See [`VerifyPeerIdentity`] for important requirements related to resumption safety.
    ///
    /// If `verification_result` is an error, this error is returned and the handshake terminates.
    /// An alert may be appended to `tls` for sending to the peer.
    pub fn continue_with(
        self,
        verification_result: Result<VerifiedIdentity<'static>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Side::Handshake, Error> {
        self.partial_continue_with(verification_result, tls)
            .map(Side::Handshake::from)
    }
}

impl<Side: SideData> VerifyPeerIdentity<Side, Quic> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, output: &mut Vec<QuicEvent>) -> Result<Side::QuicHandshake, Error> {
        let result = self.0.state.verify_with_config();
        self.continue_with(result, output)
    }

    /// Progress the handshake by incorporating the result of an external verification.
    ///
    /// See [`VerifyPeerIdentity`] for important requirements related to resumption safety.
    ///
    /// If `verification_result` is an error, this error is returned and the handshake terminates.
    ///
    /// Events are appended to `output`.
    pub fn continue_with(
        self,
        verification_result: Result<VerifiedIdentity<'static>, Error>,
        output: &mut Vec<QuicEvent>,
    ) -> Result<Side::QuicHandshake, Error> {
        let mut next = self.partial_continue_with(verification_result, &mut Vec::new())?;
        output.extend(next.cx.transport.events());
        Ok(Side::QuicHandshake::from(next))
    }
}

impl<Side: SideData, T: Transport> VerifyPeerIdentity<Side, T> {
    fn partial_continue_with(
        self,
        verification_result: Result<VerifiedIdentity<'static>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Handshaking<Next<Side>, Side, T>, Error> {
        let Handshaking { state, mut cx } = self.0;
        let result = verification_result
            .and_then(|verified| state.continue_with(verified, &mut cx.output(tls)));
        cx.advance(result, tls)
    }
}

impl<Side: SideData, T: Transport> fmt::Debug for VerifyPeerIdentity<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyPeerIdentity")
            .finish_non_exhaustive()
    }
}

/// The result of a successful handshake.
///
/// This separates the [`Connection`] from the facts learned during the handshake, which gives the
/// application direct control of how long the latter are kept.
#[expect(clippy::exhaustive_structs)]
pub struct CompletedHandshake<Side: SideData, T: Transport> {
    /// The connection, which can be used to exchange application data.
    pub conn: Connection<Side, T>,
    /// Facts about the connection established during the handshake.
    pub outputs: ConnectionOutputs,
    /// Role-specific facts about the connection established during the handshake.
    ///
    /// This is [`ClientSide`] for clients and [`ServerSide`] for servers.
    pub side_outputs: Side,
}

impl<Side: SideData, T: Transport> fmt::Debug for CompletedHandshake<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            conn,
            outputs,
            side_outputs,
        } = self;

        f.debug_struct("CompletedHandshake")
            .field("conn", conn)
            .field("outputs", outputs)
            .field("side_outputs", side_outputs)
            .finish()
    }
}

/// The aspects of a handshake that depend on the underlying transport.
#[expect(private_bounds)]
pub trait Transport: Sized + sealed::Transport {}

pub(crate) mod sealed {
    use super::QuicOutput;
    use crate::Protocol;

    pub(crate) trait Transport {
        fn protocol(&self) -> Protocol;

        /// The sink for QUIC-specific events.
        fn quic(&mut self) -> Option<&mut dyn QuicOutput>;
    }
}

/// TLS over TCP.
#[expect(clippy::exhaustive_structs)]
pub struct Tcp;

impl Transport for Tcp {}

impl sealed::Transport for Tcp {
    fn protocol(&self) -> Protocol {
        Protocol::Tcp
    }

    fn quic(&mut self) -> Option<&mut dyn QuicOutput> {
        None
    }
}
