//! Transport-generic handshake machinery.
//!
//! [`Handshaking`] and [`VerifyPeerIdentity`] are public and generic over [`Transport`].
//!
//! The remaining public handshake types (`rustls::{NeedsInput, ClientHandshake,
//! ServerHandshake}` and their `rustls::quic` counterparts) are thin shims over the types
//! in this module.  The shims own the public signatures and documentation; the shared
//! underlying logic lives here, parameterised by [`Transport`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;
use core::ops::{ControlFlow, Deref};

use pki_types::FipsStatus;

use super::{
    Connection, JoinOutput, KeyingMaterialExporter, MessageIter, Next, ReceivePath, Received,
    SendPath, SideCommonOutput, SideData, TlsInputBuffer, TrafficState, VerifySidePeerIdentity,
};
use crate::client::ClientSide;
use crate::common_state::{ConnectionOutputs, Protocol, UnborrowedPayload, maybe_send_fatal_alert};
use crate::crypto::VerifiedIdentity;
use crate::error::Error;
use crate::msgs::Delocator;
use crate::quic::{Quic, QuicEvent, QuicOutput};
use crate::server::{ApplicationState, ChooseConfig, ServerSide};

/// A handshake that is in state `St`.
///
/// What can be done to progress the handshake depends on the state. The states themselves are
/// opaque, and can be used to refer to a handshake that needs specific input.
pub struct Handshaking<St, Side: SideData, T: Transport> {
    pub(crate) state: St,
    pub(crate) cx: Context<Side, T>,
}

#[expect(private_bounds)]
impl<St: Into<Side::PeerState>, Side: SideData> Handshaking<St, Side, Tcp> {
    /// Progress the handshake by receiving further data.
    ///
    /// The data is obtained via `input`.  Any output produced is appended to `tls` and
    /// should be sent to the peer (including if this function returns an error, because
    /// `tls` may contain an alert.)
    ///
    /// An error from this function is otherwise fatal to the connection, as it consumes
    /// this object.
    ///
    /// On success, this returns a handshake object specifying what to do to progress
    /// the connection.  If this contains another [`NeedsInput`] object then obtaining more
    /// input (eg, from a socket or other source) is certainly necessary.
    pub fn process(
        self,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Side::Handshake, Error> {
        Side::Handshake::try_from(self.partial_process(input, tls)?)
    }

    #[doc = include_str!("../doc/early_exporter.md")]
    pub fn early_exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        self.cx.outputs.early_exporter()
    }
}

#[expect(private_bounds)]
impl<St: Into<Side::PeerState>, Side: SideData, T: Transport> Handshaking<St, Side, T> {
    pub(crate) fn partial_process(
        self,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Processed<Side, T>, Error> {
        let Self { state, mut cx } = self;
        let mut state = Ok(state.into());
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
                next: Handshaking { state: state?, cx },
                data,
            },
            None => Processed::Progress(Handshaking {
                state: Next::Peer(state?),
                cx,
            }),
        })
    }
}

#[expect(private_bounds)]
impl<St: VerifySidePeerIdentity<Side>, Side: SideData> Handshaking<St, Side, Tcp> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, tls: &mut Vec<u8>) -> Result<Side::Handshake, Error> {
        let result = self.state.verify_with_config();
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

#[expect(private_bounds)]
impl<St: VerifySidePeerIdentity<Side>, Side: SideData> Handshaking<St, Side, Quic> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, output: &mut Vec<QuicEvent>) -> Result<Side::QuicHandshake, Error> {
        let result = self.state.verify_with_config();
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

#[expect(private_bounds)]
impl<St: VerifySidePeerIdentity<Side>, Side: SideData, T: Transport> Handshaking<St, Side, T> {
    /// Inspect the identity that the peer has provided.
    pub fn presented_identity(&self) -> Result<Side::PeerIdentity<'_>, Error> {
        self.state.presented_identity()
    }

    fn partial_continue_with(
        self,
        verification_result: Result<VerifiedIdentity<'static>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Handshaking<Next<Side>, Side, T>, Error> {
        let Handshaking { state, mut cx } = self;
        let result = verification_result
            .and_then(|verified| state.continue_with(verified, &mut cx.output(tls)));
        cx.advance(result, tls)
    }
}

impl<St, Side: SideData, T: Transport> Handshaking<St, Side, T> {
    /// Returns data learned during the connection, specific to this side.
    pub fn side(&self) -> &Side {
        &self.cx.side
    }
}

impl<St: Into<Side::PeerState>, Side: SideData, T: Transport> PeerInput<Side, T>
    for Handshaking<St, Side, T>
{
    fn into_handshaking(self) -> Handshaking<Side::PeerState, Side, T> {
        let Self { state, cx } = self;
        Handshaking {
            state: state.into(),
            cx,
        }
    }

    fn context(&self) -> &Context<Side, T> {
        &self.cx
    }

    fn context_mut(&mut self) -> &mut Context<Side, T> {
        &mut self.cx
    }
}

impl<St, Side: SideData, T: Transport> Deref for Handshaking<St, Side, T> {
    type Target = ConnectionOutputs;

    fn deref(&self) -> &Self::Target {
        &self.cx.outputs
    }
}

impl<St, Side: SideData, T: Transport> fmt::Debug for Handshaking<St, Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshaking")
            .finish_non_exhaustive()
    }
}

/// More data needs to be supplied to make progress.
///
/// Provide the data to [`Self::process()`].
///
/// This type dereferences to [`ConnectionOutputs`]. Individual outputs are `None`
/// until they are learned during the handshake.
///
/// The variants contain a [`Handshaking`] for each of the states that the handshake can be in. All of
/// these can be progressed in the same way, so there is no need to differentiate between them.
#[non_exhaustive]
pub enum NeedsInput<Side: SideData, T: Transport> {
    /// The protocol version has not been negotiated yet.
    Initial(Side::InitialInput<T>),
    /// The handshake negotiated TLS1.2.
    Tls12(Side::Tls12Input<T>),
    /// The handshake negotiated TLS1.3.
    Tls13(Side::Tls13Input<T>),
}

impl<Side: SideData> NeedsInput<Side, Tcp> {
    /// Progress the handshake by receiving further data.
    ///
    /// The data is obtained via `input`.  Any output produced is appended to `tls` and
    /// should be sent to the peer (including if this function returns an error, because
    /// `tls` may contain an alert.)
    ///
    /// An error from this function is otherwise fatal to the connection, as it consumes
    /// the [`NeedsInput`] object.
    ///
    /// On success, this returns a handshake object specifying what to do to progress
    /// the connection.  If this contains another [`NeedsInput`] object then obtaining more
    /// input (eg, from a socket or other source) is certainly necessary.
    pub fn process(
        self,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Side::Handshake, Error> {
        self.into_handshaking()
            .process(input, tls)
    }

    #[doc = include_str!("../doc/early_exporter.md")]
    pub fn early_exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        self.context_mut()
            .outputs
            .early_exporter()
    }
}

impl<Side: SideData, T: Transport> NeedsInput<Side, T> {
    /// Returns data learned during the connection, specific to this side.
    pub fn side(&self) -> &Side {
        &self.context().side
    }
}

impl<Side: SideData, T: Transport> PeerInput<Side, T> for NeedsInput<Side, T> {
    fn into_handshaking(self) -> Handshaking<Side::PeerState, Side, T> {
        match self {
            Self::Initial(input) => input.into_handshaking(),
            Self::Tls12(input) => input.into_handshaking(),
            Self::Tls13(input) => input.into_handshaking(),
        }
    }

    fn context(&self) -> &Context<Side, T> {
        match self {
            Self::Initial(input) => input.context(),
            Self::Tls12(input) => input.context(),
            Self::Tls13(input) => input.context(),
        }
    }

    fn context_mut(&mut self) -> &mut Context<Side, T> {
        match self {
            Self::Initial(input) => input.context_mut(),
            Self::Tls12(input) => input.context_mut(),
            Self::Tls13(input) => input.context_mut(),
        }
    }
}

impl<Side: SideData, T: Transport> Deref for NeedsInput<Side, T> {
    type Target = ConnectionOutputs;

    fn deref(&self) -> &Self::Target {
        &self.context().outputs
    }
}

impl<Side: SideData, T: Transport> fmt::Debug for NeedsInput<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeedsInput")
            .finish_non_exhaustive()
    }
}

/// A handshake that needs input from the peer.
pub(crate) trait PeerInput<Side: SideData, T: Transport> {
    /// Yields the handshake in a form that covers all states that need input from the peer.
    fn into_handshaking(self) -> Handshaking<Side::PeerState, Side, T>;

    fn context(&self) -> &Context<Side, T>;

    fn context_mut(&mut self) -> &mut Context<Side, T>;
}

/// Defines the handshake states of one protocol version that need input from the peer.
///
/// For each state, this takes the path to the field that has the negotiated cipher suite.
macro_rules! peer_states {
    (
        $version:ident, $side:ty, $suite:ty;
        $($variant:ident($state:ty): $($path:ident).+,)+
    ) => {
        /// A handshake that needs input from the peer, for each state it can be in.
        #[non_exhaustive]
        pub enum NeedsInput<T: Transport> {
            $(
                #[doc = concat!("See [`", stringify!($state), "`].")]
                $variant(Handshaking<$state, $side, T>),
            )+
        }

        impl<T: Transport> NeedsInput<T> {
            pub(super) fn new(state: PeerState, cx: Context<$side, T>) -> Self {
                match state {
                    $(PeerState::$variant(state) => Self::$variant(Handshaking { state, cx }),)+
                }
            }
        }

        impl<T: Transport> PeerInput<$side, T> for NeedsInput<T> {
            fn into_handshaking(self) -> Handshaking<super::hs::PeerState, $side, T> {
                match self {
                    $(Self::$variant(st) => st.into_handshaking(),)+
                }
            }

            fn context(&self) -> &Context<$side, T> {
                match self {
                    $(Self::$variant(st) => st.context(),)+
                }
            }

            fn context_mut(&mut self) -> &mut Context<$side, T> {
                match self {
                    $(Self::$variant(st) => st.context_mut(),)+
                }
            }
        }

        impl<T: Transport> fmt::Debug for NeedsInput<T> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self {
                    $(Self::$variant(st) => f
                        .debug_tuple(stringify!($variant))
                        .field(st)
                        .finish(),)+
                }
            }
        }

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
                    Self::Peer(state.into())
                }
            }

            impl From<$state> for super::hs::PeerState {
                fn from(state: $state) -> Self {
                    Self::$version(PeerState::$variant(state))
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
    pub(crate) fn advance<St>(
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
    NeedsInput(NeedsInput<ServerSide, T>),
    ChooseConfig(Handshaking<ChooseConfig, ServerSide, T>),
    VerifyClientIdentity(VerifyPeerIdentity<ServerSide, T>),
    Complete(CompletedHandshake<ServerSide, T>),
}

impl<T: Transport> From<Handshaking<Next<ServerSide>, ServerSide, T>> for ServerNext<T> {
    fn from(handshaking: Handshaking<Next<ServerSide>, ServerSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            Next::Application(ApplicationState::ChooseConfig(state)) => {
                Self::ChooseConfig(Handshaking { state, cx })
            }
            Next::Application(ApplicationState::VerifyClientIdentity(state)) => {
                Self::VerifyClientIdentity(VerifyPeerIdentity::new(state, cx))
            }
            Next::Traffic(state) => Self::Complete(cx.complete(state)),
            Next::Peer(state) => Self::NeedsInput(Handshaking { state, cx }.into()),
        }
    }
}

/// The states a client handshake can be in, for any transport.
pub(crate) enum ClientNext<T: Transport> {
    NeedsInput(NeedsInput<ClientSide, T>),
    VerifyServerIdentity(VerifyPeerIdentity<ClientSide, T>),
    Complete(CompletedHandshake<ClientSide, T>),
}

impl<T: Transport> From<Handshaking<Next<ClientSide>, ClientSide, T>> for ClientNext<T> {
    fn from(handshaking: Handshaking<Next<ClientSide>, ClientSide, T>) -> Self {
        let Handshaking { state, cx } = handshaking;
        match state {
            Next::Application(state) => {
                Self::VerifyServerIdentity(VerifyPeerIdentity::new(state, cx))
            }
            Next::Traffic(state) => Self::Complete(cx.complete(state)),
            Next::Peer(state) => Self::NeedsInput(Handshaking { state, cx }.into()),
        }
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
///
/// The state depends on the protocol version. Each version's state has the same methods, so there is
/// no need to differentiate between them.
#[non_exhaustive]
pub enum VerifyPeerIdentity<Side: SideData, T: Transport> {
    /// The handshake negotiated TLS1.2.
    Tls12(Handshaking<Side::Tls12VerifyState, Side, T>),
    /// The handshake negotiated TLS1.3.
    Tls13(Handshaking<Side::Tls13VerifyState, Side, T>),
}

impl<Side: SideData> VerifyPeerIdentity<Side, Tcp> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, tls: &mut Vec<u8>) -> Result<Side::Handshake, Error> {
        match self {
            Self::Tls12(st) => st.with_config(tls),
            Self::Tls13(st) => st.with_config(tls),
        }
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
        match self {
            Self::Tls12(st) => st.continue_with(verification_result, tls),
            Self::Tls13(st) => st.continue_with(verification_result, tls),
        }
    }
}

impl<Side: SideData> VerifyPeerIdentity<Side, Quic> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, output: &mut Vec<QuicEvent>) -> Result<Side::QuicHandshake, Error> {
        match self {
            Self::Tls12(st) => st.with_config(output),
            Self::Tls13(st) => st.with_config(output),
        }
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
        match self {
            Self::Tls12(st) => st.continue_with(verification_result, output),
            Self::Tls13(st) => st.continue_with(verification_result, output),
        }
    }
}

impl<Side: SideData, T: Transport> VerifyPeerIdentity<Side, T> {
    fn new(state: VerifyState<Side>, cx: Context<Side, T>) -> Self {
        match state {
            VerifyState::Tls12(state) => Self::Tls12(Handshaking { state, cx }),
            VerifyState::Tls13(state) => Self::Tls13(Handshaking { state, cx }),
        }
    }

    /// Inspect the identity that the peer has provided.
    pub fn presented_identity(&self) -> Result<Side::PeerIdentity<'_>, Error> {
        match self {
            Self::Tls12(st) => st.presented_identity(),
            Self::Tls13(st) => st.presented_identity(),
        }
    }
}

impl<Side: SideData, T: Transport> fmt::Debug for VerifyPeerIdentity<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyPeerIdentity")
            .finish_non_exhaustive()
    }
}

/// Handshake states that need the peer's identity to be verified.
pub(crate) enum VerifyState<Side: SideData> {
    Tls12(Side::Tls12VerifyState),
    Tls13(Side::Tls13VerifyState),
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
