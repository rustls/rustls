//! Transport-generic handshake machinery.
//!
//! [`Accepted`], [`SignHandshake`] and [`VerifyPeerIdentity`] are public and generic over
//! [`Transport`].
//!
//! The remaining public handshake types (`rustls::{NeedsInput, ClientHandshake,
//! ServerHandshake}` and their `rustls::quic` counterparts) are thin shims over the types
//! in this module.  The shims own the public signatures and documentation; the shared
//! underlying logic lives here, parameterised by [`Transport`].

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::{fmt, mem};

use super::{
    Connection, SideCommonOutput, SideData, SignSideHandshake, StateMachine, VerifySidePeerIdentity,
};
use crate::client::{ClientSide, ClientState};
use crate::common_state::{Protocol, maybe_send_fatal_alert};
use crate::crypto::{Identity, SignatureScheme, VerifiedIdentity};
use crate::error::Error;
use crate::msgs::ServerExtensionsInput;
use crate::quic::{FromConn, Quic, QuicEvent, QuicOutput};
use crate::server::{
    ChooseConfig, ClientHello, ServerConfig, ServerHandshake, ServerSide, ServerState,
};
use crate::sync::Arc;
use crate::tracing::trace;

/// The result of processing handshake input.
pub(crate) enum Processed<Side: SideData, T: Transport> {
    /// The handshake progressed as far as the available input allows.
    Progress(Connection<Side, T>),

    /// A piece of early data was received.
    EarlyData {
        conn: Connection<Side, T>,
        data: Vec<u8>,
    },
}

impl<Side: SideData, T: Transport> Processed<Side, T> {
    /// Returns the connection, for transports or sides that never receive early data.
    pub(crate) fn into_progress(self) -> Result<Connection<Side, T>, Error> {
        match self {
            Self::Progress(conn) => Ok(conn),
            Self::EarlyData { .. } => Err(Error::Unreachable("unexpected early data")),
        }
    }
}

/// The states a server handshake can be in, for any transport.
pub(crate) enum ServerNext<T: Transport> {
    NeedsInput(Connection<ServerSide, T>),
    ChooseConfig(Accepted<T>),
    SignHandshake(SignHandshake<ServerSide, T>),
    VerifyClientIdentity(VerifyPeerIdentity<ServerSide, T>),
    Complete(Connection<ServerSide, T>),
}

impl<T: Transport> TryFrom<Connection<ServerSide, T>> for ServerNext<T> {
    type Error = Error;

    fn try_from(mut conn: Connection<ServerSide, T>) -> Result<Self, Error> {
        const MISUSED: Error = Error::Unreachable("forgot to restore state");

        Ok(match mem::replace(&mut conn.state, Err(MISUSED))? {
            ServerState::ChooseConfig(choose_config) => Self::ChooseConfig(Accepted {
                conn,
                choose_config,
            }),

            ServerState::SignHandshake(sign) => Self::SignHandshake(SignHandshake { conn, sign }),

            ServerState::VerifyClientIdentity(verify_identity) => {
                Self::VerifyClientIdentity(VerifyPeerIdentity {
                    conn,
                    verify_identity,
                })
            }

            state if state.is_traffic() => {
                conn.state = Ok(state);
                Self::Complete(conn)
            }

            state => {
                conn.state = Ok(state);
                Self::NeedsInput(conn)
            }
        })
    }
}

/// The states a client handshake can be in, for any transport.
pub(crate) enum ClientNext<T: Transport> {
    NeedsInput(Connection<ClientSide, T>),
    VerifyServerIdentity(VerifyPeerIdentity<ClientSide, T>),
    Complete(Connection<ClientSide, T>),
}

impl<T: Transport> TryFrom<Connection<ClientSide, T>> for ClientNext<T> {
    type Error = Error;

    fn try_from(mut conn: Connection<ClientSide, T>) -> Result<Self, Error> {
        const MISUSED: Error = Error::Unreachable("forgot to restore state");

        Ok(match mem::replace(&mut conn.state, Err(MISUSED))? {
            ClientState::VerifyServerIdentity(verify_identity) => {
                Self::VerifyServerIdentity(VerifyPeerIdentity {
                    conn,
                    verify_identity,
                })
            }

            state if state.is_traffic() => {
                conn.state = Ok(state);
                Self::Complete(conn)
            }

            state => {
                conn.state = Ok(state);
                Self::NeedsInput(conn)
            }
        })
    }
}

/// Represents that a `ClientHello` message has been received.
///
/// The handshake can be progressed by choosing a [`ServerConfig`] based on
/// [`Self::client_hello()`] and providing it to [`Self::choose_config()`].
pub struct Accepted<T: Transport> {
    // invariant: `core.inner.state` is `Err(_)` and requires restoring
    pub(crate) conn: Connection<ServerSide, T>,
    choose_config: Box<ChooseConfig>,
}

impl<T: Transport> Accepted<T> {
    /// Get the [`ClientHello`] for this connection.
    pub fn client_hello(&self) -> ClientHello<'_> {
        let ch = self.choose_config.client_hello();
        trace!("Accepted::client_hello(): {ch:#?}");
        ch
    }

    /// Set the application data to embed in future resumption tickets before choosing a config.
    ///
    /// See [`Connection::set_resumption_data()`] for the size limit and confidentiality
    /// considerations.
    pub fn set_resumption_data(&mut self, data: &[u8]) -> Result<(), Error> {
        super::check_resumption_data(data)?;
        self.choose_config
            .set_resumption_data(data)
    }

    pub(crate) fn partial_choose_config(
        self,
        config: Arc<ServerConfig>,
        exts: ServerExtensionsInput,
        tls: &mut Vec<u8>,
    ) -> Result<Connection<ServerSide, T>, Error> {
        let Self {
            mut conn,
            choose_config,
        } = self;

        let result = conn.accepted(choose_config, exts, config, tls);

        let send_path = &mut conn.common.send;

        if let Err(err) = &result {
            maybe_send_fatal_alert(send_path, err, tls)?;
        }

        result?;
        Ok(conn)
    }
}

impl Accepted<Tcp> {
    /// Choose a [`ServerConfig`] to progress the handshake.
    ///
    /// Output to send to the peer is appended to `tls`.  Typically, this is the `ServerHello`,
    /// but it may also be an `Alert` if an error is returned.
    ///
    /// Returns an error if configuration-dependent validation of the received `ClientHello` message fails.
    ///
    /// The returned handshake is [`ServerHandshake::SignHandshake`] if a signature is needed
    /// to proceed, and otherwise [`ServerHandshake::NeedsInput`].
    pub fn choose_config(
        self,
        config: Arc<ServerConfig>,
        tls: &mut Vec<u8>,
    ) -> Result<ServerHandshake, Error> {
        ServerHandshake::try_from(self.partial_choose_config(
            config,
            ServerExtensionsInput::default(),
            tls,
        )?)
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
pub struct VerifyPeerIdentity<Side: SideData, T: Transport> {
    // invariant: `core.inner.state` is `Err(_)` and requires restoring
    conn: Connection<Side, T>,
    verify_identity: Box<dyn VerifySidePeerIdentity<Side>>,
}

impl<Side: SideData, T: Transport> VerifyPeerIdentity<Side, T> {
    /// Inspect the identity that the peer has provided.
    pub fn presented_identity(&self) -> Result<Side::PeerIdentity<'_>, Error> {
        self.verify_identity
            .presented_identity()
    }
}

impl<Side: SideData> VerifyPeerIdentity<Side, Tcp> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, tls: &mut Vec<u8>) -> Result<Side::Handshake, Error> {
        let result = self
            .verify_identity
            .verify_with_config();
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
        self.partial_continue_with(verification_result, tls)?
            .into_handshake()
    }
}

impl<Side: SideData> VerifyPeerIdentity<Side, Quic> {
    /// Progress the handshake by calling the pre-configured certificate verification trait.
    pub fn with_config(self, output: &mut Vec<QuicEvent>) -> Result<Side::QuicHandshake, Error> {
        let result = self
            .verify_identity
            .verify_with_config();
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
        Side::QuicHandshake::from_conn(
            self.partial_continue_with(verification_result, &mut Vec::new())?,
            output,
        )
    }
}

impl<Side: SideData, T: Transport> VerifyPeerIdentity<Side, T> {
    fn partial_continue_with(
        self,
        verification_result: Result<VerifiedIdentity<'static>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Connection<Side, T>, Error> {
        let Self {
            mut conn,
            verify_identity,
        } = self;

        let result = verification_result.and_then(|verified| {
            verify_identity.continue_with(
                verified,
                &mut SideCommonOutput {
                    side: &mut conn.side,
                    quic: T::quic(&mut conn.transport),
                    common: &mut conn.common,
                    tls,
                },
            )
        });

        if let Err(err) = &result {
            maybe_send_fatal_alert(&mut conn.common.send, err, tls)?;
        }

        conn.state = result;
        Ok(conn)
    }
}

impl<Side: SideData, T: Transport> fmt::Debug for VerifyPeerIdentity<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyPeerIdentity")
            .finish_non_exhaustive()
    }
}

/// A signature over the handshake must be produced.
///
/// The caller has three choices:
///
/// - Call [`Self::with_config()`].  This signs synchronously using the [`Signer`] that the
///   configured credential resolver selected.
///
/// - Call [`Self::identity()`], [`Self::scheme()`] and [`Self::message()`] to learn what must be
///   signed, produce the signature outside the library (perhaps asynchronously, using a key held
///   elsewhere), and then continue the handshake with [`Self::continue_with()`].
///
///   The key is not provided here: the caller finds it using the identity and scheme.  A
///   configured [`SigningKey`] may therefore be a placeholder that knows its public key and
///   supported schemes, but does not itself sign.
///
///   If producing the signature fails, the error can be passed into [`Self::continue_with()`] to
///   follow a uniform error handling path.
///
/// - Abandon the handshake by discarding this object.
///
/// The returned object is a further handshake state for this side.  Commonly this will
/// contain a [`ServerHandshake::NeedsInput`][] or [`quic::ServerHandshake::NeedsInput`][]
/// which will accept and process further data.
///
/// [`Signer`]: crate::crypto::Signer
/// [`SigningKey`]: crate::crypto::SigningKey
/// [`ServerHandshake::NeedsInput`]: crate::server::ServerHandshake::NeedsInput
/// [`quic::ServerHandshake::NeedsInput`]: crate::quic::ServerHandshake::NeedsInput
pub struct SignHandshake<Side: SideData, T: Transport> {
    // invariant: `core.inner.state` is `Err(_)` and requires restoring
    conn: Connection<Side, T>,
    sign: Box<dyn SignSideHandshake<Side>>,
}

impl<Side: SideData, T: Transport> SignHandshake<Side, T> {
    /// The identity (certificate chain or raw public key) that the signature must correspond to.
    pub fn identity(&self) -> &Identity<'static> {
        self.sign.identity()
    }

    /// The message that must be signed.
    ///
    /// This is exactly what [`Signer::sign()`] would receive: it is not hashed, so the
    /// signer must hash it using the hash function implicit in [`Self::scheme()`].
    ///
    /// [`Signer::sign()`]: crate::crypto::Signer::sign
    pub fn message(&self) -> &[u8] {
        self.sign.message()
    }

    /// The signature scheme that the signature must use.
    ///
    /// The format of the signature is also defined by this scheme.
    pub fn scheme(&self) -> SignatureScheme {
        self.sign.scheme()
    }
}

impl<Side: SideData> SignHandshake<Side, Tcp> {
    /// Progress the handshake by calling the pre-configured [`Signer`].
    ///
    /// Further data to send to the peer may be appended to `tls`.
    ///
    /// [`Signer`]: crate::crypto::Signer
    pub fn with_config(mut self, tls: &mut Vec<u8>) -> Result<Side::Handshake, Error> {
        let result = self.sign.sign_with_config();
        self.continue_with(result, tls)
    }

    /// Progress the handshake by incorporating the result of an external signing operation.
    ///
    /// Further data to send to the peer may be appended to `tls`.
    ///
    /// The signature is not checked by this library.  If it is wrong, the peer will fail the
    /// handshake, exactly as if the configured [`Signer`] had produced a bad signature.
    ///
    /// If `signature` is an error, this error is returned and the handshake terminates.
    /// An alert may be appended to `tls` for sending to the peer.
    ///
    /// [`Signer`]: crate::crypto::Signer
    pub fn continue_with(
        self,
        signature: Result<Vec<u8>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Side::Handshake, Error> {
        self.partial_continue_with(signature, tls)?
            .into_handshake()
    }
}

impl<Side: SideData> SignHandshake<Side, Quic> {
    /// Progress the handshake by calling the pre-configured [`Signer`].
    ///
    /// Events are appended to `output`.
    ///
    /// [`Signer`]: crate::crypto::Signer
    pub fn with_config(
        mut self,
        output: &mut Vec<QuicEvent>,
    ) -> Result<Side::QuicHandshake, Error> {
        let result = self.sign.sign_with_config();
        self.continue_with(result, output)
    }

    /// Progress the handshake by incorporating the result of an external signing operation.
    ///
    /// The signature is not checked by this library.  If it is wrong, the peer will fail the
    /// handshake, exactly as if the configured [`Signer`] had produced a bad signature.
    ///
    /// If `signature` is an error, this error is returned and the handshake terminates.
    ///
    /// Events are appended to `output`.
    ///
    /// [`Signer`]: crate::crypto::Signer
    pub fn continue_with(
        self,
        signature: Result<Vec<u8>, Error>,
        output: &mut Vec<QuicEvent>,
    ) -> Result<Side::QuicHandshake, Error> {
        Side::QuicHandshake::from_conn(
            self.partial_continue_with(signature, &mut Vec::new())?,
            output,
        )
    }
}

impl<Side: SideData, T: Transport> SignHandshake<Side, T> {
    fn partial_continue_with(
        self,
        signature: Result<Vec<u8>, Error>,
        tls: &mut Vec<u8>,
    ) -> Result<Connection<Side, T>, Error> {
        let Self { mut conn, sign } = self;

        let result = signature.and_then(|signature| {
            sign.continue_with(
                signature,
                &mut SideCommonOutput {
                    side: &mut conn.side,
                    quic: T::quic(&mut conn.transport),
                    common: &mut conn.common,
                    tls,
                },
            )
        });

        if let Err(err) = &result {
            maybe_send_fatal_alert(&mut conn.common.send, err, tls)?;
        }

        conn.state = result;
        Ok(conn)
    }
}

impl<Side: SideData, T: Transport> fmt::Debug for SignHandshake<Side, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignHandshake")
            .finish_non_exhaustive()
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
