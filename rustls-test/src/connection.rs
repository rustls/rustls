//! Adapters that hide the difference between handshaking and established connections.
//!
//! Many tests are not interested in the individual steps of the handshake. The types in this
//! module drive the handshake API as a side effect of processing input.

use core::ops::Deref;
use core::{fmt, mem};
use std::io;
use std::sync::Arc;

use rustls::client::{ClientConnectionBuilder, ClientHandshake, WriteEarlyData};
use rustls::crypto::cipher::{OutboundPlain, Payload};
use rustls::error::{ApiMisuse, Error};
use rustls::quic::{self, DirectionalKeys, Quic, QuicEvent, Space, Version};
use rustls::server::{ChooseConfig, ServerHandshake};
use rustls::split::SplitConnection;
use rustls::{
    ClientSide, CompletedHandshake, Connection, ConnectionOutputs, ExtractedSecrets, Handshaking,
    KeyingMaterialExporter, NeedsInput, ServerConfig, ServerSide, SideData, Tcp, TlsInputBuffer,
    VecInput,
};
use rustls_util::{HandshakeError, complete_handshake};

/// A TCP connection which completes its handshake while processing input.
pub struct LazyConnection<S: LazySide> {
    state: State<NeedsInput<S, Tcp>, CompletedHandshake<S, Tcp>>,
    context: S::Context,
}

impl<S: LazySide> LazyConnection<S> {
    /// Process TLS data from `input`, appending any resulting TLS data to `tls`.
    pub fn read_tls<'a>(
        &'a mut self,
        input: &'a mut dyn TlsInputBuffer,
        tls: &'a mut Vec<u8>,
    ) -> LazyMessageHandler<'a, S> {
        LazyMessageHandler {
            conn: self,
            input,
            tls,
            peer_has_closed: false,
        }
    }

    /// Encrypt application data, which fails unless the handshake allows for that.
    pub fn write(&mut self, plaintext: OutboundPlain<'_>, tls: &mut Vec<u8>) -> Result<(), Error> {
        match &mut self.state {
            State::Handshaking(_) if plaintext.len() == 0 => Ok(()),
            State::Handshaking(handshake) => S::write(handshake, plaintext, tls),
            State::Connected(done) => done.conn.write(plaintext, tls),
            State::Failed(error) => Err(error.clone()),
        }
    }

    pub fn refresh_traffic_keys(&mut self, tls: &mut Vec<u8>) -> Result<(), Error> {
        self.connected()?
            .refresh_traffic_keys(tls)
    }

    pub fn send_close_notify(&mut self, tls: &mut Vec<u8>) -> Result<(), Error> {
        match &mut self.state {
            State::Connected(done) => done.conn.send_close_notify(tls),
            State::Handshaking(_) => Err(Error::HandshakeNotComplete),
            // a fatal alert was sent already
            State::Failed(_) => Ok(()),
        }
    }

    pub fn exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        self.state
            .connected()?
            .outputs
            .exporter()
    }

    pub fn early_exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        match &mut self.state {
            State::Handshaking(handshake) => handshake.early_exporter(),
            State::Connected(done) => done.outputs.early_exporter(),
            State::Failed(error) => Err(error.clone()),
        }
    }

    /// Get the established connection, or an error if the handshake is not complete.
    pub fn connected(&mut self) -> Result<&mut Connection<S, Tcp>, Error> {
        Ok(&mut self.state.connected()?.conn)
    }

    /// Get the completed handshake, or an error if the handshake is not complete.
    pub fn into_connected(self) -> Result<CompletedHandshake<S, Tcp>, Error> {
        self.state.into_connected()
    }

    pub fn split(self) -> Result<SplitConnection<S>, Error> {
        self.into_connected()?.conn.split()
    }

    pub fn dangerous_extract_secrets(self) -> Result<ExtractedSecrets, Error> {
        self.into_connected()?
            .conn
            .dangerous_extract_secrets()
    }

    pub fn side(&self) -> &S {
        match &self.state {
            State::Handshaking(handshake) => handshake.side(),
            State::Connected(done) => &done.side_outputs,
            State::Failed(error) => panic!("handshake failed: {error:?}"),
        }
    }

    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected(_))
    }

    fn take_handshake(&mut self) -> NeedsInput<S, Tcp> {
        match mem::replace(&mut self.state, State::Failed(Error::HandshakeNotComplete)) {
            State::Handshaking(handshake) => *handshake,
            _ => panic!("not handshaking"),
        }
    }

    fn handshake_error(&mut self, error: HandshakeError<S>) -> io::Result<()> {
        match error {
            HandshakeError::WouldBlock(handshake) => {
                self.state = State::Handshaking(handshake);
                Err(io::ErrorKind::WouldBlock.into())
            }
            error => Err(error.into()),
        }
    }

    fn fail(&mut self, error: Error) -> Error {
        self.state = State::Failed(error.clone());
        error
    }
}

impl LazyConnection<ClientSide> {
    pub fn early_data(&mut self) -> Option<WriteEarlyData<'_>> {
        match &mut self.state {
            State::Handshaking(handshake) => handshake.early_data(),
            _ => None,
        }
    }

    /// Complete the handshake over `io`.
    pub fn complete_handshake(
        &mut self,
        io: &mut (impl io::Read + io::Write),
        input: &mut VecInput,
        output: &mut Vec<u8>,
    ) -> io::Result<()> {
        let handshake = self.take_handshake();
        match complete_handshake(handshake, io, input, output) {
            Ok(done) => {
                self.state = State::Connected(done);
                Ok(())
            }
            Err(error) => self.handshake_error(error),
        }
    }

    pub fn tls13_tickets_received(&self) -> u32 {
        match &self.state {
            State::Connected(done) => done.conn.tls13_tickets_received(),
            _ => 0,
        }
    }
}

impl LazyConnection<ServerSide> {
    /// Start a server handshake that uses `config` for any client.
    pub fn new(config: Arc<ServerConfig>) -> Result<Self, Error> {
        Ok(Self {
            state: State::Handshaking(Box::new(ServerHandshake::start())),
            context: ServerContext {
                config,
                resumption_data: None,
            },
        })
    }

    /// Complete the handshake over `io`, dropping any early data.
    pub fn complete_handshake(
        &mut self,
        io: &mut (impl io::Read + io::Write),
        input: &mut VecInput,
        output: &mut Vec<u8>,
    ) -> io::Result<()> {
        let mut handshake = self.take_handshake();
        loop {
            let mut next = match complete_handshake(handshake, io, input, output) {
                Ok(next) => next,
                Err(error) => return self.handshake_error(error),
            };

            if let ServerHandshake::Accepted(accepted) = next {
                next = match self
                    .context
                    .choose_config(accepted, output)
                {
                    Ok(next) => next,
                    Err(error) => return Err(io::Error::new(io::ErrorKind::InvalidData, error)),
                };
            }

            handshake = match next {
                ServerHandshake::NeedsInput(next) => next,
                ServerHandshake::EarlyData(received) => received.into_next().1,
                ServerHandshake::Complete(done) => {
                    self.state = State::Connected(done);
                    return Ok(());
                }
                next => unreachable!("unexpected handshake state {next:?}"),
            };
        }
    }

    /// Set the resumption data, which is used once the `ClientHello` has been received.
    pub fn set_resumption_data(&mut self, data: &[u8]) {
        self.context.resumption_data = Some(data.to_vec());
    }
}

impl<S: LazySide> Deref for LazyConnection<S> {
    type Target = ConnectionOutputs;

    fn deref(&self) -> &Self::Target {
        match &self.state {
            State::Handshaking(handshake) => handshake,
            State::Connected(done) => &done.outputs,
            State::Failed(error) => panic!("handshake failed: {error:?}"),
        }
    }
}

impl<S: LazySide> fmt::Debug for LazyConnection<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyConnection")
            .finish_non_exhaustive()
    }
}

/// Processes messages from an input buffer.
#[must_use]
pub struct LazyMessageHandler<'a, S: LazySide> {
    conn: &'a mut LazyConnection<S>,
    input: &'a mut dyn TlsInputBuffer,
    tls: &'a mut Vec<u8>,
    peer_has_closed: bool,
}

impl<S: LazySide> LazyMessageHandler<'_, S> {
    /// Handle all messages in the input buffer, appending application data to `buf`.
    pub fn handle_all(mut self, buf: &mut Vec<u8>) -> Result<LazyIoState, Error> {
        while let Some(result) = self.next_payload() {
            buf.extend_from_slice(result?.bytes());
        }

        Ok(self.state())
    }

    /// Yields the next piece of application data, dropping any early data.
    pub fn next_payload(&mut self) -> Option<Result<Payload<'static>, Error>> {
        while !matches!(self.conn.state, State::Connected(_)) {
            match self.advance_handshake() {
                Ok(Progress::Blocked) => return None,
                Ok(Progress::Continue | Progress::EarlyData(_)) => {}
                Err(error) => return Some(Err(error)),
            }
        }

        let State::Connected(done) = &mut self.conn.state else {
            unreachable!();
        };

        let mut handler = done.conn.read_tls(self.input, self.tls);
        match handler.next_payload() {
            Some(Ok(payload)) => Some(Ok(Payload::Owned(payload.bytes().to_vec()))),
            Some(Err(error)) => Some(Err(error)),
            None => {
                self.peer_has_closed = handler.state().peer_has_closed();
                None
            }
        }
    }

    pub fn state(self) -> LazyIoState {
        LazyIoState {
            peer_has_closed: self.peer_has_closed,
        }
    }

    fn advance_handshake(&mut self) -> Result<Progress, Error> {
        let handshake = match mem::replace(
            &mut self.conn.state,
            State::Failed(Error::HandshakeNotComplete),
        ) {
            State::Handshaking(handshake) => handshake,
            State::Failed(error) => return Err(self.conn.fail(error)),
            State::Connected(_) => unreachable!(),
        };

        let step = match S::step(*handshake, &mut self.conn.context, self.input, self.tls) {
            Ok(step) => step,
            Err(error) => return Err(self.conn.fail(error)),
        };

        let (state, progress) = match step {
            Step::Blocked(next) => (State::Handshaking(Box::new(next)), Progress::Blocked),
            Step::Continue(next) => (State::Handshaking(Box::new(next)), Progress::Continue),
            Step::EarlyData(data, next) => (
                State::Handshaking(Box::new(next)),
                Progress::EarlyData(data),
            ),
            Step::Complete(done) => (State::Connected(done), Progress::Continue),
        };

        self.conn.state = state;
        Ok(progress)
    }
}

impl<S: LazySide> fmt::Debug for LazyMessageHandler<'_, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyMessageHandler")
            .finish_non_exhaustive()
    }
}

impl LazyMessageHandler<'_, ServerSide> {
    /// Yields the next piece of early data.
    pub fn next_early_data(&mut self) -> Option<Result<Payload<'static>, Error>> {
        while !matches!(self.conn.state, State::Connected(_)) {
            match self.advance_handshake() {
                Ok(Progress::Blocked) => return None,
                Ok(Progress::Continue) => {}
                Ok(Progress::EarlyData(data)) => return Some(Ok(Payload::Owned(data))),
                Err(error) => return Some(Err(error)),
            }
        }

        None
    }
}

/// The I/O state of a [`LazyConnection`] after processing messages.
#[derive(Debug, Eq, PartialEq)]
pub struct LazyIoState {
    peer_has_closed: bool,
}

impl LazyIoState {
    pub fn peer_has_closed(&self) -> bool {
        self.peer_has_closed
    }
}

/// A QUIC connection which completes its handshake while processing input.
pub struct LazyQuicConnection<S: LazySide> {
    state: State<NeedsInput<S, Quic>, CompletedHandshake<S, Quic>>,
    context: S::QuicContext,
    events: Vec<QuicEvent>,
}

impl<S: LazySide> LazyQuicConnection<S> {
    /// Process handshake data from `input`.
    pub fn read_hs(&mut self, input: &mut dyn TlsInputBuffer, space: Space) -> Result<(), Error> {
        loop {
            let handshake =
                match mem::replace(&mut self.state, State::Failed(Error::HandshakeNotComplete)) {
                    State::Handshaking(handshake) => handshake,
                    State::Connected(mut done) => {
                        let result = done.conn.read_hs(input, space);
                        self.events.extend(done.conn.events());
                        self.state = State::Connected(done);
                        return result;
                    }
                    State::Failed(error) => {
                        self.state = State::Failed(error.clone());
                        return Err(error);
                    }
                };

            let result = S::quic_step(
                *handshake,
                &mut self.context,
                input,
                &mut self.events,
                space,
            );
            match result {
                Ok(Step::Blocked(next)) => {
                    self.state = State::Handshaking(Box::new(next));
                    return Ok(());
                }
                Ok(Step::Continue(next) | Step::EarlyData(_, next)) => {
                    self.state = State::Handshaking(Box::new(next));
                }
                Ok(Step::Complete(done)) => {
                    self.state = State::Connected(done);
                    if input.slice_mut().is_empty() {
                        return Ok(());
                    }
                }
                Err(error) => {
                    self.state = State::Failed(error.clone());
                    return Err(error);
                }
            }
        }
    }

    pub fn events(&mut self) -> impl Iterator<Item = QuicEvent> {
        mem::take(&mut self.events).into_iter()
    }

    pub fn exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        self.state
            .connected()?
            .outputs
            .exporter()
    }

    /// Get the established connection, or an error if the handshake is not complete.
    pub fn connected(&mut self) -> Result<&mut Connection<S, Quic>, Error> {
        Ok(&mut self.state.connected()?.conn)
    }

    pub fn zero_rtt_keys(&self) -> Option<DirectionalKeys> {
        match &self.state {
            State::Handshaking(handshake) => handshake.zero_rtt_keys(),
            State::Connected(done) => done.conn.zero_rtt_keys(),
            State::Failed(_) => None,
        }
    }

    pub fn quic_transport_parameters(&self) -> Option<&[u8]> {
        match &self.state {
            State::Handshaking(handshake) => handshake.quic_transport_parameters(),
            State::Connected(done) => done.conn.quic_transport_parameters(),
            State::Failed(_) => None,
        }
    }

    pub fn side(&self) -> &S {
        match &self.state {
            State::Handshaking(handshake) => handshake.side(),
            State::Connected(done) => &done.side_outputs,
            State::Failed(error) => panic!("handshake failed: {error:?}"),
        }
    }

    pub fn is_handshaking(&self) -> bool {
        !matches!(self.state, State::Connected(_))
    }
}

impl LazyQuicConnection<ClientSide> {
    pub fn tls13_tickets_received(&self) -> u32 {
        match &self.state {
            State::Connected(done) => done.conn.tls13_tickets_received(),
            _ => 0,
        }
    }
}

impl LazyQuicConnection<ServerSide> {
    /// Start a server handshake that uses `config` and `params` for any client.
    pub fn new_quic(
        config: Arc<ServerConfig>,
        version: Version,
        params: Vec<u8>,
    ) -> Result<Self, Error> {
        Ok(Self {
            state: State::Handshaking(Box::new(quic::ServerHandshake::start(version))),
            context: Some(QuicServerContext {
                config,
                params,
                resumption_data: None,
            }),
            events: Vec::new(),
        })
    }

    /// Set the resumption data, which is used once the `ClientHello` has been received.
    pub fn set_resumption_data(&mut self, data: &[u8]) {
        if let Some(context) = &mut self.context {
            context.resumption_data = Some(data.to_vec());
        }
    }
}

impl<S: LazySide> From<CompletedHandshake<S, Quic>> for LazyQuicConnection<S> {
    fn from(done: CompletedHandshake<S, Quic>) -> Self {
        Self {
            state: State::Connected(done),
            context: S::QuicContext::default(),
            events: Vec::new(),
        }
    }
}

impl<S: LazySide> Deref for LazyQuicConnection<S> {
    type Target = ConnectionOutputs;

    fn deref(&self) -> &Self::Target {
        match &self.state {
            State::Handshaking(handshake) => handshake,
            State::Connected(done) => &done.outputs,
            State::Failed(error) => panic!("handshake failed: {error:?}"),
        }
    }
}

impl<S: LazySide> fmt::Debug for LazyQuicConnection<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LazyQuicConnection")
            .finish_non_exhaustive()
    }
}

/// Creates lazy connections from a [`ClientConnectionBuilder`].
pub trait ClientConnectionBuilderExt {
    fn build_lazy(self, tls: &mut Vec<u8>) -> Result<LazyConnection<ClientSide>, Error>;

    fn build_lazy_quic(
        self,
        version: Version,
        params: Vec<u8>,
    ) -> Result<LazyQuicConnection<ClientSide>, Error>;
}

impl ClientConnectionBuilderExt for ClientConnectionBuilder {
    fn build_lazy(self, tls: &mut Vec<u8>) -> Result<LazyConnection<ClientSide>, Error> {
        Ok(LazyConnection {
            state: State::Handshaking(Box::new(self.start_handshake(tls)?)),
            context: (),
        })
    }

    fn build_lazy_quic(
        self,
        version: Version,
        params: Vec<u8>,
    ) -> Result<LazyQuicConnection<ClientSide>, Error> {
        let mut events = Vec::new();
        Ok(LazyQuicConnection {
            state: State::Handshaking(Box::new(self.start_quic_handshake(
                version,
                params,
                &mut events,
            )?)),
            context: (),
            events,
        })
    }
}

/// The side-specific parts of [`LazyConnection`] and [`LazyQuicConnection`].
pub trait LazySide: SideData {
    /// What is needed to progress the handshake over TCP, in addition to input.
    type Context;

    /// What is needed to progress the handshake over QUIC, in addition to input.
    type QuicContext: Default;

    fn step(
        handshake: NeedsInput<Self, Tcp>,
        context: &mut Self::Context,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Step<NeedsInput<Self, Tcp>, CompletedHandshake<Self, Tcp>>, Error>;

    fn quic_step(
        handshake: NeedsInput<Self, Quic>,
        context: &mut Self::QuicContext,
        input: &mut dyn TlsInputBuffer,
        output: &mut Vec<QuicEvent>,
        space: Space,
    ) -> Result<Step<NeedsInput<Self, Quic>, CompletedHandshake<Self, Quic>>, Error>;

    /// Send application data during the handshake.
    fn write(
        _handshake: &mut NeedsInput<Self, Tcp>,
        _plaintext: OutboundPlain<'_>,
        _tls: &mut Vec<u8>,
    ) -> Result<(), Error> {
        Err(ApiMisuse::WriteBeforeHandshakeComplete.into())
    }
}

impl LazySide for ClientSide {
    type Context = ();
    type QuicContext = ();

    fn step(
        handshake: NeedsInput<Self, Tcp>,
        _context: &mut Self::Context,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Step<NeedsInput<Self, Tcp>, CompletedHandshake<Self, Tcp>>, Error> {
        let next = match handshake.process(input, tls)? {
            ClientHandshake::NeedsInput(next) => return Ok(Step::Blocked(next)),
            ClientHandshake::VerifyServerIdentity(verify) => verify.with_config(tls)?,
            next => next,
        };

        Ok(match next {
            ClientHandshake::NeedsInput(next) => Step::Continue(next),
            ClientHandshake::Complete(done) => Step::Complete(done),
            next => unreachable!("unexpected handshake state {next:?}"),
        })
    }

    fn quic_step(
        handshake: NeedsInput<Self, Quic>,
        _context: &mut Self::QuicContext,
        input: &mut dyn TlsInputBuffer,
        output: &mut Vec<QuicEvent>,
        space: Space,
    ) -> Result<Step<NeedsInput<Self, Quic>, CompletedHandshake<Self, Quic>>, Error> {
        let next = match handshake.process(input, output, space)? {
            quic::ClientHandshake::NeedsInput(next) => return Ok(Step::Blocked(next)),
            quic::ClientHandshake::VerifyServerIdentity(verify) => verify.with_config(output)?,
            next => next,
        };

        Ok(match next {
            quic::ClientHandshake::NeedsInput(next) => Step::Continue(next),
            quic::ClientHandshake::Complete(done) => Step::Complete(done),
            next => unreachable!("unexpected handshake state {next:?}"),
        })
    }
}

impl LazySide for ServerSide {
    type Context = ServerContext;
    type QuicContext = Option<QuicServerContext>;

    fn step(
        handshake: NeedsInput<Self, Tcp>,
        context: &mut Self::Context,
        input: &mut dyn TlsInputBuffer,
        tls: &mut Vec<u8>,
    ) -> Result<Step<NeedsInput<Self, Tcp>, CompletedHandshake<Self, Tcp>>, Error> {
        let next = match handshake.process(input, tls)? {
            ServerHandshake::NeedsInput(next) => return Ok(Step::Blocked(next)),
            ServerHandshake::Accepted(accepted) => context.choose_config(accepted, tls)?,
            ServerHandshake::EarlyData(received) => {
                let (data, next) = received.into_next();
                return Ok(Step::EarlyData(data, next));
            }
            ServerHandshake::VerifyClientIdentity(verify) => verify.with_config(tls)?,
            next => next,
        };

        Ok(match next {
            ServerHandshake::NeedsInput(next) => Step::Continue(next),
            ServerHandshake::Complete(done) => Step::Complete(done),
            next => unreachable!("unexpected handshake state {next:?}"),
        })
    }

    fn quic_step(
        handshake: NeedsInput<Self, Quic>,
        context: &mut Self::QuicContext,
        input: &mut dyn TlsInputBuffer,
        output: &mut Vec<QuicEvent>,
        space: Space,
    ) -> Result<Step<NeedsInput<Self, Quic>, CompletedHandshake<Self, Quic>>, Error> {
        let next = match handshake.process(input, output, space)? {
            quic::ServerHandshake::NeedsInput(next) => return Ok(Step::Blocked(next)),
            quic::ServerHandshake::Accepted(mut accepted) => {
                let context = context
                    .as_ref()
                    .expect("accepted without a context");
                if let Some(data) = &context.resumption_data {
                    accepted.set_resumption_data(data)?;
                }
                accepted.choose_config(context.config.clone(), context.params.clone(), output)?
            }
            quic::ServerHandshake::VerifyClientIdentity(verify) => verify.with_config(output)?,
            next => next,
        };

        Ok(match next {
            quic::ServerHandshake::NeedsInput(next) => Step::Continue(next),
            quic::ServerHandshake::Complete(done) => Step::Complete(done),
            next => unreachable!("unexpected handshake state {next:?}"),
        })
    }

    fn write(
        handshake: &mut NeedsInput<Self, Tcp>,
        plaintext: OutboundPlain<'_>,
        tls: &mut Vec<u8>,
    ) -> Result<(), Error> {
        match handshake.half_rtt_data() {
            Some(mut half_rtt) => half_rtt.write(plaintext, tls),
            None => Err(ApiMisuse::WriteBeforeHandshakeComplete.into()),
        }
    }
}

/// What a server needs to progress a handshake over TCP.
pub struct ServerContext {
    config: Arc<ServerConfig>,
    resumption_data: Option<Vec<u8>>,
}

impl ServerContext {
    fn choose_config(
        &self,
        mut accepted: Handshaking<ChooseConfig, ServerSide, Tcp>,
        tls: &mut Vec<u8>,
    ) -> Result<ServerHandshake, Error> {
        if let Some(data) = &self.resumption_data {
            accepted.set_resumption_data(data)?;
        }
        accepted.choose_config(self.config.clone(), tls)
    }
}

/// What a server needs to progress a handshake over QUIC.
pub struct QuicServerContext {
    config: Arc<ServerConfig>,
    params: Vec<u8>,
    resumption_data: Option<Vec<u8>>,
}

/// The result of progressing a handshake.
pub enum Step<H, C> {
    /// More input is needed.
    Blocked(H),
    /// There may be further messages to process in the input.
    Continue(H),
    /// Early data was received.
    EarlyData(Vec<u8>, H),
    /// The handshake is complete.
    Complete(C),
}

enum State<H, C> {
    Handshaking(Box<H>),
    Connected(C),
    Failed(Error),
}

impl<H, C> State<H, C> {
    fn connected(&mut self) -> Result<&mut C, Error> {
        match self {
            Self::Handshaking(_) => Err(Error::HandshakeNotComplete),
            Self::Connected(done) => Ok(done),
            Self::Failed(error) => Err(error.clone()),
        }
    }

    fn into_connected(self) -> Result<C, Error> {
        match self {
            Self::Handshaking(_) => Err(Error::HandshakeNotComplete),
            Self::Connected(done) => Ok(done),
            Self::Failed(error) => Err(error),
        }
    }
}

enum Progress {
    Blocked,
    Continue,
    EarlyData(Vec<u8>),
}
