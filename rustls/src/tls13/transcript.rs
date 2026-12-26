use core::ops::Deref;

use super::model::{Client, Msg, Server};
use crate::common_state::{HandshakeFlightTls13, Output};
use crate::crypto::hash;
use crate::error::Error;
use crate::hash_hs::HandshakeHash;
use crate::msgs::{HandshakeMessagePayload, Message};

/// One of the handshake state machines in [`super::model`].
pub(crate) trait Model: Copy {
    fn step(self, m: Msg) -> Option<Self>;

    fn is_connected(self) -> bool;

    /// Moves to the state after `m`.
    ///
    /// The handlers reject a message of the wrong type before they get here, so a
    /// failure means a handler is missing a check or is sending the wrong thing.
    fn advance(&mut self, m: Msg) -> Result<(), Error> {
        *self = self.step(m).ok_or(Error::Unreachable(
            "TLS1.3 handshake message out of sequence",
        ))?;
        Ok(())
    }
}

impl Model for Client {
    fn step(self, m: Msg) -> Option<Self> {
        Self::step(self, m)
    }

    fn is_connected(self) -> bool {
        self == Self::Connected
    }
}

impl Model for Server {
    fn step(self, m: Msg) -> Option<Self> {
        Self::step(self, m)
    }

    fn is_connected(self) -> bool {
        self == Self::Connected
    }
}

/// The TLS 1.3 handshake transcript, which only accepts messages in a legal order.
///
/// Every handshake message has to reach the transcript for the `Finished`
/// messages to verify, so tying the two together means a handler cannot skip
/// the model check.
pub(crate) struct Transcript<M> {
    hash: HandshakeHash,
    model: M,
}

impl<M: Model> Transcript<M> {
    pub(crate) fn new(hash: HandshakeHash, model: M) -> Self {
        Self { hash, model }
    }

    /// Adds a message that was received, or was sent outside of a [`Flight`].
    pub(crate) fn add_message(&mut self, msg: Msg, m: &Message<'_>) -> Result<(), Error> {
        self.model.advance(msg)?;
        self.hash.add_message(m);
        Ok(())
    }

    /// Passes over `EndOfEarlyData` without a message.
    ///
    /// QUIC signals the end of early data with its packet protection level, and
    /// forbids the message (RFC 9001 section 8.3).
    pub(crate) fn implicit_end_of_early_data(&mut self) -> Result<(), Error> {
        self.model.advance(Msg::EndOfEarlyData)
    }

    pub(crate) fn flight(&mut self) -> Flight<'_, M> {
        Flight {
            flight: HandshakeFlightTls13::new(&mut self.hash),
            model: &mut self.model,
        }
    }

    pub(crate) fn abandon_client_auth(&mut self) {
        self.hash.abandon_client_auth();
    }

    pub(crate) fn rollup_for_hrr(&mut self) {
        self.hash.rollup_for_hrr();
    }

    /// Releases the underlying hash once the handshake is complete.
    pub(crate) fn into_connected(self) -> Result<HandshakeHash, Error> {
        match self.model.is_connected() {
            true => Ok(self.hash),
            false => Err(Error::Unreachable("TLS1.3 handshake is incomplete")),
        }
    }
}

impl<M> Deref for Transcript<M> {
    type Target = HandshakeHash;

    fn deref(&self) -> &Self::Target {
        &self.hash
    }
}

/// A flight of outgoing handshake messages, checked against the model.
pub(crate) struct Flight<'a, M> {
    flight: HandshakeFlightTls13<'a>,
    model: &'a mut M,
}

impl<M: Model> Flight<'_, M> {
    pub(crate) fn add(&mut self, msg: Msg, hs: HandshakeMessagePayload<'_>) -> Result<(), Error> {
        self.model.advance(msg)?;
        self.flight.add(hs);
        Ok(())
    }

    pub(crate) fn current_hash(&self) -> hash::Output {
        self.flight.transcript.current_hash()
    }

    pub(crate) fn finish(self, output: &mut dyn Output<'_>) -> Result<(), Error> {
        self.flight.finish(output)
    }
}
