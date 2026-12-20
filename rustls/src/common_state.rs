use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::ops::{Deref, DerefMut, Range};

use pki_types::{DnsName, FipsStatus};

use crate::client::EchStatus;
use crate::conn::{DataKind, Exporter, KeyingMaterialExporter, ReceivePath, SendOutput, SendPath};
use crate::crypto::cipher::{EncodableVersion, Payload};
use crate::crypto::kx::SupportedKxGroup;
use crate::enums::{ApplicationProtocol, ProtocolVersion};
use crate::error::{AlertDescription, ApiMisuse, Error};
use crate::hash_hs::HandshakeHash;
use crate::msgs::{
    AlertLevel, Codec, Delocator, EncodeOutput, HandshakeMessagePayload, Locator, Message,
    MessagePayload,
};
use crate::quic::{self, QuicOutput};
use crate::suites::SupportedCipherSuite;
use crate::verify::VerifiedIdentity;

/// Connection state common to both client and server connections.
pub struct CommonState {
    pub(crate) outputs: ConnectionOutputs,
    pub(crate) send: SendPath,
    pub(crate) recv: ReceivePath,
}

impl CommonState {
    pub(crate) fn new(side: Side, fips: FipsStatus) -> Self {
        Self {
            outputs: ConnectionOutputs::new(fips),
            send: SendPath::default(),
            recv: ReceivePath::new(side),
        }
    }

    /// Writes a `close_notify` warning alert into the `tls` buffer.
    ///
    /// This informs the peer that the connection is being closed. Does nothing if any
    /// `close_notify` or fatal alert was already sent.
    pub fn send_close_notify(&mut self, tls: &mut Vec<u8>) -> Result<(), Error> {
        self.send.send_close_notify(tls)
    }

    /// Returns true if the connection is currently performing the TLS handshake.
    pub fn is_handshaking(&self) -> bool {
        !(self.send.may_send_application_data && self.recv.may_receive_application_data)
    }
}

impl Deref for CommonState {
    type Target = ConnectionOutputs;

    fn deref(&self) -> &Self::Target {
        &self.outputs
    }
}

impl DerefMut for CommonState {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.outputs
    }
}

impl fmt::Debug for CommonState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommonState")
            .finish_non_exhaustive()
    }
}

/// Facts about the connection learned through the handshake.
pub struct ConnectionOutputs {
    pub(crate) fips: FipsStatus,
    negotiated_version: Option<ProtocolVersion>,
    handshake_kind: Option<HandshakeKind>,
    suite: Option<SupportedCipherSuite>,
    negotiated_kx_group: Option<&'static dyn SupportedKxGroup>,
    alpn_protocol: Option<ApplicationProtocol<'static>>,
    peer_identity: Option<VerifiedIdentity<'static>>,
    extended_main_secret: Option<bool>,
    exporter: Option<Box<dyn Exporter>>,
    pub(crate) early_exporter: Option<Box<dyn Exporter>>,
}

impl ConnectionOutputs {
    fn new(fips: FipsStatus) -> Self {
        Self {
            fips,
            negotiated_version: None,
            handshake_kind: None,
            suite: None,
            negotiated_kx_group: None,
            alpn_protocol: None,
            peer_identity: None,
            extended_main_secret: None,
            exporter: None,
            early_exporter: None,
        }
    }

    /// Retrieves the certificate chain or the raw public key used by the peer to authenticate.
    ///
    /// This is made available for both full and resumed handshakes.
    ///
    /// For clients, this is the identity of the server. For servers, this is the identity of the
    /// client, if client authentication was completed.
    ///
    /// The return value is None until this value is available.
    pub fn peer_identity(&self) -> Option<&VerifiedIdentity<'static>> {
        self.peer_identity.as_ref()
    }

    /// Retrieves the protocol agreed with the peer via ALPN.
    ///
    /// A return value of `None` after handshake completion
    /// means no protocol was agreed (because no protocols
    /// were offered or accepted by the peer).
    pub fn alpn_protocol(&self) -> Option<&ApplicationProtocol<'static>> {
        self.alpn_protocol.as_ref()
    }

    /// Retrieves the cipher suite agreed with the peer.
    ///
    /// This returns None until the cipher suite is agreed.
    pub fn negotiated_cipher_suite(&self) -> Option<SupportedCipherSuite> {
        self.suite
    }

    /// Retrieves the key exchange group agreed with the peer.
    ///
    /// This function may return `None` depending on the state of the connection,
    /// the type of handshake, and the protocol version.
    ///
    /// This function will return `None` if called prior to the key exchange group being determined.
    ///
    /// Similarly, if the [`ConnectionOutputs::handshake_kind()`] is [`HandshakeKind::Resumed`]
    /// and the [`ConnectionOutputs::protocol_version()`] is TLS 1.2, then no key exchange will have
    /// occurred and this function will return `None`.
    pub fn negotiated_key_exchange_group(&self) -> Option<&'static dyn SupportedKxGroup> {
        self.negotiated_kx_group
    }

    /// Retrieves the protocol version agreed with the peer.
    ///
    /// This returns `None` until the version is agreed.
    pub fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.negotiated_version
    }

    /// Return the FIPS validation status of the connection.
    ///
    /// This is different from [`CryptoProvider::fips()`][]:
    /// it is concerned only with cryptography, whereas this _also_ covers TLS-level
    /// configuration that NIST recommends, as well as ECH HPKE suites if applicable.
    ///
    /// [`CryptoProvider::fips()`]: crate::crypto::CryptoProvider::fips()
    pub fn fips(&self) -> FipsStatus {
        self.fips
    }

    /// Whether the Extended Main Secret extension was negotiated.
    ///
    /// Returns:
    /// - `None` until the handshake reaches the point where this is known.
    /// - `None` for TLS 1.3, where the extension does not apply.
    /// - `Some(true)` for TLS 1.2 if the extension was negotiated.
    /// - `Some(false)` otherwise.
    pub fn extended_main_secret(&self) -> Option<bool> {
        self.extended_main_secret
    }

    /// Which kind of handshake was performed.
    ///
    /// This tells you whether the handshake was a resumption or not.
    ///
    /// This will return `None` before it is known which sort of
    /// handshake occurred.
    pub fn handshake_kind(&self) -> Option<HandshakeKind> {
        self.handshake_kind
    }

    #[doc = include_str!("doc/early_exporter.md")]
    pub fn early_exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        match self.early_exporter.take() {
            Some(inner) => Ok(KeyingMaterialExporter { inner }),
            None => Err(ApiMisuse::ExporterNotAvailable.into()),
        }
    }

    #[doc = include_str!("doc/exporter.md")]
    pub fn exporter(&mut self) -> Result<KeyingMaterialExporter, Error> {
        match self.exporter.take() {
            Some(inner) => Ok(KeyingMaterialExporter { inner }),
            None => Err(ApiMisuse::ExporterNotAvailable.into()),
        }
    }

    pub(super) fn into_kernel_parts(self) -> Option<(ProtocolVersion, SupportedCipherSuite)> {
        let Self {
            negotiated_version,
            suite,
            ..
        } = self;

        match (negotiated_version, suite) {
            (Some(version), Some(suite)) => Some((version, suite)),
            _ => None,
        }
    }
}

impl ConnectionOutput for ConnectionOutputs {
    fn handle(&mut self, ev: OutputEvent<'_>) {
        match ev {
            OutputEvent::ApplicationProtocol(protocol) => {
                self.alpn_protocol = Some(ApplicationProtocol::from(protocol.as_ref()).to_owned())
            }
            OutputEvent::CipherSuite(suite) => self.suite = Some(suite),
            OutputEvent::EarlyExporter(exporter) => self.early_exporter = Some(exporter),
            OutputEvent::Exporter(exporter) => self.exporter = Some(exporter),
            OutputEvent::ExtendedMainSecret(ems) => self.extended_main_secret = Some(ems),
            OutputEvent::HandshakeKind(hk) => {
                assert!(self.handshake_kind.is_none());
                self.handshake_kind = Some(hk);
            }
            OutputEvent::KeyExchangeGroup(kxg) => {
                assert!(self.negotiated_kx_group.is_none());
                self.negotiated_kx_group = Some(kxg);
            }
            OutputEvent::PeerIdentity(identity) => self.peer_identity = Some(identity),
            OutputEvent::ProtocolVersion(ver) => {
                self.negotiated_version = Some(ver);
            }
        }
    }
}

impl fmt::Debug for ConnectionOutputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            fips,
            negotiated_version,
            handshake_kind,
            suite,
            negotiated_kx_group,
            alpn_protocol,
            peer_identity,
            extended_main_secret,
            exporter: _,
            early_exporter: _,
        } = self;
        f.debug_struct("ConnectionOutputs")
            .field("fips", fips)
            .field("negotiated_version", negotiated_version)
            .field("handshake_kind", handshake_kind)
            .field("suite", suite)
            .field("negotiated_kx_group", negotiated_kx_group)
            .field("alpn_protocol", alpn_protocol)
            .field("peer_identity", peer_identity)
            .field("extended_main_secret", extended_main_secret)
            .finish_non_exhaustive()
    }
}

/// Send an alert via `output` if `error` specifies one.
pub(crate) fn maybe_send_fatal_alert(
    send: &mut dyn SendOutput,
    error: &Error,
    tls: &mut Vec<u8>,
) -> Result<(), Error> {
    let Ok(alert) = AlertDescription::try_from(error) else {
        return Ok(());
    };
    send.send_alert(AlertLevel::Fatal, alert, tls)
}

/// Describes which sort of handshake happened.
#[derive(Debug, PartialEq, Clone, Copy)]
#[non_exhaustive]
pub enum HandshakeKind {
    /// A full handshake.
    ///
    /// This is the typical TLS connection initiation process when resumption is
    /// not available, and the initial `ClientHello` was accepted by the server.
    Full,

    /// A full TLS1.3 handshake, with an extra round-trip for a `HelloRetryRequest`.
    ///
    /// The server can respond with a `HelloRetryRequest` if the initial `ClientHello`
    /// is unacceptable for several reasons, the most likely being if no supported key
    /// shares were offered by the client.
    FullWithHelloRetryRequest,

    /// A resumed handshake.
    ///
    /// Resumed handshakes involve fewer round trips and less cryptography than
    /// full ones, but can only happen when the peers have previously done a full
    /// handshake together, and then remember data about it.
    Resumed,

    /// A resumed handshake, with an extra round-trip for a `HelloRetryRequest`.
    ///
    /// The server can respond with a `HelloRetryRequest` if the initial `ClientHello`
    /// is unacceptable for several reasons, but this does not prevent the client
    /// from resuming.
    ResumedWithHelloRetryRequest,
}

/// The route for handshake state machine to surface determinations about the connection.
pub(crate) trait Output<'m> {
    fn emit(&mut self, ev: Event);

    fn output(&mut self, ev: OutputEvent<'_>);

    fn send_msg(&mut self, m: Message<'_>, must_encrypt: bool) -> Result<(), Error>;

    fn quic(&mut self) -> Option<&mut dyn QuicOutput> {
        None
    }

    fn received_plaintext(&mut self, _payload: DataKind<Payload<'m>>) {}

    fn start_traffic(&mut self);

    fn receive(&mut self) -> &mut ReceivePath;

    fn send(&mut self) -> &mut dyn SendOutput;
}

pub(crate) trait ConnectionOutput {
    fn handle(&mut self, ev: OutputEvent<'_>);
}

/// The set of events output by the low-level handshake state machine.
pub(crate) enum Event {
    EarlyData(EarlyDataEvent),
    EchStatus(EchStatus),
    ReceivedServerName(Option<DnsName<'static>>),
    ResumptionData(Vec<u8>),
}

pub(crate) enum OutputEvent<'a> {
    ApplicationProtocol(ApplicationProtocol<'a>),
    CipherSuite(SupportedCipherSuite),
    EarlyExporter(Box<dyn Exporter>),
    Exporter(Box<dyn Exporter>),
    ExtendedMainSecret(bool),
    HandshakeKind(HandshakeKind),
    KeyExchangeGroup(&'static dyn SupportedKxGroup),
    PeerIdentity(VerifiedIdentity<'static>),
    ProtocolVersion(ProtocolVersion),
}

pub(crate) enum EarlyDataEvent {
    /// client: declares the maximum amount of early data that can be sent
    Enable(usize),
    /// client: early data can now be sent using the record layer as normal
    Start,
    /// client: early data phase has closed after sending EndOfEarlyData
    Finished,
    /// client: the server accepted an early_data offer
    Accepted,
    /// client: the server rejected our request for early data
    Rejected,
}

/// Lifetime-erased equivalent to [`Payload`]
///
/// Stores an index into [`Payload`] buffer enabling in-place decryption
/// without holding a lifetime to the receive buffer.
pub(crate) enum UnborrowedPayload {
    Unborrowed(Range<usize>),
    Owned(Vec<u8>),
}

impl UnborrowedPayload {
    /// Convert [`Payload`] into [`UnborrowedPayload`] which stores a range
    /// into the [`Payload`] slice without borrowing such that it can be later
    /// reborrowed.
    ///
    /// # Panics
    ///
    /// Passed [`Locator`] must have been created from the same slice which
    /// contains the payload.
    pub(crate) fn unborrow(locator: &Locator, payload: Payload<'_>) -> Self {
        match payload {
            Payload::Borrowed(payload) => Self::Unborrowed(locator.locate(payload)),
            Payload::Owned(payload) => Self::Owned(payload),
        }
    }

    /// Convert [`UnborrowedPayload`] back into [`Payload`]
    ///
    /// # Panics
    ///
    /// Passed [`Delocator`] must have been created from the same slice that
    /// [`UnborrowedPayload`] was originally unborrowed from.
    pub(crate) fn reborrow<'b>(self, delocator: &Delocator<'b>) -> Payload<'b> {
        match self {
            Self::Unborrowed(range) => Payload::Borrowed(delocator.slice_from_range(&range)),
            Self::Owned(payload) => Payload::Owned(payload),
        }
    }
}

/// Side of the connection.
#[expect(clippy::exhaustive_enums)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Side {
    /// A client initiates the connection.
    Client,
    /// A server waits for a client to connect.
    Server,
}

/// Transport protocol in use for a connection.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
#[non_exhaustive]
pub enum Protocol {
    /// TCP-TLS, standardized in RFC 5246 and RFC 9846
    Tcp,
    /// QUIC, standardized in RFC 9001
    Quic(quic::Version),
}

impl Protocol {
    pub(crate) fn is_quic(&self) -> bool {
        matches!(self, Self::Quic(_))
    }

    pub(crate) fn supports_version(&self, version: ProtocolVersion) -> bool {
        match self {
            Self::Quic(_) => version == ProtocolVersion::TLSv1_3,
            Self::Tcp => true,
        }
    }
}

pub(crate) struct HandshakeFlight<'a, const TLS13: bool> {
    pub(crate) transcript: &'a mut HandshakeHash,
    body: EncodeOutput,
}

impl<'a, const TLS13: bool> HandshakeFlight<'a, TLS13> {
    pub(crate) fn new(transcript: &'a mut HandshakeHash) -> Self {
        Self {
            transcript,
            body: EncodeOutput::with_capacity(512),
        }
    }

    pub(crate) fn add(&mut self, hs: HandshakeMessagePayload<'_>) {
        let start_len = self.body.len();
        hs.encode(&mut self.body);
        self.transcript
            .add(&self.body.as_ref()[start_len..]);
    }

    pub(crate) fn finish(self, output: &mut dyn Output<'_>) -> Result<(), Error> {
        let m = Message {
            version: EncodableVersion::Legacy(match TLS13 {
                true => ProtocolVersion::TLSv1_3,
                false => ProtocolVersion::TLSv1_2,
            }),
            payload: MessagePayload::HandshakeFlight(Payload::new(self.body.try_into_vec()?)),
        };

        output.send_msg(m, TLS13)
    }
}

pub(crate) type HandshakeFlightTls12<'a> = HandshakeFlight<'a, false>;
pub(crate) type HandshakeFlightTls13<'a> = HandshakeFlight<'a, true>;

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::crypto::test_provider::SHA256;
    use crate::enums::HandshakeType;
    use crate::hash_hs::HandshakeHashBuffer;
    use crate::msgs::HandshakePayload;

    #[test]
    fn flight_fails_if_message_too_long() {
        assert_eq!(flight_with_body_len(0xff_ffff), Ok(4 + 0xff_ffff));
        assert_eq!(flight_with_body_len(0x100_0000), Err(Error::EncodeError));
    }

    /// Sends a flight of one handshake message with a body of `len` bytes.
    ///
    /// Returns the length of the flight.
    fn flight_with_body_len(len: usize) -> Result<usize, Error> {
        let mut transcript = HandshakeHashBuffer::new().start_hash(SHA256);
        let mut flight = HandshakeFlightTls13::new(&mut transcript);
        flight.add(HandshakeMessagePayload(HandshakePayload::Unknown((
            HandshakeType(0xff),
            Payload::new(vec![0u8; len]),
        ))));

        let mut output = SentLength(None);
        flight.finish(&mut output)?;
        Ok(output.0.unwrap())
    }

    /// Records the length of the one flight sent to it.
    struct SentLength(Option<usize>);

    impl Output<'_> for SentLength {
        fn emit(&mut self, _ev: Event) {
            unreachable!()
        }

        fn output(&mut self, _ev: OutputEvent<'_>) {
            unreachable!()
        }

        fn send_msg(&mut self, m: Message<'_>, _must_encrypt: bool) -> Result<(), Error> {
            let MessagePayload::HandshakeFlight(payload) = m.payload else {
                unreachable!()
            };
            self.0 = Some(payload.bytes().len());
            Ok(())
        }

        fn start_traffic(&mut self) {
            unreachable!()
        }

        fn receive(&mut self) -> &mut ReceivePath {
            unreachable!()
        }

        fn send(&mut self) -> &mut dyn SendOutput {
            unreachable!()
        }
    }
}
