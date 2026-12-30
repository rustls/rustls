use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::borrow::Borrow;
use core::fmt;
use core::ops::{ControlFlow, Deref};

use pki_types::ServerName;

use super::config::{ClientSessionKey, Tls12Resumption};
use super::connection::InitialInput;
use super::ech::{EchMode, EchState, EchStatus};
use super::{
    ClientHelloDetails, ClientSessionCommon, ClientSide, Retrieved, Tls12Session, Tls13Session,
    tls12, tls13,
};
use crate::check::inappropriate_handshake_message;
use crate::client::config::AlpnPolicy;
use crate::common_state::{EarlyDataEvent, Event, Output, OutputEvent, Protocol};
use crate::conn::{
    Context, HandshakeMachine, HandshakePhase, Handshaking, Input, NeedsInput, Next,
    PeerInputState, Processed, StateMachine, Transport,
};
use crate::crypto::cipher::{EncodableVersion, Payload};
use crate::crypto::kx::KeyExchangeAlgorithm;
use crate::crypto::{CipherSuite, CryptoProvider, rand};
use crate::enums::{
    ApplicationProtocol, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHashBuffer;
use crate::msgs::{
    CertificateStatusRequest, ClientExtensions, ClientExtensionsInput, ClientHelloPayload,
    ClientSessionTicket, ClientTicketRequest, Compression, EncryptedClientHello, ExtensionType,
    HandshakeMessagePayload, HandshakePayload, HelloRetryRequest, Message, MessagePayload,
    PskKeyExchangeModes, Random, ServerHelloPayload, ServerNamePayload, SessionId,
    SupportedEcPointFormats, SupportedProtocolVersions, TransportParameters,
};
use crate::sealed::Sealed;
use crate::suites::{Suite, SupportedCipherSuite};
use crate::sync::Arc;
use crate::tls12::Tls12CipherSuite;
use crate::tls13::Tls13CipherSuite;
use crate::tls13::key_schedule::KeyScheduleEarlyClient;
use crate::tracing::{debug, trace};
use crate::verify::VerifiedIdentity;
use crate::{ClientConfig, bs_debug};

/// Handshake states that need input from the server.
pub(crate) enum PeerState {
    ServerHello(ExpectServerHello),
    ServerHelloOrHelloRetryRequest(ExpectServerHelloOrHelloRetryRequest),
    Tls12(tls12::PeerState),
    Tls13(tls13::PeerState),
}

impl StateMachine for PeerState {
    type Output = Next<ClientSide>;
    type Config = Arc<ClientConfig>;

    fn handle<'m>(
        self,
        input: Input<'m>,
        config: &Self::Config,
        output: &mut dyn Output<'m>,
    ) -> Result<ControlFlow<Self::Output, Self>, Error> {
        match self {
            Self::ServerHello(e) => e.handle(input, config, output),
            Self::ServerHelloOrHelloRetryRequest(e) => e.handle(input, config, output),
            Self::Tls12(st) => st
                .suite()
                .client_handler()
                .handle(st, input, config, output),
            Self::Tls13(st) => st
                .suite()
                .suite()
                .client_handler()
                .handle(st, input, config, output),
        }
        .map(Next::into_control_flow)
    }

    fn handle_decrypt_error(&mut self, config: &Self::Config) {
        if let Self::Tls12(st) = self {
            st.suite()
                .client_handler()
                .handle_decrypt_error(st, config);
        }
    }
}

impl HandshakeMachine<ClientSide> for PeerState {
    fn finish<T: Transport>(
        output: Self::Output,
        config: Self::Config,
        cx: Context<ClientSide, T>,
    ) -> Processed<ClientSide, T> {
        output.into_processed(config, cx)
    }

    fn needs_input<T: Transport>(
        self,
        config: Self::Config,
        cx: Context<ClientSide, T>,
    ) -> NeedsInput<ClientSide, T> {
        match self {
            Self::ServerHello(state) => {
                NeedsInput::Initial(InitialInput::ServerHello(Handshaking { state, config, cx }))
            }
            Self::ServerHelloOrHelloRetryRequest(state) => {
                NeedsInput::Initial(InitialInput::ServerHelloOrHelloRetryRequest(Handshaking {
                    state,
                    config,
                    cx,
                }))
            }
            Self::Tls12(state) => NeedsInput::Tls12(tls12::NeedsInput::new(state, config, cx)),
            Self::Tls13(state) => NeedsInput::Tls13(tls13::NeedsInput::new(state, config, cx)),
        }
    }
}

impl HandshakePhase for ExpectServerHello {
    type Config = Arc<ClientConfig>;
}

impl Sealed for ExpectServerHello {}

impl PeerInputState<ClientSide> for ExpectServerHello {
    type Machine = PeerState;
}

impl From<ExpectServerHello> for PeerState {
    fn from(state: ExpectServerHello) -> Self {
        Self::ServerHello(state)
    }
}

impl HandshakePhase for ExpectServerHelloOrHelloRetryRequest {
    type Config = Arc<ClientConfig>;
}

impl Sealed for ExpectServerHelloOrHelloRetryRequest {}

impl PeerInputState<ClientSide> for ExpectServerHelloOrHelloRetryRequest {
    type Machine = PeerState;
}

impl From<ExpectServerHelloOrHelloRetryRequest> for PeerState {
    fn from(state: ExpectServerHelloOrHelloRetryRequest) -> Self {
        Self::ServerHelloOrHelloRetryRequest(state)
    }
}

/// The server's `ServerHello` is expected.
pub struct ExpectServerHello {
    pub(super) input: ClientHelloInput,
    pub(super) transcript_buffer: HandshakeHashBuffer,
    // The key schedule for sending early data.
    //
    // If the server accepts the PSK used for early data then
    // this is used to compute the rest of the key schedule.
    // Otherwise, it is thrown away.
    //
    // If this is `None` then we do not support early data.
    pub(super) early_data_key_schedule: Option<(KeyScheduleEarlyClient, bool)>,
    pub(super) key_shares: Option<tls13::KeyShares>,
    pub(super) suite: Option<SupportedCipherSuite>,
    pub(super) ech_state: Option<EchState>,
    pub(super) ech_status: EchStatus,
    pub(super) done_retry: bool,
}

impl ExpectServerHello {
    fn with_version<T: Suite + 'static>(
        mut self,
        server_hello: &ServerHelloPayload,
        input: &Input<'_>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
    ) -> Result<Next<ClientSide>, Error>
    where
        CryptoProvider: Borrow<[&'static T]>,
        SupportedCipherSuite: From<&'static T>,
    {
        if server_hello.compression_method != Compression::Null {
            return Err(PeerMisbehaved::SelectedUnofferedCompression.into());
        }

        let allowed_unsolicited = [ExtensionType::RenegotiationInfo];
        if self
            .input
            .hello
            .server_sent_unsolicited_extensions(server_hello.received_types(), &allowed_unsolicited)
        {
            return Err(PeerMisbehaved::UnsolicitedServerHelloExtension.into());
        }

        output.output(OutputEvent::ProtocolVersion(T::VERSION));

        // Extract ALPN protocol
        if T::VERSION != ProtocolVersion::TLSv1_3 {
            process_alpn_protocol(
                output,
                &self.input.hello.alpn_protocols,
                server_hello
                    .selected_protocol
                    .as_ref()
                    .map(|s| s.as_ref()),
                self.input.config.alpn_policy,
            )?;
        }

        // If ECPointFormats extension is supplied by the server, it must contain
        // Uncompressed.  But it's allowed to be omitted.
        if let Some(point_fmts) = &server_hello.ec_point_formats {
            if !point_fmts.uncompressed {
                return Err(PeerMisbehaved::ServerHelloMustOfferUncompressedEcPoints.into());
            }
        }

        let Some(Some(suite)) = self
            .input
            .hello
            .offered_cipher_suites
            .contains(&server_hello.cipher_suite)
            .then(|| {
                <CryptoProvider as Borrow<[&'static T]>>::borrow(self.input.config.provider())
                    .iter()
                    .find(|cs| cs.common().suite == server_hello.cipher_suite)
            })
        else {
            return Err(PeerMisbehaved::SelectedUnofferedCipherSuite.into());
        };

        match self.suite {
            Some(prev_suite) if prev_suite.suite() != suite.common().suite => {
                return Err(PeerMisbehaved::SelectedDifferentCipherSuiteAfterRetry.into());
            }
            _ => {
                debug!("Using ciphersuite {suite:?}");
                self.suite = Some(SupportedCipherSuite::from(suite));
                output.output(OutputEvent::CipherSuite(SupportedCipherSuite::from(suite)));
            }
        }

        // For TLS1.3, start message encryption using
        // handshake_traffic_secret.
        suite
            .client_handler()
            .handle_server_hello(suite, server_hello, input, self, config, output)
    }
}

impl ExpectServerHello {
    fn handle(
        self,
        input: Input<'_>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
    ) -> Result<Next<ClientSide>, Error> {
        let server_hello = require_handshake_msg!(
            &input.message,
            HandshakeType::ServerHello,
            HandshakePayload::ServerHello
        )?;
        trace!("We got ServerHello {server_hello:#?}");

        // HelloRetryRequest selected TLS 1.3, so ServerHello must retain it.
        if self.done_retry && server_hello.selected_version != Some(ProtocolVersion::TLSv1_3) {
            return Err(PeerMisbehaved::SelectedDifferentProtocolVersionAfterRetry.into());
        }

        // TLS1.3 is selected with the `supported_versions` extension alone;
        // a server doing so sets `legacy_version` to TLS1.2, and without the
        // extension a ServerHello negotiates "TLS 1.2 or prior":
        //
        // > A client which receives a TLS 1.3 Server Hello with a
        // > legacy_version value not equal to 0x0303 MUST abort the handshake
        // > with a "protocol_version" alert.
        // <https://www.rfc-editor.org/info/rfc9846#section-4.2.3>
        let server_version = if server_hello.legacy_version == ProtocolVersion::TLSv1_2 {
            server_hello
                .selected_version
                .unwrap_or(server_hello.legacy_version)
        } else if server_hello.legacy_version == ProtocolVersion::TLSv1_3 {
            return Err(PeerMisbehaved::SelectedTls13UsingLegacyVersionField.into());
        } else {
            server_hello.legacy_version
        };

        match server_version {
            ProtocolVersion::TLSv1_3
                if config.supports_version(ProtocolVersion::TLSv1_3, self.input.protocol) =>
            {
                self.with_version::<Tls13CipherSuite>(server_hello, &input, config, output)
            }
            ProtocolVersion::TLSv1_2
                if config.supports_version(ProtocolVersion::TLSv1_2, self.input.protocol) =>
            {
                if let Some((_, true)) = &self.early_data_key_schedule {
                    // The client must fail with a dedicated error code if the server
                    // responds with TLS 1.2 when offering 0-RTT.
                    return Err(PeerMisbehaved::OfferedEarlyDataWithOldProtocolVersion.into());
                }

                if server_hello.selected_version.is_some() {
                    return Err(PeerMisbehaved::SelectedTls12UsingTls13VersionExtension.into());
                }

                self.with_version::<Tls12CipherSuite>(server_hello, &input, config, output)
            }
            _ => {
                let reason = match server_version {
                    ProtocolVersion::TLSv1_2 | ProtocolVersion::TLSv1_3 => {
                        PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
                    }
                    _ => PeerIncompatible::ServerDoesNotSupportTls12Or13,
                };
                Err(reason.into())
            }
        }
    }
}

/// The server's `ServerHello` or `HelloRetryRequest` is expected.
pub struct ExpectServerHelloOrHelloRetryRequest {
    next: ExpectServerHello,
    extra_exts: ClientExtensionsInput,
}

impl ExpectServerHelloOrHelloRetryRequest {
    fn handle_hello_retry_request(
        mut self,
        input: Input<'_>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
    ) -> Result<Next<ClientSide>, Error> {
        let hrr = require_handshake_msg!(
            input.message,
            HandshakeType::HelloRetryRequest,
            HandshakePayload::HelloRetryRequest
        )?;
        trace!("Got HRR {hrr:?}");

        let proof = input.check_aligned_handshake()?;

        // A retry request is illegal if it asks for retry of a group we
        // already sent a share for, whether or not it also carries a cookie.
        // <https://www.rfc-editor.org/rfc/rfc9846#section-4.3.8>
        if let Some(req_group) = hrr.key_share {
            if self
                .next
                .input
                .hello
                .offered_key_shares
                .contains(&req_group)
            {
                return Err(PeerMisbehaved::IllegalHelloRetryRequestWithOfferedGroup.into());
            }
        }

        // Or has an empty cookie.
        if let Some(cookie) = &hrr.cookie {
            if cookie.is_empty() {
                return Err(PeerMisbehaved::IllegalHelloRetryRequestWithEmptyCookie.into());
            }

            if cookie.bytes().len() > HRR_COOKIE_MAX_LEN {
                return Err(InvalidMessage::HelloRetryRequestCookieTooLarge.into());
            }
        }

        // Or asks us to change nothing.
        if hrr.cookie.is_none() && hrr.key_share.is_none() {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithNoChanges.into());
        }

        // Or does not echo the session_id from our ClientHello:
        //
        // > the HelloRetryRequest has the same format as a ServerHello message,
        // > and the legacy_version, legacy_session_id_echo, cipher_suite, and
        // > legacy_compression_method fields have the same meaning
        // <https://www.rfc-editor.org/info/rfc9846#section-4.2.4>
        //
        // and
        //
        // > A client which receives a legacy_session_id_echo field that does not
        // > match what it sent in the ClientHello MUST abort the handshake with an
        // > "illegal_parameter" alert.
        // <https://www.rfc-editor.org/info/rfc9846#section-4.2.3>
        if hrr.session_id != self.next.input.session_id {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithWrongSessionId.into());
        }

        // Or carries a `legacy_version` other than TLS1.2, which (given the
        // shared meaning above) requires the same "protocol_version" abort as
        // for a ServerHello.
        // <https://www.rfc-editor.org/info/rfc9846#section-4.2.3>
        if hrr.legacy_version != ProtocolVersion::TLSv1_2 {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithWrongLegacyVersion.into());
        }

        // Or asks us to talk a protocol we didn't offer, or doesn't support HRR at all.
        let Some(ProtocolVersion::TLSv1_3) = hrr.supported_versions else {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithUnsupportedVersion.into());
        };
        output.output(OutputEvent::ProtocolVersion(ProtocolVersion::TLSv1_3));

        // Or asks us to use a ciphersuite we didn't offer, or one that isn't for TLS 1.3.
        let Some(cs) = config
            .find_cipher_suite(hrr.cipher_suite)
            .filter(|cs| {
                matches!(cs, SupportedCipherSuite::Tls13(_))
                    && self
                        .next
                        .input
                        .hello
                        .offered_cipher_suites
                        .contains(&hrr.cipher_suite)
            })
        else {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedCipherSuite.into());
        };

        // Or offers ECH related extensions when we didn't offer ECH.
        if self.next.ech_status == EchStatus::NotOffered && hrr.encrypted_client_hello.is_some() {
            return Err(PeerMisbehaved::IllegalHelloRetryRequestWithInvalidEch.into());
        }

        // HRR selects the ciphersuite.
        output.output(OutputEvent::CipherSuite(cs));

        // If we offered ECH, we need to confirm that the server accepted it.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            let SupportedCipherSuite::Tls13(tls13_cs) = cs else {
                unreachable!("ECH state should only be set when TLS 1.3 was negotiated")
            };

            if !ech_state.confirm_hrr_acceptance(hrr, tls13_cs)? {
                // If the server did not confirm, then note the new ECH status but
                // continue the handshake. We will abort with an ECH required error
                // at the end.
                self.next.ech_status = EchStatus::Rejected;
                output.emit(Event::EchStatus(EchStatus::Rejected));
            }
        }

        // This is the draft19 change where the transcript became a tree
        let transcript = self
            .next
            .transcript_buffer
            .start_hash(cs.hash_provider());
        let mut transcript_buffer = transcript.into_hrr_buffer(&proof);
        transcript_buffer.add_message(&input.message);

        // If we offered ECH and the server accepted, we also need to update the separate
        // ECH transcript with the hello retry request message.
        if let Some(ech_state) = self.next.ech_state.as_mut() {
            ech_state.transcript_hrr_update(cs.hash_provider(), &input.message, &proof);
        }

        let key_shares = match hrr.key_share {
            Some(group) => {
                let Some(skxg) = config
                    .provider()
                    .find_kx_group(group, ProtocolVersion::TLSv1_3)
                else {
                    return Err(
                        PeerMisbehaved::IllegalHelloRetryRequestWithUnofferedNamedGroup.into(),
                    );
                };

                Some(tls13::KeyShares::single(skxg)?)
            }
            None => self.next.key_shares,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            Some(hrr),
            key_shares,
            self.extra_exts,
            Some(cs),
            self.next.input,
            output,
            self.next.ech_state,
            self.next.ech_status,
        )
        .map(Next::Peer)
    }
}

impl ExpectServerHelloOrHelloRetryRequest {
    fn handle<'m>(
        self,
        input: Input<'m>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'m>,
    ) -> Result<Next<ClientSide>, Error> {
        match input.message.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::ServerHello(..)),
                ..
            } => self.next.handle(input, config, output),
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::HelloRetryRequest(..)),
                ..
            } => self.handle_hello_retry_request(input, config, output),
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[HandshakeType::ServerHello, HandshakeType::HelloRetryRequest],
            )),
        }
    }
}

/// The largest supported HelloRetryRequest cookie.
///
/// The protocol encodes these with a 16-bit length, then puts this in an extension
/// which (along with all other extensions) also has a 16-bit length.  This makes it
/// functionally impossible to support a full range of lengths.
///
/// NSS appears to use up to 1024 bytes & OpenSSL uses around 400 bytes.
const HRR_COOKIE_MAX_LEN: usize = 1024;

pub(crate) struct ClientHelloInput {
    pub(super) config: Arc<ClientConfig>,
    pub(super) resuming: Option<Retrieved<ClientSessionValue>>,
    pub(super) random: Random,
    pub(super) sent_tls13_fake_ccs: bool,
    pub(super) hello: ClientHelloDetails,
    pub(super) protocol: Protocol,
    pub(super) session_id: SessionId,
    pub(super) session_key: ClientSessionKey<'static>,
    pub(super) prev_ech_ext: Option<EncryptedClientHello>,
}

impl ClientHelloInput {
    pub(super) fn new(
        server_name: ServerName<'static>,
        extra_exts: &ClientExtensionsInput,
        protocol: Protocol,
        output: &mut dyn Output<'_>,
        config: Arc<ClientConfig>,
    ) -> Result<Self, Error> {
        let session_key = ClientSessionKey {
            config_hash: config.config_hash(),
            server_name,
        };
        let mut resuming = ClientSessionValue::retrieve(&session_key, &config, output);
        let session_id = match &mut resuming {
            Some(resuming) => {
                debug!("Resuming session");
                match &mut resuming.value {
                    ClientSessionValue::Tls12(inner) => {
                        // If we have a ticket, we use the sessionid as a signal that
                        // we're  doing an abbreviated handshake.  See section 3.4 in
                        // RFC 5077.
                        if !inner.ticket().is_empty() {
                            inner.session_id = SessionId::random(config.provider().secure_random)?;
                        }
                        Some(inner.session_id)
                    }
                    _ => None,
                }
            }
            _ => {
                debug!("Not resuming any session");
                None
            }
        };

        // https://www.rfc-editor.org/info/rfc9846#appendix-E.4
        // https://www.rfc-editor.org/info/rfc9001#section-8.4
        let session_id = match session_id {
            Some(session_id) => session_id,
            None if output.quic().is_some() => SessionId::empty(),
            None if !config.supports_version(ProtocolVersion::TLSv1_3, protocol) => {
                SessionId::empty()
            }
            None => SessionId::random(config.provider().secure_random)?,
        };

        let hello = ClientHelloDetails::new(
            extra_exts
                .protocols
                .clone()
                .unwrap_or_default(),
            rand::random_u16(config.provider().secure_random)?,
        );

        let random = Random::new(config.provider().secure_random)?;
        Ok(Self {
            config,
            resuming,
            random,
            sent_tls13_fake_ccs: false,
            hello,
            protocol,
            session_id,
            session_key,
            prev_ech_ext: None,
        })
    }

    pub(super) fn start_handshake(
        self,
        extra_exts: ClientExtensionsInput,
        output: &mut dyn Output<'_>,
    ) -> Result<PeerState, Error> {
        let mut transcript_buffer = HandshakeHashBuffer::new();
        if !self
            .config
            .resolver()
            .supported_certificate_types()
            .is_empty()
        {
            transcript_buffer.set_client_auth_enabled();
        }

        let key_shares = if self
            .config
            .supports_version(ProtocolVersion::TLSv1_3, self.protocol)
        {
            Some(tls13::KeyShares::initial(&self.session_key, &self.config)?)
        } else {
            None
        };

        let ech_state = match self.config.ech_mode.as_ref() {
            Some(EchMode::Enable(ech_config)) => {
                Some(ech_config.state(self.session_key.server_name.clone(), &self.config)?)
            }
            _ => None,
        };

        emit_client_hello_for_retry(
            transcript_buffer,
            None,
            key_shares,
            extra_exts,
            None,
            self,
            output,
            ech_state,
            EchStatus::default(),
        )
    }
}

/// Emits the initial ClientHello or a ClientHello in response to
/// a HelloRetryRequest.
///
/// `retryreq` and `suite` are `None` if this is the initial
/// ClientHello.
fn emit_client_hello_for_retry(
    mut transcript_buffer: HandshakeHashBuffer,
    retryreq: Option<&HelloRetryRequest>,
    key_shares: Option<tls13::KeyShares>,
    extra_exts: ClientExtensionsInput,
    suite: Option<SupportedCipherSuite>,
    mut input: ClientHelloInput,
    output: &mut dyn Output<'_>,
    mut ech_state: Option<EchState>,
    mut ech_status: EchStatus,
) -> Result<PeerState, Error> {
    let config = &input.config;
    // Defense in depth: the ECH state should be None if ECH is disabled based on config
    // builder semantics.
    let forbids_tls12 = input.protocol.is_quic() || ech_state.is_some();

    let supported_versions = SupportedProtocolVersions {
        tls13: config.supports_version(ProtocolVersion::TLSv1_3, input.protocol),
        tls12: config.supports_version(ProtocolVersion::TLSv1_2, input.protocol) && !forbids_tls12,
    };

    // should be unreachable thanks to config builder
    assert!(supported_versions.any(|_| true));

    let mut exts = Box::new(ClientExtensions {
        certificate_status_request: match config
            .verifier()
            .request_ocsp_response()
        {
            true => Some(CertificateStatusRequest::build_ocsp()),
            false => None,
        },
        // offer groups which are usable for any offered version
        named_groups: Some(
            config
                .provider()
                .kx_groups
                .iter()
                .filter_map(|skxg| {
                    let named_group = skxg.name();
                    supported_versions
                        .any(|v| named_group.usable_for_version(v))
                        .then_some(named_group)
                })
                .collect(),
        ),
        signature_schemes: Some(
            config
                .verifier()
                .supported_verify_schemes(),
        ),
        protocols: extra_exts.protocols.clone(),
        extended_main_secret_request: Some(()),
        supported_versions: Some(supported_versions),
        ..Default::default()
    });

    if config
        .provider()
        .tls13_cipher_suites
        .is_empty()
    {
        if let Some(schemes) = &mut exts.signature_schemes {
            schemes.retain(|scheme| scheme.algorithm().is_some());
        }
    }

    if let Some(TransportParameters::Quic(v)) = &extra_exts.transport_parameters {
        exts.transport_parameters = Some(v.clone());
    }

    if supported_versions.tls13 {
        if let Some(cas_extension) = config.verifier().root_hint_subjects() {
            exts.certificate_authority_names = Some(cas_extension.to_vec());
        }
    }

    // Send the ECPointFormat extension only if we are proposing ECDHE
    if config
        .provider()
        .kx_groups
        .iter()
        .any(|skxg| skxg.name().key_exchange_algorithm() == KeyExchangeAlgorithm::ECDHE)
    {
        exts.ec_point_formats = Some(SupportedEcPointFormats::default());
    }

    exts.server_name = match (ech_state.as_ref(), config.enable_sni) {
        // If we have ECH state we have a "cover name" to send in the outer hello
        // as the SNI domain name. This happens unconditionally so we ignore the
        // `enable_sni` value. That will be used later to decide what to do for
        // the protected inner hello's SNI.
        (Some(ech_state), _) => Some(ServerNamePayload::from(ech_state.outer_name.clone())),

        // If we have no ECH state, and SNI is enabled, try to use the input server_name
        // for the SNI domain name.
        (None, true) => match &input.session_key.server_name {
            ServerName::DnsName(dns_name) => Some(ServerNamePayload::from(dns_name.clone())),
            _ => None,
        },

        // If we have no ECH state, and SNI is not enabled, there's nothing to do.
        (None, false) => None,
    };

    if let Some(key_shares) = &key_shares {
        debug_assert!(supported_versions.tls13);
        exts.key_shares = Some(key_shares.entries(&config.provider().kx_groups));
    }

    if let Some(cookie) = retryreq.and_then(|hrr| hrr.cookie.as_ref()) {
        exts.cookie = Some(cookie.to_vec().into());
    }

    if supported_versions.tls13 {
        // We could support PSK_KE here too. Such connections don't
        // have forward secrecy, and are similar to TLS1.2 resumption.
        exts.preshared_key_modes = Some(PskKeyExchangeModes {
            psk_dhe: true,
            psk: false,
        });

        if let Some(ticket_req) = &config.send_ticket_request {
            exts.ticket_request = Some(ClientTicketRequest {
                new_session_count: ticket_req.new_session_count,
                resumption_count: ticket_req.resumption_count,
            });
        }
    }

    input.hello.offered_cert_compression =
        if supported_versions.tls13 && !config.cert_decompressors.is_empty() {
            exts.certificate_compression_algorithms = Some(
                config
                    .cert_decompressors
                    .iter()
                    .map(|dec| dec.algorithm())
                    .collect(),
            );
            true
        } else {
            false
        };

    let client_certificate_types = config
        .resolver()
        .supported_certificate_types();
    match client_certificate_types {
        &[] | &[CertificateType::X509] => {}
        supported => {
            exts.client_certificate_types = Some(supported.to_vec());
        }
    }

    let server_certificate_types = config
        .verifier()
        .supported_certificate_types();
    match server_certificate_types {
        [] => return Err(ApiMisuse::NoSupportedCertificateTypes.into()),
        [CertificateType::X509] => {}
        supported => {
            exts.server_certificate_types = Some(supported.to_vec());
        }
    }

    // If this is a second client hello we're constructing in response to an HRR, and
    // we've rejected ECH or sent GREASE ECH, then we need to carry forward the
    // exact same ECH extension we used in the first hello.
    if matches!(ech_status, EchStatus::Rejected | EchStatus::Grease) && retryreq.is_some() {
        if let Some(prev_ech_ext) = input.prev_ech_ext.take() {
            exts.encrypted_client_hello = Some(prev_ech_ext);
        }
    }

    // Do we have a SessionID or ticket cached for this host?
    let tls13_session = prepare_resumption(
        &input.resuming,
        &mut exts,
        suite,
        input.protocol,
        output,
        config,
    );
    let (tls13_session, early_data_enabled) = match tls13_session {
        Some((tls13_session, early_data_enabled)) => (Some(tls13_session), early_data_enabled),
        _ => (None, false),
    };

    // Extensions MAY be randomized
    // but they also need to keep the same order as the previous ClientHello
    exts.order_seed = input.hello.extension_order_seed;

    let mut cipher_suites: Vec<_> = config
        .provider()
        .iter_cipher_suites()
        .filter_map(|cs| match cs.usable_for_protocol(input.protocol) {
            true => Some(cs.suite()),
            false => None,
        })
        .collect();

    if supported_versions.tls12 {
        // We don't do renegotiation at all, in fact.
        cipher_suites.push(CipherSuite::TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
    }

    let mut chp_payload = ClientHelloPayload {
        client_version: ProtocolVersion::TLSv1_2,
        random: input.random,
        session_id: input.session_id,
        cipher_suites,
        compression_methods: vec![Compression::Null],
        extensions: exts,
    };

    let ech_grease_ext = config
        .ech_mode
        .as_ref()
        .and_then(|mode| match mode {
            EchMode::Grease(cfg) => Some(cfg.grease_ext(
                config.provider().secure_random,
                input.session_key.server_name.clone(),
                &chp_payload,
            )),
            _ => None,
        });

    match (ech_status, &mut ech_state) {
        // If we haven't offered ECH, or have offered ECH but got a non-rejecting HRR, then
        // we need to replace the client hello payload with an ECH client hello payload.
        (EchStatus::NotOffered | EchStatus::Offered, Some(ech_state)) => {
            // Replace the client hello payload with an ECH client hello payload.
            chp_payload = ech_state.ech_hello(chp_payload, retryreq, tls13_session.as_ref())?;
            ech_status = EchStatus::Offered;
            output.emit(Event::EchStatus(ech_status));
            // Store the ECH extension in case we need to carry it forward in a subsequent hello.
            input.prev_ech_ext = chp_payload
                .encrypted_client_hello
                .clone();
        }
        // If we haven't offered ECH, and have no ECH state, then consider whether to use GREASE
        // ECH.
        (EchStatus::NotOffered, None) => {
            if let Some(grease_ext) = ech_grease_ext {
                // Add the GREASE ECH extension.
                let grease_ext = grease_ext?;
                chp_payload.encrypted_client_hello = Some(grease_ext.clone());
                ech_status = EchStatus::Grease;
                output.emit(Event::EchStatus(ech_status));
                // Store the GREASE ECH extension in case we need to carry it forward in a
                // subsequent hello.
                input.prev_ech_ext = Some(grease_ext);
            }
        }
        // If a hello retry request rejected our ECH offer, we carry on with the outer hello.
        // There is no inner hello to encrypt, but the outer one still must not offer the
        // inner name's ticket: it re-offers the first hello's GREASE PSK in its place,
        // with fresh binders.
        (EchStatus::Rejected, Some(ech_state)) => {
            if let Some(psk_offer) = chp_payload.preshared_key_offer.as_mut() {
                ech_state.grease_psk(psk_offer)?;
            }
        }
        _ => {}
    }

    // Note what extensions we sent.
    input.hello.sent_extensions = chp_payload.collect_used();
    input.hello.offered_cipher_suites = chp_payload.cipher_suites.clone();
    input.hello.offered_key_shares = chp_payload
        .key_shares
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|share| share.group)
        .collect();

    let (payload, tls13_early_data_key_schedule) = match (ech_state.as_mut(), tls13_session) {
        // If we're performing ECH and resuming, then the PSK binder will have been dealt with
        // separately, and we need to take the early_data_key_schedule computed for the inner hello.
        (Some(ech_state), Some(tls13_session)) => (
            MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
                chp_payload,
            ))),
            ech_state
                .early_data_key_schedule
                .take()
                .map(|schedule| (tls13_session.suite, schedule)),
        ),

        // When we're not doing ECH and resuming, then the PSK binder need to be filled in as
        // normal.
        (_, Some(tls13_session)) => {
            let key_schedule =
                KeyScheduleEarlyClient::new(tls13_session.suite, tls13_session.secret.bytes())?;
            let payload = tls13::fill_in_psk_binder(&key_schedule, &transcript_buffer, chp_payload);
            (payload, Some((tls13_session.suite, key_schedule)))
        }

        // No early key schedule in other cases.
        _ => (
            MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::ClientHello(
                chp_payload,
            ))),
            None,
        ),
    };

    let ch = Message {
        version: match retryreq {
            // <https://www.rfc-editor.org/info/rfc9846#section-5.1>:
            // "This value MUST be set to 0x0303 for all records generated
            //  by a TLS 1.3 implementation ..."
            Some(_) => EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            // "... other than an initial ClientHello (i.e., one not
            // generated after a HelloRetryRequest), where it MAY also be
            // 0x0301 for compatibility purposes"
            //
            // (retryreq == None means we're in the "initial ClientHello" case)
            None => EncodableVersion::InitialClientHello(input.protocol),
        },
        payload,
    };

    if retryreq.is_some() {
        // send dummy CCS to fool middleboxes prior
        // to second client hello
        tls13::emit_fake_ccs(&mut input.sent_tls13_fake_ccs, output)?;
    }

    trace!("Sending ClientHello {ch:#?}");

    transcript_buffer.add_message(&ch);
    output.send_msg(ch, false)?;

    // Calculate the hash of ClientHello and use it to derive EarlyTrafficSecret
    let early_data_key_schedule = tls13_early_data_key_schedule
        .map(|(resuming_suite, schedule)| {
            if !early_data_enabled {
                // No early data if a HelloRetryRequest happens
                output.emit(Event::EarlyData(EarlyDataEvent::Rejected));
                return Ok((schedule, false));
            }

            let (transcript_buffer, random) = match &ech_state {
                // When using ECH the early data key schedule is derived based on the inner
                // hello transcript and random.
                Some(ech_state) => (
                    &ech_state.inner_hello_transcript,
                    &ech_state.inner_hello_random.0,
                ),
                None => (&transcript_buffer, &input.random.0),
            };

            tls13::derive_early_traffic_secret(
                &*config.key_log,
                output,
                resuming_suite
                    .suite()
                    .common
                    .hash_provider,
                &schedule,
                &mut input.sent_tls13_fake_ccs,
                transcript_buffer,
                random,
            )
            .map(|()| (schedule, true))
        })
        .transpose()?;

    let mut next = ExpectServerHello {
        input,
        transcript_buffer,
        early_data_key_schedule,
        key_shares,
        suite,
        ech_state,
        ech_status,
        done_retry: false,
    };

    Ok(if supported_versions.tls13 && retryreq.is_none() {
        PeerState::ServerHelloOrHelloRetryRequest(ExpectServerHelloOrHelloRetryRequest {
            next,
            extra_exts,
        })
    } else {
        next.done_retry = retryreq.is_some();
        PeerState::ServerHello(next)
    })
}

/// Prepares `exts` with TLS 1.2 or TLS 1.3 session resumption.
///
/// - `suite` is `None` if this is the initial ClientHello, or
///   `Some` if we're retrying in response to a HelloRetryRequest.
///
/// This function will alter `exts` to:
///
/// (a) request a new ticket if we don't have one,
/// (b) send our TLS 1.2 ticket after retrieving an 1.2 session,
/// (c) send a request for 1.3 early data if allowed and
/// (d) send a 1.3 preshared key if we have one.
///
/// It returns the TLS 1.3 PSKs, if any, for further processing,
/// and a flag indicated whether early data is being attempted.
fn prepare_resumption<'a>(
    resuming: &'a Option<Retrieved<ClientSessionValue>>,
    exts: &mut ClientExtensions<'_>,
    suite: Option<SupportedCipherSuite>,
    protocol: Protocol,
    output: &mut dyn Output<'_>,
    config: &ClientConfig,
) -> Option<(Retrieved<&'a Tls13Session>, bool)> {
    // Check whether we're resuming with a non-empty ticket.
    let resuming = match resuming {
        Some(resuming) if !resuming.ticket().is_empty() => resuming,
        _ => {
            if config.supports_version(ProtocolVersion::TLSv1_2, protocol)
                && config.resumption.tls12_resumption == Tls12Resumption::SessionIdOrTickets
            {
                // If we don't have a ticket, request one.
                exts.session_ticket = Some(ClientSessionTicket::Request);
            }
            return None;
        }
    };

    let Some(tls13) = resuming.map(|csv| csv.tls13()) else {
        // TLS 1.2; send the ticket if we have support this protocol version
        if config.supports_version(ProtocolVersion::TLSv1_2, protocol)
            && config.resumption.tls12_resumption == Tls12Resumption::SessionIdOrTickets
        {
            exts.session_ticket = Some(ClientSessionTicket::Offer(Payload::new(resuming.ticket())));
        }
        return None; // TLS 1.2, so nothing to return here
    };

    if !config.supports_version(ProtocolVersion::TLSv1_3, protocol) {
        return None;
    }

    // If the server selected TLS 1.2, we can't resume.
    let suite = match suite {
        Some(SupportedCipherSuite::Tls13(suite)) => Some(suite),
        Some(SupportedCipherSuite::Tls12(_)) => return None,
        None => None,
    };

    // If the selected cipher suite can't select from the session's, we can't resume.
    if let Some(suite) = suite {
        suite.can_resume_from(tls13.suite.suite())?;
    }

    // Similarly, if the suite is not usable for the protocol.
    if !tls13
        .suite
        .suite()
        .usable_for_protocol(protocol)
    {
        return None;
    }

    let early_data_enabled =
        tls13::prepare_resumption(config, output, &tls13, exts, suite.is_some());
    Some((tls13, early_data_enabled))
}

pub(super) fn process_alpn_protocol(
    output: &mut dyn Output<'_>,
    offered_protocols: &[ApplicationProtocol<'_>],
    selected: Option<&ApplicationProtocol<'_>>,
    policy: AlpnPolicy,
) -> Result<(), Error> {
    if let Some(alpn_protocol) = selected {
        if policy != AlpnPolicy::Unchecked && !offered_protocols.contains(alpn_protocol) {
            return Err(PeerMisbehaved::SelectedUnofferedApplicationProtocol.into());
        }
    }

    if let AlpnPolicy::Strict = policy {
        if selected.is_none() && !offered_protocols.is_empty() {
            return Err(Error::NoApplicationProtocol);
        }
    }

    debug!(
        "ALPN protocol is {:?}",
        selected
            .as_ref()
            .map(|v| bs_debug::BsDebug(v.as_ref()))
    );

    if let Some(protocol) = selected {
        output.output(OutputEvent::ApplicationProtocol(protocol.to_owned()));
    }

    Ok(())
}

pub(super) enum ClientSessionValue {
    Tls13(Tls13Session),
    Tls12(Tls12Session),
}

impl ClientSessionValue {
    fn retrieve(
        key: &ClientSessionKey<'static>,
        config: &ClientConfig,
        output: &mut dyn Output<'_>,
    ) -> Option<Retrieved<Self>> {
        let found = config
            .resumption
            .store
            .take_tls13_ticket(key)
            .map(ClientSessionValue::Tls13)
            .or_else(|| {
                if config.resumption.tls12_resumption == Tls12Resumption::Disabled {
                    return None;
                }
                config
                    .resumption
                    .store
                    .tls12_session(key)
                    .map(ClientSessionValue::Tls12)
            })
            .and_then(|resuming| {
                let now = config
                    .current_time()
                    .map_err(|_err| debug!("Could not get current time: {_err}"))
                    .ok()?;

                let retrieved = Retrieved::new(resuming, now);
                match retrieved.has_expired() {
                    false => Some(retrieved),
                    true => None,
                }
            })
            .or_else(|| {
                debug!("No cached session for {key:?}");
                None
            });

        if let Some(quic) = output.quic() {
            if let Some(quic_params) = found
                .as_ref()
                .and_then(|r| r.tls13().map(|v| &v.quic_params))
            {
                quic.transport_parameters(quic_params.bytes().to_vec());
            }
        }

        found
    }

    fn common(&self) -> &ClientSessionCommon {
        match self {
            Self::Tls13(inner) => &inner.common,
            Self::Tls12(inner) => &inner.common,
        }
    }

    fn tls13(&self) -> Option<&Tls13Session> {
        match self {
            Self::Tls13(v) => Some(v),
            Self::Tls12(_) => None,
        }
    }
}

impl Deref for ClientSessionValue {
    type Target = ClientSessionCommon;

    fn deref(&self) -> &Self::Target {
        self.common()
    }
}

pub(crate) trait ClientHandler<T: Suite>: fmt::Debug + Sealed + Send + Sync {
    fn handle_server_hello(
        &self,
        suite: &'static T,
        server_hello: &ServerHelloPayload,
        input: &Input<'_>,
        st: ExpectServerHello,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
    ) -> Result<Next<ClientSide>, Error>;

    /// Progress `state` using a message from the server.
    fn handle<'m>(
        &self,
        state: T::ClientPeerState,
        input: Input<'m>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'m>,
    ) -> Result<Next<ClientSide>, Error>;

    /// Progress `state` with the verified identity of the server.
    fn continue_with(
        &self,
        state: T::AwaitServerIdentityVerification,
        verified: VerifiedIdentity<'static>,
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
    ) -> Result<Next<ClientSide>, Error>;

    fn handle_decrypt_error(&self, _state: &mut T::ClientPeerState, _config: &ClientConfig) {}
}
