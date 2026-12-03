use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::mem;

use subtle::ConstantTimeEq;

use super::config::{ClientConfig, ClientSessionKey, ClientSessionStore};
use super::ech::EchStatus;
use super::hs::{
    ClientHandler, ClientHelloInput, ClientSessionValue, ClientState, ExpectServerHello,
    GroupAndKeyShare, process_alpn_protocol,
};
use super::{
    ClientAuthDetails, ClientHelloDetails, ClientSide, Retrieved, ServerCertDetails,
    Tls13ClientSessionInput, Tls13Session,
};
use crate::check::inappropriate_handshake_message;
use crate::common_state::{
    EarlyDataEvent, Event, HandshakeFlightTls13, HandshakeKind, Output, OutputEvent, Protocol, Side,
};
use crate::conn::kernel::KernelState;
use crate::conn::{
    ConnectionRandoms, DataKind, Input, State, TrafficTemperCounters, VerifySidePeerIdentity,
};
use crate::crypto::cipher::{EncodableVersion, Payload};
use crate::crypto::hash::Hash;
use crate::crypto::kx::{
    ActiveKeyExchange, HybridKeyExchange, NamedGroup, SharedSecret, StartedKeyExchange,
};
use crate::crypto::{
    ExternalPsk, Identity, SelectedCredential, SignatureScheme, Signer, VerifiedIdentity,
};
use crate::enums::{
    ApplicationProtocol, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{
    ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved, RejectedEch,
};
use crate::hash_hs::{HandshakeHash, HandshakeHashBuffer};
use crate::key_log::KeyLog;
use crate::msgs::{
    CERTIFICATE_MAX_SIZE_LIMIT, CertificatePayloadTls13, ChangeCipherSpecPayload, ClientExtensions,
    Codec, EchConfigPayload, EncryptedExtensions, ExtensionType, HandshakeMessagePayload,
    HandshakePayload, KeyShareEntry, KeyUpdateRequest, MaybeEmpty, Message, MessagePayload,
    NewSessionTicketPayloadTls13, PresharedKeyBinder, PresharedKeyIdentity, PresharedKeyOffer,
    ServerHelloPayload, SizedPayload,
};
use crate::sealed::Sealed;
use crate::suites::{ConnectionTrafficSecrets, PartiallyExtractedSecrets, Suite};
use crate::sync::Arc;
use crate::tls13::key_schedule::{
    ClientHandshakeSecrets, ClientTrafficSecrets, EarlyTrafficEncrypter, KeyScheduleEarly,
    KeyScheduleEarlyClient, KeyScheduleHandshake, KeySchedulePreHandshake, KeyScheduleResumption,
    KeyScheduleTrafficReceive, KeyScheduleTrafficSend, OfferablePsk, PskKind,
};
use crate::tls13::{
    Tls13CipherSuite, Tls13ProtocolSuite, construct_client_verify_message,
    construct_server_verify_message,
};
use crate::tracing::{debug, trace, warn};
use crate::verify::{
    DigitallySignedStruct, FinishedMessageVerified, HandshakeSignatureValid, PeerVerified,
    ServerIdentity, SignatureVerificationInput,
};
use crate::{compress, crypto, quic};

pub(crate) static TLS13_HANDLER: &dyn ClientHandler<Tls13CipherSuite> = &Handler;

#[derive(Debug)]
struct Handler;

impl ClientHandler<Tls13CipherSuite> for Handler {
    /// `early_data_key_schedule` is `Some` if we sent the
    /// "early_data" extension to the server.
    fn handle_server_hello(
        &self,
        suite: &'static Tls13CipherSuite,
        server_hello: &ServerHelloPayload,
        input: &Input<'_>,
        mut st: ExpectServerHello,
        output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        // Start our handshake hash, and input the server-hello.
        let mut transcript = st
            .transcript_buffer
            .start_hash(suite.common.hash_provider);
        transcript.add_message(&input.message);

        let mut randoms = ConnectionRandoms::new(st.input.random, server_hello.random);

        // RFC 9846 section 4.3: reject recognized extensions not specified
        // for the TLS 1.3 ServerHello.  Unrecognized extensions were already
        // rejected by the unsolicited extension check.
        if server_hello
            .received_types()
            .any(|ext| ext.is_recognized() && !ALLOWED_PLAINTEXT_EXTS.contains(&ext))
        {
            return Err(PeerMisbehaved::UnexpectedCleartextExtension.into());
        }

        // > A client which receives a legacy_session_id_echo field that does not
        // > match what it sent in the ClientHello MUST abort the handshake with an
        // > "illegal_parameter" alert.
        // <https://www.rfc-editor.org/info/rfc9846#section-4.1.3>
        if server_hello.session_id != st.input.session_id {
            return Err(PeerMisbehaved::UnmatchedSessionId.into());
        }

        let their_key_share = server_hello
            .key_share
            .as_ref()
            .ok_or(PeerMisbehaved::MissingKeyShare)?;

        let ClientHelloInput {
            config,
            resuming,
            mut sent_tls13_fake_ccs,
            mut hello,
            mut session_key,
            protocol,
            ..
        } = st.input;

        let resuming_session = match resuming {
            Some(Retrieved {
                value: ClientSessionValue::Tls13(value),
                ..
            }) => Some(value),
            _ => None,
        };

        // RFC 9846 section 4.3.8: the server's share must be "in the same group
        // as one of the client's shares".  Checked against the shares actually
        // sent, so a hybrid group's component only counts if it was offered.
        if !hello
            .offered_key_shares
            .contains(&their_key_share.group)
        {
            return Err(PeerMisbehaved::WrongGroupForKeyShare.into());
        }

        // We always send a key share when TLS 1.3 is enabled.
        let our_key_share = st.offered_key_share.unwrap();
        let our_key_share = KeyExchangeChoice::new(&config, output, our_key_share, their_key_share)
            .map_err(|_| PeerMisbehaved::WrongGroupForKeyShare)?;

        let suite = match protocol {
            Protocol::Tcp => Tls13ProtocolSuite::Tcp(suite),
            Protocol::Quic(_) => Tls13ProtocolSuite::Quic(quic::Suite::try_from(suite)?),
        };

        let (key_schedule_pre_handshake, in_early_traffic, psk) =
            match (server_hello.preshared_key, st.early_data_key_schedule) {
                (Some(0), Some((early_key_schedule, in_early_traffic))) => {
                    let Some(resuming) = resuming_session else {
                        return Err(PeerMisbehaved::SelectedUnofferedPsk.into());
                    };

                    let Some(resuming_suite) = suite
                        .suite()
                        .can_resume_from(resuming.suite.suite())
                    else {
                        return Err(
                            PeerMisbehaved::ResumptionOfferedWithIncompatibleCipherSuite.into()
                        );
                    };

                    // If the server varies the suite here, we will have encrypted early data with
                    // the wrong suite.
                    if in_early_traffic && resuming_suite != suite.suite() {
                        return Err(PeerMisbehaved::EarlyDataOfferedWithVariedCipherSuite.into());
                    }

                    debug!("Resuming using PSK");
                    // The key schedule has been initialized and set in fill_in_psk_binders()
                    (
                        KeySchedulePreHandshake::from(early_key_schedule),
                        in_early_traffic,
                        Some(SelectedPsk::Resumption(resuming)),
                    )
                }
                (Some(selected_psk), early_data_key_schedule) => {
                    // External PSKs are offered after the resumption PSK, if any.
                    let index = usize::from(selected_psk)
                        .checked_sub(usize::from(early_data_key_schedule.is_some()))
                        .ok_or(PeerMisbehaved::SelectedInvalidPsk)?;
                    let Some(offered) = st.external_psks.into_iter().nth(index) else {
                        return Err(PeerMisbehaved::SelectedInvalidPsk.into());
                    };

                    // "Clients MUST verify that [...] the server selected a cipher suite
                    //  indicating a Hash associated with the PSK"
                    // <https://www.rfc-editor.org/info/rfc9846#section-4.2.11>
                    if offered.key_schedule.hash().algorithm()
                        != suite
                            .suite()
                            .common
                            .hash_provider
                            .algorithm()
                    {
                        return Err(PeerMisbehaved::SelectedPskWithIncompatibleCipherSuite.into());
                    }

                    debug!("Using external PSK {:?}", offered.psk);
                    // Early data is only offered with the resumption PSK.
                    output.emit(Event::EarlyData(EarlyDataEvent::Rejected));
                    (
                        KeySchedulePreHandshake::from(offered.key_schedule),
                        false,
                        Some(SelectedPsk::External(offered.psk)),
                    )
                }
                (None, _) => {
                    debug!("Not resuming");
                    // Discard the early data key schedule.
                    output.emit(Event::EarlyData(EarlyDataEvent::Rejected));
                    (
                        KeySchedulePreHandshake::new(Side::Client, suite)?,
                        false,
                        None,
                    )
                }
            };

        let shared_secret = our_key_share.complete(their_key_share.payload.bytes())?;
        let key_schedule = key_schedule_pre_handshake.into_handshake(shared_secret);

        // If we have ECH state, check that the server accepted our offer.
        if let Some(ech_state) = st.ech_state {
            let Message {
                payload:
                    MessagePayload::Handshake {
                        encoded: server_hello_encoded,
                        ..
                    },
                ..
            } = &input.message
            else {
                unreachable!("ServerHello is a handshake message");
            };
            st.ech_status = match ech_state.confirm_acceptance(
                &key_schedule,
                server_hello,
                server_hello_encoded,
                suite.suite().common.hash_provider,
                &mut session_key.server_name,
            )? {
                // The server accepted our ECH offer, so complete the inner transcript with the
                // server hello message, and switch the relevant state to the copies for the
                // inner client hello.
                Some(mut accepted) => {
                    accepted
                        .transcript
                        .add_message(&input.message);
                    transcript = accepted.transcript;
                    randoms.client = accepted.random.0;
                    hello.sent_extensions = accepted.sent_extensions;
                    EchStatus::Accepted
                }
                // The server rejected our ECH offer, so it cannot resume: the outer
                // hello only offered a GREASE PSK (RFC 9849 section 6.1.2).
                None if server_hello.preshared_key.is_some() => {
                    return Err(PeerMisbehaved::SelectedPskWithRejectedEch.into());
                }
                // The server rejected our ECH offer.
                None => EchStatus::Rejected,
            };
            output.emit(Event::EchStatus(st.ech_status));
        }

        // If we change keying when a subsequent handshake message is being joined,
        // the two halves will have different record layer protections.  Disallow this.
        let proof = input.check_aligned_handshake()?;

        let hash_at_client_recvd_server_hello = transcript.current_hash();
        let ClientHandshakeSecrets {
            key_schedule,
            decrypter,
            quic: quic_secrets,
        } = key_schedule.derive_client_handshake_secrets(
            hash_at_client_recvd_server_hello,
            suite,
            &*config.key_log,
            &randoms.client,
        );

        if let (Some(quic), Some(update)) = (output.quic(), quic_secrets) {
            quic.handshake_secrets(update);
        }

        // Decrypt with the peer's key, encrypt with our own key
        output
            .receive()
            .decrypt_state
            .set_record_decrypter(decrypter, &proof);

        if !in_early_traffic {
            // Set the client encryption key for handshakes if early data is not used
            output
                .send()
                .set_encrypter(key_schedule.handshake_encrypter());
        }

        emit_fake_ccs(&mut sent_tls13_fake_ccs, output)?;

        output.output(OutputEvent::HandshakeKind(match (&psk, st.done_retry) {
            (Some(SelectedPsk::Resumption(_)), true) => HandshakeKind::ResumedWithHelloRetryRequest,
            (Some(SelectedPsk::External(_)) | None, true) => {
                HandshakeKind::FullWithHelloRetryRequest
            }
            (Some(SelectedPsk::Resumption(_)), false) => HandshakeKind::Resumed,
            (Some(SelectedPsk::External(_)) | None, false) => HandshakeKind::Full,
        }));

        Ok(Box::new(ExpectEncryptedExtensions {
            hs: HandshakeState {
                config,
                session_key,
                randoms,
                transcript,
                key_schedule,
                kx_group: their_key_share.group,
                sent_status_request: hello
                    .sent_extensions
                    .contains(&ExtensionType::StatusRequest),
                alpn_protocol: None,
            },
            psk,
            suite,
            hello,
            ech_status: st.ech_status,
            in_early_traffic,
        })
        .into())
    }
}

impl Sealed for Handler {}

enum KeyExchangeChoice {
    Whole(Box<dyn ActiveKeyExchange>),
    Component(Box<dyn HybridKeyExchange>),
}

impl KeyExchangeChoice {
    /// Decide between `our_key_share` or `our_key_share.hybrid_component()`
    /// based on the selection of the server expressed in `their_key_share`.
    fn new(
        config: &Arc<ClientConfig>,
        output: &mut dyn Output<'_>,
        our_key_share: GroupAndKeyShare,
        their_key_share: &KeyShareEntry,
    ) -> Result<Self, ()> {
        if our_key_share.share.group() == their_key_share.group {
            output.output(OutputEvent::KeyExchangeGroup(our_key_share.group));
            return Ok(Self::Whole(our_key_share.share.into_single()));
        }

        let (hybrid_key_share, actual_skxg) = our_key_share
            .share
            .as_hybrid_checked(&config.provider().kx_groups, ProtocolVersion::TLSv1_3)
            .ok_or(())?;

        if hybrid_key_share.component().0 != their_key_share.group {
            return Err(());
        }

        let StartedKeyExchange::Hybrid(hybrid_key_share) = our_key_share.share else {
            return Err(()); // unreachable due to `as_hybrid_checked`
        };

        // correct the record for the benefit of accuracy of
        // `negotiated_key_exchange_group()`
        output.output(OutputEvent::KeyExchangeGroup(actual_skxg));

        Ok(Self::Component(hybrid_key_share))
    }

    fn complete(self, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        match self {
            Self::Whole(akx) => akx.complete(peer_pub_key),
            Self::Component(akx) => akx.complete_component(peer_pub_key),
        }
    }
}

pub(super) fn initial_key_share(
    config: &ClientConfig,
    session_key: &ClientSessionKey<'_>,
) -> Result<GroupAndKeyShare, Error> {
    let group = config
        .resumption
        .store
        .kx_hint(session_key)
        .and_then(|group_name| {
            config
                .provider()
                .find_kx_group(group_name, ProtocolVersion::TLSv1_3)
        })
        .unwrap_or_else(|| {
            config
                .provider()
                .kx_groups
                .iter()
                .copied()
                .next()
                .expect("No kx groups configured")
        });

    GroupAndKeyShare::new(group)
}

/// This implements the horrifying TLS1.3 hack where PSK binders have a
/// data dependency on the message they are contained within.
///
/// `psks` has the key schedule and kind of each offered PSK, in the order
/// of the identities in the `pre_shared_key` extension.
pub(super) fn fill_in_psk_binders(
    psks: &[(&KeyScheduleEarly, PskKind)],
    transcript: &HandshakeHashBuffer,
    hmp: &mut HandshakeMessagePayload<'_>,
) {
    // The binder is calculated over the clienthello, but doesn't include itself or its
    // length, or the length of its container.
    let binder_plaintext = hmp.encoding_for_binder_signing();

    let HandshakePayload::ClientHello(ch) = &mut hmp.0 else {
        return;
    };
    let Some(PresharedKeyOffer {
        binders,
        identities,
    }) = &mut ch.preshared_key_offer
    else {
        return;
    };

    // the caller of this function must have set up the desired identities, and matching
    // (dummy) binders; or else the binders we compute here will be incorrect.
    // See `prepare_resumption()`.
    debug_assert_eq!(identities.len(), psks.len());
    debug_assert_eq!(binders.len(), psks.len());
    for ((key_schedule, kind), binder) in psks.iter().zip(binders.iter_mut()) {
        let handshake_hash = transcript.hash_given(key_schedule.hash(), &binder_plaintext);

        // Run a fake key_schedule to simulate what the server will do if it chooses
        // this PSK.
        let real_binder = key_schedule.psk_binder(*kind, &handshake_hash);
        debug_assert_eq!(binder.as_ref().len(), real_binder.as_ref().len());
        *binder = PresharedKeyBinder::from(real_binder.as_ref().to_vec());
    }
}

pub(super) fn prepare_resumption(
    config: &ClientConfig,
    output: &mut dyn Output<'_>,
    resuming_session: &Retrieved<&Tls13Session>,
    exts: &mut ClientExtensions<'_>,
    doing_retry: bool,
) -> bool {
    let resuming_suite = resuming_session.suite;
    output.output(OutputEvent::CipherSuite(resuming_suite.suite().into()));
    // The EarlyData extension MUST be supplied together with the
    // PreSharedKey extension.
    let max_early_data_size = resuming_session.max_early_data_size;
    let early_data_enabled = if config.enable_early_data && max_early_data_size > 0 && !doing_retry
    {
        output.emit(Event::EarlyData(EarlyDataEvent::Enable(
            max_early_data_size as usize,
        )));
        exts.early_data_request = Some(());
        true
    } else {
        false
    };

    // Finally, and only for TLS1.3 with a ticket resumption, include a binder
    // for our ticket.  This must go last.
    //
    // Include an empty binder. It gets filled in below because it depends on
    // the message it's contained in (!!!).
    let obfuscated_ticket_age = resuming_session.obfuscated_ticket_age();

    let binder_len = resuming_suite
        .suite()
        .common
        .hash_provider
        .output_len();
    let binder = vec![0u8; binder_len];

    let psk_identity =
        PresharedKeyIdentity::new(resuming_session.ticket().to_vec(), obfuscated_ticket_age);
    let psk_offer = PresharedKeyOffer::new(psk_identity, binder);
    exts.preshared_key_offer = Some(psk_offer);
    early_data_enabled
}

/// An external PSK offered in a `ClientHello` for one hash function.
pub(super) struct OfferedExternalPsk {
    psk: Arc<ExternalPsk>,
    key_schedule: KeyScheduleEarlyClient,
    kind: PskKind,
}

impl OfferedExternalPsk {
    pub(super) fn key_schedule(&self) -> &KeyScheduleEarly {
        &self.key_schedule
    }

    pub(super) fn kind(&self) -> PskKind {
        self.kind
    }
}

/// Offers the configured external PSKs in `exts`, after any resumption PSK.
///
/// `suite` is `Some` if we're retrying in response to a HelloRetryRequest, which
/// selected it: then the PSKs are only offered for its hash function.  Otherwise
/// imported PSKs are offered for the hash function of each TLS1.3 cipher suite we
/// offer, and plain PSKs for their own hash function, if we offer a suite with it.
pub(super) fn prepare_external_psks(
    config: &ClientConfig,
    suite: Option<&'static Tls13CipherSuite>,
    protocol: Protocol,
    exts: &mut ClientExtensions<'_>,
) -> Result<Vec<OfferedExternalPsk>, Error> {
    let targets = match suite {
        Some(suite) => vec![suite],
        None => {
            let mut targets = Vec::<&'static Tls13CipherSuite>::new();
            for &suite in config
                .provider()
                .tls13_cipher_suites
                .iter()
            {
                let hash = suite.common.hash_provider.algorithm();
                if suite.usable_for_protocol(protocol)
                    && !targets
                        .iter()
                        .any(|target| target.common.hash_provider.algorithm() == hash)
                {
                    targets.push(suite);
                }
            }
            targets
        }
    };

    let mut offered = Vec::new();
    for psk in &config.external_psks {
        for &target in &targets {
            let Some(offerable) = OfferablePsk::new(psk, target, config.provider()) else {
                debug!("Cannot offer {psk:?} for {target:?}");
                continue;
            };

            let suite = match protocol {
                Protocol::Tcp => Tls13ProtocolSuite::Tcp(target),
                Protocol::Quic(_) => Tls13ProtocolSuite::Quic(quic::Suite::try_from(target)?),
            };

            // "For identities established externally, an obfuscated_ticket_age of 0 SHOULD be used"
            // <https://www.rfc-editor.org/info/rfc9846#section-4.2.11>
            let identity = PresharedKeyIdentity::new(offerable.identity, 0);

            // Include an empty binder. It gets filled in later because it depends on
            // the message it's contained in.
            let binder = vec![0u8; target.common.hash_provider.output_len()];
            match &mut exts.preshared_key_offer {
                Some(offer) => {
                    offer.identities.push(identity);
                    offer
                        .binders
                        .push(PresharedKeyBinder::from(binder));
                }
                None => exts.preshared_key_offer = Some(PresharedKeyOffer::new(identity, binder)),
            }

            offered.push(OfferedExternalPsk {
                psk: psk.clone(),
                key_schedule: KeyScheduleEarlyClient::new(suite, &offerable.secret)?,
                kind: offerable.kind,
            });
        }
    }

    Ok(offered)
}

pub(super) fn derive_early_traffic_secret(
    key_log: &dyn KeyLog,
    output: &mut dyn Output<'_>,
    hash_alg: &'static dyn Hash,
    early_key_schedule: &KeyScheduleEarlyClient,
    sent_tls13_fake_ccs: &mut bool,
    transcript_buffer: &HandshakeHashBuffer,
    client_random: &[u8; 32],
) -> Result<(), Error> {
    // For middlebox compatibility
    emit_fake_ccs(sent_tls13_fake_ccs, output)?;

    let client_hello_hash = transcript_buffer.hash_given(hash_alg, &[]);
    let EarlyTrafficEncrypter { encrypter, secret } =
        early_key_schedule.client_early_traffic_secret(&client_hello_hash, key_log, client_random);

    if let Some(quic) = output.quic() {
        quic.early_secret(Some(secret));
    }

    output.send().set_encrypter(encrypter);

    output.output(OutputEvent::EarlyExporter(
        early_key_schedule.early_exporter(&client_hello_hash, key_log, client_random),
    ));

    // Now the client can send encrypted early data
    output.emit(Event::EarlyData(EarlyDataEvent::Start));
    trace!("Starting early data traffic");
    Ok(())
}

pub(super) fn emit_fake_ccs(
    sent_tls13_fake_ccs: &mut bool,
    output: &mut dyn Output<'_>,
) -> Result<(), Error> {
    // RFC 9001 §8.4 prohibits TLS middlebox compatibility mode in QUIC:
    // <https://www.rfc-editor.org/info/rfc9001#section-8.4>
    if output.quic().is_some() {
        return Ok(());
    }

    if mem::replace(sent_tls13_fake_ccs, true) {
        return Ok(());
    }

    output.send_msg(
        Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
        },
        false,
    )
}

fn validate_encrypted_extensions(
    hello: &ClientHelloDetails,
    exts: &EncryptedExtensions<'_>,
) -> Result<(), Error> {
    // Recognized extensions not specified for EncryptedExtensions were
    // already rejected during parsing.
    if hello.server_sent_unsolicited_extensions(exts.received_types(), &[]) {
        return Err(PeerMisbehaved::UnsolicitedEncryptedExtension.into());
    }

    Ok(())
}

/// The PSK selected by the server.
enum SelectedPsk {
    /// A ticket from a previous session, which is being resumed.
    Resumption(Tls13Session),
    /// An external PSK, which authenticates the server.
    External(Arc<ExternalPsk>),
}

struct ExpectEncryptedExtensions {
    hs: HandshakeState,
    psk: Option<SelectedPsk>,
    suite: Tls13ProtocolSuite,
    hello: ClientHelloDetails,
    ech_status: EchStatus,
    in_early_traffic: bool,
}

impl State<ClientSide> for ExpectEncryptedExtensions {
    fn handle(
        mut self: Box<Self>,
        Input { message, .. }: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        let exts = require_handshake_msg!(
            message,
            HandshakeType::EncryptedExtensions,
            HandshakePayload::EncryptedExtensions
        )?;
        debug!("TLS1.3 encrypted extensions: {exts:?}");
        self.hs.transcript.add_message(&message);

        validate_encrypted_extensions(&self.hello, exts)?;

        let selected_alpn = exts
            .selected_protocol
            .as_ref()
            .map(|protocol| protocol.as_ref());
        process_alpn_protocol(
            output,
            &self.hello.alpn_protocols,
            selected_alpn,
            self.hs.config.check_selected_alpn,
        )?;
        self.hs.alpn_protocol = selected_alpn.cloned();

        // RFC 9001 says: "While ALPN only specifies that servers use this alert, QUIC clients MUST
        // use error 0x0178 to terminate a connection when ALPN negotiation fails." We judge that
        // the user intended to use ALPN (rather than some out-of-band protocol negotiation
        // mechanism) if and only if any ALPN protocols were configured. This defends against badly-behaved
        // servers which accept a connection that requires an application-layer protocol they do not
        // understand.
        if self.hs.key_schedule.is_quic()
            && selected_alpn.is_none()
            && !self.hello.alpn_protocols.is_empty()
        {
            return Err(Error::NoApplicationProtocol);
        }

        check_cert_type(
            self.hs
                .config
                .resolver()
                .supported_certificate_types(),
            exts.client_certificate_type,
        )?;

        check_cert_type(
            self.hs
                .config
                .verifier()
                .supported_certificate_types(),
            exts.server_certificate_type,
        )?;

        let ech_retry_configs = match (self.ech_status, &exts.encrypted_client_hello_ack) {
            // If we didn't offer ECH, or ECH was accepted, but the server sent an ECH encrypted
            // extension with retry configs, we must error.
            (EchStatus::NotOffered | EchStatus::Accepted, Some(_)) => {
                return Err(PeerMisbehaved::UnsolicitedEchExtension.into());
            }
            // If we offered ECH, and it was rejected, store the retry configs (if any) from
            // the server's ECH extension. We will return them in an error produced at the end
            // of the handshake.
            (EchStatus::Rejected, ext) => ext
                .as_ref()
                .map(|ext| ext.retry_configs.to_vec()),
            _ => None,
        };

        let ech = Ech {
            retry_configs: ech_retry_configs,
            status: self.ech_status,
        };

        // QUIC transport parameters
        let quic_params = if let Some(quic) = output.quic() {
            let Some(quic_params) = exts.transport_parameters.as_ref() else {
                return Err(PeerMisbehaved::MissingQuicTransportParameters.into());
            };

            quic.transport_parameters(quic_params.clone().into_vec());
            Some(SizedPayload::from(Payload::new(
                quic_params.clone().into_vec(),
            )))
        } else {
            None
        };

        match self.psk {
            Some(SelectedPsk::Resumption(resuming_session)) => {
                if self.in_early_traffic {
                    match exts.early_data_ack {
                        Some(()) => {
                            // RFC 9846 section 4.3.10: early data is sent under the
                            // ALPN protocol of the session being resumed.
                            if resuming_session.alpn.as_ref() != selected_alpn {
                                return Err(
                                    PeerMisbehaved::EarlyDataAcceptedWithVariedApplicationProtocol
                                        .into(),
                                );
                            }
                            output.emit(Event::EarlyData(EarlyDataEvent::Accepted));
                        }
                        None => {
                            output.emit(Event::EarlyData(EarlyDataEvent::Rejected));
                            // If no early traffic, set the encryption key for handshakes
                            output.send().set_encrypter(
                                self.hs
                                    .key_schedule
                                    .handshake_encrypter(),
                            );
                            self.in_early_traffic = false;
                        }
                    }
                }

                // We *don't* reverify the certificate chain here: resumption is a
                // continuation of the previous session in terms of security policy.
                let peer_identity = resuming_session.peer_identity().clone();
                let sig_verified = HandshakeSignatureValid::assertion();
                Ok(Box::new(ExpectFinished {
                    hs: self.hs,
                    auth: ServerAuthentication::identity(
                        Tls13ClientSessionInput {
                            suite: self.suite,
                            peer_identity,
                            quic_params,
                            alpn: selected_alpn.cloned(),
                        },
                        sig_verified,
                    ),
                    client_auth: None,
                    ech,
                    in_early_traffic: self.in_early_traffic,
                })
                .into())
            }
            Some(SelectedPsk::External(psk)) => {
                if exts.early_data_ack.is_some() {
                    return Err(PeerMisbehaved::EarlyDataExtensionWithoutResumption.into());
                }

                Ok(Box::new(ExpectFinished {
                    hs: self.hs,
                    auth: ServerAuthentication::ExternalPsk(psk),
                    client_auth: None,
                    ech,
                    in_early_traffic: false,
                })
                .into())
            }
            None => {
                if exts.early_data_ack.is_some() {
                    return Err(PeerMisbehaved::EarlyDataExtensionWithoutResumption.into());
                }

                let expected_certificate_type = exts
                    .server_certificate_type
                    .unwrap_or_default();
                Ok(if self.hello.offered_cert_compression {
                    Box::new(ExpectCertificateOrCompressedCertificateOrCertReq {
                        hs: self.hs,
                        suite: self.suite,
                        quic_params,
                        ech,
                        expected_certificate_type,
                        negotiated_client_type: exts.client_certificate_type,
                    })
                    .into()
                } else {
                    Box::new(ExpectCertificateOrCertReq {
                        hs: self.hs,
                        suite: self.suite,
                        quic_params,
                        ech,
                        expected_certificate_type,
                        negotiated_client_type: exts.client_certificate_type,
                    })
                    .into()
                })
            }
        }
    }
}

impl From<Box<ExpectEncryptedExtensions>> for ClientState {
    fn from(value: Box<ExpectEncryptedExtensions>) -> Self {
        Self::Tls13(value)
    }
}

fn check_cert_type(
    client_supported: &[CertificateType],
    server_negotiated: Option<CertificateType>,
) -> Result<(), Error> {
    match server_negotiated {
        None if client_supported.is_empty()
            || client_supported.contains(&CertificateType::X509) =>
        {
            Ok(())
        }
        Some(ct) if client_supported.contains(&ct) => Ok(()),
        _ => Err(Error::PeerIncompatible(
            PeerIncompatible::IncorrectCertificateTypeExtension,
        )),
    }
}

struct ExpectCertificateOrCompressedCertificateOrCertReq {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    ech: Ech,
    expected_certificate_type: CertificateType,
    negotiated_client_type: Option<CertificateType>,
}

impl State<ClientSide> for ExpectCertificateOrCompressedCertificateOrCertReq {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        match input.message.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => ExpectCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: None,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CompressedCertificate(..)),
                ..
            } => ExpectCompressedCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: None,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(..)),
                ..
            } => ExpectCertificateRequest {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                offered_cert_compression: true,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
                negotiated_client_type: self.negotiated_client_type,
            }
            .handle_input(input),

            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::Certificate,
                    HandshakeType::CertificateRequest,
                    HandshakeType::CompressedCertificate,
                ],
            )),
        }
    }
}

impl From<Box<ExpectCertificateOrCompressedCertificateOrCertReq>> for ClientState {
    fn from(value: Box<ExpectCertificateOrCompressedCertificateOrCertReq>) -> Self {
        Self::Tls13(value)
    }
}

struct ExpectCertificateOrCompressedCertificate {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    expected_certificate_type: CertificateType,
}

impl State<ClientSide> for ExpectCertificateOrCompressedCertificate {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        match input.message.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => ExpectCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: self.client_auth,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CompressedCertificate(..)),
                ..
            } => ExpectCompressedCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: self.client_auth,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::Certificate,
                    HandshakeType::CompressedCertificate,
                ],
            )),
        }
    }
}

impl From<Box<ExpectCertificateOrCompressedCertificate>> for ClientState {
    fn from(value: Box<ExpectCertificateOrCompressedCertificate>) -> Self {
        Self::Tls13(value)
    }
}

struct ExpectCertificateOrCertReq {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    ech: Ech,
    expected_certificate_type: CertificateType,
    negotiated_client_type: Option<CertificateType>,
}

impl State<ClientSide> for ExpectCertificateOrCertReq {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        match input.message.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => ExpectCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: None,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateRequestTls13(..)),
                ..
            } => ExpectCertificateRequest {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                offered_cert_compression: false,
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
                negotiated_client_type: self.negotiated_client_type,
            }
            .handle_input(input),

            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::Handshake],
                &[
                    HandshakeType::Certificate,
                    HandshakeType::CertificateRequest,
                ],
            )),
        }
    }
}

impl From<Box<ExpectCertificateOrCertReq>> for ClientState {
    fn from(value: Box<ExpectCertificateOrCertReq>) -> Self {
        Self::Tls13(value)
    }
}

// TLS1.3 version of CertificateRequest handling.  We then move to expecting the server
// Certificate. Unfortunately the CertificateRequest type changed in an annoying way
// in TLS1.3.
struct ExpectCertificateRequest {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    offered_cert_compression: bool,
    ech: Ech,
    expected_certificate_type: CertificateType,
    negotiated_client_type: Option<CertificateType>,
}

impl ExpectCertificateRequest {
    fn handle_input(mut self, Input { message, .. }: Input<'_>) -> Result<ClientState, Error> {
        let certreq = &require_handshake_msg!(
            message,
            HandshakeType::CertificateRequest,
            HandshakePayload::CertificateRequestTls13
        )?;
        self.hs.transcript.add_message(&message);
        debug!("Got CertificateRequest {certreq:?}");

        // Fortunately the problems here in TLS1.2 and prior are corrected in
        // TLS1.3.

        // Must be empty during handshake.
        if !certreq.context.is_empty() {
            warn!("Server sent non-empty certreq context");
            return Err(InvalidMessage::InvalidCertRequest.into());
        }

        let compat_sigschemes = certreq
            .extensions
            .signature_algorithms
            .as_deref()
            .unwrap_or_default()
            .iter()
            .copied()
            .filter(SignatureScheme::supported_in_tls13)
            .collect::<Vec<SignatureScheme>>();

        if compat_sigschemes.is_empty() {
            return Err(PeerIncompatible::NoCertificateRequestSignatureSchemesInCommon.into());
        }

        let compat_compressor = certreq
            .extensions
            .certificate_compression_algorithms
            .as_deref()
            .and_then(|offered| {
                self.hs
                    .config
                    .cert_compressors
                    .iter()
                    .find(|compressor| offered.contains(&compressor.algorithm()))
            })
            .copied();

        let client_auth = ClientAuthDetails::resolve(
            self.negotiated_client_type
                .unwrap_or(CertificateType::X509),
            self.hs.config.resolver().as_ref(),
            certreq
                .extensions
                .authority_names
                .as_deref(),
            &compat_sigschemes,
            Some(certreq.context.to_vec()),
            compat_compressor,
        );

        Ok(if self.offered_cert_compression {
            Box::new(ExpectCertificateOrCompressedCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: Some(client_auth),
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            })
            .into()
        } else {
            Box::new(ExpectCertificate {
                hs: self.hs,
                suite: self.suite,
                quic_params: self.quic_params,
                client_auth: Some(client_auth),
                ech: self.ech,
                expected_certificate_type: self.expected_certificate_type,
            })
            .into()
        })
    }
}

struct ExpectCompressedCertificate {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    expected_certificate_type: CertificateType,
}

impl ExpectCompressedCertificate {
    fn handle_input(mut self, Input { message, .. }: Input<'_>) -> Result<ClientState, Error> {
        self.hs.transcript.add_message(&message);
        let compressed_cert = require_handshake_msg_move!(
            message,
            HandshakeType::CompressedCertificate,
            HandshakePayload::CompressedCertificate
        )?;

        let selected_decompressor = self
            .hs
            .config
            .cert_decompressors
            .iter()
            .find(|item| item.algorithm() == compressed_cert.alg);

        let Some(decompressor) = selected_decompressor else {
            return Err(PeerMisbehaved::SelectedUnofferedCertCompression.into());
        };

        if compressed_cert.uncompressed_len as usize > CERTIFICATE_MAX_SIZE_LIMIT {
            return Err(InvalidMessage::CertificatePayloadTooLarge.into());
        }

        let mut decompress_buffer = vec![0u8; compressed_cert.uncompressed_len as usize];
        if let Err(compress::DecompressionFailed) =
            decompressor.decompress(compressed_cert.compressed.bytes(), &mut decompress_buffer)
        {
            return Err(PeerMisbehaved::InvalidCertCompression.into());
        }

        let cert_payload = CertificatePayloadTls13::read_bytes(&decompress_buffer)?;
        trace!(
            "Server certificate decompressed using {:?} ({} bytes -> {})",
            compressed_cert.alg,
            compressed_cert.compressed.bytes().len(),
            compressed_cert.uncompressed_len,
        );

        ExpectCertificate {
            hs: self.hs,
            suite: self.suite,
            quic_params: self.quic_params,
            client_auth: self.client_auth,
            ech: self.ech,
            expected_certificate_type: self.expected_certificate_type,
        }
        .handle_cert_payload(cert_payload)
    }
}

struct ExpectCertificate {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    expected_certificate_type: CertificateType,
}

impl ExpectCertificate {
    fn handle_input(mut self, Input { message, .. }: Input<'_>) -> Result<ClientState, Error> {
        self.hs.transcript.add_message(&message);

        self.handle_cert_payload(require_handshake_msg_move!(
            message,
            HandshakeType::Certificate,
            HandshakePayload::CertificateTls13
        )?)
    }

    fn handle_cert_payload(
        self,
        cert_chain: CertificatePayloadTls13<'_>,
    ) -> Result<ClientState, Error> {
        // This is only non-empty for client auth.
        if !cert_chain.context.is_empty() {
            return Err(InvalidMessage::InvalidCertRequest.into());
        }

        // status_request is the only CertificateEntry extension we ever
        // solicit, and only if the verifier asked for an OCSP response.
        let allowed: &[ExtensionType] = match self.hs.sent_status_request {
            true => &[ExtensionType::StatusRequest],
            false => &[],
        };
        if cert_chain
            .entries
            .iter()
            .any(|e| !e.extensions.only_contains(allowed))
        {
            return Err(PeerMisbehaved::UnsolicitedCertExtension.into());
        }

        let end_entity_ocsp = cert_chain.end_entity_ocsp().to_vec();
        let server_cert = ServerCertDetails::new(
            cert_chain
                .into_certificate_chain()
                .into_owned(),
            end_entity_ocsp,
        );

        Ok(Box::new(ExpectCertificateVerify {
            hs: self.hs,
            suite: self.suite,
            quic_params: self.quic_params,
            server_cert,
            client_auth: self.client_auth,
            ech: self.ech,
            expected_certificate_type: self.expected_certificate_type,
        })
        .into())
    }
}

impl State<ClientSide> for ExpectCertificate {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        self.handle_input(input)
    }
}

impl From<Box<ExpectCertificate>> for ClientState {
    fn from(value: Box<ExpectCertificate>) -> Self {
        Self::Tls13(value)
    }
}

// --- TLS1.3 CertificateVerify ---
struct ExpectCertificateVerify {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    server_cert: ServerCertDetails,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    expected_certificate_type: CertificateType,
}

impl State<ClientSide> for ExpectCertificateVerify {
    fn handle(
        mut self: Box<Self>,
        Input { message, .. }: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        let cert_verify = require_handshake_msg!(
            message,
            HandshakeType::CertificateVerify,
            HandshakePayload::CertificateVerify
        )?
        .clone();

        trace!("Server cert is {:?}", self.server_cert.cert_chain);

        // 1. Verify the certificate chain.
        let presented_identity = Identity::from_peer(
            self.server_cert.cert_chain.0,
            self.expected_certificate_type,
        )?
        .ok_or(PeerMisbehaved::NoCertificatesPresented)?;

        // the signature covers the transcript up to (but excluding) this message.
        let handshake_hash = self.hs.transcript.current_hash();
        self.hs.transcript.add_message(&message);

        Ok(Box::new(AwaitServerIdentityVerification {
            hs: self.hs,
            suite: self.suite,
            quic_params: self.quic_params,
            ocsp_response: self.server_cert.ocsp_response,
            client_auth: self.client_auth,
            ech: self.ech,
            peer_identity: presented_identity.into_owned(),
            cert_verify,
            handshake_hash,
        })
        .into())
    }
}

impl From<Box<ExpectCertificateVerify>> for ClientState {
    fn from(value: Box<ExpectCertificateVerify>) -> Self {
        Self::Tls13(value)
    }
}

// --- Verify the server's identity
struct AwaitServerIdentityVerification {
    hs: HandshakeState,
    suite: Tls13ProtocolSuite,
    quic_params: Option<SizedPayload<'static, u16, MaybeEmpty>>,
    ocsp_response: Vec<u8>,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    peer_identity: Identity<'static>,
    cert_verify: DigitallySignedStruct,
    handshake_hash: crypto::hash::Output,
}

impl VerifySidePeerIdentity<ClientSide> for AwaitServerIdentityVerification {
    fn presented_identity(&self) -> Result<ServerIdentity<'static, '_>, Error> {
        Ok(ServerIdentity {
            identity: &self.peer_identity,
            server_name: &self.hs.session_key.server_name,
            ocsp_response: &self.ocsp_response,
            now: self.hs.config.current_time()?,
        })
    }

    fn verify_with_config(&self) -> Result<VerifiedIdentity<'static>, Error> {
        self.hs
            .config
            .verifier()
            .verify_identity(&self.presented_identity()?)
    }

    fn continue_with(
        self: Box<Self>,
        peer_identity: VerifiedIdentity<'static>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        // 2. Verify their signature on the handshake.
        let sig_verified = self
            .hs
            .config
            .verifier()
            .verify_tls13_signature(&SignatureVerificationInput {
                message: construct_server_verify_message(&self.handshake_hash).as_ref(),
                signer: &peer_identity.as_signer(),
                signature: &self.cert_verify,
            })?;

        let alpn = self.hs.alpn_protocol.clone();
        Ok(Box::new(ExpectFinished {
            hs: self.hs,
            auth: ServerAuthentication::identity(
                Tls13ClientSessionInput {
                    suite: self.suite,
                    peer_identity: peer_identity.into_owned(),
                    quic_params: self.quic_params,
                    alpn,
                },
                sig_verified,
            ),
            client_auth: self.client_auth,
            ech: self.ech,
            in_early_traffic: false,
        })
        .into())
    }
}

impl From<Box<AwaitServerIdentityVerification>> for ClientState {
    fn from(value: Box<AwaitServerIdentityVerification>) -> Self {
        Self::VerifyServerIdentity(value as Box<dyn VerifySidePeerIdentity<ClientSide>>)
    }
}

fn emit_compressed_certificate_tls13(
    flight: &mut HandshakeFlightTls13<'_>,
    credentials: &SelectedCredential,
    auth_context: Option<Vec<u8>>,
    compressor: &dyn compress::CertCompressor,
    config: &ClientConfig,
) {
    let mut cert_payload =
        CertificatePayloadTls13::new(credentials.identity.as_certificates(), None);
    cert_payload.context = auth_context
        .clone()
        .unwrap_or_default()
        .into();

    let Ok(compressed) = config
        .cert_compression_cache
        .compression_for(compressor, &cert_payload)
    else {
        return emit_certificate_tls13(flight, Some(credentials), auth_context);
    };

    flight.add(HandshakeMessagePayload(
        HandshakePayload::CompressedCertificate(compressed.compressed_cert_payload()),
    ));
}

fn emit_certificate_tls13(
    flight: &mut HandshakeFlightTls13<'_>,
    credentials: Option<&SelectedCredential>,
    auth_context: Option<Vec<u8>>,
) {
    let mut cert_payload = match credentials {
        Some(credentials) => {
            CertificatePayloadTls13::new(credentials.identity.as_certificates(), None)
        }
        None => CertificatePayloadTls13::new([].into_iter(), None),
    };

    cert_payload.context = auth_context.unwrap_or_default().into();
    flight.add(HandshakeMessagePayload(HandshakePayload::CertificateTls13(
        cert_payload,
    )));
}

fn emit_certverify_tls13(
    flight: &mut HandshakeFlightTls13<'_>,
    signer: Box<dyn Signer>,
) -> Result<(), Error> {
    let message = construct_client_verify_message(&flight.transcript.current_hash());

    let scheme = signer.scheme();
    let sig = signer.sign(message.as_ref())?;
    let dss = DigitallySignedStruct::new(scheme, sig);

    flight.add(HandshakeMessagePayload(
        HandshakePayload::CertificateVerify(dss),
    ));
    Ok(())
}

fn emit_finished_tls13(
    flight: &mut HandshakeFlightTls13<'_>,
    verify_data: &crypto::hmac::PublicTag,
) {
    let verify_data_payload = Payload::new(verify_data.as_ref());

    flight.add(HandshakeMessagePayload(HandshakePayload::Finished(
        verify_data_payload,
    )));
}

fn emit_end_of_early_data_tls13(
    transcript: &mut HandshakeHash,
    output: &mut dyn Output<'_>,
) -> Result<(), Error> {
    if output.quic().is_some() {
        return Ok(());
    }

    let m = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::EndOfEarlyData,
        )),
    };

    transcript.add_message(&m);
    output.send_msg(m, true)
}

struct ExpectFinished {
    hs: HandshakeState,
    auth: ServerAuthentication,
    client_auth: Option<ClientAuthDetails>,
    ech: Ech,
    in_early_traffic: bool,
}

impl State<ClientSide> for ExpectFinished {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        let mut st = *self;
        let finished = require_handshake_msg!(
            input.message,
            HandshakeType::Finished,
            HandshakePayload::Finished
        )?;

        let proof = input.check_aligned_handshake()?;
        let handshake_hash = st.hs.transcript.current_hash();
        let expect_verify_data = st
            .hs
            .key_schedule
            .sign_server_finish(&handshake_hash, &proof);

        let fin = match ConstantTimeEq::ct_eq(expect_verify_data.as_ref(), finished.bytes()).into()
        {
            true => FinishedMessageVerified::assertion(),
            false => {
                return Err(PeerMisbehaved::IncorrectFinished.into());
            }
        };

        st.hs
            .transcript
            .add_message(&input.message);

        let hash_after_handshake = st.hs.transcript.current_hash();
        /* The EndOfEarlyData message to server is still encrypted with early data keys,
         * but appears in the transcript after the server Finished. */
        if st.in_early_traffic {
            emit_end_of_early_data_tls13(&mut st.hs.transcript, output)?;
            output.emit(Event::EarlyData(EarlyDataEvent::Finished));
            output
                .send()
                .set_encrypter(st.hs.key_schedule.handshake_encrypter());
        }

        let mut flight = HandshakeFlightTls13::new(&mut st.hs.transcript);

        /* Send our authentication/finished messages.  These are still encrypted
         * with our handshake keys. */
        if let Some(client_auth) = st.client_auth {
            match client_auth {
                ClientAuthDetails::Empty {
                    auth_context_tls13: auth_context,
                } => {
                    emit_certificate_tls13(&mut flight, None, auth_context);
                }
                ClientAuthDetails::Verify {
                    auth_context_tls13: auth_context,
                    ..
                } if st.ech.status == EchStatus::Rejected => {
                    // If ECH was offered, and rejected, we MUST respond with
                    // an empty certificate message.
                    emit_certificate_tls13(&mut flight, None, auth_context);
                }
                ClientAuthDetails::Verify {
                    credentials,
                    auth_context_tls13: auth_context,
                    compressor,
                } => {
                    if let Some(compressor) = compressor {
                        emit_compressed_certificate_tls13(
                            &mut flight,
                            &credentials,
                            auth_context,
                            compressor,
                            &st.hs.config,
                        );
                    } else {
                        emit_certificate_tls13(&mut flight, Some(&credentials), auth_context);
                    }
                    emit_certverify_tls13(&mut flight, credentials.signer)?;
                }
            }
        }

        let (key_schedule_pre_finished, verify_data) = st
            .hs
            .key_schedule
            .into_pre_finished_client_traffic(
                hash_after_handshake,
                flight.transcript.current_hash(),
                &*st.hs.config.key_log,
                &st.hs.randoms.client,
            );

        emit_finished_tls13(&mut flight, &verify_data);
        flight.finish(output)?;

        // Remember what KX group the server liked for next time.
        st.hs
            .config
            .resumption
            .store
            .set_kx_hint(st.hs.session_key.clone(), st.hs.kx_group);

        /* We're now sure this server supports TLS1.3.  But if we run out of TLS1.3 tickets
         * when connecting to it again, we definitely don't want to attempt a TLS1.2 resumption. */
        st.hs
            .config
            .resumption
            .store
            .remove_tls12_session(&st.hs.session_key);

        /* Now move to our application traffic keys. */
        let ClientTrafficSecrets {
            key_schedule,
            exporter,
            resumption,
            decrypter,
            encrypter,
            quic: quic_secrets,
        } = key_schedule_pre_finished.into_traffic(st.hs.transcript.current_hash());

        output
            .receive()
            .decrypt_state
            .set_record_decrypter(decrypter, &proof);
        output.send().set_encrypter(encrypter);

        if let (Some(quic), Some(update)) = (output.quic(), quic_secrets) {
            quic.traffic_secrets(update);
        }
        let (key_schedule_send, key_schedule_recv) = key_schedule.split();

        // Now that we've reached the end of the normal handshake we must enforce ECH acceptance by
        // sending an alert and returning an error (potentially with retry configs) if the server
        // did not accept our ECH offer. This must happen before the connection is made available
        // for application data, since the server has only been authenticated for the ECH config's
        // `public_name`.
        if st.ech.status == EchStatus::Rejected {
            return Err(RejectedEch {
                retry_configs: st.ech.retry_configs,
            }
            .into());
        }

        output.output(match &st.auth {
            ServerAuthentication::Identity { session_input, .. } => {
                OutputEvent::PeerIdentity(session_input.peer_identity.clone())
            }
            ServerAuthentication::ExternalPsk(psk) => OutputEvent::ExternalPsk(psk.clone()),
        });
        output.output(OutputEvent::Exporter(Box::new(exporter)));
        output
            .send()
            .update_key_schedule(Box::new(key_schedule_send));
        output.start_traffic();

        let is_quic = key_schedule_recv.is_quic();

        let st = ExpectTraffic {
            config: st.hs.config.clone(),
            session_storage: st.hs.config.resumption.store.clone(),
            session_key: st.hs.session_key,
            auth: st.auth,
            key_schedule_recv,
            resumption,
            counters: TrafficTemperCounters::default(),
            _fin_verified: fin,
        };

        Ok(match is_quic {
            true => Box::new(ExpectQuicTraffic(st)).into(),
            false => Box::new(st).into(),
        })
    }
}

impl From<Box<ExpectFinished>> for ClientState {
    fn from(value: Box<ExpectFinished>) -> Self {
        Self::Tls13(value)
    }
}

/// How the server proved its identity.
enum ServerAuthentication {
    /// With the certificate or raw public key in `session_input`, verified in
    /// this handshake or in the one being resumed.
    Identity {
        session_input: Tls13ClientSessionInput,
        _cert_verified: PeerVerified,
        _sig_verified: HandshakeSignatureValid,
    },
    /// By knowledge of an external PSK, from which the handshake keys are derived.
    ExternalPsk(Arc<ExternalPsk>),
}

impl ServerAuthentication {
    fn identity(
        session_input: Tls13ClientSessionInput,
        sig_verified: HandshakeSignatureValid,
    ) -> Self {
        Self::Identity {
            _cert_verified: session_input.peer_identity.as_marker(),
            session_input,
            _sig_verified: sig_verified,
        }
    }
}

struct HandshakeState {
    config: Arc<ClientConfig>,
    session_key: ClientSessionKey<'static>,
    randoms: ConnectionRandoms,
    transcript: HandshakeHash,
    key_schedule: KeyScheduleHandshake,
    kx_group: NamedGroup,
    sent_status_request: bool,
    alpn_protocol: Option<ApplicationProtocol<'static>>,
}

// -- Traffic transit state (TLS1.3) --
// In this state we can be sent tickets, key updates,
// and application data.
pub(super) struct ExpectTraffic {
    config: Arc<ClientConfig>,
    session_storage: Arc<dyn ClientSessionStore>,
    session_key: ClientSessionKey<'static>,
    auth: ServerAuthentication,
    key_schedule_recv: KeyScheduleTrafficReceive,
    resumption: KeyScheduleResumption,
    counters: TrafficTemperCounters,
    _fin_verified: FinishedMessageVerified,
}

impl ExpectTraffic {
    fn handle_new_ticket_impl(&self, nst: &NewSessionTicketPayloadTls13) -> Result<(), Error> {
        // RFC 9001 section 4.6.1: the only valid `max_early_data_size` is 0xffffffff.
        if self.key_schedule_recv.is_quic() {
            if let Some(sz) = nst.extensions.max_early_data_size {
                if sz != 0xffff_ffff {
                    return Err(PeerMisbehaved::InvalidMaxEarlyDataSize.into());
                }
            }
        }

        // RFC 9846 section 4.7.1: a zero `ticket_lifetime` means the ticket
        // should be discarded immediately.
        if nst.lifetime.is_zero() {
            return Ok(());
        }

        let ServerAuthentication::Identity { session_input, .. } = &self.auth else {
            debug!("Ignoring ticket from a handshake with an external PSK");
            return Ok(());
        };

        let secret = self
            .resumption
            .derive_ticket_psk(nst.nonce.bytes());

        let now = self.config.current_time()?;
        let value = Tls13Session::new(nst, session_input.clone(), secret.as_ref(), now);
        self.session_storage
            .insert_tls13_ticket(self.session_key.clone(), value);
        Ok(())
    }

    fn handle_new_ticket_tls13(
        &self,
        output: &mut dyn Output<'_>,
        nst: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        let received = &mut output.receive().tls13_tickets_received;
        *received = received.saturating_add(1);
        self.handle_new_ticket_impl(nst)
    }

    fn handle_key_update(
        &mut self,
        input: Input<'_>,
        output: &mut dyn Output<'_>,
        key_update_request: &KeyUpdateRequest,
    ) -> Result<(), Error> {
        if self.key_schedule_recv.is_quic() {
            return Err(PeerMisbehaved::KeyUpdateReceivedInQuicConnection.into());
        }

        // Mustn't be interleaved with other handshake messages.
        let proof = input.check_aligned_handshake()?;

        match *key_update_request {
            KeyUpdateRequest::UpdateNotRequested => output.send().note_key_update_response(),
            KeyUpdateRequest::UpdateRequested => output
                .send()
                .queue_requested_key_update()?,
            _ => return Err(InvalidMessage::InvalidKeyUpdate.into()),
        }

        // Update our read-side keys.
        self.key_schedule_recv
            .update_decrypter(output.receive(), &proof);
        Ok(())
    }
}

impl State<ClientSide> for ExpectTraffic {
    fn handle<'m>(
        mut self: Box<Self>,
        input: Input<'m>,
        output: &mut dyn Output<'m>,
    ) -> Result<ClientState, Error> {
        match input.message.payload {
            MessagePayload::ApplicationData(payload) => {
                self.counters.received_app_data();
                output.received_plaintext(DataKind::Traffic(payload));
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::NewSessionTicketTls13(new_ticket)),
                ..
            } => {
                self.counters
                    .received_handshake_message()?;
                self.handle_new_ticket_tls13(output, &new_ticket)?
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::KeyUpdate(key_update)),
                ..
            } => {
                self.counters
                    .received_handshake_message()?;
                self.handle_key_update(input, output, &key_update)?
            }
            payload => {
                return Err(inappropriate_handshake_message(
                    &payload,
                    &[ContentType::ApplicationData, ContentType::Handshake],
                    &[HandshakeType::NewSessionTicket, HandshakeType::KeyUpdate],
                ));
            }
        }

        Ok(self.into())
    }

    fn is_traffic(&self) -> bool {
        true
    }

    fn into_external_state(
        self: Box<Self>,
        send_keys: &Option<Box<KeyScheduleTrafficSend>>,
    ) -> Result<(PartiallyExtractedSecrets, Box<dyn KernelState + 'static>), Error> {
        if !self.config.enable_secret_extraction {
            return Err(ApiMisuse::SecretExtractionRequiresPriorOptIn.into());
        }
        let Some(send_keys) = send_keys else {
            return Err(Error::Unreachable(
                "send_keys required for TLS1.3 into_external_state",
            ));
        };
        Ok((
            PartiallyExtractedSecrets {
                tx: send_keys.extract()?,
                rx: self.key_schedule_recv.extract()?,
            },
            self,
        ))
    }
}

impl KernelState for ExpectTraffic {
    fn update_rx_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        self.key_schedule_recv
            .refresh_traffic_secret()
    }

    fn handle_new_session_ticket(
        &self,
        message: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        self.handle_new_ticket_impl(message)
    }
}

impl From<Box<ExpectTraffic>> for ClientState {
    fn from(value: Box<ExpectTraffic>) -> Self {
        Self::Tls13(value)
    }
}

pub(super) struct ExpectQuicTraffic(ExpectTraffic);

impl State<ClientSide> for ExpectQuicTraffic {
    fn handle(
        self: Box<Self>,
        Input { message, .. }: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ClientState, Error> {
        let nst = require_handshake_msg!(
            message,
            HandshakeType::NewSessionTicket,
            HandshakePayload::NewSessionTicketTls13
        )?;
        self.0
            .handle_new_ticket_tls13(output, nst)?;
        Ok(self.into())
    }

    fn is_traffic(&self) -> bool {
        true
    }

    fn into_external_state(
        self: Box<Self>,
        send_keys: &Option<Box<KeyScheduleTrafficSend>>,
    ) -> Result<(PartiallyExtractedSecrets, Box<dyn KernelState + 'static>), Error> {
        if !self.0.config.enable_secret_extraction {
            return Err(ApiMisuse::SecretExtractionRequiresPriorOptIn.into());
        }
        let Some(send_keys) = send_keys else {
            return Err(Error::Unreachable(
                "send_keys required for TLS1.3 into_external_state",
            ));
        };
        Ok((
            PartiallyExtractedSecrets {
                tx: send_keys.extract()?,
                rx: self.0.key_schedule_recv.extract()?,
            },
            self,
        ))
    }
}

impl KernelState for ExpectQuicTraffic {
    fn update_rx_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        Err(Error::Unreachable(
            "KeyUpdate is not supported for QUIC connections",
        ))
    }

    fn handle_new_session_ticket(&self, nst: &NewSessionTicketPayloadTls13) -> Result<(), Error> {
        self.0.handle_new_ticket_impl(nst)
    }
}

impl From<Box<ExpectQuicTraffic>> for ClientState {
    fn from(value: Box<ExpectQuicTraffic>) -> Self {
        Self::Tls13(value)
    }
}

struct Ech {
    status: EchStatus,
    retry_configs: Option<Vec<EchConfigPayload>>,
}

// Extensions we expect in plaintext in the ServerHello.
const ALLOWED_PLAINTEXT_EXTS: &[ExtensionType] = &[
    ExtensionType::KeyShare,
    ExtensionType::PreSharedKey,
    ExtensionType::SupportedVersions,
];
