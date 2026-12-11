use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

pub(crate) use client_hello::TLS13_HANDLER;
use pki_types::{DnsName, UnixTime};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::config::ServerConfig;
use super::hs::ServerState;
use super::{CommonServerSessionValue, ServerSessionKey, ServerSessionValue};
use crate::check::{inappropriate_handshake_message, inappropriate_message};
use crate::common_state::{Event, HandshakeFlightTls13, HandshakeKind, Output, OutputEvent, Side};
use crate::conn::kernel::KernelState;
use crate::conn::{
    ConnectionRandoms, DataKind, Input, SignSideHandshake, State, TrafficTemperCounters,
    VerifySidePeerIdentity,
};
use crate::crypto::cipher::Payload;
use crate::crypto::kx::NamedGroup;
use crate::crypto::{Identity, rand};
use crate::enums::{
    ApplicationProtocol, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::msgs::{
    CERTIFICATE_MAX_SIZE_LIMIT, CertificatePayloadTls13, Codec, HandshakeMessagePayload,
    HandshakePayload, KeyUpdateRequest, MAX_TICKET_LIFETIME, Message, MessagePayload,
    NewSessionTicketPayloadTls13, PresharedKeyIdentity, Reader, ServerTicketRequestHint,
    SizedPayload,
};
use crate::server::ServerSide;
use crate::suites::PartiallyExtractedSecrets;
use crate::sync::Arc;
use crate::tls13::key_schedule::{
    KeyScheduleResumption, KeyScheduleTrafficReceive, KeyScheduleTrafficSend,
    KeyScheduleTrafficWithClientFinishedPending,
};
use crate::tls13::{
    Tls13CipherSuite, construct_client_verify_message, construct_server_verify_message,
};
use crate::tracing::{debug, trace, warn};
use crate::verify::{
    ClientIdentity, FinishedMessageVerified, SignatureVerificationInput, VerifiedIdentity,
};
use crate::{ConnectionTrafficSecrets, compress};

mod client_hello {
    use super::*;
    use crate::common_state::Protocol;
    use crate::compress::CertCompressor;
    use crate::conn::Exporter;
    use crate::crypto::cipher::{EncodableVersion, Payload};
    use crate::crypto::kx::SupportedKxGroup;
    use crate::crypto::{SelectedCredential, SignatureScheme, Signer};
    use crate::enums::ApplicationProtocol;
    use crate::msgs::{
        CertificatePayloadTls13, CertificateRequestExtensions, CertificateRequestPayloadTls13,
        ChangeCipherSpecPayload, ClientTicketRequest, Compression, HandshakeAlignedProof,
        HelloRetryRequest, HelloRetryRequestExtensions, KeyShareEntry, PresharedKeyOffer,
        PskKeyExchangeModes, Random, ServerExtensions, ServerHelloPayload, ServerNamePayload,
        SessionId, SizedPayload,
    };
    use crate::quic;
    use crate::sealed::Sealed;
    use crate::server::Tls13ServerSessionValue;
    use crate::server::hs::{
        ClientHelloInput, ExpectClientHello, ServerHandler, Tls13Extensions,
        Tls13RetryableExtensions,
    };
    use crate::tls13::key_schedule::{
        EarlyTrafficDecrypter, KeyScheduleEarlyServer, KeyScheduleHandshake,
        KeySchedulePreHandshake, ServerHandshakeSecrets, ServerTrafficSecrets,
    };
    use crate::tls13::{Tls13ProtocolSuite, VerifyMessage};
    use crate::verify::DigitallySignedStruct;

    pub(crate) static TLS13_HANDLER: &'static dyn ServerHandler<Tls13CipherSuite> = &Handler;

    #[derive(Debug)]
    struct Handler;

    impl ServerHandler<Tls13CipherSuite> for Handler {
        fn handle_client_hello(
            &self,
            suite: &'static Tls13CipherSuite,
            kx_group: &'static dyn SupportedKxGroup,
            credential: SelectedCredential,
            input: ClientHelloInput<'_>,
            st: ExpectClientHello,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            let randoms = st.randoms(&input)?;

            let cert_compressor = input
                .client_hello
                .certificate_compression_algorithms
                .as_ref()
                .and_then(|offered|
                    // prefer server order when choosing a compression: the client's
                    // extension here does not denote any preference.
                    st.config
                        .cert_compressors
                        .iter()
                        .find(|compressor| offered.contains(&compressor.algorithm()))
                        .copied());

            let extensions = Tls13Extensions::new(
                input.client_hello,
                st.extra_exts,
                credential.identity.certificate_type(),
                output,
                &st.config,
            )?;

            let first = FirstClientHello {
                suite,
                kx_group,
                credential,
                extensions,
                cert_compressor,
                psk_modes: input.client_hello.preshared_key_modes,
                ticket_request: input.client_hello.ticket_request,
                randoms,
                session_id: input.client_hello.session_id,
                offered_psk: input
                    .client_hello
                    .preshared_key_offer
                    .is_some(),
            };

            let transcript = st
                .transcript
                .start_hash(suite.common.hash_provider);
            let context = ServerContext {
                config: st.config,
                protocol: st.protocol,
                sni: st.sni,
                resumption_data: st.resumption_data,
            };

            let hello = RetryableClientHello::new(input, context.protocol)?;
            first.continue_client_hello(hello, transcript, context, false, output)
        }
    }

    impl Sealed for Handler {}

    /// Server state carried over from [`ExpectClientHello`] into the TLS 1.3 handshake.
    struct ServerContext {
        config: Arc<ServerConfig>,
        protocol: Protocol,
        sni: Option<DnsName<'static>>,
        resumption_data: Vec<u8>,
    }

    /// `ClientHello` elements that can be varied by a `HelloRetryRequest`.
    struct RetryableClientHello<'a> {
        key_shares: &'a [KeyShareEntry],
        preshared_key_offer: Option<&'a PresharedKeyOffer>,
        early_data_requested: bool,

        message: &'a Message<'a>,
        proof: HandshakeAlignedProof,
    }

    impl<'a> RetryableClientHello<'a> {
        fn new(input: ClientHelloInput<'a>, protocol: Protocol) -> Result<Self, Error> {
            let hello = input.client_hello;

            if hello.compression_methods.len() != 1 {
                return Err(PeerMisbehaved::OfferedIncorrectCompressions.into());
            }

            // RFC 9001 section 8.4: QUIC servers should reject a non-empty legacy_session_id
            if protocol.is_quic() && !hello.session_id.is_empty() {
                return Err(PeerMisbehaved::NonEmptySessionIdInQuic.into());
            }

            if hello.has_certificate_compression_extension_with_duplicates() {
                return Err(PeerMisbehaved::OfferedDuplicateCertificateCompressions.into());
            }

            let key_shares = hello
                .key_shares
                .as_deref()
                .ok_or(PeerIncompatible::KeyShareExtensionRequired)?;

            if hello.has_keyshare_extension_with_duplicates() {
                return Err(PeerMisbehaved::OfferedDuplicateKeyShares.into());
            }

            Ok(Self {
                key_shares,
                preshared_key_offer: hello.preshared_key_offer.as_ref(),
                early_data_requested: hello.early_data_request.is_some(),
                message: input.message,
                proof: input.proof,
            })
        }
    }

    /// Awaiting the `ClientHello` sent in response to our HelloRetryRequest.
    ///
    /// Only the fields in [`RetryableClientHello`] are taken from it; everything
    /// else was decided from the first `ClientHello`.
    pub(super) struct ExpectRetriedClientHello {
        first: FirstClientHello,
        context: ServerContext,
        transcript: HandshakeHash,
    }

    impl State<ServerSide> for ExpectRetriedClientHello {
        fn handle<'m>(
            self: Box<Self>,
            input: Input<'m>,
            output: &mut dyn Output<'m>,
        ) -> Result<ServerState, Error> {
            let Self {
                first,
                context,
                transcript,
            } = *self;
            let input = ClientHelloInput::from_input(&input)?;

            if !input
                .client_hello
                .supported_versions
                .is_some_and(|versions| versions.tls13)
            {
                return Err(PeerIncompatible::SupportedVersionsExtensionRequired.into());
            }

            let sni = input
                .client_hello
                .server_name
                .as_ref()
                .and_then(ServerNamePayload::to_dns_name_normalized);
            if context.sni != sni {
                return Err(PeerMisbehaved::ServerNameDifferedOnRetry.into());
            }

            // RFC 9846 section 4.2.4: the server must negotiate the same cipher suite it
            // named in its HelloRetryRequest
            if !input
                .client_hello
                .cipher_suites
                .contains(&first.suite.common.suite)
            {
                return Err(PeerMisbehaved::CipherSuiteDifferedOnRetry.into());
            }

            let retry = RetryableClientHello::new(input, context.protocol)?;

            // EarlyData extension is illegal in second ClientHello
            if retry.early_data_requested {
                return Err(PeerMisbehaved::EarlyDataAttemptedInSecondClientHello.into());
            }

            // RFC 9846 section 4.2.2 allows the second ClientHello to update a PreSharedKey
            // offer (binders, incompatible PSKs), but not to withdraw it altogether
            if first.offered_psk && retry.preshared_key_offer.is_none() {
                return Err(PeerMisbehaved::MissingPskExtensionInSecondClientHello.into());
            }

            first.continue_client_hello(retry, transcript, context, true, output)
        }
    }

    impl From<Box<ExpectRetriedClientHello>> for ServerState {
        fn from(value: Box<ExpectRetriedClientHello>) -> Self {
            Self::Tls13(value)
        }
    }

    /// Everything the server decides from the first `ClientHello`.
    ///
    /// If a HelloRetryRequest is sent, this is retained in [`ExpectRetriedClientHello`]
    /// and the second `ClientHello` only contributes a [`RetryableClientHello`].
    struct FirstClientHello {
        suite: &'static Tls13CipherSuite,
        kx_group: &'static dyn SupportedKxGroup,
        credential: SelectedCredential,
        extensions: Tls13Extensions,
        cert_compressor: Option<&'static dyn CertCompressor>,
        psk_modes: Option<PskKeyExchangeModes>,
        ticket_request: Option<ClientTicketRequest>,
        randoms: ConnectionRandoms,
        session_id: SessionId,
        offered_psk: bool,
    }

    impl FirstClientHello {
        fn continue_client_hello(
            self,
            hello: RetryableClientHello<'_>,
            mut transcript: HandshakeHash,
            cx: ServerContext,
            retried: bool,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            // See if there is a KeyShare for the selected kx group.
            let chosen_share = hello
                .key_shares
                .iter()
                .find(|share| share.group == self.kx_group.name());

            let Some(chosen_share) = chosen_share else {
                // We don't have a suitable key share.  Send a HelloRetryRequest
                // for the mutually_preferred_group.
                transcript.add_message(hello.message);

                if retried {
                    return Err(PeerMisbehaved::RefusedToFollowHelloRetryRequest.into());
                }

                emit_hello_retry_request(
                    &mut transcript,
                    self.suite,
                    self.session_id,
                    output,
                    self.kx_group.name(),
                )?;
                if !cx.protocol.is_quic() {
                    emit_fake_ccs(output)?;
                }

                let skip_early_data = max_early_data_size(cx.config.max_early_data_size);

                let next = Box::new(ExpectRetriedClientHello {
                    first: self,
                    context: cx,
                    transcript,
                });
                return if hello.early_data_requested {
                    Ok(Box::new(ExpectAndSkipRejectedEarlyData {
                        skip_data_left: skip_early_data,
                        next,
                    })
                    .into())
                } else {
                    Ok(next.into())
                };
            };

            let suite = match cx.protocol {
                Protocol::Tcp => Tls13ProtocolSuite::Tcp(self.suite),
                Protocol::Quic(_) => Tls13ProtocolSuite::Quic(quic::Suite::try_from(self.suite)?),
            };

            let mut resuming = handle_psk_offer(
                hello.preshared_key_offer,
                self.psk_modes,
                hello.message,
                &transcript,
                cx.sni.as_ref(),
                suite,
                &cx.config,
            )?;

            let send_tickets;
            if !self
                .psk_modes
                .map(|offer| offer.psk_dhe)
                .unwrap_or_default()
            {
                debug!("Client unwilling to resume, PSK_DHE_KE not offered");
                send_tickets = 0;
                resuming = None;
            } else {
                send_tickets = cx
                    .config
                    .send_tls13_tickets
                    .resolve(self.ticket_request.as_ref(), resuming.is_some());
            }

            if let Some(PskAcceptance { session, .. }) = &resuming {
                output.emit(Event::ResumptionData(
                    session
                        .common
                        .application_data
                        .bytes()
                        .to_vec(),
                ));
            }

            let full_handshake = resuming.is_none();
            transcript.add_message(hello.message);
            let (key_schedule, early_exporter) = emit_server_hello(
                &mut transcript,
                &self.randoms,
                suite,
                output,
                &self.session_id,
                (chosen_share, self.kx_group),
                resuming.as_ref(),
                &hello.proof,
                &cx.config,
            )?;
            if !retried && !cx.protocol.is_quic() {
                emit_fake_ccs(output)?;
            }

            output.output(OutputEvent::HandshakeKind(
                match (full_handshake, retried) {
                    (true, true) => HandshakeKind::FullWithHelloRetryRequest,
                    (true, false) => HandshakeKind::Full,
                    (false, true) => HandshakeKind::ResumedWithHelloRetryRequest,
                    (false, false) => HandshakeKind::Resumed,
                },
            ));

            let doing_early_data = decide_if_early_data_allowed(
                output,
                hello.early_data_requested,
                resuming.as_ref(),
                early_exporter,
                self.extensions.common.alpn_protocol(),
                suite.suite(),
                &cx.config,
            );

            let retryable = Tls13RetryableExtensions {
                resuming: !full_handshake,
                early_data_ack: matches!(doing_early_data, EarlyDataDecision::Accepted { .. }),
                ticket_request: self
                    .ticket_request
                    .is_some()
                    .then(|| ServerTicketRequestHint {
                        expected_count: Ord::min(send_tickets, u8::MAX as usize) as u8,
                    }),
            };

            let alpn_protocol = self
                .extensions
                .common
                .alpn_protocol()
                .cloned();
            let expected_certificate_type = self.extensions.certificate_types.client;
            let credential = self.credential;
            let ocsp_requested = self.extensions.common.ocsp_requested;
            let extensions = HandshakeMessagePayload(HandshakePayload::EncryptedExtensions(
                self.extensions
                    .into_response(retryable, output),
            ));

            // The flight is only created once nothing more is awaited, so the transcript
            // only ever covers messages that are being sent.  What `CertificateVerify`
            // signs is worked out from the messages that precede it, without adding
            // them to the transcript.
            let (full, message) = if full_handshake {
                let certificate_request = prepare_certificate_req_tls13(&cx.config);
                let certificate = ServerCertificate::new(
                    &cx.config,
                    &credential,
                    ocsp_requested,
                    self.cert_compressor,
                );

                let mut preceding = Vec::new();
                extensions.encode(&mut preceding);
                if let Some(creq) = &certificate_request {
                    creq.encode(&mut preceding);
                }
                certificate
                    .message()
                    .encode(&mut preceding);
                let message = construct_server_verify_message(&transcript.hash_given(&preceding));

                (
                    Some(FullHandshake {
                        certificate_request,
                        certificate,
                    }),
                    Some(message),
                )
            } else {
                (None, None)
            };

            let flight = ServerFlight {
                extensions,
                doing_client_auth: full
                    .as_ref()
                    .is_some_and(|full| full.certificate_request.is_some()),
                full,
                config: cx.config,
                transcript,
                protocol: cx.protocol,
                suite: suite.suite(),
                alpn_protocol,
                sni: cx.sni,
                resumption_data: cx.resumption_data,
                send_tickets,
                key_schedule,
                randoms: self.randoms,
                proof: hello.proof,
                early_data: doing_early_data,
                client_certificate_type: expected_certificate_type,
                peer_identity: resuming.and_then(|psk| psk.session.common.peer_identity),
            };

            let Some(message) = message else {
                return flight.finish(None, output);
            };

            Ok(Box::new(AwaitServerSignature {
                flight,
                identity: credential.identity,
                message,
                scheme: credential.signer.scheme(),
                signer: Some(credential.signer),
            })
            .into())
        }
    }

    /// The server's `CertificateVerify` signature is needed to finish the first flight.
    struct AwaitServerSignature {
        flight: ServerFlight,
        identity: Arc<Identity<'static>>,
        message: VerifyMessage,
        scheme: SignatureScheme,
        signer: Option<Box<dyn Signer>>,
    }

    impl SignSideHandshake<ServerSide> for AwaitServerSignature {
        fn identity(&self) -> &Identity<'static> {
            &self.identity
        }

        fn message(&self) -> &[u8] {
            self.message.as_ref()
        }

        fn scheme(&self) -> SignatureScheme {
            self.scheme
        }

        fn sign_with_config(&mut self) -> Result<Vec<u8>, Error> {
            self.signer
                .take()
                .ok_or(Error::Unreachable("signer already used"))?
                .sign(self.message.as_ref())
        }

        fn continue_with(
            self: Box<Self>,
            signature: Vec<u8>,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            self.flight.finish(
                Some(ServerSignature {
                    message: self.message,
                    scheme: self.scheme,
                    value: signature,
                }),
                output,
            )
        }
    }

    impl From<Box<AwaitServerSignature>> for ServerState {
        fn from(value: Box<AwaitServerSignature>) -> Self {
            Self::SignHandshake(value as Box<dyn SignSideHandshake<ServerSide>>)
        }
    }

    /// The server's first flight, which is sent once the signature it needs is available.
    struct ServerFlight {
        extensions: HandshakeMessagePayload<'static>,
        full: Option<FullHandshake>,
        doing_client_auth: bool,
        config: Arc<ServerConfig>,
        transcript: HandshakeHash,
        protocol: Protocol,
        suite: &'static Tls13CipherSuite,
        alpn_protocol: Option<ApplicationProtocol<'static>>,
        sni: Option<DnsName<'static>>,
        resumption_data: Vec<u8>,
        send_tickets: usize,
        key_schedule: KeyScheduleHandshake,
        randoms: ConnectionRandoms,
        proof: HandshakeAlignedProof,
        early_data: EarlyDataDecision,
        client_certificate_type: CertificateType,
        peer_identity: Option<VerifiedIdentity<'static>>,
    }

    impl ServerFlight {
        fn finish(
            self,
            signature: Option<ServerSignature>,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            let Self {
                extensions,
                full,
                doing_client_auth,
                config,
                mut transcript,
                protocol,
                suite,
                alpn_protocol,
                sni,
                resumption_data,
                send_tickets,
                key_schedule,
                randoms,
                proof,
                early_data,
                client_certificate_type,
                peer_identity,
            } = self;

            let mut flight = HandshakeFlightTls13::new(&mut transcript);
            emit_encrypted_extensions(&mut flight, extensions);
            match (full, signature) {
                (Some(full), Some(signature)) => {
                    if let Some(creq) = full.certificate_request {
                        emit_certificate_req_tls13(&mut flight, creq);
                    }
                    emit_certificate_tls13(&mut flight, &full.certificate);

                    debug_assert_eq!(
                        construct_server_verify_message(&flight.transcript.current_hash()).as_ref(),
                        signature.message.as_ref(),
                        "transcript differs from the one that was signed"
                    );
                    emit_certificate_verify_tls13(&mut flight, signature.scheme, signature.value);
                }
                (None, None) => {}
                _ => return Err(Error::Unreachable("signature does not match handshake")),
            }

            // If we're not doing early data, then the next messages we receive
            // are encrypted with the handshake keys.
            let early_data_max_length = match early_data {
                EarlyDataDecision::Disabled => {
                    key_schedule.set_handshake_decrypter(None, output.receive(), &proof);
                    None
                }
                EarlyDataDecision::RequestedButRejected => {
                    debug!(
                        "Client requested early_data, but not accepted: switching to handshake keys with trial decryption"
                    );
                    key_schedule.set_handshake_decrypter(
                        Some(max_early_data_size(config.max_early_data_size)),
                        output.receive(),
                        &proof,
                    );
                    None
                }
                EarlyDataDecision::Accepted {
                    max_length,
                    early_exporter,
                } => {
                    output.output(OutputEvent::EarlyExporter(early_exporter));
                    Some(max_length)
                }
            };

            let key_schedule_traffic =
                emit_finished_tls13(flight, &randoms, output, key_schedule, &config, &proof)?;

            if !doing_client_auth && config.send_half_rtt_data {
                // Application data can be sent immediately after Finished, in one
                // flight.  However, if client auth is enabled, we don't want to send
                // application data to an unauthenticated peer.
                output.send().start_traffic();
            }

            let hs = HandshakeState {
                config,
                transcript,
                suite,
                alpn_protocol,
                sni,
                resumption_data,
                send_tickets,
            };

            if doing_client_auth {
                if hs.config.cert_decompressors.is_empty() {
                    Ok(Box::new(ExpectCertificate {
                        hs,
                        key_schedule: key_schedule_traffic,
                        expected_certificate_type: client_certificate_type,
                    })
                    .into())
                } else {
                    Ok(Box::new(ExpectCertificateOrCompressedCertificate {
                        hs,
                        key_schedule: key_schedule_traffic,
                        expected_certificate_type: client_certificate_type,
                    })
                    .into())
                }
            } else if let (Some(max_length), false) = (early_data_max_length, protocol.is_quic()) {
                // Not used for QUIC: RFC 9001 §8.3: Clients MUST NOT send the EndOfEarlyData
                // message. A server MUST treat receipt of a CRYPTO frame in a 0-RTT packet as a
                // connection error of type PROTOCOL_VIOLATION.
                Ok(Box::new(ExpectEarlyData {
                    hs,
                    key_schedule: key_schedule_traffic,
                    peer_identity,
                    remaining_length: max_length as usize,
                })
                .into())
            } else {
                Ok(Box::new(ExpectFinished {
                    hs,
                    key_schedule: key_schedule_traffic,
                    peer_identity,
                })
                .into())
            }
        }
    }

    /// The messages of a full handshake that follow `EncryptedExtensions`, up to and
    /// including the one that needs the signature.
    struct FullHandshake {
        certificate_request: Option<HandshakeMessagePayload<'static>>,
        certificate: ServerCertificate,
    }

    struct ServerSignature {
        message: VerifyMessage,
        scheme: SignatureScheme,
        value: Vec<u8>,
    }

    /// The server's `Certificate` or `CompressedCertificate`, prepared so that any
    /// compression is done once.
    struct ServerCertificate {
        identity: Arc<Identity<'static>>,
        ocsp: Option<Arc<[u8]>>,
        compressed: Option<Arc<compress::CompressionCacheEntry>>,
    }

    impl ServerCertificate {
        fn new(
            config: &ServerConfig,
            credential: &SelectedCredential,
            ocsp_requested: bool,
            cert_compressor: Option<&'static dyn CertCompressor>,
        ) -> Self {
            let mut this = Self {
                identity: credential.identity.clone(),
                ocsp: credential
                    .ocsp
                    .clone()
                    .filter(|_| ocsp_requested),
                compressed: None,
            };

            if let Some(compressor) = cert_compressor {
                this.compressed = config
                    .cert_compression_cache
                    .compression_for(compressor, &this.payload())
                    .ok();
            }

            this
        }

        fn payload(&self) -> CertificatePayloadTls13<'_> {
            CertificatePayloadTls13::new(self.identity.as_certificates(), self.ocsp.as_deref())
        }

        fn message(&self) -> HandshakeMessagePayload<'_> {
            HandshakeMessagePayload(match &self.compressed {
                Some(entry) => {
                    HandshakePayload::CompressedCertificate(entry.compressed_cert_payload())
                }
                None => HandshakePayload::CertificateTls13(self.payload()),
            })
        }
    }

    pub(super) enum EarlyDataDecision {
        Disabled,
        RequestedButRejected,
        Accepted {
            max_length: u32,
            early_exporter: Box<dyn Exporter>,
        },
    }

    fn max_early_data_size(configured: u32) -> usize {
        if configured != 0 {
            configured as usize
        } else {
            // The relevant max_early_data_size may in fact be unknowable: if
            // we (the server) have turned off early_data but the client has
            // a stale ticket from when we allowed early_data: we'll naturally
            // reject early_data but need an upper bound on the amount of data
            // to drop.
            //
            // Use a single maximum-sized message.
            16384
        }
    }

    pub(super) struct PskAcceptance {
        index: usize,
        session: Tls13ServerSessionValue<'static>,
    }

    fn handle_psk_offer(
        psk_offer: Option<&PresharedKeyOffer>,
        psk_modes: Option<PskKeyExchangeModes>,
        client_hello: &Message<'_>,
        transcript: &HandshakeHash,
        sni: Option<&DnsName<'_>>,
        suite: Tls13ProtocolSuite,
        config: &ServerConfig,
    ) -> Result<Option<PskAcceptance>, Error> {
        let Some(psk_offer) = psk_offer else {
            return Ok(None);
        };

        // "A client MUST provide a "psk_key_exchange_modes" extension if it
        //  offers a "pre_shared_key" extension. If clients offer
        //  "pre_shared_key" without a "psk_key_exchange_modes" extension,
        //  servers MUST abort the handshake." - RFC 9846 section 4.3.9
        if psk_modes.is_none() {
            return Err(PeerMisbehaved::MissingPskModesExtension.into());
        }

        if psk_offer.binders.is_empty() {
            return Err(PeerMisbehaved::MissingBinderInPskExtension.into());
        }

        if psk_offer.binders.len() != psk_offer.identities.len() {
            return Err(PeerMisbehaved::PskExtensionWithMismatchedIdsAndBinders.into());
        }

        let now = config.current_time()?;
        for (index, psk_id) in psk_offer.identities.iter().enumerate() {
            if psk_id.identity.bytes().len() > NewSessionTicketPayloadTls13::MAX_TICKET_LEN {
                continue;
            }

            let Some(mut session) = Tls13ServerSessionValue::from_ticket(psk_id, now, config)
            else {
                continue;
            };

            session.set_freshness(psk_id.obfuscated_ticket_age, now);
            if !session.common.can_resume(
                suite.suite().common.suite,
                sni,
                config.verifier.client_auth_mandatory(),
            ) {
                continue;
            }

            if !check_binder(
                transcript,
                &KeyScheduleEarlyServer::new(suite, session.secret.bytes())?,
                client_hello,
                psk_offer.binders[index].as_ref(),
            ) {
                return Err(PeerMisbehaved::IncorrectBinder.into());
            }

            return Ok(Some(PskAcceptance {
                index,
                session: session.into_owned(),
            }));
        }

        Ok(None)
    }

    fn check_binder(
        transcript: &HandshakeHash,
        key_schedule: &KeyScheduleEarlyServer,
        client_hello: &Message<'_>,
        binder: &[u8],
    ) -> bool {
        let binder_plaintext = match &client_hello.payload {
            MessagePayload::Handshake { parsed, encoded } => &encoded.bytes()[..encoded
                .bytes()
                .len()
                .saturating_sub(parsed.total_binder_length())],
            _ => unreachable!(),
        };

        let handshake_hash = transcript.hash_given(binder_plaintext);

        let real_binder =
            key_schedule.resumption_psk_binder_key_and_sign_verify_data(&handshake_hash);

        ConstantTimeEq::ct_eq(real_binder.as_ref(), binder).into()
    }

    fn emit_server_hello(
        transcript: &mut HandshakeHash,
        randoms: &ConnectionRandoms,
        suite: Tls13ProtocolSuite,
        output: &mut dyn Output<'_>,
        session_id: &SessionId,
        share_and_kxgroup: (&KeyShareEntry, &'static dyn SupportedKxGroup),
        resuming: Option<&PskAcceptance>,
        proof: &HandshakeAlignedProof,
        config: &ServerConfig,
    ) -> Result<(KeyScheduleHandshake, Option<Box<dyn Exporter>>), Error> {
        // Prepare key exchange; the caller already found the matching SupportedKxGroup
        let (share, kxgroup) = share_and_kxgroup;
        debug_assert_eq!(kxgroup.name(), share.group);
        let ckx = kxgroup.start_and_complete(share.payload.bytes())?;
        output.output(OutputEvent::KeyExchangeGroup(kxgroup));

        let preshared_key = resuming.map(|r| r.index as u16);

        let extensions = Box::new(ServerExtensions {
            key_share: Some(KeyShareEntry::new(ckx.group, ckx.pub_key)),
            preshared_key,
            selected_version: Some(ProtocolVersion::TLSv1_3),
            ..Default::default()
        });

        let sh = Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::ServerHello(ServerHelloPayload {
                    legacy_version: ProtocolVersion::TLSv1_2,
                    random: Random::from(randoms.server),
                    session_id: *session_id,
                    cipher_suite: suite.suite().common.suite,
                    compression_method: Compression::Null,
                    extensions,
                }),
            )),
        };

        let client_hello_hash = transcript.hash_given(&[]);

        trace!("sending server hello {sh:?}");
        transcript.add_message(&sh);
        output.send_msg(sh, false)?;

        // Start key schedule
        let mut early_exporter = None;
        let key_schedule_pre_handshake = if let Some(PskAcceptance { session, .. }) = resuming {
            let early_key_schedule = KeyScheduleEarlyServer::new(suite, session.secret.bytes())?;
            let EarlyTrafficDecrypter { decrypter, secret } = early_key_schedule
                .client_early_traffic_secret(&client_hello_hash, &*config.key_log, &randoms.client);

            if let Some(quic) = output.quic() {
                // If 0-RTT should be rejected, this will be clobbered by
                // `decide_if_early_data_allowed` before the application can see.
                quic.early_secret(Some(secret));
            }

            output
                .receive()
                .decrypt_state
                .set_record_decrypter(decrypter, proof);

            if config.max_early_data_size > 0 {
                early_exporter = Some(early_key_schedule.early_exporter(
                    &client_hello_hash,
                    &*config.key_log,
                    &randoms.client,
                ));
            }

            KeySchedulePreHandshake::from(early_key_schedule)
        } else {
            KeySchedulePreHandshake::new(Side::Server, suite)?
        };

        // Do key exchange
        let key_schedule = key_schedule_pre_handshake.into_handshake(ckx.secret);

        let handshake_hash = transcript.current_hash();
        let ServerHandshakeSecrets {
            key_schedule,
            encrypter,
            quic: quic_secrets,
        } = key_schedule.derive_server_handshake_secrets(
            handshake_hash,
            &*config.key_log,
            &randoms.client,
        );

        if let (Some(quic), Some(update)) = (output.quic(), quic_secrets) {
            quic.handshake_secrets(update);
        }

        output.send().set_encrypter(encrypter);

        Ok((key_schedule, early_exporter))
    }

    fn emit_fake_ccs(output: &mut dyn Output<'_>) -> Result<(), Error> {
        let m = Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_3),
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
        };
        output.send_msg(m, false)
    }

    fn emit_hello_retry_request(
        transcript: &mut HandshakeHash,
        suite: &'static Tls13CipherSuite,
        session_id: SessionId,
        output: &mut dyn Output<'_>,
        group: NamedGroup,
    ) -> Result<(), Error> {
        let req = HelloRetryRequest {
            legacy_version: ProtocolVersion::TLSv1_2,
            session_id,
            cipher_suite: suite.common.suite,
            extensions: HelloRetryRequestExtensions {
                key_share: Some(group),
                supported_versions: Some(ProtocolVersion::TLSv1_3),
                ..Default::default()
            },
        };

        let m = Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            payload: MessagePayload::handshake(HandshakeMessagePayload(
                HandshakePayload::HelloRetryRequest(req),
            )),
        };

        trace!("Requesting retry {m:?}");
        transcript.rollup_for_hrr();
        transcript.add_message(&m);
        output.send_msg(m, false)
    }

    fn decide_if_early_data_allowed(
        output: &mut dyn Output<'_>,
        early_data_requested: bool,
        resuming: Option<&PskAcceptance>,
        early_exporter: Option<Box<dyn Exporter>>,
        chosen_alpn_protocol: Option<&ApplicationProtocol<'_>>,
        suite: &'static Tls13CipherSuite,
        config: &ServerConfig,
    ) -> EarlyDataDecision {
        let rejected_or_disabled = match early_data_requested {
            true => EarlyDataDecision::RequestedButRejected,
            false => EarlyDataDecision::Disabled,
        };

        let Some(accept) = resuming else {
            // never any early data if not resuming.
            return rejected_or_disabled;
        };

        /* Non-zero max_early_data_size controls whether early_data is allowed at all.
         * We also require stateful resumption. */
        let early_data_configured = config.max_early_data_size > 0 && config.ticketer.is_none();

        /* "For PSKs provisioned via NewSessionTicket, a server MUST validate
         *  that the ticket age for the selected PSK identity (computed by
         *  subtracting ticket_age_add from PskIdentity.obfuscated_ticket_age
         *  modulo 2^32) is within a small tolerance of the time since the ticket
         *  was issued (see Section 8)." -- this is implemented in ServerSessionValue::set_freshness()
         *  and related.
         *
         * "In order to accept early data, the server [...] MUST verify that the
         *  following values are the same as those associated with the
         *  selected PSK:
         *
         *  - The TLS version number
         *  - The selected cipher suite
         *  - The selected ALPN [RFC 7301] protocol, if any"
         *
         * "In order to accept early data, the server MUST have accepted a PSK
         *  cipher suite and selected the first key offered in the client's
         *  "pre_shared_key" extension."
         *
         * (RFC 9846, section 4.3.10) */
        let early_data_possible = early_data_requested
            && accept.index == 0
            && accept.session.is_fresh()
            && accept.session.common.cipher_suite == suite.common.suite
            && accept.session.common.alpn.as_ref() == chosen_alpn_protocol;

        match early_exporter {
            Some(early_exporter) if early_data_configured && early_data_possible => {
                EarlyDataDecision::Accepted {
                    max_length: config.max_early_data_size,
                    early_exporter,
                }
            }
            _ => {
                if let Some(quic) = output.quic() {
                    quic.early_secret(None);
                }

                rejected_or_disabled
            }
        }
    }

    fn emit_encrypted_extensions(
        flight: &mut HandshakeFlightTls13<'_>,
        ee: HandshakeMessagePayload<'_>,
    ) {
        trace!("sending encrypted extensions {ee:?}");
        flight.add(ee);
    }

    fn prepare_certificate_req_tls13(
        config: &ServerConfig,
    ) -> Option<HandshakeMessagePayload<'static>> {
        if !config.verifier.offer_client_auth() {
            return None;
        }

        let cr = CertificateRequestPayloadTls13 {
            context: SizedPayload::from(Payload::Borrowed(&[])),
            extensions: CertificateRequestExtensions {
                signature_algorithms: Some(
                    config
                        .verifier
                        .supported_verify_schemes(),
                ),
                authority_names: match config
                    .verifier
                    .root_hint_subjects()
                    .as_ref()
                {
                    [] => None,
                    authorities => Some(authorities.to_vec()),
                },
                certificate_compression_algorithms: match config.cert_decompressors.as_slice() {
                    &[] => None,
                    decomps => Some(
                        decomps
                            .iter()
                            .map(|decomp| decomp.algorithm())
                            .collect(),
                    ),
                },
            },
        };

        Some(HandshakeMessagePayload(
            HandshakePayload::CertificateRequestTls13(cr),
        ))
    }

    fn emit_certificate_req_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        creq: HandshakeMessagePayload<'_>,
    ) {
        trace!("Sending CertificateRequest {creq:?}");
        flight.add(creq);
    }

    fn emit_certificate_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        certificate: &ServerCertificate,
    ) {
        let cert = certificate.message();
        trace!("sending certificate {cert:?}");
        flight.add(cert);
    }

    fn emit_certificate_verify_tls13(
        flight: &mut HandshakeFlightTls13<'_>,
        scheme: SignatureScheme,
        signature: Vec<u8>,
    ) {
        let cv = DigitallySignedStruct::new(scheme, signature);

        let cv = HandshakeMessagePayload(HandshakePayload::CertificateVerify(cv));

        trace!("sending certificate-verify {cv:?}");
        flight.add(cv);
    }

    fn emit_finished_tls13(
        mut flight: HandshakeFlightTls13<'_>,
        randoms: &ConnectionRandoms,
        output: &mut dyn Output<'_>,
        key_schedule: KeyScheduleHandshake,
        config: &ServerConfig,
        proof: &HandshakeAlignedProof,
    ) -> Result<KeyScheduleTrafficWithClientFinishedPending, Error> {
        let handshake_hash = flight.transcript.current_hash();
        let verify_data = key_schedule.sign_server_finish(&handshake_hash, proof);
        let verify_data_payload = Payload::new(verify_data.as_ref());

        let fin = HandshakeMessagePayload(HandshakePayload::Finished(verify_data_payload));

        trace!("sending finished {fin:?}");
        flight.add(fin);
        let hash_at_server_fin = flight.transcript.current_hash();
        flight.finish(output)?;

        // Now move to application data keys.  Read key change is deferred until
        // the Finish message is received & validated.
        let ServerTrafficSecrets {
            key_schedule,
            encrypter,
            quic: quic_secrets,
        } = key_schedule.into_traffic_with_client_finished_pending(
            hash_at_server_fin,
            &*config.key_log,
            &randoms.client,
        );

        output.send().set_encrypter(encrypter);

        if let (Some(quic), Some(update)) = (output.quic(), quic_secrets) {
            quic.traffic_secrets(update);
        }

        Ok(key_schedule)
    }
}

struct ExpectAndSkipRejectedEarlyData {
    skip_data_left: usize,
    next: Box<client_hello::ExpectRetriedClientHello>,
}

impl State<ServerSide> for ExpectAndSkipRejectedEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        input: Input<'m>,
        output: &mut dyn Output<'m>,
    ) -> Result<ServerState, Error> {
        /* "The server then ignores early data by skipping all records with an external
         *  content type of "application_data" (indicating that they are encrypted),
         *  up to the configured max_early_data_size."
         * (RFC 9846, section 4.3.10) */
        if let MessagePayload::ApplicationData(skip_data) = &input.message.payload {
            if skip_data.bytes().len() <= self.skip_data_left {
                self.skip_data_left -= skip_data.bytes().len();
                return Ok(self.into());
            }
        }

        self.next.handle(input, output)
    }
}

impl From<Box<ExpectAndSkipRejectedEarlyData>> for ServerState {
    fn from(value: Box<ExpectAndSkipRejectedEarlyData>) -> Self {
        Self::Tls13(value)
    }
}

struct ExpectCertificateOrCompressedCertificate {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    expected_certificate_type: CertificateType,
}

impl State<ServerSide> for ExpectCertificateOrCompressedCertificate {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        match input.message.payload {
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CertificateTls13(..)),
                ..
            } => ExpectCertificate {
                hs: self.hs,
                key_schedule: self.key_schedule,
                expected_certificate_type: self.expected_certificate_type,
            }
            .handle_input(input),

            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::CompressedCertificate(..)),
                ..
            } => ExpectCompressedCertificate {
                hs: self.hs,
                key_schedule: self.key_schedule,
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

impl From<Box<ExpectCertificateOrCompressedCertificate>> for ServerState {
    fn from(value: Box<ExpectCertificateOrCompressedCertificate>) -> Self {
        Self::Tls13(value)
    }
}

struct ExpectCompressedCertificate {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    expected_certificate_type: CertificateType,
}

impl ExpectCompressedCertificate {
    fn handle_input(mut self, Input { message, .. }: Input<'_>) -> Result<ServerState, Error> {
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
            "Client certificate decompressed using {:?} ({} bytes -> {})",
            compressed_cert.alg,
            compressed_cert.compressed.bytes().len(),
            compressed_cert.uncompressed_len,
        );

        ExpectCertificate {
            hs: self.hs,
            key_schedule: self.key_schedule,
            expected_certificate_type: self.expected_certificate_type,
        }
        .handle_certificate(cert_payload)
    }
}

struct ExpectCertificate {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    expected_certificate_type: CertificateType,
}

impl ExpectCertificate {
    fn handle_input(mut self, Input { message, .. }: Input<'_>) -> Result<ServerState, Error> {
        self.hs.transcript.add_message(&message);
        self.handle_certificate(require_handshake_msg_move!(
            message,
            HandshakeType::Certificate,
            HandshakePayload::CertificateTls13
        )?)
    }

    fn handle_certificate(
        mut self,
        certp: CertificatePayloadTls13<'_>,
    ) -> Result<ServerState, Error> {
        // RFC 8446: the certificate_request_context in the client's Certificate
        // must match the one in our CertificateRequest, which we always send
        // empty.  The client applies the mirror-image check to the server's
        // Certificate.
        if !certp.context.is_empty() {
            return Err(InvalidMessage::InvalidCertRequest.into());
        }

        // We don't send any CertificateRequest extensions, so any extensions
        // here are illegal.
        if certp
            .entries
            .iter()
            .any(|e| !e.extensions.only_contains(&[]))
        {
            return Err(PeerMisbehaved::UnsolicitedCertExtension.into());
        }

        let client_cert = certp.into_certificate_chain();

        let mandatory = self
            .hs
            .config
            .verifier
            .client_auth_mandatory();

        let peer_identity = Identity::from_peer(client_cert.0, self.expected_certificate_type)?;

        let Some(peer_identity) = peer_identity else {
            if !mandatory {
                debug!("client auth requested but no certificate supplied");
                self.hs.transcript.abandon_client_auth();
                return Ok(Box::new(ExpectFinished {
                    hs: self.hs,
                    key_schedule: self.key_schedule,
                    peer_identity: None,
                })
                .into());
            }

            return Err(PeerMisbehaved::NoCertificatesPresented.into());
        };

        Ok(Box::new(AwaitClientIdentityVerification {
            hs: self.hs,
            key_schedule: self.key_schedule,
            peer_identity: peer_identity.into_owned(),
        })
        .into())
    }
}

impl State<ServerSide> for ExpectCertificate {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        self.handle_input(input)
    }
}

impl From<Box<ExpectCertificate>> for ServerState {
    fn from(value: Box<ExpectCertificate>) -> Self {
        Self::Tls13(value)
    }
}

// --- Verify the client's identity
struct AwaitClientIdentityVerification {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    peer_identity: Identity<'static>,
}

impl VerifySidePeerIdentity<ServerSide> for AwaitClientIdentityVerification {
    fn presented_identity(&self) -> Result<ClientIdentity<'static, '_>, Error> {
        Ok(ClientIdentity {
            identity: &self.peer_identity,
            now: self.hs.config.current_time()?,
        })
    }

    fn verify_with_config(&self) -> Result<VerifiedIdentity<'static>, Error> {
        self.hs
            .config
            .verifier
            .verify_identity(&self.presented_identity()?)
    }

    fn continue_with(
        self: Box<Self>,
        peer_identity: VerifiedIdentity<'static>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        Ok(Box::new(ExpectCertificateVerify {
            hs: self.hs,
            key_schedule: self.key_schedule,
            peer_identity,
        })
        .into())
    }
}

impl From<Box<AwaitClientIdentityVerification>> for ServerState {
    fn from(value: Box<AwaitClientIdentityVerification>) -> Self {
        Self::VerifyClientIdentity(value as Box<dyn VerifySidePeerIdentity<ServerSide>>)
    }
}

struct ExpectCertificateVerify {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    peer_identity: VerifiedIdentity<'static>,
}

impl State<ServerSide> for ExpectCertificateVerify {
    fn handle(
        mut self: Box<Self>,
        Input { message, .. }: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        let signature = require_handshake_msg!(
            message,
            HandshakeType::CertificateVerify,
            HandshakePayload::CertificateVerify
        )?;
        let handshake_hash = self.hs.transcript.current_hash();
        self.hs.transcript.abandon_client_auth();

        self.hs
            .config
            .verifier
            .verify_tls13_signature(&SignatureVerificationInput {
                message: construct_client_verify_message(&handshake_hash).as_ref(),
                signer: &self.peer_identity.as_signer(),
                signature,
            })?;

        trace!("client CertificateVerify OK");

        self.hs.transcript.add_message(&message);
        Ok(Box::new(ExpectFinished {
            hs: self.hs,
            key_schedule: self.key_schedule,
            peer_identity: Some(self.peer_identity),
        })
        .into())
    }
}

impl From<Box<ExpectCertificateVerify>> for ServerState {
    fn from(value: Box<ExpectCertificateVerify>) -> Self {
        Self::Tls13(value)
    }
}

// --- Process (any number of) early ApplicationData messages,
//     followed by a terminating handshake EndOfEarlyData message ---

struct ExpectEarlyData {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    peer_identity: Option<VerifiedIdentity<'static>>,
    remaining_length: usize,
}

impl State<ServerSide> for ExpectEarlyData {
    fn handle<'m>(
        mut self: Box<Self>,
        input: Input<'m>,
        output: &mut dyn Output<'m>,
    ) -> Result<ServerState, Error> {
        match input.message.payload {
            MessagePayload::ApplicationData(payload) => {
                self.remaining_length = match self
                    .remaining_length
                    .checked_sub(payload.bytes().len())
                {
                    Some(sub) => sub,
                    None => return Err(PeerMisbehaved::TooMuchEarlyDataReceived.into()),
                };

                output.received_plaintext(DataKind::Early(payload));
                Ok(self.into())
            }
            MessagePayload::Handshake {
                parsed: HandshakeMessagePayload(HandshakePayload::EndOfEarlyData),
                ..
            } => {
                let proof = input.check_aligned_handshake()?;
                self.key_schedule
                    .update_decrypter(output.receive(), &proof);
                self.hs
                    .transcript
                    .add_message(&input.message);
                Ok(Box::new(ExpectFinished {
                    hs: self.hs,
                    key_schedule: self.key_schedule,
                    peer_identity: self.peer_identity,
                })
                .into())
            }
            payload => Err(inappropriate_handshake_message(
                &payload,
                &[ContentType::ApplicationData, ContentType::Handshake],
                &[HandshakeType::EndOfEarlyData],
            )),
        }
    }
}

impl From<Box<ExpectEarlyData>> for ServerState {
    fn from(value: Box<ExpectEarlyData>) -> Self {
        Self::Tls13(value)
    }
}

pub(crate) struct Tls13ServerSessionValue<'a> {
    common: CommonServerSessionValue<'a>,
    secret: ZeroizingCow<'a>,
    age_obfuscation_offset: u32,

    // not encoded vv
    freshness: Option<bool>,
}

impl<'a> Tls13ServerSessionValue<'a> {
    fn from_ticket(
        id: &PresharedKeyIdentity,
        now: UnixTime,
        config: &ServerConfig,
    ) -> Option<Tls13ServerSessionValue<'static>> {
        let plain = match config.ticketer.as_deref() {
            Some(ticketer) => ticketer.decrypt(id.identity.bytes())?,
            None => config
                .session_storage
                .take(ServerSessionKey::new(id.identity.bytes()))?,
        };

        let Ok(ServerSessionValue::Tls13(tls13)) = ServerSessionValue::read_bytes(&plain) else {
            return None;
        };

        if tls13.common.has_expired(now) {
            debug!("stored session has expired");
            return None;
        }

        Some(tls13.into_owned())
    }

    pub(super) fn new(
        common: CommonServerSessionValue<'a>,
        secret: &'a [u8],
        age_obfuscation_offset: u32,
    ) -> Self {
        Self {
            common,
            secret: ZeroizingCow::Borrowed(SizedPayload::from(Payload::Borrowed(secret))),
            age_obfuscation_offset,
            freshness: None,
        }
    }

    fn into_owned(self) -> Tls13ServerSessionValue<'static> {
        Tls13ServerSessionValue {
            common: self.common.into_owned(),
            secret: ZeroizingCow::Owned(match self.secret {
                ZeroizingCow::Borrowed(b) => Zeroizing::from(b.into_owned()),
                ZeroizingCow::Owned(o) => o,
            }),
            age_obfuscation_offset: self.age_obfuscation_offset,
            freshness: self.freshness,
        }
    }

    fn set_freshness(&mut self, obfuscated_client_age_ms: u32, time_now: UnixTime) {
        let client_age_ms = obfuscated_client_age_ms.wrapping_sub(self.age_obfuscation_offset);
        let server_age_ms = (time_now
            .as_secs()
            .saturating_sub(self.common.creation_time_sec) as u32)
            .saturating_mul(1000);

        let age_difference = server_age_ms.abs_diff(client_age_ms);
        self.freshness = Some(age_difference <= MAX_FRESHNESS_SKEW_MS);
    }

    fn is_fresh(&self) -> bool {
        self.freshness.unwrap_or_default()
    }
}

impl<'a> Codec<'a> for Tls13ServerSessionValue<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.common.encode(bytes);
        self.secret.encode(bytes);
        self.age_obfuscation_offset
            .encode(bytes);
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            common: CommonServerSessionValue::read(r)?,
            secret: ZeroizingCow::read(r)?,
            age_obfuscation_offset: u32::read(r)?,
            freshness: None,
        })
    }
}

impl<'a> From<Tls13ServerSessionValue<'a>> for ServerSessionValue<'a> {
    fn from(value: Tls13ServerSessionValue<'a>) -> Self {
        Self::Tls13(value)
    }
}

enum ZeroizingCow<'a> {
    Borrowed(SizedPayload<'a, u8>),
    Owned(Zeroizing<SizedPayload<'static, u8>>),
}

impl<'a> ZeroizingCow<'a> {
    fn bytes(&self) -> &[u8] {
        match self {
            ZeroizingCow::Borrowed(b) => b.bytes(),
            ZeroizingCow::Owned(o) => o.bytes(),
        }
    }
}

impl<'a> Codec<'a> for ZeroizingCow<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            ZeroizingCow::Borrowed(b) => b.encode(bytes),
            ZeroizingCow::Owned(o) => o.encode(bytes),
        }
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        Ok(ZeroizingCow::Borrowed(SizedPayload::read(r)?))
    }
}

struct ExpectFinished {
    hs: HandshakeState,
    key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    peer_identity: Option<VerifiedIdentity<'static>>,
}

impl ExpectFinished {
    fn emit_ticket(
        flight: &mut HandshakeFlightTls13<'_>,
        suite: &'static Tls13CipherSuite,
        peer_identity: Option<VerifiedIdentity<'static>>,
        chosen_alpn_protocol: Option<ApplicationProtocol<'static>>,
        sni: Option<&DnsName<'static>>,
        resumption_data: &[u8],
        resumption: &KeyScheduleResumption,
        config: &ServerConfig,
    ) -> Result<(), Error> {
        let secure_random = config.provider.secure_random;
        let nonce = rand::random_array(secure_random)?;
        let age_add = rand::random_u32(secure_random)?;

        let now = config.current_time()?;
        let ticketer = config.ticketer.as_deref();
        let session_lifetime = match ticketer {
            Some(_) => MAX_TICKET_LIFETIME,
            None => match config.session_storage.lifetime() {
                lifetime if lifetime > MAX_TICKET_LIFETIME => {
                    return Err(ApiMisuse::SessionLifetimeTooLong.into());
                }
                lifetime => lifetime,
            },
        };
        let secret = resumption.derive_ticket_psk(&nonce);
        let plain = ServerSessionValue::from(Tls13ServerSessionValue::new(
            CommonServerSessionValue::new(
                sni,
                suite.common.suite,
                peer_identity,
                chosen_alpn_protocol,
                resumption_data.to_vec(),
                now,
                session_lifetime,
            ),
            secret.as_ref(),
            age_add,
        ))
        .encoding();

        let (ticket, lifetime) = if let Some(ticketer) = ticketer {
            let Some(ticket) = ticketer.encrypt(&plain) else {
                return Ok(());
            };
            if ticket.len() > NewSessionTicketPayloadTls13::MAX_TICKET_LEN {
                warn!(
                    "not issuing a {}-byte ticket: over the {}-byte limit",
                    ticket.len(),
                    NewSessionTicketPayloadTls13::MAX_TICKET_LEN
                );
                return Ok(());
            }
            (ticket, ticketer.lifetime())
        } else {
            let id = rand::random_array::<32>(secure_random)?;
            let stored = config
                .session_storage
                .put(ServerSessionKey::new(&id), plain);
            if !stored {
                trace!("resumption not available; not issuing ticket");
                return Ok(());
            }
            (id.to_vec(), session_lifetime)
        };

        let mut payload = NewSessionTicketPayloadTls13::new(lifetime, age_add, nonce, ticket);

        if config.max_early_data_size > 0 {
            if ticketer.is_none() {
                payload.extensions.max_early_data_size = Some(config.max_early_data_size);
            } else {
                // We implement RFC 9846 section 8.1: by enforcing that 0-RTT is
                // only possible if using stateful resumption
                warn!("early_data with stateless resumption is not allowed");
            }
        }

        let t = HandshakeMessagePayload(HandshakePayload::NewSessionTicketTls13(payload));
        trace!(
            "sending new ticket {t:?} (stateless: {})",
            ticketer.is_some()
        );
        flight.add(t);

        Ok(())
    }
}

impl State<ServerSide> for ExpectFinished {
    fn handle(
        mut self: Box<Self>,
        input: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        let finished = require_handshake_msg!(
            input.message,
            HandshakeType::Finished,
            HandshakePayload::Finished
        )?;

        let handshake_hash = self.hs.transcript.current_hash();
        let proof = input.check_aligned_handshake()?;
        let (key_schedule_before_finished, expect_verify_data) = self
            .key_schedule
            .sign_client_finish(&handshake_hash, output.receive(), &proof);

        let fin = match ConstantTimeEq::ct_eq(expect_verify_data.as_ref(), finished.bytes()).into()
        {
            true => FinishedMessageVerified::assertion(),
            false => return Err(PeerMisbehaved::IncorrectFinished.into()),
        };

        // Note: future derivations include Client Finished, but not the
        // main application data keying.
        self.hs
            .transcript
            .add_message(&input.message);

        let (key_schedule_traffic, exporter, resumption) =
            key_schedule_before_finished.into_traffic(self.hs.transcript.current_hash());

        let mut flight = HandshakeFlightTls13::new(&mut self.hs.transcript);
        for _ in 0..self.hs.send_tickets {
            Self::emit_ticket(
                &mut flight,
                self.hs.suite,
                self.peer_identity.clone(),
                self.hs.alpn_protocol.clone(),
                self.hs.sni.as_ref(),
                &self.hs.resumption_data,
                &resumption,
                &self.hs.config,
            )?;
        }
        flight.finish(output)?;

        let (key_schedule_send, key_schedule_recv) = key_schedule_traffic.split();

        // Application data may now flow, even if we have client auth enabled.
        if let Some(identity) = self.peer_identity {
            output.output(OutputEvent::PeerIdentity(identity));
        }
        output.output(OutputEvent::Exporter(Box::new(exporter)));
        output
            .send()
            .update_key_schedule(Box::new(key_schedule_send));
        output.start_traffic();

        Ok(match key_schedule_recv.is_quic() {
            true => Box::new(ExpectQuicTraffic { _fin_verified: fin }).into(),
            false => Box::new(ExpectTraffic {
                config: self.hs.config,
                counters: TrafficTemperCounters::default(),
                key_schedule_recv,
                _fin_verified: fin,
            })
            .into(),
        })
    }
}

impl From<Box<ExpectFinished>> for ServerState {
    fn from(value: Box<ExpectFinished>) -> Self {
        Self::Tls13(value)
    }
}

struct HandshakeState {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    suite: &'static Tls13CipherSuite,
    alpn_protocol: Option<ApplicationProtocol<'static>>,
    sni: Option<DnsName<'static>>,
    resumption_data: Vec<u8>,
    send_tickets: usize,
}

// --- Process traffic ---
pub(super) struct ExpectTraffic {
    config: Arc<ServerConfig>,
    key_schedule_recv: KeyScheduleTrafficReceive,
    counters: TrafficTemperCounters,
    _fin_verified: FinishedMessageVerified,
}

impl ExpectTraffic {
    fn handle_key_update(
        &mut self,
        input: Input<'_>,
        output: &mut dyn Output<'_>,
        key_update_request: &KeyUpdateRequest,
    ) -> Result<(), Error> {
        if self.key_schedule_recv.is_quic() {
            return Err(PeerMisbehaved::KeyUpdateReceivedInQuicConnection.into());
        }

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

impl State<ServerSide> for ExpectTraffic {
    fn handle<'m>(
        mut self: Box<Self>,
        input: Input<'m>,
        output: &mut dyn Output<'m>,
    ) -> Result<ServerState, Error> {
        match input.message.payload {
            MessagePayload::ApplicationData(payload) => {
                self.counters.received_app_data();
                output.received_plaintext(DataKind::Traffic(payload));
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
                    &[HandshakeType::KeyUpdate],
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
        _message: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        unreachable!(
            "server connections should never have handle_new_session_ticket called on them"
        )
    }
}

impl From<Box<ExpectTraffic>> for ServerState {
    fn from(value: Box<ExpectTraffic>) -> Self {
        Self::Tls13(value)
    }
}

struct ExpectQuicTraffic {
    _fin_verified: FinishedMessageVerified,
}

impl State<ServerSide> for ExpectQuicTraffic {
    fn handle(
        self: Box<Self>,
        Input { message, .. }: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        // reject all messages
        Err(inappropriate_message(&message.payload, &[]))
    }

    fn is_traffic(&self) -> bool {
        true
    }
}

impl KernelState for ExpectQuicTraffic {
    #[cfg_attr(coverage_nightly, coverage(off))]
    fn update_rx_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        Err(Error::Unreachable(
            "QUIC connections do not support key updates",
        ))
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
    fn handle_new_session_ticket(
        &self,
        _message: &NewSessionTicketPayloadTls13,
    ) -> Result<(), Error> {
        unreachable!("handle_new_session_ticket should not be called for server-side connections")
    }
}

impl From<Box<ExpectQuicTraffic>> for ServerState {
    fn from(value: Box<ExpectQuicTraffic>) -> Self {
        Self::Tls13(value)
    }
}

/// This is the maximum allowed skew between server and client clocks, over
/// the maximum ticket lifetime period.  This encompasses TCP retransmission
/// times in case packet loss occurs when the client sends the ClientHello
/// or receives the NewSessionTicket, _and_ actual clock skew over this period.
static MAX_FRESHNESS_SKEW_MS: u32 = 60 * 1000;
