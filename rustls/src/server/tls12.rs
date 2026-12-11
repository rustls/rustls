use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

pub(crate) use client_hello::TLS12_HANDLER;
use pki_types::{DnsName, UnixTime};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use super::config::ServerConfig;
use super::hs::ServerState;
use super::{
    CommonServerSessionValue, STATEFUL_SESSION_LIFETIME, ServerSessionKey, ServerSessionValue,
};
use crate::ConnectionTrafficSecrets;
use crate::check::inappropriate_message;
use crate::common_state::{Event, HandshakeFlightTls12, HandshakeKind, Output, OutputEvent, Side};
use crate::conn::kernel::KernelState;
use crate::conn::{
    ConnectionRandoms, DataKind, Encrypter, Input, SignSideHandshake, State, VerifySidePeerIdentity,
};
use crate::crypto::cipher::{EncodableVersion, Payload, RecordDecrypter, RecordEncrypter};
use crate::crypto::kx::{ActiveKeyExchange, SupportedKxGroup};
use crate::crypto::{Identity, TicketProducer};
use crate::enums::{
    ApplicationProtocol, CertificateType, ContentType, HandshakeType, ProtocolVersion,
};
use crate::error::{ApiMisuse, Error, InvalidMessage, PeerIncompatible, PeerMisbehaved};
use crate::hash_hs::HandshakeHash;
use crate::msgs::{
    CertificateChain, ChangeCipherSpecPayload, ClientKeyExchangeParams, Codec,
    HandshakeAlignedProof, HandshakeMessagePayload, HandshakePayload, MAX_TICKET_LIFETIME, Message,
    MessagePayload, NewSessionTicketPayload, NewSessionTicketPayloadTls13, Reader, SessionId,
};
use crate::server::ServerSide;
use crate::suites::PartiallyExtractedSecrets;
use crate::sync::Arc;
use crate::tls12::{self, ConnectionSecrets, Tls12CipherSuite};
use crate::tls13::key_schedule::KeyScheduleTrafficSend;
use crate::tracing::{debug, trace, warn};
use crate::verify::{
    ClientIdentity, FinishedMessageVerified, SignatureVerificationInput, VerifiedIdentity,
};

mod client_hello {
    use super::*;
    use crate::common_state::OutputEvent;
    use crate::crypto::kx::SupportedKxGroup;
    use crate::crypto::{SelectedCredential, SignatureScheme, Signer};
    use crate::msgs::{
        CertificateRequestPayload, CertificateStatus, ClientCertificateType, ClientHelloPayload,
        ClientSessionTicket, Compression, Random, ServerExtensions, ServerExtensionsInput,
        ServerHelloPayload, ServerKeyExchange, ServerKeyExchangeParams, ServerKeyExchangePayload,
    };
    use crate::sealed::Sealed;
    use crate::server::hs::{ClientHelloInput, ExpectClientHello, ServerHandler, Tls12Extensions};
    use crate::verify::DigitallySignedStruct;

    pub(crate) static TLS12_HANDLER: &dyn ServerHandler<Tls12CipherSuite> = &Handler;

    #[derive(Debug)]
    struct Handler;

    impl ServerHandler<Tls12CipherSuite> for Handler {
        fn handle_client_hello(
            &self,
            suite: &'static Tls12CipherSuite,
            kx_group: &'static dyn SupportedKxGroup,
            credentials: SelectedCredential,
            input: ClientHelloInput<'_>,
            mut st: ExpectClientHello,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            let mut randoms = st.randoms(&input)?;
            let mut transcript = st
                .transcript
                .start_hash(suite.common.hash_provider);

            // -- TLS1.2 only from hereon in --
            transcript.add_message(input.message);

            if input
                .client_hello
                .extended_main_secret_request
                .is_some()
            {
                st.using_ems = true;
            } else if st.config.require_ems {
                return Err(PeerIncompatible::ExtendedMainSecretExtensionRequired.into());
            }

            // "RFC 4492 specified that if this extension is missing,
            // it means that only the uncompressed point format is
            // supported"
            // - <https://www.rfc-editor.org/info/rfc8422#section-5.1.2>
            let supported_ec_point_formats = input
                .client_hello
                .ec_point_formats
                .unwrap_or_default();

            trace!("ecpoints {supported_ec_point_formats:?}");

            if !supported_ec_point_formats.uncompressed {
                return Err(PeerIncompatible::UncompressedEcPointsRequired.into());
            }

            // -- If TLS1.3 is enabled, signal the downgrade in the server random
            if !st
                .config
                .provider
                .tls13_cipher_suites
                .is_empty()
            {
                randoms.server[24..].copy_from_slice(&tls12::DOWNGRADE_SENTINEL);
            }

            let (ticket_received, resume_data) = check_session(
                input.client_hello,
                st.sni.as_ref(),
                st.using_ems,
                suite,
                st.config.current_time()?,
                &st.config,
            );

            if let Some(data) = resume_data {
                let proof = input.proof;
                return start_resumption(
                    suite,
                    st.using_ems,
                    output,
                    input,
                    st.sni,
                    st.resumption_data,
                    transcript,
                    randoms,
                    st.extra_exts,
                    st.config,
                    data,
                    proof,
                );
            }

            let mut ocsp_response = credentials.ocsp.as_deref();

            // If we're not offered a ticket or a potential session ID, allocate a session ID.
            if !st.config.session_storage.can_cache() {
                st.session_id = SessionId::empty();
            } else if st.session_id.is_empty() && !ticket_received {
                st.session_id = SessionId::random(st.config.provider.secure_random)?;
            }

            output.output(OutputEvent::HandshakeKind(HandshakeKind::Full));

            let extensions = Tls12Extensions::new(
                input.client_hello,
                st.extra_exts,
                &mut ocsp_response,
                false,
                st.using_ems,
                &st.config,
            )?;
            let alpn_protocol = extensions
                .common
                .alpn_protocol()
                .cloned();
            let send_ticket = extensions.send_ticket();
            let extensions = extensions.into_response(output);

            // `ocsp_response` is only still set if it was requested.
            let ocsp = credentials
                .ocsp
                .clone()
                .filter(|_| ocsp_response.is_some());

            let kx = kx_group.start()?.into_single();
            let kx_params = ServerKeyExchangeParams::new(&*kx);

            // The signature does not cover the transcript, so nothing is added to it, nor is
            // the flight created, until the signature is available.
            let mut message = Vec::new();
            message.extend(randoms.client);
            message.extend(randoms.server);
            kx_params.encode(&mut message);

            Ok(Box::new(AwaitServerSignature {
                hs: HandshakeState {
                    config: st.config,
                    transcript,
                    session_id: st.session_id,
                    alpn_protocol,
                    sni: st.sni,
                    resumption_data: st.resumption_data,
                    using_ems: st.using_ems,
                    send_ticket,
                },
                randoms,
                suite,
                extensions,
                identity: credentials.identity,
                ocsp,
                server_kx: GroupAndKeyExchange {
                    kx,
                    group: kx_group,
                },
                kx_params,
                message,
                scheme: credentials.signer.scheme(),
                signer: Some(credentials.signer),
            })
            .into())
        }
    }

    impl Sealed for Handler {}

    /// The server's `ServerKeyExchange` signature is needed to send the first flight.
    struct AwaitServerSignature {
        hs: HandshakeState,
        randoms: ConnectionRandoms,
        suite: &'static Tls12CipherSuite,
        extensions: Box<ServerExtensions<'static>>,
        identity: Arc<Identity<'static>>,
        ocsp: Option<Arc<[u8]>>,
        server_kx: GroupAndKeyExchange,
        kx_params: ServerKeyExchangeParams,
        message: Vec<u8>,
        scheme: SignatureScheme,
        signer: Option<Box<dyn Signer>>,
    }

    impl SignSideHandshake<ServerSide> for AwaitServerSignature {
        fn identity(&self) -> &Identity<'static> {
            &self.identity
        }

        fn message(&self) -> &[u8] {
            &self.message
        }

        fn scheme(&self) -> SignatureScheme {
            self.scheme
        }

        fn sign_with_config(&mut self) -> Result<Vec<u8>, Error> {
            self.signer
                .take()
                .ok_or(Error::Unreachable("signer already used"))?
                .sign(&self.message)
        }

        fn continue_with(
            self: Box<Self>,
            signature: Vec<u8>,
            output: &mut dyn Output<'_>,
        ) -> Result<ServerState, Error> {
            let Self {
                mut hs,
                randoms,
                suite,
                extensions,
                identity,
                ocsp,
                server_kx,
                kx_params,
                scheme,
                ..
            } = *self;

            let mut flight = HandshakeFlightTls12::new(&mut hs.transcript);
            emit_server_hello(&mut flight, hs.session_id, suite, &randoms, extensions);
            emit_certificate(&mut flight, &identity);
            match ocsp.as_deref() {
                None | Some([]) => {}
                Some(response) => emit_cert_status(&mut flight, response),
            }
            emit_server_kx(&mut flight, kx_params, scheme, signature);
            let doing_client_auth = emit_certificate_req(&mut flight, &hs.config)?;
            emit_server_hello_done(&mut flight);

            flight.finish(output)?;

            if doing_client_auth {
                Ok(Box::new(ExpectCertificate {
                    hs,
                    randoms,
                    suite,
                    server_kx,
                })
                .into())
            } else {
                Ok(Box::new(ExpectClientKx {
                    hs,
                    randoms,
                    suite,
                    server_kx,
                    peer_identity: None,
                })
                .into())
            }
        }
    }

    impl From<Box<AwaitServerSignature>> for ServerState {
        fn from(value: Box<AwaitServerSignature>) -> Self {
            Self::SignHandshake(value as Box<dyn SignSideHandshake<ServerSide>>)
        }
    }

    /// Check for resumption
    fn check_session(
        hello: &ClientHelloPayload,
        sni: Option<&DnsName<'_>>,
        using_ems: bool,
        suite: &'static Tls12CipherSuite,
        now: UnixTime,
        config: &ServerConfig,
    ) -> (bool, Option<Tls12ServerSessionValue<'static>>) {
        // First, check for a ticket that decrypts
        let (ticket, encoded) = match hello.session_ticket.as_ref() {
            Some(ClientSessionTicket::Offer(ticket)) => {
                debug!("Ticket received");
                let data = config
                    .ticketer
                    .as_ref()
                    .and_then(|ticketer| ticketer.decrypt(ticket.bytes()));
                match data {
                    Some(data) => (true, Some(data)),
                    None => {
                        debug!("Ticket didn't decrypt");
                        (true, None)
                    }
                }
            }
            Some(_) | None => (false, None),
        };

        let (ticket, encoded) = match (ticket, encoded) {
            (_, Some(data)) => (true, data),
            // If we've received a ticket, the session ID won't be in our cache, so skip checking
            (false, None) if !hello.session_id.is_empty() => {
                // Check for a session ID in our cache
                let store = &config.session_storage;
                match store.get(ServerSessionKey::from(&hello.session_id)) {
                    Some(data) => (false, data),
                    None => return (false, None),
                }
            }
            (ticket, None) => return (ticket, None),
        };

        // Try to parse the encoded session value
        let Ok(ServerSessionValue::Tls12(session)) = ServerSessionValue::read_bytes(&encoded)
        else {
            return (ticket, None);
        };

        // Check that the session is compatible with the current connection
        if !session.common.can_resume(
            suite.common.suite,
            sni,
            config.verifier.client_auth_mandatory(),
        ) {
            return (ticket, None);
        }

        if session.common.has_expired(now) {
            debug!("stored session has expired");
            return (ticket, None);
        }

        match session.extended_ms == using_ems || session.extended_ms && !using_ems {
            true => (ticket, Some(session.into_owned())),
            false => (ticket, None),
        }
    }

    fn start_resumption(
        suite: &'static Tls12CipherSuite,
        using_ems: bool,
        output: &mut dyn Output<'_>,
        input: ClientHelloInput<'_>,
        sni: Option<DnsName<'static>>,
        resumption_data: Vec<u8>,
        mut transcript: HandshakeHash,
        randoms: ConnectionRandoms,
        extra_exts: ServerExtensionsInput,
        config: Arc<ServerConfig>,
        resumedata: Tls12ServerSessionValue<'static>,
        proof: HandshakeAlignedProof,
    ) -> Result<ServerState, Error> {
        debug!("Resuming connection");

        if resumedata.extended_ms && !using_ems {
            return Err(PeerMisbehaved::ResumptionAttemptedWithVariedEms.into());
        }

        let session_id = input.client_hello.session_id;
        let mut flight = HandshakeFlightTls12::new(&mut transcript);
        let extensions = Tls12Extensions::new(
            input.client_hello,
            extra_exts,
            &mut None,
            true,
            using_ems,
            &config,
        )?;
        let alpn_protocol = extensions
            .common
            .alpn_protocol()
            .cloned();
        let send_ticket = extensions.send_ticket();
        emit_server_hello(
            &mut flight,
            session_id,
            suite,
            &randoms,
            extensions.into_response(output),
        );
        flight.finish(output)?;

        let mut hs = HandshakeState {
            config,
            transcript,
            session_id,
            alpn_protocol,
            sni,
            resumption_data: resumption_data.to_vec(),
            using_ems,
            send_ticket,
        };

        let secrets =
            ConnectionSecrets::new_resume(randoms, suite, resumedata.master_secret.as_ref());
        hs.config.key_log.log(
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );

        output.output(OutputEvent::HandshakeKind(HandshakeKind::Resumed));
        output.emit(Event::ResumptionData(
            resumedata
                .common
                .application_data
                .bytes()
                .to_vec(),
        ));

        if send_ticket {
            let now = hs.config.current_time()?;

            if let Some(ticketer) = hs.config.ticketer.as_deref() {
                emit_ticket(
                    &secrets,
                    &mut hs.transcript,
                    using_ems,
                    resumedata.common.peer_identity.as_ref(),
                    hs.alpn_protocol.as_ref(),
                    hs.sni.as_ref(),
                    resumption_data,
                    output,
                    ticketer,
                    now,
                )?;
            }
        }
        emit_ccs(output)?;

        let (dec, encrypter) = secrets.make_cipher_pair(Side::Server);
        output.send().set_encrypter(Encrypter {
            encrypter,
            limit: secrets
                .suite()
                .common
                .confidentiality_limit,
        });
        emit_finished(&secrets, &mut hs.transcript, output, &proof)?;

        Ok(Box::new(ExpectCcs {
            hs,
            secrets,
            peer_identity: resumedata.common.peer_identity,
            resuming_decrypter: Some(dec),
        })
        .into())
    }

    fn emit_server_hello(
        flight: &mut HandshakeFlightTls12<'_>,
        session_id: SessionId,
        suite: &'static Tls12CipherSuite,
        randoms: &ConnectionRandoms,
        extensions: Box<ServerExtensions<'static>>,
    ) {
        let sh = HandshakeMessagePayload(HandshakePayload::ServerHello(ServerHelloPayload {
            legacy_version: ProtocolVersion::TLSv1_2,
            random: Random::from(randoms.server),
            session_id,
            cipher_suite: suite.common.suite,
            compression_method: Compression::Null,
            extensions,
        }));

        trace!("sending server hello {sh:?}");
        flight.add(sh);
    }

    fn emit_certificate(flight: &mut HandshakeFlightTls12<'_>, identity: &Identity<'_>) {
        flight.add(HandshakeMessagePayload(HandshakePayload::Certificate(
            CertificateChain(identity.as_certificates().collect()),
        )));
    }

    fn emit_cert_status(flight: &mut HandshakeFlightTls12<'_>, ocsp: &[u8]) {
        flight.add(HandshakeMessagePayload(
            HandshakePayload::CertificateStatus(CertificateStatus::new(ocsp)),
        ));
    }

    fn emit_server_kx(
        flight: &mut HandshakeFlightTls12<'_>,
        kx_params: ServerKeyExchangeParams,
        scheme: SignatureScheme,
        signature: Vec<u8>,
    ) {
        let skx = ServerKeyExchangePayload::from(ServerKeyExchange {
            params: kx_params,
            dss: DigitallySignedStruct::new(scheme, signature),
        });

        flight.add(HandshakeMessagePayload(
            HandshakePayload::ServerKeyExchange(skx),
        ));
    }

    fn emit_certificate_req(
        flight: &mut HandshakeFlightTls12<'_>,
        config: &ServerConfig,
    ) -> Result<bool, Error> {
        let client_auth = &config.verifier;

        if !client_auth.offer_client_auth() {
            return Ok(false);
        }

        let mut verify_schemes = client_auth.supported_verify_schemes();
        verify_schemes.retain(|scheme| scheme.algorithm().is_some());

        let names = config
            .verifier
            .root_hint_subjects()
            .to_vec();

        let cr = CertificateRequestPayload {
            certtypes: vec![
                ClientCertificateType::RSASign,
                ClientCertificateType::ECDSASign,
            ],
            sigschemes: verify_schemes,
            canames: names,
        };

        let creq = HandshakeMessagePayload(HandshakePayload::CertificateRequest(cr));

        trace!("Sending CertificateRequest {creq:?}");
        flight.add(creq);
        Ok(true)
    }

    fn emit_server_hello_done(flight: &mut HandshakeFlightTls12<'_>) {
        flight.add(HandshakeMessagePayload(HandshakePayload::ServerHelloDone));
    }
}

// --- Process client's Certificate for client auth ---
struct ExpectCertificate {
    hs: HandshakeState,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    server_kx: GroupAndKeyExchange,
}

impl State<ServerSide> for ExpectCertificate {
    fn handle(
        mut self: Box<Self>,
        Input { message, .. }: Input<'_>,
        _output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        self.hs.transcript.add_message(&message);
        let cert_chain = require_handshake_msg_move!(
            message,
            HandshakeType::Certificate,
            HandshakePayload::Certificate
        )?;

        // If we can't determine if the auth is mandatory, abort
        let mandatory = self
            .hs
            .config
            .verifier
            .client_auth_mandatory();

        trace!("certs {cert_chain:?}");

        match Identity::from_peer(cert_chain.0, CertificateType::X509)? {
            None if mandatory => Err(PeerMisbehaved::NoCertificatesPresented.into()),
            None => {
                debug!("client auth requested but no certificate supplied");
                self.hs.transcript.abandon_client_auth();

                Ok(Box::new(ExpectClientKx {
                    hs: self.hs,
                    randoms: self.randoms,
                    suite: self.suite,
                    server_kx: self.server_kx,
                    peer_identity: None,
                })
                .into())
            }
            Some(identity) => Ok(Box::new(AwaitClientIdentityVerification {
                hs: self.hs,
                randoms: self.randoms,
                suite: self.suite,
                server_kx: self.server_kx,
                peer_identity: identity.into_owned(),
            })
            .into()),
        }
    }
}

impl From<Box<ExpectCertificate>> for ServerState {
    fn from(value: Box<ExpectCertificate>) -> Self {
        Self::Tls12(value)
    }
}

// --- Verify the client's identity
struct AwaitClientIdentityVerification {
    hs: HandshakeState,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    server_kx: GroupAndKeyExchange,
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
        Ok(Box::new(ExpectClientKx {
            hs: self.hs,
            randoms: self.randoms,
            suite: self.suite,
            server_kx: self.server_kx,
            peer_identity: Some(peer_identity),
        })
        .into())
    }
}

impl From<Box<AwaitClientIdentityVerification>> for ServerState {
    fn from(value: Box<AwaitClientIdentityVerification>) -> Self {
        Self::VerifyClientIdentity(value as Box<dyn VerifySidePeerIdentity<ServerSide>>)
    }
}

// --- Process client's KeyExchange ---
struct ExpectClientKx {
    hs: HandshakeState,
    randoms: ConnectionRandoms,
    suite: &'static Tls12CipherSuite,
    server_kx: GroupAndKeyExchange,
    peer_identity: Option<VerifiedIdentity<'static>>,
}

impl State<ServerSide> for ExpectClientKx {
    fn handle(
        mut self: Box<Self>,
        Input { message, .. }: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        let client_kx = require_handshake_msg!(
            message,
            HandshakeType::ClientKeyExchange,
            HandshakePayload::ClientKeyExchange
        )?;
        self.hs.transcript.add_message(&message);
        let ems_seed = self
            .hs
            .using_ems
            .then(|| self.hs.transcript.current_hash());

        // Complete key agreement, and set up encryption with the
        // resulting premaster secret.
        let peer_kx_params =
            tls12::decode_kx_params::<ClientKeyExchangeParams>(self.suite.kx, client_kx.bytes())?;

        let secrets = ConnectionSecrets::from_key_exchange(
            self.server_kx.kx,
            peer_kx_params.pub_key(),
            ems_seed,
            self.randoms,
            self.suite,
        )?;
        output.output(OutputEvent::KeyExchangeGroup(self.server_kx.group));

        self.hs.config.key_log.log(
            "CLIENT_RANDOM",
            &secrets.randoms.client,
            secrets.master_secret(),
        );

        match self.peer_identity {
            Some(peer_identity) => Ok(Box::new(ExpectCertificateVerify {
                hs: self.hs,
                secrets,
                peer_identity,
            })
            .into()),
            None => Ok(Box::new(ExpectCcs {
                hs: self.hs,
                secrets,
                peer_identity: None,
                resuming_decrypter: None,
            })
            .into()),
        }
    }
}

impl From<Box<ExpectClientKx>> for ServerState {
    fn from(value: Box<ExpectClientKx>) -> Self {
        Self::Tls12(value)
    }
}

// --- Process client's certificate proof ---
struct ExpectCertificateVerify {
    hs: HandshakeState,
    secrets: ConnectionSecrets,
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

        let Some(msgs) = self.hs.transcript.take_handshake_buf() else {
            // This should be unreachable; the handshake buffer was initialized with
            // client authentication if the verifier wants to offer it.
            // `transcript.abandon_client_auth()` can extract it, but its only caller in
            // this flow will also set `ExpectClientKx::client_cert` to `None`, making it
            // impossible to reach this state.
            return Err(Error::Unreachable("client authentication not set up"));
        };

        self.hs
            .config
            .verifier
            .verify_tls12_signature(&SignatureVerificationInput {
                message: &msgs,
                signer: &self.peer_identity.as_signer(),
                signature,
            })?;

        trace!("client CertificateVerify OK");

        self.hs.transcript.add_message(&message);
        Ok(Box::new(ExpectCcs {
            hs: self.hs,
            secrets: self.secrets,
            peer_identity: Some(self.peer_identity),
            resuming_decrypter: None,
        })
        .into())
    }
}

impl From<Box<ExpectCertificateVerify>> for ServerState {
    fn from(value: Box<ExpectCertificateVerify>) -> Self {
        Self::Tls12(value)
    }
}

// --- Process client's ChangeCipherSpec ---
struct ExpectCcs {
    hs: HandshakeState,
    secrets: ConnectionSecrets,
    peer_identity: Option<VerifiedIdentity<'static>>,
    resuming_decrypter: Option<Box<dyn RecordDecrypter>>,
}

impl State<ServerSide> for ExpectCcs {
    fn handle(
        self: Box<Self>,
        input: Input<'_>,
        output: &mut dyn Output<'_>,
    ) -> Result<ServerState, Error> {
        match input.message.payload {
            MessagePayload::ChangeCipherSpec(..) => {}
            payload => {
                return Err(inappropriate_message(
                    &payload,
                    &[ContentType::ChangeCipherSpec],
                ));
            }
        }

        // CCS should not be received interleaved with fragmented handshake-level
        // message.
        let proof = input.check_aligned_handshake()?;

        let (decrypter, pending_encrypter) = match self.resuming_decrypter {
            Some(dec) => (dec, None),
            None => {
                let (dec, enc) = self
                    .secrets
                    .make_cipher_pair(Side::Server);
                (dec, Some(enc))
            }
        };

        output
            .receive()
            .decrypt_state
            .set_record_decrypter(decrypter, &proof);

        Ok(Box::new(ExpectFinished {
            hs: self.hs,
            secrets: self.secrets,
            peer_identity: self.peer_identity,
            resuming: pending_encrypter.is_none(),
            pending_encrypter,
        })
        .into())
    }
}

impl From<Box<ExpectCcs>> for ServerState {
    fn from(value: Box<ExpectCcs>) -> Self {
        Self::Tls12(value)
    }
}

pub(crate) struct Tls12ServerSessionValue<'a> {
    common: CommonServerSessionValue<'a>,
    master_secret: ZeroizingCow<'a, 48>,
    extended_ms: bool,
}

impl<'a> Tls12ServerSessionValue<'a> {
    fn new(
        common: CommonServerSessionValue<'a>,
        master_secret: &'a [u8; 48],
        extended_ms: bool,
    ) -> Self {
        Self {
            common,
            master_secret: ZeroizingCow::Borrowed(master_secret),
            extended_ms,
        }
    }

    fn into_owned(self) -> Tls12ServerSessionValue<'static> {
        Tls12ServerSessionValue {
            common: self.common.into_owned(),
            master_secret: ZeroizingCow::Owned(match self.master_secret {
                ZeroizingCow::Borrowed(b) => *b,
                ZeroizingCow::Owned(o) => o,
            }),
            extended_ms: self.extended_ms,
        }
    }
}

impl Codec<'_> for Tls12ServerSessionValue<'_> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.common.encode(bytes);
        bytes.extend_from_slice(self.master_secret.as_ref());
        (self.extended_ms as u8).encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        Ok(Self {
            common: CommonServerSessionValue::read(r)?,
            master_secret: ZeroizingCow::Owned(r.take_array("MasterSecret").copied()?),
            extended_ms: matches!(u8::read(r)?, 1),
        })
    }
}

impl<'a> From<Tls12ServerSessionValue<'a>> for ServerSessionValue<'a> {
    fn from(value: Tls12ServerSessionValue<'a>) -> Self {
        Self::Tls12(value)
    }
}

enum ZeroizingCow<'a, const N: usize> {
    Borrowed(&'a [u8; N]),
    Owned([u8; N]),
}

impl<const N: usize> AsRef<[u8; N]> for ZeroizingCow<'_, N> {
    fn as_ref(&self) -> &[u8; N] {
        match self {
            ZeroizingCow::Borrowed(b) => b,
            ZeroizingCow::Owned(o) => o,
        }
    }
}

impl<const N: usize> Drop for ZeroizingCow<'_, N> {
    #[inline(never)]
    fn drop(&mut self) {
        if let ZeroizingCow::Owned(o) = self {
            o.zeroize();
        }
    }
}

fn emit_ticket(
    secrets: &ConnectionSecrets,
    transcript: &mut HandshakeHash,
    using_ems: bool,
    peer_identity: Option<&VerifiedIdentity<'static>>,
    alpn_protocol: Option<&ApplicationProtocol<'_>>,
    sni: Option<&DnsName<'static>>,
    resumption_data: Vec<u8>,
    output: &mut dyn Output<'_>,
    ticketer: &dyn TicketProducer,
    now: UnixTime,
) -> Result<(), Error> {
    let plain = ServerSessionValue::from(Tls12ServerSessionValue::new(
        CommonServerSessionValue::new(
            sni,
            secrets.suite().common.suite,
            peer_identity.cloned(),
            alpn_protocol.map(|p| p.to_owned()),
            resumption_data,
            now,
            MAX_TICKET_LIFETIME,
        ),
        secrets.master_secret(),
        using_ems,
    ))
    .encoding();

    // If we can't produce a ticket for some reason, we can't
    // report an error. Send an empty one.
    let ticket = match ticketer.encrypt(&plain) {
        Some(ticket) if ticket.len() > NewSessionTicketPayload::MAX_TICKET_LEN => {
            warn!(
                "not issuing a {}-byte ticket: over the {}-byte limit",
                ticket.len(),
                NewSessionTicketPayload::MAX_TICKET_LEN
            );
            Vec::new()
        }
        Some(ticket) => ticket,
        None => Vec::new(),
    };
    let ticket_lifetime = ticketer.lifetime();

    let m = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(
            HandshakePayload::NewSessionTicket(NewSessionTicketPayload::new(
                ticket_lifetime,
                ticket,
            )),
        )),
    };

    transcript.add_message(&m);
    output.send_msg(m, false)?;
    Ok(())
}

fn emit_ccs(output: &mut dyn Output<'_>) -> Result<(), Error> {
    output.send_msg(
        Message {
            version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
            payload: MessagePayload::ChangeCipherSpec(ChangeCipherSpecPayload {}),
        },
        false,
    )
}

fn emit_finished(
    secrets: &ConnectionSecrets,
    transcript: &mut HandshakeHash,
    output: &mut dyn Output<'_>,
    proof: &HandshakeAlignedProof,
) -> Result<(), Error> {
    let vh = transcript.current_hash();
    let verify_data = secrets.server_verify_data(&vh, proof);
    let verify_data_payload = Payload::Borrowed(&verify_data);

    let f = Message {
        version: EncodableVersion::Legacy(ProtocolVersion::TLSv1_2),
        payload: MessagePayload::handshake(HandshakeMessagePayload(HandshakePayload::Finished(
            verify_data_payload,
        ))),
    };

    transcript.add_message(&f);
    output.send_msg(f, true)
}

pub(super) struct ExpectFinished {
    hs: HandshakeState,
    secrets: ConnectionSecrets,
    peer_identity: Option<VerifiedIdentity<'static>>,
    resuming: bool,
    pending_encrypter: Option<Box<dyn RecordEncrypter>>,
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

        let proof = input.check_aligned_handshake()?;

        let vh = self.hs.transcript.current_hash();
        let expect_verify_data = self
            .secrets
            .client_verify_data(&vh, &proof);

        let fin_verified =
            match ConstantTimeEq::ct_eq(&expect_verify_data[..], finished.bytes()).into() {
                true => FinishedMessageVerified::assertion(),
                false => {
                    return Err(PeerMisbehaved::IncorrectFinished.into());
                }
            };

        // Save connection, perhaps
        if !self.resuming && !self.hs.session_id.is_empty() {
            let value = ServerSessionValue::from(Tls12ServerSessionValue::new(
                CommonServerSessionValue::new(
                    self.hs.sni.as_ref(),
                    self.secrets.suite().common.suite,
                    self.peer_identity.clone(),
                    self.hs.alpn_protocol.clone(),
                    self.hs.resumption_data.to_vec(),
                    self.hs.config.current_time()?,
                    STATEFUL_SESSION_LIFETIME,
                ),
                self.secrets.master_secret(),
                self.hs.using_ems,
            ));

            let worked = self.hs.config.session_storage.put(
                ServerSessionKey::from(&self.hs.session_id),
                value.encoding(),
            );
            if worked {
                debug!("Session saved");
            } else {
                debug!("Session not saved");
            }
        }

        // Send our CCS and Finished.
        self.hs
            .transcript
            .add_message(&input.message);
        if let Some(encrypter) = self.pending_encrypter {
            assert!(!self.resuming);
            if self.hs.send_ticket {
                let now = self.hs.config.current_time()?;
                if let Some(ticketer) = self.hs.config.ticketer.as_deref() {
                    emit_ticket(
                        &self.secrets,
                        &mut self.hs.transcript,
                        self.hs.using_ems,
                        self.peer_identity.as_ref(),
                        self.hs.alpn_protocol.as_ref(),
                        self.hs.sni.as_ref(),
                        self.hs.resumption_data,
                        output,
                        ticketer,
                        now,
                    )?;
                }
            }
            emit_ccs(output)?;
            output.send().set_encrypter(Encrypter {
                encrypter,
                limit: self
                    .secrets
                    .suite()
                    .common
                    .confidentiality_limit,
            });
            emit_finished(&self.secrets, &mut self.hs.transcript, output, &proof)?;
        }

        if let Some(identity) = self.peer_identity {
            output.output(OutputEvent::PeerIdentity(identity));
        }

        let extracted_secrets = self
            .hs
            .config
            .enable_secret_extraction
            .then(|| {
                self.secrets
                    .extract_secrets(Side::Server)
            });

        output.output(OutputEvent::ExtendedMainSecret(self.hs.using_ems));
        output.output(OutputEvent::Exporter(self.secrets.into_exporter()));
        output.start_traffic();

        Ok(Box::new(ExpectTraffic {
            extracted_secrets,
            _fin_verified: fin_verified,
        })
        .into())
    }
}

impl From<Box<ExpectFinished>> for ServerState {
    fn from(value: Box<ExpectFinished>) -> Self {
        Self::Tls12(value)
    }
}

struct HandshakeState {
    config: Arc<ServerConfig>,
    transcript: HandshakeHash,
    session_id: SessionId,
    alpn_protocol: Option<ApplicationProtocol<'static>>,
    sni: Option<DnsName<'static>>,
    resumption_data: Vec<u8>,
    using_ems: bool,
    send_ticket: bool,
}

// --- Process traffic ---
pub(super) struct ExpectTraffic {
    // only `Some` if `config.enable_secret_extraction` is true
    extracted_secrets: Option<Result<PartiallyExtractedSecrets, Error>>,
    _fin_verified: FinishedMessageVerified,
}

impl ExpectTraffic {}

impl State<ServerSide> for ExpectTraffic {
    fn handle<'m>(
        self: Box<Self>,
        Input { message, .. }: Input<'m>,
        output: &mut dyn Output<'m>,
    ) -> Result<ServerState, Error> {
        match message.payload {
            MessagePayload::ApplicationData(payload) => {
                output.received_plaintext(DataKind::Traffic(payload))
            }
            payload => {
                return Err(inappropriate_message(
                    &payload,
                    &[ContentType::ApplicationData],
                ));
            }
        }
        Ok(self.into())
    }

    fn is_traffic(&self) -> bool {
        true
    }

    fn into_external_state(
        mut self: Box<Self>,
        _send_keys: &Option<Box<KeyScheduleTrafficSend>>,
    ) -> Result<(PartiallyExtractedSecrets, Box<dyn KernelState + 'static>), Error> {
        match self.extracted_secrets.take() {
            Some(extracted_secrets) => Ok((extracted_secrets?, self)),
            None => Err(ApiMisuse::SecretExtractionRequiresPriorOptIn.into()),
        }
    }
}

impl KernelState for ExpectTraffic {
    fn update_rx_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        Err(ApiMisuse::KeyUpdateNotAvailableForTls12.into())
    }

    #[cfg_attr(coverage_nightly, coverage(off))]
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
        Self::Tls12(value)
    }
}

struct GroupAndKeyExchange {
    group: &'static dyn SupportedKxGroup,
    kx: Box<dyn ActiveKeyExchange>,
}
