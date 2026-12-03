//! Key schedule maintenance for TLS1.3

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::ops::Deref;

use zeroize::Zeroizing;

use crate::common_state::Side;
use crate::conn::{Encrypter, Exporter, ReceivePath};
use crate::crypto::cipher::{AeadKey, Iv, Payload, RecordDecrypter, Tls13AeadAlgorithm};
use crate::crypto::kx::SharedSecret;
use crate::crypto::tls13::{
    Hkdf, HkdfExpander, HkdfLabel, Label, OkmBlock, OutputLengthError, expand,
};
use crate::crypto::{CryptoProvider, ExternalPsk, HashAlgorithm, hash, hmac};
use crate::enums::ProtocolVersion;
use crate::error::{ApiMisuse, Error};
use crate::key_log::KeyLog;
use crate::msgs::{Codec, HandshakeAlignedProof, ImportedIdentity, KdfIdentifier, SizedPayload};
use crate::quic;
use crate::suites::ConnectionTrafficSecrets;
use crate::tls13::{Tls13CipherSuite, Tls13ProtocolSuite};

// We express the state of a contained KeySchedule using these
// typestates.  This means we can write code that cannot accidentally
// (e.g.) encrypt application data using a KeySchedule solely constructed
// with an empty or trivial secret, or extract the wrong kind of secrets
// at a given point.

pub(crate) struct KeyScheduleEarlyClient(KeyScheduleEarly);

impl KeyScheduleEarlyClient {
    pub(crate) fn new(suite: Tls13ProtocolSuite, secret: &[u8]) -> Result<Self, Error> {
        Ok(Self(KeyScheduleEarly::new(Side::Client, suite, secret)?))
    }

    pub(crate) fn client_early_traffic_secret(
        &self,
        hs_hash: &hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> EarlyTrafficEncrypter {
        let secret = self
            .0
            .client_early_traffic_secret(hs_hash, key_log, client_random);
        EarlyTrafficEncrypter {
            encrypter: self.0.ks.derive_encrypter(&secret),
            secret,
        }
    }
}

impl Deref for KeyScheduleEarlyClient {
    type Target = KeyScheduleEarly;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

pub(crate) struct EarlyTrafficEncrypter {
    pub(crate) encrypter: Encrypter,
    pub(crate) secret: OkmBlock,
}

pub(crate) struct KeyScheduleEarlyServer(KeyScheduleEarly);

impl KeyScheduleEarlyServer {
    pub(crate) fn new(suite: Tls13ProtocolSuite, secret: &[u8]) -> Result<Self, Error> {
        Ok(Self(KeyScheduleEarly::new(Side::Server, suite, secret)?))
    }
    pub(crate) fn client_early_traffic_secret(
        &self,
        hs_hash: &hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> EarlyTrafficDecrypter {
        let secret = self
            .0
            .client_early_traffic_secret(hs_hash, key_log, client_random);
        EarlyTrafficDecrypter {
            decrypter: self.0.ks.derive_decrypter(&secret),
            secret,
        }
    }
}

pub(crate) struct EarlyTrafficDecrypter {
    pub(crate) decrypter: Box<dyn RecordDecrypter>,
    pub(crate) secret: OkmBlock,
}

impl Deref for KeyScheduleEarlyServer {
    type Target = KeyScheduleEarly;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// The "early secret" stage of the key schedule WITH a PSK.
///
/// This is only useful when you need to use one of the binder
/// keys, the "client_early_traffic_secret", or
/// "early_exporter_master_secret".
///
/// See [`KeySchedulePreHandshake`] for more information.
pub(crate) struct KeyScheduleEarly {
    ks: KeySchedule,
}

impl KeyScheduleEarly {
    fn new(local: Side, suite: Tls13ProtocolSuite, secret: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            ks: KeySchedule::new(local, suite, secret)?,
        })
    }

    /// Computes the `client_early_traffic_secret` and returns it.
    ///
    /// `hs_hash` is `Transcript-Hash(ClientHello)`.
    ///
    /// ```text
    /// Derive-Secret(., "c e traffic", ClientHello)
    ///               = client_early_traffic_secret
    /// ```
    fn client_early_traffic_secret(
        &self,
        hs_hash: &hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> OkmBlock {
        self.ks.derive_logged_secret(
            SecretKind::ClientEarlyTrafficSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        )
    }

    /// Computes the binder for a PSK of the given `kind`.
    ///
    /// `hs_hash` is the transcript hash up to and including the truncated `ClientHello`.
    pub(crate) fn psk_binder(&self, kind: PskKind, hs_hash: &hash::Output) -> hmac::PublicTag {
        let binder_key = self
            .ks
            .derive_for_empty_hash(match kind {
                PskKind::Resumption => SecretKind::ResumptionPskBinderKey,
                PskKind::External => SecretKind::ExternalPskBinderKey,
                PskKind::Imported => SecretKind::ImportedPskBinderKey,
            });
        self.ks
            .sign_verify_data(&binder_key, hs_hash)
    }

    pub(crate) fn early_exporter(
        &self,
        hs_hash: &hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> Box<dyn Exporter> {
        let early_exporter_secret = self.ks.derive_logged_secret(
            SecretKind::EarlyExporterMasterSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );
        Box::new(KeyScheduleExporter {
            ks: self.ks.inner,
            current_exporter_secret: early_exporter_secret,
        })
    }

    pub(crate) fn hash(&self) -> &'static dyn hash::Hash {
        self.ks
            .inner
            .state
            .suite()
            .common
            .hash_provider
    }
}

/// Where a PSK came from, which determines the label used to derive its binder key.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum PskKind {
    /// Established by a `NewSessionTicket` in a previous connection.
    Resumption,
    /// A plain external PSK, used without importing it.
    External,
    /// An external PSK, imported according to RFC 9258.
    Imported,
}

/// An external PSK, ready to be offered or accepted with the cipher suites of one
/// hash function.
///
/// A plain PSK is used as-is.  An imported PSK is imported as described in
/// [RFC 9258 section 4](https://www.rfc-editor.org/info/rfc9258#section-4).
pub(crate) struct OfferablePsk {
    /// The PSK identity, as offered in the `pre_shared_key` extension: for an
    /// imported PSK, the encoded `ImportedIdentity`.
    pub(crate) identity: Vec<u8>,
    /// The TLS1.3 PSK, which is input to the key schedule: for an imported PSK,
    /// the imported PSK `ipskx`.
    pub(crate) secret: Zeroizing<Vec<u8>>,
    /// Determines the label used to derive the binder key.
    pub(crate) kind: PskKind,
}

impl OfferablePsk {
    /// Prepares `psk` for use with cipher suites that have the same hash function as `target`.
    ///
    /// Returns `None` if `psk` cannot be used with `target`.  A plain PSK needs `target`
    /// to have its own hash function.  An imported PSK needs a KDF identifier for the
    /// hash function of `target`, and a TLS1.3 cipher suite in `provider` with the hash
    /// function of `psk`.
    pub(crate) fn new(
        psk: &ExternalPsk,
        target: &Tls13CipherSuite,
        provider: &CryptoProvider,
    ) -> Option<Self> {
        let target_hash = target.common.hash_provider;
        let identity = Self::identity(psk, target_hash.algorithm())?;

        if !psk.is_imported() {
            return Some(Self {
                identity,
                secret: Zeroizing::new(psk.key().to_vec()),
                kind: PskKind::External,
            });
        }

        // The import uses the hash function associated with `psk`, which may differ
        // from that of `target`.
        let psk_suite = provider
            .tls13_cipher_suites
            .iter()
            .find(|suite| suite.common.hash_provider.algorithm() == psk.hash())?;

        // epskx = HKDF-Extract(0, epsk)
        let epskx = psk_suite
            .hkdf_provider
            .extract_from_secret(None, psk.key());

        // ipskx = HKDF-Expand-Label(epskx, "derived psk", Hash(ImportedIdentity), L)
        let mut ipskx = Zeroizing::new(vec![0u8; target_hash.output_len()]);
        hkdf_expand_label_slice(
            epskx.as_ref(),
            Label::fixed(b"derived psk"),
            psk_suite
                .common
                .hash_provider
                .hash(&identity)
                .as_ref(),
            &mut ipskx,
        )
        .ok()?;

        Some(Self {
            identity,
            secret: ipskx,
            kind: PskKind::Imported,
        })
    }

    /// The identity offered for `psk` with cipher suites of `target_hash`: for an
    /// imported PSK, its encoded `ImportedIdentity`.
    ///
    /// Returns `None` if `psk` cannot be offered for `target_hash`: if it is a plain
    /// PSK with another hash function, or an imported PSK and there is no KDF
    /// identifier for `target_hash`.
    pub(crate) fn identity(psk: &ExternalPsk, target_hash: HashAlgorithm) -> Option<Vec<u8>> {
        if !psk.is_imported() {
            return (target_hash == psk.hash()).then(|| psk.identity().to_vec());
        }

        let target_kdf = match target_hash {
            HashAlgorithm::SHA256 => KdfIdentifier::HKDF_SHA256,
            HashAlgorithm::SHA384 => KdfIdentifier::HKDF_SHA384,
            _ => return None,
        };

        Some(
            ImportedIdentity {
                external_identity: SizedPayload::from(Payload::Borrowed(psk.identity())),
                context: SizedPayload::from(Payload::Borrowed(psk.context())),
                target_protocol: ProtocolVersion::TLSv1_3,
                target_kdf,
            }
            .encoding(),
        )
    }
}

/// The "early secret" stage of the key schedule.
///
/// Call [`KeySchedulePreHandshake::new`] to create it without
/// a PSK, or use [`From<KeyScheduleEarly>`] to create it with
/// a PSK.
///
/// ```text
///          0
///          |
///          v
/// PSK -> HKDF-Extract = Early Secret
///          |
///          +-----> Derive-Secret(., "ext binder" | "res binder" | "imp binder", "")
///          |                     = binder_key
///          |
///          +-----> Derive-Secret(., "c e traffic", ClientHello)
///          |                     = client_early_traffic_secret
///          |
///          +-----> Derive-Secret(., "e exp master", ClientHello)
///          |                     = early_exporter_master_secret
///          v
///    Derive-Secret(., "derived", "")
/// ```
pub(crate) struct KeySchedulePreHandshake {
    ks: KeySchedule,
}

impl KeySchedulePreHandshake {
    /// Creates a key schedule without a PSK.
    pub(crate) fn new(local: Side, suite: Tls13ProtocolSuite) -> Result<Self, Error> {
        Ok(Self {
            ks: KeySchedule::new_with_empty_secret(local, suite)?,
        })
    }

    /// `shared_secret` is the "(EC)DHE" secret input to
    /// "HKDF-Extract":
    ///
    /// ```text
    /// (EC)DHE -> HKDF-Extract = Handshake Secret
    /// ```
    pub(crate) fn into_handshake(
        mut self,
        shared_secret: SharedSecret,
    ) -> KeyScheduleHandshakeStart {
        self.ks
            .input_secret(shared_secret.secret_bytes());
        KeyScheduleHandshakeStart { ks: self.ks }
    }
}

/// Creates a key schedule with a PSK.
impl From<KeyScheduleEarlyClient> for KeySchedulePreHandshake {
    fn from(KeyScheduleEarlyClient(KeyScheduleEarly { ks }): KeyScheduleEarlyClient) -> Self {
        Self { ks }
    }
}

/// Creates a key schedule with a PSK.
impl From<KeyScheduleEarlyServer> for KeySchedulePreHandshake {
    fn from(KeyScheduleEarlyServer(KeyScheduleEarly { ks }): KeyScheduleEarlyServer) -> Self {
        Self { ks }
    }
}

/// KeySchedule during handshake.
///
/// Created by [`KeySchedulePreHandshake`].
pub(crate) struct KeyScheduleHandshakeStart {
    ks: KeySchedule,
}

impl KeyScheduleHandshakeStart {
    pub(crate) fn derive_client_handshake_secrets(
        mut self,
        hs_hash: hash::Output,
        state: Tls13ProtocolSuite,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> ClientHandshakeSecrets {
        debug_assert_eq!(self.ks.side, Side::Client);
        // Suite might have changed due to resumption
        self.ks.inner.state = state;
        let (key_schedule, quic) = self.into_handshake(hs_hash, key_log, client_random);

        // Decrypt with the peer's key
        ClientHandshakeSecrets {
            decrypter: key_schedule
                .ks
                .derive_decrypter(&key_schedule.server_handshake_traffic_secret),
            key_schedule,
            quic,
        }
    }

    /// Derives the handshake traffic secrets, and an encrypter for the server's.
    pub(crate) fn derive_server_handshake_secrets(
        self,
        hs_hash: hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> ServerHandshakeSecrets {
        debug_assert_eq!(self.ks.side, Side::Server);
        let (key_schedule, quic) = self.into_handshake(hs_hash, key_log, client_random);

        // Set up to encrypt with handshake secrets, but decrypt with early_data keys.
        // If not doing early_data after all, this is corrected later to the handshake
        // keys (now stored in key_schedule).
        ServerHandshakeSecrets {
            encrypter: key_schedule
                .ks
                .derive_encrypter(&key_schedule.server_handshake_traffic_secret),
            key_schedule,
            quic,
        }
    }

    pub(crate) fn server_ech_confirmation_secret(
        &self,
        client_hello_inner_random: &[u8],
        hs_hash: hash::Output,
    ) -> [u8; 8] {
        /*
        Per RFC 9849 section 7.2:
        <https://www.rfc-editor.org/info/rfc9849#section-7.2>
        accept_confirmation = HKDF-Expand-Label(
          HKDF-Extract(0, ClientHelloInner.random),
          "ech accept confirmation",
          transcript_ech_conf,8)
         */
        hkdf_expand_label(
            self.ks
                .state
                .suite()
                .hkdf_provider
                .extract_from_secret(None, client_hello_inner_random)
                .as_ref(),
            SecretKind::ServerEchConfirmationSecret.label(),
            hs_hash.as_ref(),
        )
    }

    fn into_handshake(
        self,
        hs_hash: hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> (KeyScheduleHandshake, Option<quic::SecretUpdate>) {
        // Derive the handshake traffic secrets from the transcript hash of
        // ClientHello..ServerHello (passed in as `hs_hash`).
        let client_secret = self.ks.derive_logged_secret(
            SecretKind::ClientHandshakeTrafficSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );

        let server_secret = self.ks.derive_logged_secret(
            SecretKind::ServerHandshakeTrafficSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );

        let quic = self
            .ks
            .derive_quic(&client_secret, &server_secret);
        let key_schedule = KeyScheduleHandshake {
            ks: self.ks,
            client_handshake_traffic_secret: client_secret,
            server_handshake_traffic_secret: server_secret,
        };

        (key_schedule, quic)
    }
}

/// The client's key schedule and keys after deriving the handshake traffic secrets.
pub(crate) struct ClientHandshakeSecrets {
    pub(crate) key_schedule: KeyScheduleHandshake,
    pub(crate) decrypter: Box<dyn RecordDecrypter>,
    pub(crate) quic: Option<quic::SecretUpdate>,
}

/// The server's key schedule and keys after deriving the handshake traffic secrets.
pub(crate) struct ServerHandshakeSecrets {
    pub(crate) key_schedule: KeyScheduleHandshake,
    pub(crate) encrypter: Encrypter,
    pub(crate) quic: Option<quic::SecretUpdate>,
}

pub(crate) struct KeyScheduleHandshake {
    ks: KeySchedule,
    client_handshake_traffic_secret: OkmBlock,
    server_handshake_traffic_secret: OkmBlock,
}

impl KeyScheduleHandshake {
    pub(crate) fn sign_server_finish(
        &self,
        hs_hash: &hash::Output,
        _proof: &HandshakeAlignedProof,
    ) -> hmac::PublicTag {
        self.ks
            .sign_finish(&self.server_handshake_traffic_secret, hs_hash)
    }

    pub(crate) fn handshake_encrypter(&self) -> Encrypter {
        debug_assert_eq!(self.ks.side, Side::Client);
        self.ks
            .derive_encrypter(&self.client_handshake_traffic_secret)
    }

    pub(crate) fn set_handshake_decrypter(
        &self,
        skip_requested: Option<usize>,
        receive: &mut ReceivePath,
        proof: &HandshakeAlignedProof,
    ) {
        debug_assert_eq!(self.ks.side, Side::Server);
        let secret = &self.client_handshake_traffic_secret;
        match skip_requested {
            None => self
                .ks
                .set_decrypter(secret, receive, proof),
            Some(max_early_data_size) => receive
                .decrypt_state
                .set_record_decrypter_with_trial_decryption(
                    self.ks
                        .derive_decrypter(&self.client_handshake_traffic_secret),
                    max_early_data_size,
                    proof,
                ),
        }
    }

    pub(crate) fn into_traffic_with_client_finished_pending(
        self,
        hs_hash: hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> ServerTrafficSecrets {
        debug_assert_eq!(self.ks.side, Side::Server);

        let before_finished =
            KeyScheduleBeforeFinished::new(self.ks, hs_hash, key_log, client_random);
        let (client_secret, server_secret) = (
            &before_finished.current_client_traffic_secret,
            &before_finished.current_server_traffic_secret,
        );

        ServerTrafficSecrets {
            encrypter: before_finished
                .ks
                .derive_encrypter(server_secret),
            quic: before_finished
                .ks
                .derive_quic(client_secret, server_secret),
            key_schedule: KeyScheduleTrafficWithClientFinishedPending {
                handshake_client_traffic_secret: self.client_handshake_traffic_secret,
                before_finished,
            },
        }
    }

    pub(crate) fn into_pre_finished_client_traffic(
        self,
        pre_finished_hash: hash::Output,
        handshake_hash: hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> (KeyScheduleClientBeforeFinished, hmac::PublicTag) {
        let before_finished =
            KeyScheduleBeforeFinished::new(self.ks, pre_finished_hash, key_log, client_random);
        let tag = before_finished
            .ks
            .sign_finish(&self.client_handshake_traffic_secret, &handshake_hash);
        (KeyScheduleClientBeforeFinished(before_finished), tag)
    }

    pub(crate) fn is_quic(&self) -> bool {
        self.ks.state.is_quic()
    }
}

/// The server's key schedule and keys after deriving the application traffic secrets.
///
/// The client's application traffic secret is not used until the client's Finished
/// message has been received.
pub(crate) struct ServerTrafficSecrets {
    pub(crate) key_schedule: KeyScheduleTrafficWithClientFinishedPending,
    pub(crate) encrypter: Encrypter,
    pub(crate) quic: Option<quic::SecretUpdate>,
}

/// Keys derived (but not installed) before client's Finished message.
pub(crate) struct KeyScheduleBeforeFinished {
    ks: KeySchedule,
    current_client_traffic_secret: OkmBlock,
    current_server_traffic_secret: OkmBlock,
    current_exporter_secret: OkmBlock,
}

impl KeyScheduleBeforeFinished {
    fn new(
        mut ks: KeySchedule,
        hs_hash: hash::Output,
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> Self {
        ks.input_empty();

        let current_client_traffic_secret = ks.derive_logged_secret(
            SecretKind::ClientApplicationTrafficSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );

        let current_server_traffic_secret = ks.derive_logged_secret(
            SecretKind::ServerApplicationTrafficSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );

        let current_exporter_secret = ks.derive_logged_secret(
            SecretKind::ExporterMasterSecret,
            hs_hash.as_ref(),
            key_log,
            client_random,
        );

        Self {
            ks,
            current_client_traffic_secret,
            current_server_traffic_secret,
            current_exporter_secret,
        }
    }

    pub(crate) fn into_traffic(
        self,
        hs_hash: hash::Output,
    ) -> (
        KeyScheduleTraffic,
        KeyScheduleExporter,
        KeyScheduleResumption,
    ) {
        let Self {
            ks,
            current_client_traffic_secret,
            current_server_traffic_secret,
            current_exporter_secret,
        } = self;

        let resumption_master_secret =
            ks.derive(SecretKind::ResumptionMasterSecret, hs_hash.as_ref());

        (
            KeyScheduleTraffic {
                ks: ks.inner,
                current_client_traffic_secret,
                current_server_traffic_secret,
            },
            KeyScheduleExporter {
                ks: ks.inner,
                current_exporter_secret,
            },
            KeyScheduleResumption {
                ks: ks.inner,
                resumption_master_secret,
            },
        )
    }
}

/// Client-side key schedule before the finished message is sent.
///
/// This differs from `KeyScheduleTrafficWithClientFinishedPending` because
/// none of the final traffic secrets are installed yet.  After the finished
/// message is sent, `into_traffic()` does that.
pub(crate) struct KeyScheduleClientBeforeFinished(KeyScheduleBeforeFinished);

impl KeyScheduleClientBeforeFinished {
    pub(crate) fn into_traffic(self, hs_hash: hash::Output) -> ClientTrafficSecrets {
        let next = self.0;

        debug_assert_eq!(next.ks.side, Side::Client);
        let (client_secret, server_secret) = (
            &next.current_client_traffic_secret,
            &next.current_server_traffic_secret,
        );

        let decrypter = next.ks.derive_decrypter(server_secret);
        let encrypter = next.ks.derive_encrypter(client_secret);
        let quic = next
            .ks
            .derive_quic(client_secret, server_secret);
        let (key_schedule, exporter, resumption) = next.into_traffic(hs_hash);

        ClientTrafficSecrets {
            key_schedule,
            exporter,
            resumption,
            decrypter,
            encrypter,
            quic,
        }
    }
}

pub(crate) struct ClientTrafficSecrets {
    pub(crate) key_schedule: KeyScheduleTraffic,
    pub(crate) exporter: KeyScheduleExporter,
    pub(crate) resumption: KeyScheduleResumption,
    pub(crate) decrypter: Box<dyn RecordDecrypter>,
    pub(crate) encrypter: Encrypter,
    pub(crate) quic: Option<quic::SecretUpdate>,
}

/// KeySchedule during traffic stage, retaining the ability to calculate the client's
/// finished verify_data. The traffic stage key schedule can be extracted from it
/// through signing the client finished hash.
pub(crate) struct KeyScheduleTrafficWithClientFinishedPending {
    handshake_client_traffic_secret: OkmBlock,
    before_finished: KeyScheduleBeforeFinished,
}

impl KeyScheduleTrafficWithClientFinishedPending {
    pub(crate) fn update_decrypter(
        &self,
        receive: &mut ReceivePath,
        proof: &HandshakeAlignedProof,
    ) {
        debug_assert_eq!(self.before_finished.ks.side, Side::Server);
        self.before_finished.ks.set_decrypter(
            &self.handshake_client_traffic_secret,
            receive,
            proof,
        );
    }

    pub(crate) fn sign_client_finish(
        self,
        hs_hash: &hash::Output,
        receive: &mut ReceivePath,
        proof: &HandshakeAlignedProof,
    ) -> (KeyScheduleBeforeFinished, hmac::PublicTag) {
        debug_assert_eq!(self.before_finished.ks.side, Side::Server);
        let tag = self
            .before_finished
            .ks
            .sign_finish(&self.handshake_client_traffic_secret, hs_hash);

        // Install keying to read future messages.
        self.before_finished.ks.set_decrypter(
            &self
                .before_finished
                .current_client_traffic_secret,
            receive,
            proof,
        );

        (self.before_finished, tag)
    }
}

/// KeySchedule during traffic stage.  All traffic & exporter keys are guaranteed
/// to be available.
pub(crate) struct KeyScheduleTraffic {
    ks: KeyScheduleSuite,
    current_client_traffic_secret: OkmBlock,
    current_server_traffic_secret: OkmBlock,
}

impl KeyScheduleTraffic {
    pub(crate) fn split(self) -> (KeyScheduleTrafficSend, KeyScheduleTrafficReceive) {
        let (send, receive) = match self.ks.side {
            Side::Client => (
                self.current_client_traffic_secret,
                self.current_server_traffic_secret,
            ),
            Side::Server => (
                self.current_server_traffic_secret,
                self.current_client_traffic_secret,
            ),
        };

        (
            KeyScheduleTrafficSend {
                ks: self.ks,
                current: send,
            },
            KeyScheduleTrafficReceive {
                ks: self.ks,
                current: receive,
            },
        )
    }
}

/// KeySchedule during traffic stage for send direction.
pub(crate) struct KeyScheduleTrafficSend {
    ks: KeyScheduleSuite,
    current: OkmBlock,
}

impl KeyScheduleTrafficSend {
    pub(crate) fn update_encrypter_for_key_update(&mut self) -> Encrypter {
        let secret = self.ks.derive_next(&self.current);
        let encrypter = self.ks.derive_encrypter(&secret);
        self.current = secret;
        encrypter
    }

    pub(crate) fn update_encrypter(&mut self) -> Encrypter {
        let secret = self.ks.derive_next(&self.current);
        let encrypter = self.ks.derive_encrypter(&secret);
        self.current = secret;
        encrypter
    }

    pub(crate) fn refresh_traffic_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        self.current = self.ks.derive_next(&self.current);
        self.extract()
    }

    pub(crate) fn extract(&self) -> Result<ConnectionTrafficSecrets, Error> {
        let suite = self.ks.state.suite();
        let (key, iv) = expand_secret(
            &self.current,
            suite.hkdf_provider,
            suite.aead_alg.key_len(),
            suite.aead_alg.iv_len(),
        );

        Ok(suite.aead_alg.extract_keys(key, iv)?)
    }
}

/// KeySchedule during traffic stage for receive direction.
pub(crate) struct KeyScheduleTrafficReceive {
    ks: KeyScheduleSuite,
    current: OkmBlock,
}

impl KeyScheduleTrafficReceive {
    pub(crate) fn update_decrypter(
        &mut self,
        receive: &mut ReceivePath,
        proof: &HandshakeAlignedProof,
    ) {
        let secret = self.ks.derive_next(&self.current);
        self.ks
            .set_decrypter(&secret, receive, proof);
        self.current = secret;
    }

    pub(crate) fn refresh_traffic_secret(&mut self) -> Result<ConnectionTrafficSecrets, Error> {
        self.current = self.ks.derive_next(&self.current);
        self.extract()
    }

    pub(crate) fn extract(&self) -> Result<ConnectionTrafficSecrets, Error> {
        let suite = self.ks.state.suite();
        let (key, iv) = expand_secret(
            &self.current,
            suite.hkdf_provider,
            suite.aead_alg.key_len(),
            suite.aead_alg.iv_len(),
        );

        Ok(suite.aead_alg.extract_keys(key, iv)?)
    }

    pub(crate) fn is_quic(&self) -> bool {
        self.ks.state.is_quic()
    }
}

pub(crate) struct KeyScheduleExporter {
    ks: KeyScheduleSuite,
    current_exporter_secret: OkmBlock,
}

impl Exporter for KeyScheduleExporter {
    fn derive(&self, label: &[u8], context: Option<&[u8]>, out: &mut [u8]) -> Result<(), Error> {
        self.ks
            .export_keying_material(&self.current_exporter_secret, label, context, out)
    }
}

pub(crate) struct KeyScheduleResumption {
    ks: KeyScheduleSuite,
    resumption_master_secret: OkmBlock,
}

impl KeyScheduleResumption {
    pub(crate) fn derive_ticket_psk(&self, nonce: &[u8]) -> OkmBlock {
        self.ks
            .derive_ticket_psk(&self.resumption_master_secret, nonce)
    }
}

fn expand_secret(
    secret: &OkmBlock,
    hkdf: &'static dyn Hkdf,
    aead_key_len: usize,
    iv_len: usize,
) -> (AeadKey, Iv) {
    let expander = hkdf.expander_for_okm(secret);

    (
        hkdf_expand_label_aead_key(expander.as_ref(), aead_key_len, Label::fixed(b"key"), &[]),
        derive_traffic_iv(expander.as_ref(), iv_len),
    )
}

/// This is the TLS1.3 key schedule.  It stores the current secret and
/// the type of hash.  This isn't used directly; but only through the
/// typestates.
struct KeySchedule {
    current: Box<dyn HkdfExpander>,
    inner: KeyScheduleSuite,
}

impl KeySchedule {
    fn new(side: Side, suite: Tls13ProtocolSuite, secret: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            current: suite
                .suite()
                .hkdf_provider
                .extract_from_secret(None, secret),
            inner: KeyScheduleSuite { side, state: suite },
        })
    }

    /// Creates a key schedule without a PSK.
    fn new_with_empty_secret(side: Side, state: Tls13ProtocolSuite) -> Result<Self, Error> {
        Ok(Self {
            current: state
                .suite()
                .hkdf_provider
                .extract_from_zero_ikm(None),
            inner: KeyScheduleSuite { side, state },
        })
    }

    /// Input the empty secret.
    ///
    /// RFC 9846: "If a given secret is not available, then the
    /// 0-value consisting of a string of Hash.length bytes set
    /// to zeros is used."
    fn input_empty(&mut self) {
        let salt = self.derive_for_empty_hash(SecretKind::DerivedSecret);
        self.current = self
            .state
            .suite()
            .hkdf_provider
            .extract_from_zero_ikm(Some(salt.as_ref()));
    }

    /// Input the given secret.
    fn input_secret(&mut self, secret: &[u8]) {
        let salt = self.derive_for_empty_hash(SecretKind::DerivedSecret);
        self.current = self
            .state
            .suite()
            .hkdf_provider
            .extract_from_secret(Some(salt.as_ref()), secret);
    }

    /// Derive a secret of given `kind`, using current handshake hash `hs_hash`.
    ///
    /// More specifically
    /// ```text
    ///    Derive-Secret(., "derived", Messages)
    /// ```
    /// where `hs_hash` is `Messages`.
    fn derive(&self, kind: SecretKind, hs_hash: &[u8]) -> OkmBlock {
        hkdf_expand_label_block(self.current.as_ref(), kind.label(), hs_hash)
    }

    fn derive_logged_secret(
        &self,
        kind: SecretKind,
        hs_hash: &[u8],
        key_log: &dyn KeyLog,
        client_random: &[u8; 32],
    ) -> OkmBlock {
        let output = self.derive(kind, hs_hash);

        let log_label = kind
            .log_label()
            .expect("not a loggable secret");
        if key_log.will_log(log_label) {
            key_log.log(log_label, client_random, output.as_ref());
        }
        output
    }

    /// Derive a secret of given `kind` using the hash of the empty string
    /// for the handshake hash.
    ///
    /// More specifically:
    /// ```text
    /// Derive-Secret(., Label, "")
    /// ```
    /// where `kind` is `Label`.
    ///
    /// Useful only for the following `SecretKind`s:
    /// - `SecretKind::ExternalPskBinderKey`
    /// - `SecretKind::ImportedPskBinderKey`
    /// - `SecretKind::ResumptionPskBinderKey`
    /// - `SecretKind::DerivedSecret`
    fn derive_for_empty_hash(&self, kind: SecretKind) -> OkmBlock {
        let hp = self.state.suite().common.hash_provider;
        let empty_hash = hp
            .algorithm()
            .hash_for_empty_input()
            .unwrap_or_else(|| hp.hash(b""));
        self.derive(kind, empty_hash.as_ref())
    }
}

impl Deref for KeySchedule {
    type Target = KeyScheduleSuite;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

/// This is a component part of `KeySchedule`, and groups operations
/// that do not depend on the root key schedule secret.
#[derive(Clone, Copy)]
struct KeyScheduleSuite {
    side: Side,
    state: Tls13ProtocolSuite,
}

impl KeyScheduleSuite {
    fn derive_quic(
        &self,
        client_secret: &OkmBlock,
        server_secret: &OkmBlock,
    ) -> Option<quic::SecretUpdate> {
        let Tls13ProtocolSuite::Quic(suite) = &self.state else {
            return None;
        };

        Some(quic::SecretUpdate {
            client: client_secret.clone(),
            server: server_secret.clone(),
            suite: *suite,
            side: self.side,
        })
    }

    fn derive_encrypter(&self, secret: &OkmBlock) -> Encrypter {
        let suite = self.state.suite();
        let expander = suite
            .hkdf_provider
            .expander_for_okm(secret);
        let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref(), suite.aead_alg.iv_len());

        Encrypter {
            encrypter: suite.aead_alg.encrypter(key, iv),
            limit: suite.common.confidentiality_limit,
        }
    }

    fn set_decrypter(
        &self,
        secret: &OkmBlock,
        receive: &mut ReceivePath,
        proof: &HandshakeAlignedProof,
    ) {
        receive
            .decrypt_state
            .set_record_decrypter(self.derive_decrypter(secret), proof);
    }

    fn derive_decrypter(&self, secret: &OkmBlock) -> Box<dyn RecordDecrypter> {
        let suite = self.state.suite();
        let expander = suite
            .hkdf_provider
            .expander_for_okm(secret);
        let key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        let iv = derive_traffic_iv(expander.as_ref(), suite.aead_alg.iv_len());
        suite.aead_alg.decrypter(key, iv)
    }

    /// Sign the finished message consisting of `hs_hash` using a current
    /// traffic secret.
    ///
    /// See RFC 9846 section 4.5.3.
    fn sign_finish(&self, base_key: &OkmBlock, hs_hash: &hash::Output) -> hmac::PublicTag {
        self.sign_verify_data(base_key, hs_hash)
    }

    /// Sign the finished message consisting of `hs_hash` using the key material
    /// `base_key`.
    ///
    /// See RFC 9846 section 4.5.3.
    fn sign_verify_data(&self, base_key: &OkmBlock, hs_hash: &hash::Output) -> hmac::PublicTag {
        let suite = self.state.suite();
        let expander = suite
            .hkdf_provider
            .expander_for_okm(base_key);
        let hmac_key = hkdf_expand_label_block(expander.as_ref(), Label::fixed(b"finished"), &[]);

        suite
            .hkdf_provider
            .hmac_sign(&hmac_key, hs_hash.as_ref())
            // this is published in the handshake, in the Finished message or PSK binder
            .into_public()
    }

    /// Derive the next application traffic secret, returning it.
    fn derive_next(&self, base_key: &OkmBlock) -> OkmBlock {
        let expander = self
            .state
            .suite()
            .hkdf_provider
            .expander_for_okm(base_key);
        hkdf_expand_label_block(expander.as_ref(), Label::fixed(b"traffic upd"), &[])
    }

    /// Derive the PSK to use given a resumption_master_secret and
    /// ticket_nonce.
    fn derive_ticket_psk(&self, rms: &OkmBlock, nonce: &[u8]) -> OkmBlock {
        let expander = self
            .state
            .suite()
            .hkdf_provider
            .expander_for_okm(rms);
        hkdf_expand_label_block(expander.as_ref(), Label::fixed(b"resumption"), nonce)
    }

    fn export_keying_material(
        &self,
        current_exporter_secret: &OkmBlock,
        label: &[u8],
        context: Option<&[u8]>,
        out: &mut [u8],
    ) -> Result<(), Error> {
        let label = Label::tls13(label)?;

        let suite = self.state.suite();
        let secret = {
            let h_empty = suite.common.hash_provider.hash(&[]);

            let expander = suite
                .hkdf_provider
                .expander_for_okm(current_exporter_secret);
            hkdf_expand_label_block(expander.as_ref(), label, h_empty.as_ref())
        };

        let h_context = suite
            .common
            .hash_provider
            .hash(context.unwrap_or(&[]));

        let expander = suite
            .hkdf_provider
            .expander_for_okm(&secret);
        hkdf_expand_label_slice(
            expander.as_ref(),
            Label::fixed(b"exporter"),
            h_context.as_ref(),
            out,
        )
        .map_err(|_| ApiMisuse::ExporterOutputTooLong.into())
    }
}

/// [HKDF-Expand-Label] where the output is an AEAD key.
///
/// [HKDF-Expand-Label]: <https://www.rfc-editor.org/info/rfc9846#section-7.1>
pub(crate) fn derive_traffic_key(
    expander: &dyn HkdfExpander,
    aead_alg: &dyn Tls13AeadAlgorithm,
) -> AeadKey {
    hkdf_expand_label_aead_key(expander, aead_alg.key_len(), Label::fixed(b"key"), &[])
}

/// [HKDF-Expand-Label] where the output is an IV with a specified length.
///
/// [HKDF-Expand-Label]: <https://www.rfc-editor.org/info/rfc9846#section-7.1>
pub(crate) fn derive_traffic_iv(expander: &dyn HkdfExpander, iv_len: usize) -> Iv {
    hkdf_expand_label_iv(expander, Label::fixed(b"iv"), &[], iv_len)
}

/// [HKDF-Expand-Label] where the output length is a compile-time constant, and therefore
/// it is infallible.
///
/// [HKDF-Expand-Label]: <https://www.rfc-editor.org/info/rfc9846#section-7.1>
pub(crate) fn hkdf_expand_label<T: From<[u8; N]>, const N: usize>(
    expander: &dyn HkdfExpander,
    label: Label<'_>,
    context: &[u8],
) -> T {
    expand(expander, &HkdfLabel::new(label, context, N).info())
}

/// [HKDF-Expand-Label] where the output is one block in size.
pub(crate) fn hkdf_expand_label_block(
    expander: &dyn HkdfExpander,
    label: Label<'_>,
    context: &[u8],
) -> OkmBlock {
    expander.expand_block(&HkdfLabel::new(label, context, expander.hash_len()).info())
}

/// [HKDF-Expand-Label] where the output is an AEAD key.
pub(crate) fn hkdf_expand_label_aead_key(
    expander: &dyn HkdfExpander,
    key_len: usize,
    label: Label<'_>,
    context: &[u8],
) -> AeadKey {
    AeadKey::expand(expander, &HkdfLabel::new(label, context, key_len), key_len)
        .expect("AEAD key length from cipher suite must be within MAX_LEN")
}

/// [HKDF-Expand-Label] where the output is an IV.
pub(crate) fn hkdf_expand_label_iv(
    expander: &dyn HkdfExpander,
    label: Label<'_>,
    context: &[u8],
    iv_len: usize,
) -> Iv {
    let label = HkdfLabel::new(label, context, iv_len);
    let mut buf = [0u8; Iv::MAX_LEN];
    expander
        .expand_slice(&label.info(), &mut buf[..iv_len])
        .unwrap();
    Iv::new(&buf[..iv_len]).expect("IV length from cipher suite must be within MAX_LEN")
}

/// [HKDF-Expand-Label] where the output is a slice.
///
/// This can fail because HKDF-Expand is limited in its maximum output length.
fn hkdf_expand_label_slice(
    expander: &dyn HkdfExpander,
    label: Label<'_>,
    context: &[u8],
    output: &mut [u8],
) -> Result<(), OutputLengthError> {
    expander.expand_slice(&HkdfLabel::new(label, context, output.len()).info(), output)
}

pub(crate) fn server_ech_hrr_confirmation_secret(
    hkdf_provider: &'static dyn Hkdf,
    client_hello_inner_random: &[u8],
    hs_hash: hash::Output,
) -> [u8; 8] {
    /*
    Per RFC 9849 section 7.2.1:
    <https://www.rfc-editor.org/info/rfc9849#section-7.2.1>
    hrr_accept_confirmation = HKDF-Expand-Label(
      HKDF-Extract(0, ClientHelloInner1.random),
      "hrr ech accept confirmation",
      transcript_hrr_ech_conf,
      8)
     */
    hkdf_expand_label(
        hkdf_provider
            .extract_from_secret(None, client_hello_inner_random)
            .as_ref(),
        SecretKind::ServerEchHrrConfirmationSecret.label(),
        hs_hash.as_ref(),
    )
}

/// The kinds of secret we can extract from `KeySchedule`.
#[derive(Debug, Clone, Copy, PartialEq)]
enum SecretKind {
    ResumptionPskBinderKey,
    ExternalPskBinderKey,
    ImportedPskBinderKey,
    ClientEarlyTrafficSecret,
    EarlyExporterMasterSecret,
    ClientHandshakeTrafficSecret,
    ServerHandshakeTrafficSecret,
    ClientApplicationTrafficSecret,
    ServerApplicationTrafficSecret,
    ExporterMasterSecret,
    ResumptionMasterSecret,
    DerivedSecret,
    ServerEchConfirmationSecret,
    ServerEchHrrConfirmationSecret,
}

impl SecretKind {
    fn label(self) -> Label<'static> {
        use self::SecretKind::*;
        match self {
            ResumptionPskBinderKey => Label::fixed(b"res binder"),
            ExternalPskBinderKey => Label::fixed(b"ext binder"),
            // https://www.rfc-editor.org/info/rfc9258#section-4.2
            ImportedPskBinderKey => Label::fixed(b"imp binder"),
            ClientEarlyTrafficSecret => Label::fixed(b"c e traffic"),
            EarlyExporterMasterSecret => Label::fixed(b"e exp master"),
            ClientHandshakeTrafficSecret => Label::fixed(b"c hs traffic"),
            ServerHandshakeTrafficSecret => Label::fixed(b"s hs traffic"),
            ClientApplicationTrafficSecret => Label::fixed(b"c ap traffic"),
            ServerApplicationTrafficSecret => Label::fixed(b"s ap traffic"),
            ExporterMasterSecret => Label::fixed(b"exp master"),
            ResumptionMasterSecret => Label::fixed(b"res master"),
            DerivedSecret => Label::fixed(b"derived"),
            // https://www.rfc-editor.org/info/rfc9849#section-7.2
            ServerEchConfirmationSecret => Label::fixed(b"ech accept confirmation"),
            // https://www.rfc-editor.org/info/rfc9849#section-7.2.1
            ServerEchHrrConfirmationSecret => Label::fixed(b"hrr ech accept confirmation"),
        }
    }

    fn log_label(self) -> Option<&'static str> {
        use self::SecretKind::*;
        Some(match self {
            ClientEarlyTrafficSecret => "CLIENT_EARLY_TRAFFIC_SECRET",
            EarlyExporterMasterSecret => "EARLY_EXPORTER_SECRET",
            ClientHandshakeTrafficSecret => "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            ServerHandshakeTrafficSecret => "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            ClientApplicationTrafficSecret => "CLIENT_TRAFFIC_SECRET_0",
            ServerApplicationTrafficSecret => "SERVER_TRAFFIC_SECRET_0",
            ExporterMasterSecret => "EXPORTER_SECRET",
            _ => {
                return None;
            }
        })
    }
}

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "x86_64")))]
mod tests {
    use core::fmt::Debug;

    use super::*;
    use crate::crypto::{TEST_PROVIDER, TLS13_TEST_SUITE};
    use crate::key_log::KeyLog;
    use crate::tls13::Tls13CipherSuite;

    /// Checks that HKDF-Expand-Label asks the expander for exactly the
    /// number of bytes encoded in the HkdfLabel length field, for AEAD
    /// keys of both supported sizes and for whole blocks.
    #[test]
    fn expand_label_length_matches_hkdf_label() {
        let expander = LengthCheckingExpander;
        let expected = [LengthCheckingExpander::FILL; LengthCheckingExpander::HASH_LEN];

        for key_len in [16, 32] {
            let key = hkdf_expand_label_aead_key(&expander, key_len, Label::fixed(b"key"), &[]);
            assert_eq!(key.as_ref(), &expected[..key_len]);
        }

        let block = hkdf_expand_label_block(&expander, Label::fixed(b"derived"), &[]);
        assert_eq!(block.as_ref(), &expected[..]);
    }

    /// An expander that rejects any request whose output length differs
    /// from the length encoded at the start of the info.
    struct LengthCheckingExpander;

    impl LengthCheckingExpander {
        const HASH_LEN: usize = 32;
        const FILL: u8 = 0xab;
    }

    impl HkdfExpander for LengthCheckingExpander {
        fn expand_slice(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), OutputLengthError> {
            let info = info.concat();
            let encoded = u16::from_be_bytes([info[0], info[1]]) as usize;
            assert_eq!(output.len(), encoded, "L does not match HkdfLabel.length");
            output.fill(Self::FILL);
            Ok(())
        }

        fn expand_block(&self, info: &[&[u8]]) -> OkmBlock {
            let mut block = [0u8; Self::HASH_LEN];
            self.expand_slice(info, &mut block)
                .unwrap();
            OkmBlock::new(&block)
        }

        fn hash_len(&self) -> usize {
            Self::HASH_LEN
        }
    }

    #[test]
    fn imported_psk() {
        let psk = ExternalPsk::new(b"psk1".to_vec(), b"ABCD".repeat(8))
            .unwrap()
            .with_context(b"context1".to_vec())
            .unwrap();
        let imported = OfferablePsk::new(&psk, TLS13_TEST_SUITE, &TEST_PROVIDER).unwrap();
        assert_eq!(imported.kind, PskKind::Imported);

        // ImportedIdentity { "psk1", "context1", TLS1.3, HKDF_SHA256 }
        assert_eq!(
            imported.identity,
            b"\x00\x04psk1\x00\x08context1\x03\x04\x00\x01"
        );
        assert_eq!(
            imported.secret.as_slice(),
            &[
                0x77, 0xcf, 0xa0, 0x40, 0xc1, 0xe1, 0xca, 0x63, 0xf0, 0xcd, 0x98, 0x9d, 0xbe, 0xfb,
                0x28, 0xf5, 0x12, 0x96, 0x25, 0xb0, 0x8c, 0xe4, 0xf2, 0x58, 0xbb, 0x82, 0x5a, 0x9b,
                0x0a, 0x46, 0x42, 0xa0,
            ]
        );
    }

    #[test]
    fn imported_psk_needs_known_hash() {
        let psk = ExternalPsk::new(b"psk1".to_vec(), b"ABCD".repeat(8))
            .unwrap()
            .with_hash(HashAlgorithm::SHA384);
        assert!(OfferablePsk::new(&psk, TLS13_TEST_SUITE, &TEST_PROVIDER).is_none());
    }

    #[test]
    fn plain_psk_used_as_is() {
        let psk = ExternalPsk::new_plain(b"psk1".to_vec(), b"ABCD".repeat(8)).unwrap();
        let plain = OfferablePsk::new(&psk, TLS13_TEST_SUITE, &TEST_PROVIDER).unwrap();
        assert_eq!(plain.kind, PskKind::External);
        assert_eq!(plain.identity, b"psk1");
        assert_eq!(plain.secret.as_slice(), b"ABCD".repeat(8));
    }

    #[test]
    fn plain_psk_needs_target_hash() {
        let psk = ExternalPsk::new_plain(b"psk1".to_vec(), b"ABCD".repeat(8))
            .unwrap()
            .with_hash(HashAlgorithm::SHA384);
        assert!(OfferablePsk::new(&psk, TLS13_TEST_SUITE, &TEST_PROVIDER).is_none());
        assert!(OfferablePsk::identity(&psk, HashAlgorithm::SHA256).is_none());
        assert_eq!(
            OfferablePsk::identity(&psk, HashAlgorithm::SHA384).unwrap(),
            b"psk1"
        );
    }

    #[test]
    fn test_vectors() {
        /* These test vectors generated with OpenSSL. */
        let hs_start_hash = [
            0xec, 0x14, 0x7a, 0x06, 0xde, 0xa3, 0xc8, 0x84, 0x6c, 0x02, 0xb2, 0x23, 0x8e, 0x41,
            0xbd, 0xdc, 0x9d, 0x89, 0xf9, 0xae, 0xa1, 0x7b, 0x5e, 0xfd, 0x4d, 0x74, 0x82, 0xaf,
            0x75, 0x88, 0x1c, 0x0a,
        ];

        let hs_full_hash = [
            0x75, 0x1a, 0x3d, 0x4a, 0x14, 0xdf, 0xab, 0xeb, 0x68, 0xe9, 0x2c, 0xa5, 0x91, 0x8e,
            0x24, 0x08, 0xb9, 0xbc, 0xb0, 0x74, 0x89, 0x82, 0xec, 0x9c, 0x32, 0x30, 0xac, 0x30,
            0xbb, 0xeb, 0x23, 0xe2,
        ];

        let ecdhe_secret = [
            0xe7, 0xb8, 0xfe, 0xf8, 0x90, 0x3b, 0x52, 0x0c, 0xb9, 0xa1, 0x89, 0x71, 0xb6, 0x9d,
            0xd4, 0x5d, 0xca, 0x53, 0xce, 0x2f, 0x12, 0xbf, 0x3b, 0xef, 0x93, 0x15, 0xe3, 0x12,
            0x71, 0xdf, 0x4b, 0x40,
        ];

        let client_hts = [
            0x61, 0x7b, 0x35, 0x07, 0x6b, 0x9d, 0x0e, 0x08, 0xcf, 0x73, 0x1d, 0x94, 0xa8, 0x66,
            0x14, 0x78, 0x41, 0x09, 0xef, 0x25, 0x55, 0x51, 0x92, 0x1d, 0xd4, 0x6e, 0x04, 0x01,
            0x35, 0xcf, 0x46, 0xab,
        ];

        let client_hts_key = [
            0x62, 0xd0, 0xdd, 0x00, 0xf6, 0x96, 0x19, 0xd3, 0xb8, 0x19, 0x3a, 0xb4, 0xa0, 0x95,
            0x85, 0xa7,
        ];

        let client_hts_iv = [
            0xff, 0xf7, 0x5d, 0xf5, 0xad, 0x35, 0xd5, 0xcb, 0x3c, 0x53, 0xf3, 0xa9,
        ];

        let server_hts = [
            0xfc, 0xf7, 0xdf, 0xe6, 0x4f, 0xa2, 0xc0, 0x4f, 0x62, 0x35, 0x38, 0x7f, 0x43, 0x4e,
            0x01, 0x42, 0x23, 0x36, 0xd9, 0xc0, 0x39, 0xde, 0x68, 0x47, 0xa0, 0xb9, 0xdd, 0xcf,
            0x29, 0xa8, 0x87, 0x59,
        ];

        let server_hts_key = [
            0x04, 0x67, 0xf3, 0x16, 0xa8, 0x05, 0xb8, 0xc4, 0x97, 0xee, 0x67, 0x04, 0x7b, 0xbc,
            0xbc, 0x54,
        ];

        let server_hts_iv = [
            0xde, 0x83, 0xa7, 0x3e, 0x9d, 0x81, 0x4b, 0x04, 0xc4, 0x8b, 0x78, 0x09,
        ];

        let client_ats = [
            0xc1, 0x4a, 0x6d, 0x79, 0x76, 0xd8, 0x10, 0x2b, 0x5a, 0x0c, 0x99, 0x51, 0x49, 0x3f,
            0xee, 0x87, 0xdc, 0xaf, 0xf8, 0x2c, 0x24, 0xca, 0xb2, 0x14, 0xe8, 0xbe, 0x71, 0xa8,
            0x20, 0x6d, 0xbd, 0xa5,
        ];

        let client_ats_key = [
            0xcc, 0x9f, 0x5f, 0x98, 0x0b, 0x5f, 0x10, 0x30, 0x6c, 0xba, 0xd7, 0xbe, 0x98, 0xd7,
            0x57, 0x2e,
        ];

        let client_ats_iv = [
            0xb8, 0x09, 0x29, 0xe8, 0xd0, 0x2c, 0x70, 0xf6, 0x11, 0x62, 0xed, 0x6b,
        ];

        let server_ats = [
            0x2c, 0x90, 0x77, 0x38, 0xd3, 0xf8, 0x37, 0x02, 0xd1, 0xe4, 0x59, 0x8f, 0x48, 0x48,
            0x53, 0x1d, 0x9f, 0x93, 0x65, 0x49, 0x1b, 0x9f, 0x7f, 0x52, 0xc8, 0x22, 0x29, 0x0d,
            0x4c, 0x23, 0x21, 0x92,
        ];

        let server_ats_key = [
            0x0c, 0xb2, 0x95, 0x62, 0xd8, 0xd8, 0x8f, 0x48, 0xb0, 0x2c, 0xbf, 0xbe, 0xd7, 0xe6,
            0x2b, 0xb3,
        ];

        let server_ats_iv = [
            0x0d, 0xb2, 0x8f, 0x98, 0x85, 0x86, 0xa1, 0xb7, 0xe4, 0xd5, 0xc6, 0x9c,
        ];

        let suite = TLS13_TEST_SUITE;
        let mut ks =
            KeySchedule::new_with_empty_secret(Side::Server, Tls13ProtocolSuite::Tcp(suite))
                .unwrap();
        ks.input_secret(&ecdhe_secret);

        assert_traffic_secret(
            &ks,
            SecretKind::ClientHandshakeTrafficSecret,
            &hs_start_hash,
            &client_hts,
            &client_hts_key,
            &client_hts_iv,
            suite,
        );

        assert_traffic_secret(
            &ks,
            SecretKind::ServerHandshakeTrafficSecret,
            &hs_start_hash,
            &server_hts,
            &server_hts_key,
            &server_hts_iv,
            suite,
        );

        ks.input_empty();

        assert_traffic_secret(
            &ks,
            SecretKind::ClientApplicationTrafficSecret,
            &hs_full_hash,
            &client_ats,
            &client_ats_key,
            &client_ats_iv,
            suite,
        );

        assert_traffic_secret(
            &ks,
            SecretKind::ServerApplicationTrafficSecret,
            &hs_full_hash,
            &server_ats,
            &server_ats_key,
            &server_ats_iv,
            suite,
        );
    }

    #[track_caller]
    fn assert_traffic_secret(
        ks: &KeySchedule,
        kind: SecretKind,
        hash: &[u8],
        expected_traffic_secret: &[u8],
        expected_key: &[u8],
        expected_iv: &[u8],
        suite: &Tls13CipherSuite,
    ) {
        let log = Log(expected_traffic_secret);
        let traffic_secret = ks.derive_logged_secret(kind, hash, &log, &[0; 32]);

        // Since we can't test key equality, we test the output of sealing with the key instead.
        let expander = suite
            .hkdf_provider
            .expander_for_okm(&traffic_secret);

        let actual_key = derive_traffic_key(expander.as_ref(), suite.aead_alg);
        assert_eq!(actual_key.as_ref(), expected_key);
        let actual_iv = derive_traffic_iv(expander.as_ref(), suite.aead_alg.iv_len());
        assert_eq!(actual_iv.as_ref(), expected_iv);
    }

    #[derive(Debug)]
    struct Log<'a>(&'a [u8]);

    impl KeyLog for Log<'_> {
        fn log(&self, _label: &str, _client_random: &[u8], secret: &[u8]) {
            assert_eq!(self.0, secret);
        }
    }
}

#[cfg(all(test, bench))]
mod benchmarks {
    #[bench]
    fn bench_sha256(b: &mut test::Bencher) {
        use core::fmt::Debug;

        use super::*;
        use crate::KeyLog;
        use crate::crypto::test_provider::TLS13_TEST_SUITE;

        fn extract_traffic_secret(ks: &KeySchedule, kind: SecretKind) {
            #[derive(Debug)]
            struct Log;

            impl KeyLog for Log {
                fn log(&self, _label: &str, _client_random: &[u8], _secret: &[u8]) {}
            }

            let hash = [0u8; 32];
            let traffic_secret = ks.derive_logged_secret(kind, &hash, &Log, &[0u8; 32]);
            let traffic_secret_expander = TLS13_TEST_SUITE
                .hkdf_provider
                .expander_for_okm(&traffic_secret);
            test::black_box(derive_traffic_key(
                traffic_secret_expander.as_ref(),
                TLS13_TEST_SUITE.aead_alg,
            ));
            test::black_box(derive_traffic_iv(
                traffic_secret_expander.as_ref(),
                TLS13_TEST_SUITE.aead_alg.iv_len(),
            ));
        }

        b.iter(|| {
            let mut ks = KeySchedule::new_with_empty_secret(
                Side::Client,
                Tls13ProtocolSuite::Tcp(TLS13_TEST_SUITE),
            )
            .unwrap();
            ks.input_secret(&[0u8; 32]);

            extract_traffic_secret(&ks, SecretKind::ClientHandshakeTrafficSecret);
            extract_traffic_secret(&ks, SecretKind::ServerHandshakeTrafficSecret);

            ks.input_empty();

            extract_traffic_secret(&ks, SecretKind::ClientApplicationTrafficSecret);
            extract_traffic_secret(&ks, SecretKind::ServerApplicationTrafficSecret);
        });
    }
}
