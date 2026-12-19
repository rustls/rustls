use std::sync::Arc;

use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{CryptoProvider, SelectedCredential, SignatureScheme, VerifiedIdentity};
use rustls::enums::{ApplicationProtocol, CertificateType};
use rustls::error::{CertificateError, PeerIncompatible};
use rustls::server::danger::{ClientIdentity, ClientVerifier, SignatureVerificationInput};
use rustls::server::{
    self, ClientHello, PreferClientOrder, PreferServerOrder, ServerCredentialResolver,
    ServerSessionKey, Tls13Tickets, WebPkiClientVerifier,
};
use rustls::{DistinguishedName, Error, ServerConfig};

use super::opts::Options;
use super::{
    CredentialChoice, KeyLogMemo, LoadedCredential, certificate_types, check_raw_public_key,
    load_root_certs,
};
use crate::compress::{CompressionAlgs, ExpandingAlgorithm, RandomAlgorithm, ShrinkingAlgorithm};

pub(crate) fn config(
    opts: &Options,
    key_log: &Arc<KeyLogMemo>,
    choice: &Arc<CredentialChoice>,
) -> Arc<ServerConfig> {
    let provider = opts.provider();
    let client_auth =
        if opts.verify_peer || opts.offer_no_client_cas || opts.require_any_client_cert {
            Arc::new(DummyClientAuth::new(
                &opts.trusted_cert_file,
                opts.require_any_client_cert,
                opts.verify_fail,
                opts.accepted_peer_cert_types(),
                Arc::from(opts.root_hint_subjects.clone()),
                &provider,
            ))
        } else {
            WebPkiClientVerifier::no_client_auth()
        };

    let mut default = opts
        .credentials
        .default
        .configured()
        .then(|| LoadedCredential::new(&opts.credentials.default, &provider));
    if let Some(default) = &mut default {
        default.certkey.ocsp = Some(opts.server_ocsp_response.clone());
    }
    let additional = opts
        .credentials
        .additional
        .iter()
        .map(|cred| LoadedCredential::new(cred, &provider))
        .collect::<Vec<_>>();
    let cert_resolver = MultipleServerCredentialResolver {
        types: certificate_types(additional.iter().chain(default.iter())),
        additional,
        default,
        choice: choice.clone(),
    };

    let mut cfg = ServerConfig::builder(Arc::new(provider))
        .with_client_cert_verifier(client_auth)
        .with_server_credential_resolver(Arc::new(cert_resolver))
        .unwrap();

    cfg.session_storage = ServerCacheWithResumptionDelay::new(opts.resumption_delay);
    cfg.max_fragment_size = opts.max_fragment;
    cfg.send_tls13_tickets = Tls13Tickets { default: 1, max: 1 };
    cfg.require_ems = opts.require_ems;
    cfg.cipher_suite_selector = match opts.server_preference {
        true => &PreferServerOrder,
        false => &PreferClientOrder,
    };

    if opts.export_traffic_secrets {
        cfg.key_log = key_log.clone();
    }

    if opts.tickets {
        cfg.ticketer = Some(
            cfg.provider()
                .ticketer_factory
                .ticketer()
                .unwrap(),
        );
    } else if opts.resumes == 0 {
        cfg.session_storage = Arc::new(server::NoServerSessionStorage {});
    }

    if !opts.protocols.is_empty() {
        cfg.alpn_protocols = opts
            .protocols
            .iter()
            .map(|proto| ApplicationProtocol::try_from(proto.as_bytes().to_vec()).unwrap())
            .collect::<Vec<_>>();
    }

    if opts.reject_alpn {
        cfg.alpn_protocols = vec![ApplicationProtocol::from(b"invalid")];
    }

    if opts.enable_early_data {
        // see kMaxEarlyDataAccepted in boringssl, which bogo validates
        cfg.max_early_data_size = 14336;
        cfg.send_half_rtt_data = true;
    }

    match opts.install_cert_compression_algs {
        CompressionAlgs::All => {
            cfg.cert_compressors = vec![&ExpandingAlgorithm, &ShrinkingAlgorithm, &RandomAlgorithm];
            cfg.cert_decompressors =
                vec![&ExpandingAlgorithm, &ShrinkingAlgorithm, &RandomAlgorithm];
        }
        CompressionAlgs::One(ShrinkingAlgorithm::ALGORITHM) => {
            cfg.cert_compressors = vec![&ShrinkingAlgorithm];
            cfg.cert_decompressors = vec![&ShrinkingAlgorithm];
        }
        CompressionAlgs::None => {}
        _ => unimplemented!(),
    }

    Arc::new(cfg)
}

#[derive(Debug)]
pub(crate) struct DummyClientAuth {
    mandatory: bool,
    fail: bool,
    accepted_cert_types: &'static [CertificateType],
    root_hint_subjects: Arc<[DistinguishedName]>,
    parent: Arc<dyn ClientVerifier>,
}

impl DummyClientAuth {
    fn new(
        trusted_cert_file: &str,
        mandatory: bool,
        fail: bool,
        accepted_cert_types: &'static [CertificateType],
        root_hint_subjects: Arc<[DistinguishedName]>,
        provider: &CryptoProvider,
    ) -> Self {
        Self {
            mandatory,
            fail,
            accepted_cert_types,
            root_hint_subjects,
            parent: Arc::new(
                WebPkiClientVerifier::builder(load_root_certs(trusted_cert_file), provider)
                    .build()
                    .unwrap(),
            ),
        }
    }
}

impl ClientVerifier for DummyClientAuth {
    fn verify_identity<'a>(
        &self,
        identity: &ClientIdentity<'a, '_>,
    ) -> Result<VerifiedIdentity<'a>, Error> {
        check_raw_public_key(identity.identity)?;
        if self.fail {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(VerifiedIdentity::assertion(identity.identity.clone(), None))
    }

    fn verify_tls12_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.parent
            .verify_tls12_signature(input)
    }

    fn verify_tls13_signature(
        &self,
        input: &SignatureVerificationInput<'_>,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.parent
            .verify_tls13_signature(input)
    }

    fn root_hint_subjects(&self) -> Arc<[DistinguishedName]> {
        self.root_hint_subjects.clone()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn offer_client_auth(&self) -> bool {
        true
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.parent.supported_verify_schemes()
    }

    fn choose_certificate_type(&self, offered: &[CertificateType]) -> Option<CertificateType> {
        self.accepted_cert_types
            .iter()
            .copied()
            .find(|ty| offered.contains(ty))
    }
}

#[derive(Debug)]
struct MultipleServerCredentialResolver {
    additional: Vec<LoadedCredential>,
    default: Option<LoadedCredential>,
    types: &'static [CertificateType],
    choice: Arc<CredentialChoice>,
}

impl ServerCredentialResolver for MultipleServerCredentialResolver {
    fn resolve(&self, client_hello: &ClientHello<'_>) -> Result<SelectedCredential, Error> {
        let sig_schemes = client_hello.signature_schemes();
        let hints = client_hello
            .certificate_authorities()
            .unwrap_or_default();

        let offered = client_hello.server_cert_types();
        let Some(negotiated_type) = self
            .types()
            .iter()
            .copied()
            .find(|ty| offered.contains(ty))
        else {
            return Err(PeerIncompatible::IncorrectCertificateTypeExtension.into());
        };

        let candidates = self
            .additional
            .iter()
            .enumerate()
            .map(|(i, cert)| (i as isize, cert))
            .chain(
                self.default
                    .iter()
                    .map(|cert| (-1, cert)),
            )
            .filter(|(_, cert)| cert.cert_type() == negotiated_type);

        for (index, cert) in candidates.clone() {
            // if the client sends any issuer hints, respect them
            if cert.must_match_issuer && !cert.any_issuer_matches_hints(hints) {
                continue;
            }

            if let Some(signer) = cert.certkey.signer(sig_schemes) {
                self.choice.set(index);
                return Ok(signer);
            }
        }

        match candidates
            .clone()
            .all(|(_, cert)| cert.must_match_issuer)
        {
            true => Err(Error::NoSuitableCertificate),
            false => Err(PeerIncompatible::NoSignatureSchemesInCommon.into()),
        }
    }
}

impl MultipleServerCredentialResolver {
    fn types(&self) -> &'static [CertificateType] {
        match self.types {
            [] => &[CertificateType::X509],
            types => types,
        }
    }
}

#[derive(Debug)]
struct ServerCacheWithResumptionDelay {
    delay: u32,
    storage: Arc<dyn server::StoresServerSessions>,
}

impl ServerCacheWithResumptionDelay {
    fn new(delay: u32) -> Arc<Self> {
        Arc::new(Self {
            delay,
            storage: server::ServerSessionMemoryCache::new(32),
        })
    }
}

impl server::StoresServerSessions for ServerCacheWithResumptionDelay {
    fn put(&self, key: ServerSessionKey<'_>, mut value: Vec<u8>) -> bool {
        // The creation time should be stored directly after the 2-byte version discriminant.
        let creation_time_sec = &mut value[2..10];
        let original = u64::from_be_bytes(creation_time_sec.try_into().unwrap());
        let delayed = original - self.delay as u64;
        creation_time_sec.copy_from_slice(&delayed.to_be_bytes());
        self.storage.put(key, value)
    }

    fn get(&self, key: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        self.storage.get(key)
    }

    fn take(&self, key: ServerSessionKey<'_>) -> Option<Vec<u8>> {
        self.storage.take(key)
    }

    fn can_cache(&self) -> bool {
        self.storage.can_cache()
    }
}
