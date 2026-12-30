use alloc::vec::Vec;
use core::time::Duration;

use pki_types::{DnsName, UnixTime};

use crate::crypto::CipherSuite;
use crate::crypto::cipher::Payload;
use crate::enums::{ApplicationProtocol, ProtocolVersion};
use crate::error::InvalidMessage;
use crate::msgs::{Codec, MaybeEmpty, Reader, SessionId, SizedPayload};
pub use crate::verify::NoClientAuth;
use crate::verify::VerifiedIdentity;
#[cfg(feature = "webpki")]
pub use crate::webpki::{
    ClientVerifierBuilder, ParsedCertificate, VerifierBuilderError, WebPkiClientVerifier,
};

pub(crate) mod config;
pub use config::{
    AlpnPolicy, CipherSuiteSelector, ClientHello, InvalidSniPolicy, KeyExchangeSelector,
    OfferedKxGroup, PreferClientOrder, PreferServerOrder, ServerConfig, ServerCredentialResolver,
    StoresServerSessions, Tls13Tickets, WantsServerCert,
};

mod connection;
pub use connection::{ReceivedEarlyData, ServerHandshake, ServerSide, WriteHalfRttData};

pub(crate) mod handy;
pub use handy::NoServerSessionStorage;
#[cfg(all(feature = "webpki", feature = "std"))]
pub use handy::ServerNameResolver;
#[cfg(feature = "std")]
pub use handy::ServerSessionMemoryCache;

mod hs;
pub(crate) use hs::{ApplicationState, ServerHandler};
pub use hs::{ChooseConfig, ReadClientHello};

/// States of TLS1.2 server handshakes.
pub mod tls12;
pub(crate) use tls12::TLS12_HANDLER;
use tls12::Tls12ServerSessionValue;

/// States of TLS1.3 server handshakes.
pub mod tls13;
pub(crate) use tls13::TLS13_HANDLER;
use tls13::Tls13ServerSessionValue;

/// Dangerous configuration that should be audited and used with extreme care.
pub mod danger {
    pub use crate::verify::{ClientIdentity, ClientVerifier, SignatureVerificationInput};
}

#[cfg(test)]
mod test;

pub(crate) enum ServerSessionValue<'a> {
    Tls12(Tls12ServerSessionValue<'a>),
    Tls13(Tls13ServerSessionValue<'a>),
}

impl<'a> Codec<'a> for ServerSessionValue<'a> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        match self {
            Self::Tls12(value) => {
                ProtocolVersion::TLSv1_2.encode(bytes);
                value.encode(bytes);
            }
            Self::Tls13(value) => {
                ProtocolVersion::TLSv1_3.encode(bytes);
                value.encode(bytes);
            }
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(128)
    }

    fn read(r: &mut Reader<'a>) -> Result<Self, InvalidMessage> {
        match ProtocolVersion::read(r)? {
            ProtocolVersion::TLSv1_2 => Ok(Self::Tls12(Tls12ServerSessionValue::read(r)?)),
            ProtocolVersion::TLSv1_3 => Ok(Self::Tls13(Tls13ServerSessionValue::read(r)?)),
            _ => Err(InvalidMessage::UnknownProtocolVersion),
        }
    }
}

pub(crate) struct CommonServerSessionValue<'a> {
    pub(crate) creation_time_sec: u64,
    expiry_sec: u64,
    pub(crate) sni: Option<DnsName<'a>>,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) peer_identity: Option<VerifiedIdentity<'a>>,
    pub(crate) alpn: Option<ApplicationProtocol<'a>>,
    pub(crate) application_data: SizedPayload<'a, u16, MaybeEmpty>,
}

impl<'a> CommonServerSessionValue<'a> {
    pub(crate) fn new(
        sni: Option<&DnsName<'a>>,
        cipher_suite: CipherSuite,
        peer_identity: Option<VerifiedIdentity<'a>>,
        alpn: Option<ApplicationProtocol<'a>>,
        application_data: Vec<u8>,
        creation_time: UnixTime,
        lifetime: Duration,
    ) -> Self {
        let creation_time_sec = creation_time.as_secs();
        let mut expiry_sec = creation_time_sec.saturating_add(lifetime.as_secs());
        if let Some(identity_expiry) = peer_identity
            .as_ref()
            .and_then(|identity| identity.expiry)
        {
            expiry_sec = Ord::min(expiry_sec, identity_expiry.as_secs());
        }

        Self {
            creation_time_sec,
            expiry_sec,
            sni: sni.map(|s| s.to_owned()),
            cipher_suite,
            peer_identity,
            alpn,
            application_data: SizedPayload::from(Payload::new(application_data)),
        }
    }

    fn into_owned(self) -> CommonServerSessionValue<'static> {
        CommonServerSessionValue {
            creation_time_sec: self.creation_time_sec,
            expiry_sec: self.expiry_sec,
            sni: self.sni.map(|s| s.into_owned()),
            cipher_suite: self.cipher_suite,
            peer_identity: self
                .peer_identity
                .map(|i| i.into_owned()),
            alpn: self.alpn.map(|a| a.to_owned()),
            application_data: self.application_data.into_owned(),
        }
    }

    pub(crate) fn has_expired(&self, now: UnixTime) -> bool {
        self.expiry_sec < now.as_secs()
    }

    pub(crate) fn can_resume(
        &self,
        suite: CipherSuite,
        sni: Option<&DnsName<'_>>,
        client_auth_mandatory: bool,
    ) -> bool {
        // The RFCs underspecify what happens if we try to resume to
        // an unoffered/varying suite.  We merely don't resume in weird cases.
        //
        // RFC 6066 says "A server that implements this extension MUST NOT accept
        // the request to resume the session if the server_name extension contains
        // a different name. Instead, it proceeds with a full handshake to
        // establish a new session."
        //
        // RFC 9846: "The server MUST ensure that it selects
        // a compatible PSK (if any) and cipher suite."
        //
        // A session without a client identity must not bypass mandatory client auth.
        self.cipher_suite == suite
            && self.sni.as_ref() == sni
            && (self.peer_identity.is_some() || !client_auth_mandatory)
    }
}

impl Codec<'_> for CommonServerSessionValue<'_> {
    fn encode(&self, bytes: &mut Vec<u8>) {
        self.creation_time_sec.encode(bytes);
        self.expiry_sec.encode(bytes);
        if let Some(sni) = &self.sni {
            1u8.encode(bytes);
            let sni_bytes: &str = sni.as_ref();
            SizedPayload::<u8, MaybeEmpty>::from(Payload::Borrowed(sni_bytes.as_bytes()))
                .encode(bytes);
        } else {
            0u8.encode(bytes);
        }
        self.cipher_suite.encode(bytes);
        if let Some(identity) = &self.peer_identity {
            1u8.encode(bytes);
            identity.encode(bytes);
        } else {
            0u8.encode(bytes);
        }
        if let Some(alpn) = &self.alpn {
            1u8.encode(bytes);
            alpn.encode(bytes);
        } else {
            0u8.encode(bytes);
        }
        self.application_data.encode(bytes);
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, InvalidMessage> {
        let creation_time_sec = u64::read(r)?;
        let expiry_sec = u64::read(r)?;
        let sni = match u8::read(r)? {
            1 => {
                let dns_name = SizedPayload::<u8, MaybeEmpty>::read(r)?;
                let dns_name = match DnsName::try_from(dns_name.bytes()) {
                    Ok(dns_name) => dns_name.into_owned(),
                    Err(_) => return Err(InvalidMessage::InvalidServerName),
                };

                Some(dns_name)
            }
            _ => None,
        };

        Ok(Self {
            creation_time_sec,
            expiry_sec,
            sni,
            cipher_suite: CipherSuite::read(r)?,
            peer_identity: match u8::read(r)? {
                1 => Some(VerifiedIdentity::read(r)?.into_owned()),
                _ => None,
            },
            alpn: match u8::read(r)? {
                1 => Some(ApplicationProtocol::read(r)?.to_owned()),
                _ => None,
            },
            application_data: SizedPayload::read(r)?.into_owned(),
        })
    }
}

/// A key that identifies a server-side resumable session.
pub struct ServerSessionKey<'a> {
    inner: &'a [u8],
}

impl<'a> ServerSessionKey<'a> {
    pub(crate) fn new(inner: &'a [u8]) -> Self {
        Self { inner }
    }
}

impl<'a> From<&'a SessionId> for ServerSessionKey<'a> {
    fn from(session_id: &'a SessionId) -> Self {
        Self::new(session_id.as_ref())
    }
}

impl AsRef<[u8]> for ServerSessionKey<'_> {
    fn as_ref(&self) -> &[u8] {
        self.inner
    }
}

/// How long a TLS 1.2 session in [`ServerConfig::session_storage`] stays
/// resumable, and the default for [`StoresServerSessions::lifetime()`].
///
/// 24 hours is the upper limit RFC 5246 appendix F.1.4 suggests for session
/// IDs.
pub(crate) const STATEFUL_SESSION_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
