//! Bounded, role-specific wire format. Only the control channel can call it.

use alloc::vec::Vec;

use super::{
    Authenticated, Error, Grant, HandshakeKind, Profile, ProtocolVersion, Server,
    TLS13_AES_128_GCM_SHA256, TransportKey, digest,
};
use crate::common_state::KxState;
use crate::msgs::codec::{Codec, Reader};
use crate::msgs::enums::NamedGroup;
use crate::msgs::handshake::{CERTIFICATE_MAX_SIZE_LIMIT, CertificateChain, ProtocolName};
use crate::server::server_conn::EarlyDataState;
use crate::server::tls13;
use crate::tls13::key_schedule::KeyScheduleTraffic;

// One version, server role, TLS 1.3, AWS-LC AES-128-GCM with SHA-256.
// No native layout, pointers, trait objects or platform-sized integers.
const HEADER: &[u8] = b"RLS\x01S\x03\x04AWS-LC\x13\x01";
pub(super) const MAX_SIZE: usize = CERTIFICATE_MAX_SIZE_LIMIT + 1024;

pub(super) struct Outgoing<'a> {
    metadata: Vec<u8>,
    traffic: &'a KeyScheduleTraffic,
}

impl Outgoing<'_> {
    pub(super) fn seal(mut self, key: &TransportKey) -> Result<Vec<u8>, Error> {
        self.traffic
            .seal_handoff(key, &mut self.metadata)
            .ok_or(Error::Invalid)?;
        if self.metadata.len() > MAX_SIZE {
            return Err(Error::Invalid);
        }
        Ok(self.metadata)
    }
}

fn prefix(profile: &Profile) -> Vec<u8> {
    let mut bytes = HEADER.to_vec();
    let name = profile.name.as_ref().as_bytes();
    (name.len() as u16).encode(&mut bytes);
    bytes.extend_from_slice(name);
    ProtocolName::from(profile.config.alpn_protocols[0].clone()).encode(&mut bytes);
    (profile
        .config
        .max_fragment_size
        .unwrap_or_default() as u32)
        .encode(&mut bytes);
    bytes
}

pub(super) fn capture<'a>(server: &'a Server, grant: &Grant) -> Result<Outgoing<'a>, Error> {
    let conn = server.connection();
    let data = &conn.core.data;
    if !conn.between_records()
        || data.early_data_offered
        || !matches!(data.early_data, EarlyDataState::Rejected)
        || data.received_resumption_data.is_some()
        || !data.resumption_data.is_empty()
    {
        return Err(Error::Busy);
    }
    let limits = conn
        .handoff_limits()
        .ok_or(Error::Busy)?;
    server
        .check_negotiation()
        .map_err(|_| Error::Profile)?;
    let chain = conn
        .peer_certificates
        .as_ref()
        .ok_or(Error::Unauthorized)?;
    if chain
        .first()
        .map(|cert| digest(cert.as_ref()))
        != Some(grant.client_sha256)
    {
        return Err(Error::Unauthorized);
    }
    let traffic = conn
        .core
        .state
        .as_ref()
        .ok()
        .and_then(|state| state.handoff_schedule())
        .ok_or(Error::Busy)?;
    let group = conn
        .negotiated_key_exchange_group()
        .ok_or(Error::Profile)?;
    let (read, write) = conn
        .record_layer
        .handoff_progress()
        .ok_or(Error::Busy)?;
    let mut metadata = prefix(&server.profile);
    group.name().encode(&mut metadata);
    read.encode(&mut metadata);
    write.encode(&mut metadata);
    metadata.extend_from_slice(&limits);
    chain.encode(&mut metadata);
    Ok(Outgoing { metadata, traffic })
}

pub(super) fn restore(
    server: &mut Server,
    grant: &Grant,
    key: &TransportKey,
    frame: &[u8],
) -> Result<(), Error> {
    if frame.len() > MAX_SIZE {
        return Err(Error::Invalid);
    }
    let mut reader = Reader::init(frame);
    let expected = prefix(&server.profile);
    if reader.take(expected.len()) != Some(expected.as_slice()) {
        return Err(Error::Profile);
    }
    let group = NamedGroup::read(&mut reader).map_err(|_| Error::Invalid)?;
    let group = server
        .profile
        .config
        .provider
        .kx_groups
        .iter()
        .find(|candidate| {
            candidate.name() == group && candidate.usable_for_version(ProtocolVersion::TLSv1_3)
        })
        .ok_or(Error::Profile)?;
    let read = u64::read(&mut reader).map_err(|_| Error::Invalid)?;
    let write = u64::read(&mut reader).map_err(|_| Error::Invalid)?;
    let limits = reader
        .take(4)
        .ok_or(Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let chain = CertificateChain::read(&mut reader).map_err(|_| Error::Invalid)?;
    if chain
        .first()
        .map(|cert| digest(cert.as_ref()))
        != Some(grant.client_sha256)
    {
        return Err(Error::Unauthorized);
    }
    let suite = TLS13_AES_128_GCM_SHA256
        .tls13()
        .ok_or(Error::Profile)?;

    // This connection was created inside receive and has never driven I/O.
    // A failure at any point drops it without returning a serving owner.
    let core = &mut server.stream.conn.core;
    let common = &mut core.common_state;
    let traffic = KeyScheduleTraffic::open_server_handoff(
        key,
        &frame[..reader.used()],
        reader.rest(),
        suite,
        common,
    )
    .ok_or(Error::Invalid)?;
    common
        .record_layer
        .resume_handoff(read, write)
        .ok_or(Error::Invalid)?;
    common
        .restore_handoff_limits(limits)
        .ok_or(Error::Invalid)?;
    common.negotiated_version = Some(ProtocolVersion::TLSv1_3);
    common.suite = Some(TLS13_AES_128_GCM_SHA256);
    common.handshake_kind = Some(HandshakeKind::Full);
    common.kx_state = KxState::Complete(*group);
    common.alpn_protocol = Some(ProtocolName::from(
        server.profile.config.alpn_protocols[0].clone(),
    ));
    common.peer_certificates = Some(chain.into_owned());
    core.data.sni = Some(server.profile.name.clone());
    core.data.early_data = EarlyDataState::Rejected;
    core.state = Ok(tls13::resume(traffic, Authenticated(())));
    common.may_send_application_data = true;
    common.may_receive_application_data = true;
    Ok(())
}
