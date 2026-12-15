//! Bounded, role-specific wire format. Only the control channel can call it.

use alloc::vec::Vec;

use super::{
    AuthenticatedHandoff, Error, Grant, HandshakeKind, Profile, ProtocolVersion, Server,
    TransportKey, digest, suite, x509,
};
use crate::SupportedCipherSuite;
use crate::common_state::{ConnectionOutput, Event, OutputEvent};
use crate::conn::TrafficTemperCounters;
use crate::conn::private::SideOutput;
use crate::crypto::kx::NamedGroup;
use crate::crypto::{CertificateIdentity, Identity};
use crate::msgs::{CERTIFICATE_MAX_SIZE_LIMIT, Codec, Reader};
use crate::server::{ServerState, tls13};
use crate::tls13::key_schedule::{
    KeyScheduleExporter, KeyScheduleTraffic, KeyScheduleTrafficReceive, KeyScheduleTrafficSend,
};

// Version 2 targets the split send and receive paths on main. Do not
// accept the format used by a different provider or record layout.
const HEADER: &[u8] = b"RLS\x02S\x03\x04\x13\x01";
pub(super) const MAX_SIZE: usize = CERTIFICATE_MAX_SIZE_LIMIT + 1024;

pub(super) struct Outgoing<'a> {
    metadata: Vec<u8>,
    receive: &'a KeyScheduleTrafficReceive,
    send: &'a KeyScheduleTrafficSend,
    exporter: &'a KeyScheduleExporter,
}

impl Outgoing<'_> {
    pub(super) fn seal(mut self, key: &TransportKey) -> Result<Vec<u8>, Error> {
        KeyScheduleTraffic::seal_handoff(
            self.receive,
            self.send,
            self.exporter,
            key,
            &mut self.metadata,
        )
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
    profile.config.alpn_protocols[0].encode(&mut bytes);
    (profile
        .config
        .max_fragment_size
        .unwrap_or_default() as u32)
        .encode(&mut bytes);
    bytes
}

pub(super) fn capture<'a>(server: &'a Server, grant: &Grant) -> Result<Outgoing<'a>, Error> {
    let conn = server.connection();
    if conn.side().early_data_offered
        || conn
            .side()
            .received_resumption_data()
            .is_some()
    {
        return Err(Error::Busy);
    }
    server
        .check_negotiation()
        .map_err(|_| Error::Profile)?;
    let identity = &conn
        .peer_identity()
        .ok_or(Error::Unauthorized)?
        .identity;
    if digest(x509(identity)?.end_entity.as_ref()) != grant.client_sha256 {
        return Err(Error::Unauthorized);
    }
    let Ok(ServerState::Tls13(state)) = &conn.state else {
        return Err(Error::Busy);
    };
    let (receive, remaining) = state
        .server_handoff()
        .ok_or(Error::Busy)?;
    let group = conn
        .negotiated_key_exchange_group()
        .ok_or(Error::Profile)?;
    let (read, limits) = conn
        .common
        .recv
        .server_handoff()
        .ok_or(Error::Busy)?;
    let (write, send) = conn
        .common
        .send
        .server_handoff()
        .ok_or(Error::Busy)?;
    let exporter = conn
        .common
        .outputs
        .handoff_exporter()
        .ok_or(Error::Busy)?;
    let mut metadata = prefix(&server.profile);
    group.name().encode(&mut metadata);
    read.encode(&mut metadata);
    write.encode(&mut metadata);
    metadata.extend_from_slice(&limits);
    remaining.encode(&mut metadata);
    identity.encode(&mut metadata);
    Ok(Outgoing {
        metadata,
        receive,
        send,
        exporter,
    })
}

pub(super) fn restore(
    server: &mut Server,
    grant: &Grant,
    key: &TransportKey,
    frame: &[u8],
    authorize: &impl Fn(&CertificateIdentity<'static>) -> bool,
) -> Result<(), Error> {
    if frame.len() > MAX_SIZE {
        return Err(Error::Invalid);
    }
    let mut reader = Reader::new(frame);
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
            candidate.name() == group && group.usable_for_version(ProtocolVersion::TLSv1_3)
        })
        .ok_or(Error::Profile)?;
    let read = u64::read(&mut reader).map_err(|_| Error::Invalid)?;
    let write = u64::read(&mut reader).map_err(|_| Error::Invalid)?;
    let limits = reader
        .take(4)
        .ok_or(Error::Invalid)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let remaining = u8::read(&mut reader).map_err(|_| Error::Invalid)?;
    let counters = TrafficTemperCounters::resume_handoff(remaining).ok_or(Error::Invalid)?;
    let identity = Identity::read(&mut reader)
        .map_err(|_| Error::Invalid)?
        .into_owned();
    let config = &server.profile.config;
    let suite = suite(config.provider())?;
    let conn = &mut server.stream.conn;
    // The receiver is fresh and has done no application I/O. Nothing
    // returns it to the caller until positive commit and source exit.
    let (metadata, wrapped) = frame.split_at(frame.len() - reader.left());
    let receive = KeyScheduleTraffic::open_server_handoff(
        key,
        metadata,
        wrapped,
        suite,
        &mut conn.common,
        read,
        write,
        limits,
    )
    .ok_or(Error::Invalid)?;
    let verified = server
        .profile
        .verify(&identity, grant, authorize)?;
    let outputs = &mut conn.common.outputs;
    outputs.handle(OutputEvent::ProtocolVersion(ProtocolVersion::TLSv1_3));
    outputs.handle(OutputEvent::CipherSuite(SupportedCipherSuite::Tls13(suite)));
    outputs.handle(OutputEvent::HandshakeKind(HandshakeKind::Full));
    outputs.handle(OutputEvent::KeyExchangeGroup(*group));
    outputs.handle(OutputEvent::ApplicationProtocol(
        config.alpn_protocols[0].clone(),
    ));
    outputs.handle(OutputEvent::PeerIdentity(verified));
    conn.side
        .emit(Event::ReceivedServerName(Some(server.profile.name.clone())));
    conn.state = Ok(tls13::resume_handoff(
        config.clone(),
        receive,
        counters,
        AuthenticatedHandoff(()),
    ));
    Ok(())
}
