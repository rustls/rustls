//! Single-use worker channel. Never put unwrapped application traffic state
//! into a TLS record buffer. Bind the wrapping key to this fresh handshake.

use alloc::vec::Vec;
use alloc::{format, vec};
use core::time::Duration;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use aws_lc_rs::aead::{AES_256_GCM, RandomizedNonceKey};
use aws_lc_rs::digest::{Context, SHA256};
use pki_types::{FipsStatus, ServerName};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt::{socket_cookie, socket_peercred};
use rustix::process::{PidfdFlags, geteuid, pidfd_open};
use zeroize::Zeroizing;

use super::io_stream::Stream;
use super::{Error, Grant, Server, Worker, established, restrict, state, suite, x509};
use crate::client::Resumption;
use crate::crypto::CertificateIdentity;
use crate::sync::Arc;
use crate::{
    ClientConfig, ClientSide, Connection, NoKeyLog, ServerConfig, ServerSide, SideData, Tcp,
};

const VERSION: &[u8] = b"rustls-server-13-aes128gcm-sha256-mtls-v2";
const EXPORTER: &[u8] = b"EXPORTER-rustls-native-handoff-wrapping-v2";
const READY: &[u8; 5] = b"ready";
const COMMIT: &[u8; 6] = b"commit";

pub(super) fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(aws_lc_rs::digest::digest(&SHA256, bytes).as_ref());
    out
}

pub(super) fn cookie(socket: &TcpStream) -> Result<u64, Error> {
    socket
        .peer_addr()
        .map_err(|_| Error::Unauthorized)?;
    let id = socket_cookie(socket).map_err(|_| Error::Unauthorized)?;
    if id == 0 {
        return Err(Error::Unauthorized);
    }
    Ok(id)
}

impl Grant {
    pub(super) fn remaining(&self) -> Result<Duration, Error> {
        remaining(self.deadline).map_err(Into::into)
    }

    fn binding(&self) -> [u8; 32] {
        let mut hash = Context::new(&SHA256);
        hash.update(VERSION);
        hash.update(&self.operation);
        hash.update(&self.policy);
        hash.update(&self.socket_cookie.to_be_bytes());
        hash.update(&self.client_sha256);
        for worker in [self.source, self.successor] {
            hash.update(&worker.pid.to_be_bytes());
            hash.update(&worker.executable_sha256);
            hash.update(&worker.certificate_sha256);
        }
        let mut out = [0; 32];
        out.copy_from_slice(hash.finish().as_ref());
        out
    }

    fn identify(&self, stream: &UnixStream, local: Worker, peer: Worker) -> Result<OwnedFd, Error> {
        let cred = socket_peercred(stream).map_err(|_| Error::Unauthorized)?;
        if self.operation == [0; 32]
            || local.pid != std::process::id()
            || peer.pid == local.pid
            || peer.pid != cred.pid.as_raw_pid() as u32
            || geteuid() != cred.uid
            || local.certificate_sha256 == peer.certificate_sha256
            || local.executable_sha256 == peer.executable_sha256
        {
            return Err(Error::Unauthorized);
        }
        let watch = pidfd_open(cred.pid, PidfdFlags::empty()).map_err(|_| Error::Unauthorized)?;
        for worker in [local, peer] {
            let mut file =
                File::open(format!("/proc/{}/exe", worker.pid)).map_err(|_| Error::Unauthorized)?;
            let mut hash = Context::new(&SHA256);
            let mut buf = [0; 16384];
            loop {
                self.remaining()?;
                let len = file.read(&mut buf)?;
                if len == 0 {
                    break;
                }
                hash.update(&buf[..len]);
            }
            if hash.finish().as_ref() != worker.executable_sha256 {
                return Err(Error::Unauthorized);
            }
        }
        require_live(&watch)?;
        Ok(watch)
    }
}

fn require_live(watch: &OwnedFd) -> Result<(), Error> {
    let mut fds = [PollFd::new(watch, PollFlags::IN)];
    match poll(&mut fds, Some(&Timespec::default())) {
        Ok(0) => Ok(()),
        _ => Err(Error::Unauthorized),
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

// Recompute the remaining budget before each syscall, including short reads.
struct Timed {
    stream: UnixStream,
    deadline: Instant,
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream
            .set_read_timeout(Some(remaining(self.deadline)?))?;
        self.stream.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream
            .set_write_timeout(Some(remaining(self.deadline)?))?;
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// Only a mutually authenticated worker channel can construct this capability.
pub(crate) struct TransportKey(RandomizedNonceKey);

impl TransportKey {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        let mut bytes = Zeroizing::new([0; 32]);
        aws_lc_rs::rand::fill(&mut bytes[..]).expect("test randomness");
        Self(RandomizedNonceKey::new(&AES_256_GCM, &bytes[..]).expect("test key"))
    }

    pub(crate) fn key(&self) -> &RandomizedNonceKey {
        &self.0
    }
}

pub(super) struct Channel<S: SideData> {
    tls: Stream<S, Timed>,
    peer: OwnedFd,
    key: TransportKey,
}

impl<S: SideData> Channel<S> {
    fn connect(
        conn: Connection<S, Tcp>,
        output: Vec<u8>,
        stream: UnixStream,
        grant: &Grant,
        local: Worker,
        peer: Worker,
    ) -> Result<Self, Error> {
        let watch = grant.identify(&stream, local, peer)?;
        stream.set_nonblocking(false)?;
        let timed = Timed {
            stream,
            deadline: grant.deadline,
        };
        let mut tls = Stream::new(conn, timed, output);
        tls.complete_io()?;
        let conn = &tls.conn;
        let identity = &conn
            .peer_identity()
            .ok_or(Error::Unauthorized)?
            .identity;
        if !established(conn)
            || conn.alpn_protocol().map(AsRef::as_ref) != Some(VERSION)
            || digest(x509(identity)?.end_entity.as_ref()) != peer.certificate_sha256
        {
            return Err(Error::Unauthorized);
        }
        let binding = grant.binding();
        tls.write_all(&binding)?;
        tls.flush()?;
        let mut confirmation = [0; 32];
        tls.read_exact(&mut confirmation)?;
        if confirmation != binding {
            return Err(Error::Unauthorized);
        }
        grant.remaining()?;
        require_live(&watch)?;
        let mut material = Zeroizing::new([0u8; 32]);
        tls.conn
            .exporter()
            .and_then(|exporter| exporter.derive(EXPORTER, Some(&binding), &mut material[..]))
            .map_err(|_| Error::Channel)?;
        let key =
            RandomizedNonceKey::new(&AES_256_GCM, material.as_ref()).map_err(|_| Error::Channel)?;
        Ok(Self {
            tls,
            peer: watch,
            key: TransportKey(key),
        })
    }
}

impl Channel<ServerSide> {
    pub(super) fn source(
        stream: UnixStream,
        mut config: ServerConfig,
        grant: &Grant,
    ) -> Result<Self, Error> {
        restrict(&mut config)?;
        config.alpn_protocols = vec![VERSION.into()];
        let conn = Connection::new(Arc::new(config)).map_err(|_| Error::Profile)?;
        Self::connect(
            conn,
            Vec::new(),
            stream,
            grant,
            grant.source,
            grant.successor,
        )
    }

    pub(super) fn send(&mut self, state: state::Outgoing<'_>) -> Result<(), Error> {
        let frame = state.seal(&self.key)?;
        self.tls
            .write_all(&(frame.len() as u32).to_be_bytes())?;
        self.tls.write_all(&frame)?;
        self.tls.flush()?;
        let mut response = [0; READY.len()];
        self.tls.read_exact(&mut response)?;
        if &response != READY {
            return Err(Error::Invalid);
        }
        remaining(self.tls.sock.deadline)?;
        require_live(&self.peer)
    }

    pub(super) fn commit(&mut self) -> Result<(), Error> {
        remaining(self.tls.sock.deadline)?;
        require_live(&self.peer)?;
        self.tls.write_all(COMMIT)?;
        self.tls.flush()?;
        Ok(())
    }
}

impl Channel<ClientSide> {
    pub(super) fn successor(
        stream: UnixStream,
        mut config: ClientConfig,
        name: ServerName<'static>,
        grant: &Grant,
    ) -> Result<Self, Error> {
        suite(config.provider())?;
        if config.enable_early_data
            || config.enable_secret_extraction
            || !matches!(config.fips(), FipsStatus::Unvalidated)
        {
            return Err(Error::Profile);
        }
        config.key_log = Arc::new(NoKeyLog);
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![VERSION.into()];
        let mut output = Vec::new();
        let conn = Arc::new(config)
            .connect(name)
            .build(&mut output)
            .map_err(|_| Error::Profile)?;
        Self::connect(conn, output, stream, grant, grant.successor, grant.source)
    }

    pub(super) fn stage(
        &mut self,
        server: &mut Server,
        grant: &Grant,
        authorize: &impl Fn(&CertificateIdentity<'static>) -> bool,
    ) -> Result<(), Error> {
        let mut size = [0; 4];
        self.tls.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        if size > state::MAX_SIZE {
            return Err(Error::Invalid);
        }
        let mut frame = Zeroizing::new(vec![0; size]);
        self.tls.read_exact(&mut frame)?;
        state::restore(server, grant, &self.key, &frame, authorize)
    }

    pub(super) fn await_commit(&mut self) -> Result<(), Error> {
        require_live(&self.peer)?;
        self.tls.write_all(READY)?;
        self.tls.flush()?;
        let mut decision = [0; COMMIT.len()];
        self.tls.read_exact(&mut decision)?;
        if &decision != COMMIT {
            return Err(Error::Invalid);
        }
        let mut fds = [PollFd::new(&self.peer, PollFlags::IN)];
        let timeout =
            Timespec::try_from(remaining(self.tls.sock.deadline)?).map_err(|_| Error::Channel)?;
        if poll(&mut fds, Some(&timeout)) != Ok(1) || !fds[0].revents().contains(PollFlags::IN) {
            return Err(Error::Channel);
        }
        Ok(())
    }
}
