//! Single-use worker channel. Never put unwrapped application traffic state
//! into a TLS record buffer. Bind the wrapping key to this fresh handshake.

use alloc::{format, vec};
use core::ops::DerefMut;
use core::time::Duration;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use aws_lc_rs::aead::{AES_256_GCM, RandomizedNonceKey};
use aws_lc_rs::digest::{Context, SHA256};
use pki_types::ServerName;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt::{socket_cookie, socket_peercred};
use rustix::process::{PidfdFlags, geteuid, pidfd_open};
use zeroize::Zeroizing;

use super::{Error, Grant, Server, Worker, established, restrict, state};
use crate::client::Resumption;
use crate::sync::Arc;
use crate::{
    ClientConfig, ClientConnection, ConnectionCommon, NoKeyLog, ServerConfig, ServerConnection,
    SideData, StreamOwned,
};

const VERSION: &[u8] = b"rustls-server-13-aws-lc-aes128gcm-sha256-mtls-v1";
const EXPORTER: &[u8] = b"EXPORTER-rustls-native-handoff-wrapping-v1";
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
    pub(crate) fn key(&self) -> &RandomizedNonceKey {
        &self.0
    }
}

pub(super) struct Channel<C> {
    tls: StreamOwned<C, Timed>,
    peer: OwnedFd,
    key: TransportKey,
}

impl<C, D> Channel<C>
where
    C: DerefMut<Target = ConnectionCommon<D>>,
    D: SideData,
{
    fn connect(
        mut conn: C,
        stream: UnixStream,
        grant: &Grant,
        local: Worker,
        peer: Worker,
    ) -> Result<Self, Error> {
        let watch = grant.identify(&stream, local, peer)?;
        stream.set_nonblocking(false)?;
        let mut timed = Timed {
            stream,
            deadline: grant.deadline,
        };
        conn.complete_io(&mut timed)?;
        if !established(&conn)
            || conn.alpn_protocol() != Some(VERSION)
            || conn
                .peer_certificates()
                .and_then(|chain| chain.first())
                .map(|leaf| digest(leaf.as_ref()))
                != Some(peer.certificate_sha256)
        {
            return Err(Error::Unauthorized);
        }
        let binding = grant.binding();
        let mut tls = StreamOwned::new(conn, timed);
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
            .export_keying_material(&mut material[..], EXPORTER, Some(&binding))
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

impl Channel<ServerConnection> {
    pub(super) fn source(
        stream: UnixStream,
        mut config: ServerConfig,
        grant: &Grant,
    ) -> Result<Self, Error> {
        restrict(&mut config)?;
        config.alpn_protocols = vec![VERSION.to_vec()];
        let conn = ServerConnection::new(Arc::new(config)).map_err(|_| Error::Profile)?;
        Self::connect(conn, stream, grant, grant.source, grant.successor)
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

impl Channel<ClientConnection> {
    pub(super) fn successor(
        stream: UnixStream,
        mut config: ClientConfig,
        name: ServerName<'static>,
        grant: &Grant,
    ) -> Result<Self, Error> {
        if config.enable_early_data || config.enable_secret_extraction || config.fips() {
            return Err(Error::Profile);
        }
        config.key_log = Arc::new(NoKeyLog);
        config.resumption = Resumption::disabled();
        config.alpn_protocols = vec![VERSION.to_vec()];
        let conn = ClientConnection::new(Arc::new(config), name).map_err(|_| Error::Profile)?;
        Self::connect(conn, stream, grant, grant.successor, grant.source)
    }

    pub(super) fn stage(&mut self, server: &mut Server, grant: &Grant) -> Result<(), Error> {
        let mut size = [0; 4];
        self.tls.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        if size > state::MAX_SIZE {
            return Err(Error::Invalid);
        }
        let mut frame = Zeroizing::new(vec![0; size]);
        self.tls.read_exact(&mut frame)?;
        state::restore(server, grant, &self.key, &frame)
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

#[cfg(all(test, not(feature = "fips")))]
mod tests {
    use std::net::TcpListener;

    use pki_types::DnsName;
    use rustls_test::KeyType;

    use super::*;
    use crate::RootCertStore;
    use crate::crypto::aws_lc_rs::{cipher_suite, default_provider};
    use crate::server::WebPkiClientVerifier;
    use crate::server::handoff::Profile;

    #[test]
    fn damaged_or_incompatible_transfers_leave_the_source_intact() {
        let kt = KeyType::EcdsaP256;
        let mut provider = default_provider();
        provider.cipher_suites = vec![cipher_suite::TLS13_AES_128_GCM_SHA256];
        let provider = Arc::new(provider);
        let mut roots = RootCertStore::empty();
        roots
            .add(kt.ca_cert().into_owned())
            .expect("root");
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots.clone()), provider.clone())
                .build()
                .expect("verifier");
        let mut config = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(kt.get_chain(), kt.get_key())
            .expect("server identity");
        let mut client = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(kt.get_client_chain(), kt.get_client_key())
            .expect("client identity");
        config.alpn_protocols = vec![b"demo".to_vec()];
        client.alpn_protocols = config.alpn_protocols.clone();
        let name = DnsName::try_from("localhost").expect("name");
        let profile = Profile::new(config, name.clone(), [1; 32]).expect("profile");
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("listener");
        let socket = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let (tcp, _) = listener.accept().expect("accept");
        let timeout = Some(Duration::from_secs(5));
        for fd in [&socket, &tcp] {
            fd.set_read_timeout(timeout)
                .expect("timeout");
            fd.set_write_timeout(timeout)
                .expect("timeout");
        }
        let peer = std::thread::spawn(move || {
            let conn =
                ClientConnection::new(Arc::new(client), ServerName::DnsName(name)).expect("client");
            let mut stream = StreamOwned::new(conn, socket);
            stream.write_all(b"a").expect("request");
            stream.flush().expect("sent");
            let mut response = [0];
            stream
                .read_exact(&mut response)
                .expect("response");
            assert_eq!(&response, b"b");
        });
        let duplicate = tcp
            .try_clone()
            .expect("dormant descriptor");
        let mut source = Server::new(profile.clone(), tcp).expect("source");
        let mut request = [0];
        source
            .read_exact(&mut request)
            .expect("request");
        assert_eq!(&request, b"a");

        let worker = Worker {
            pid: std::process::id(),
            executable_sha256: [0; 32],
            certificate_sha256: [0; 32],
        };
        let grant = Grant {
            source: worker,
            successor: worker,
            operation: [2; 32],
            socket_cookie: source.socket_cookie(),
            policy: [1; 32],
            client_sha256: digest(&kt.get_client_chain()[0]),
            deadline: Instant::now() + Duration::from_secs(5),
        };
        let fresh_key = || {
            let mut key = Zeroizing::new([0u8; 32]);
            aws_lc_rs::rand::fill(&mut key[..]).expect("random");
            TransportKey(RandomizedNonceKey::new(&AES_256_GCM, &key[..]).expect("key"))
        };
        let key = fresh_key();
        let frame = state::capture(&source, &grant)
            .expect("idle")
            .seal(&key)
            .expect("wrapped");
        let refuse = |key: &TransportKey, bytes: &[u8]| {
            let mut target = Server::new(
                profile.clone(),
                duplicate
                    .try_clone()
                    .expect("duplicate"),
            )
            .expect("target");
            assert!(state::restore(&mut target, &grant, key, bytes).is_err());
            assert!(target.connection().is_handshaking());
        };
        refuse(&fresh_key(), &frame);
        for end in [0, 3, 20, frame.len() - 1] {
            refuse(&key, &frame[..end]);
        }
        for offset in [3, 4, 11, 37, frame.len() - 1] {
            let mut changed = frame.clone();
            changed[offset] ^= 1;
            refuse(&key, &changed);
        }
        let mut extra = frame;
        extra.push(0);
        refuse(&key, &extra);
        refuse(&key, &vec![0; state::MAX_SIZE + 1]);

        source
            .stream
            .conn
            .writer()
            .write_all(b"b")
            .expect("enqueue");
        assert!(matches!(state::capture(&source, &grant), Err(Error::Busy)));
        source.flush().expect("reply");
        peer.join().expect("peer");
    }
}
