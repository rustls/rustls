//! The supervisor holds one accepted loopback socket. The two real workers
//! inherit duplicates as stdin. A separate socket carries test coordination
//! and another connects the two workers directly for the library protocol.

use core::cell::Cell;
use std::os::fd::{AsFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::{env, fs};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt::{socket_cookie, socket_peercred};

use super::*;

fn address(operation: &[u8; 32], role: &str) -> SocketAddr {
    SocketAddr::from_abstract_name(format!("rustls-{}-{role}", hex::encode(operation)).as_bytes())
        .expect("abstract address")
}

fn timeout(stream: &UnixStream) {
    stream
        .set_read_timeout(Some(TIMEOUT))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(TIMEOUT))
        .expect("write timeout");
}

fn readable(fd: &impl AsFd, timeout: Duration) -> bool {
    let mut fds = [PollFd::new(fd, PollFlags::IN)];
    let duration = Timespec::try_from(timeout).expect("duration");
    poll(&mut fds, Some(&duration)).expect("poll") == 1
}

fn receive<const N: usize>(from: &mut impl Read) -> [u8; N] {
    let mut bytes = [0; N];
    from.read_exact(&mut bytes)
        .expect("receive");
    bytes
}

fn send(to: &mut impl Write, bytes: &[u8]) {
    to.write_all(bytes).expect("write");
    to.flush().expect("flush");
}

fn assert_session(server: &Server, cookie: u64) {
    let conn = server.connection();
    assert_eq!(server.socket_cookie(), cookie);
    assert_eq!(
        conn.protocol_version(),
        Some(rustls::enums::ProtocolVersion::TLSv1_3)
    );
    assert_eq!(conn.handshake_kind(), Some(rustls::HandshakeKind::Full));
    assert_eq!(
        conn.alpn_protocol().map(AsRef::as_ref),
        Some(b"demo".as_slice())
    );
    assert_eq!(
        conn.side()
            .server_name()
            .map(AsRef::as_ref),
        Some("localhost")
    );
    assert_eq!(
        &conn
            .peer_identity()
            .expect("peer")
            .identity,
        APPLICATION.client_identity().as_ref()
    );
    assert_eq!(
        conn.negotiated_cipher_suite()
            .expect("suite")
            .suite(),
        rustls::crypto::CipherSuite::TLS13_AES_128_GCM_SHA256
    );
}

// Observe zero-capacity reads on the actual established connection without
// blocking a test worker. Only report the outcome, never application state.
fn probe(server: &mut Server, socket: &TcpStream) -> u8 {
    socket
        .set_nonblocking(true)
        .expect("nonblocking");
    let result = match server.read(&mut []) {
        Ok(0) => b'0',
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => b'W',
        _ => panic!("unexpected empty read"),
    };
    socket
        .set_nonblocking(false)
        .expect("blocking");
    result
}

// Continue well past the initial record count on the replacement worker.
// Rollback separately checks that the original still serves eight requests.
const CONTINUATION: u8 = 36;

fn application(server: &mut Server, requests: core::ops::Range<u8>) {
    for expected in requests {
        assert_eq!(receive::<1>(server), [expected]);
        send(server, &[expected + 1]);
    }
}

fn source(
    socket: TcpStream,
    report: &mut UnixStream,
    grant: Grant,
    listener: UnixListener,
    scenario: &str,
    before: u8,
) {
    let probe_socket = socket
        .try_clone()
        .expect("socket flags");
    let mut server =
        Server::new(profile(config(APPLICATION)).expect("profile"), socket).expect("source");
    for expected in 0u8..before {
        assert_eq!(receive::<1>(&mut server), [expected]);
        send(&mut server, &[expected + 1]);
    }
    assert_session(&server, grant.socket_cookie);
    send(report, &[probe(&mut server, &probe_socket)]);
    drop(probe_socket);
    assert!(readable(&listener, TIMEOUT));
    let (control, _) = listener.accept().expect("control");
    let result = server.prepare(control, config(CONTROL), grant);
    match scenario {
        "commit" | "revoke" | "crash" => {
            let prepared = result.expect("ready");
            if scenario == "crash" {
                // Drop without a commit. Process exit alone must not activate B.
                drop(prepared);
                return;
            }
            prepared.commit().expect("commit");
            send(report, b"C");
            assert_eq!(&receive::<1>(report), b"X");
        }
        _ => {
            let mut original = if scenario == "rollback" {
                result
                    .expect("ready for rollback")
                    .rollback()
            } else {
                let Err(failed) = result else {
                    panic!("unexpected readiness")
                };
                failed.resume()
            };
            send(report, b"R");
            application(&mut original, before..before + 8);
        }
    }
}

fn successor(
    socket: TcpStream,
    report: &mut UnixStream,
    mut grant: Grant,
    scenario: &str,
    before: u8,
) {
    let control = UnixStream::connect_addr(&address(&grant.operation, "transfer")).expect("direct");
    let mut profile_config = config(APPLICATION);
    match scenario {
        "operation" => grant.operation[0] ^= 1,
        "executable" => grant.source.executable_sha256[0] ^= 1,
        "pin" => grant.source.certificate_sha256[0] ^= 1,
        "policy" => grant.policy[0] ^= 1,
        "trust" => profile_config = config(CONTROL),
        "fragment" => profile_config.max_fragment_size = Some(1024),
        _ => {}
    }
    let socket = if scenario == "socket" {
        sockets().1
    } else {
        socket
    };
    let probe_socket = socket.try_clone().expect("flags");
    let checks = Cell::new(0);
    let expected_cookie = grant.socket_cookie;
    let result = Server::receive(
        profile(profile_config).expect("profile"),
        socket,
        control,
        client_config(CONTROL),
        ServerName::try_from("localhost").expect("name"),
        grant,
        |chain| {
            checks.set(checks.get() + 1);
            chain == super::chain(&APPLICATION.client_identity())
                && scenario != "deny"
                && (scenario != "revoke" || checks.get() == 1)
        },
    );
    if scenario != "commit" {
        assert!(result.is_err(), "unexpected activation");
        if scenario == "revoke" {
            assert_eq!(checks.get(), 2);
        }
        send(report, b"N");
        return;
    }
    let mut server = result.expect("activated");
    assert_eq!(checks.get(), 2);
    assert_session(&server, expected_cookie);
    assert!(server.wants_write());
    application(&mut server, before..before + CONTINUATION);
    assert_session(&server, expected_cookie);
    send(report, &[probe(&mut server, &probe_socket)]);
}

#[test]
#[ignore = "invoked only in the two-worker service test"]
fn worker() {
    let operation: [u8; 32] = hex::decode(env::var("TEST_OPERATION").expect("operation"))
        .expect("operation hex")
        .try_into()
        .expect("operation length");
    let scenario = env::var("TEST_SCENARIO").expect("scenario");
    let before = env::var("TEST_BEFORE")
        .expect("handoff point")
        .parse::<u8>()
        .expect("request count");
    let is_source = env::var("TEST_ROLE").expect("role") == "source";
    let direct = is_source.then(|| {
        UnixListener::bind_addr(&address(&operation, "transfer")).expect("direct listener")
    });
    let mut report = UnixStream::connect_addr(&address(&operation, "supervisor")).expect("report");
    timeout(&report);
    assert_eq!(
        Some(
            socket_peercred(&report)
                .expect("supervisor")
                .pid
        ),
        rustix::process::getppid()
    );
    let socket = TcpStream::from(rustix::io::dup(io::stdin()).expect("inherited socket"));
    let cookie = u64::from_be_bytes(receive(&mut report));
    let mut worker = |certificate_sha256| Worker {
        pid: u32::from_be_bytes(receive(&mut report)),
        executable_sha256: receive(&mut report),
        certificate_sha256,
    };
    let grant = grant(
        cookie,
        operation,
        worker(hash(&chain(&CONTROL.identity()).end_entity)),
        worker(hash(&chain(&CONTROL.client_identity()).end_entity)),
    );
    if let Some(listener) = direct {
        source(socket, &mut report, grant, listener, &scenario, before);
    } else {
        successor(socket, &mut report, grant, &scenario, before);
    }
}

// Ensure every failure path settles both workers.
struct Process {
    child: Child,
    report: UnixStream,
}

impl Process {
    fn start(
        path: &Path,
        role: &str,
        scenario: &str,
        before: u8,
        operation: &[u8; 32],
        listener: &UnixListener,
        socket: &TcpStream,
    ) -> Self {
        let input: OwnedFd = socket
            .try_clone()
            .expect("duplicate")
            .into();
        let mut child = Command::new(path)
            .args(["--exact", "workers::worker", "--ignored", "--nocapture"])
            .env("TEST_ROLE", role)
            .env("TEST_BEFORE", before.to_string())
            .env("TEST_OPERATION", hex::encode(operation))
            .env("TEST_SCENARIO", scenario)
            .stdin(Stdio::from(input))
            .stdout(Stdio::null())
            .spawn()
            .expect("worker");
        if !readable(listener, TIMEOUT) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("worker did not connect");
        }
        let (report, _) = listener.accept().expect("supervisor");
        let process = Self { child, report };
        timeout(&process.report);
        assert_eq!(
            socket_peercred(&process.report)
                .expect("worker")
                .pid,
            rustix::process::Pid::from_child(&process.child)
        );
        process
    }

    fn wait(&mut self) {
        assert!(
            self.child
                .wait()
                .expect("wait")
                .success()
        );
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[test]
#[ignore = "requires a separately compiled predecessor, see native handoff guide"]
fn independent_workers() {
    exercise(
        4,
        &[
            "commit",
            "rollback",
            "crash",
            "deny",
            "revoke",
            "operation",
            "executable",
            "pin",
            "policy",
            "trust",
            "fragment",
            "socket",
        ],
    );
}

#[test]
#[ignore = "requires a second build of the current workers"]
fn handoff_boundaries() {
    for before in [1, 2, 7, 16, 32] {
        exercise(before, &["commit"]);
    }
}

fn exercise(before: u8, scenarios: &[&str]) {
    let old = env::var_os("RUSTLS_HANDOFF_SOURCE").expect("predecessor binary");
    let new = env::current_exe().expect("successor binary");
    let original = hash(&fs::read(&old).expect("read predecessor"));
    let replacement = hash(&fs::read(&new).expect("read successor"));
    assert_ne!(original, replacement);
    for &scenario in scenarios {
        let (mut client, socket) = sockets();
        let mut operation = [0; 32];
        fs::File::open("/dev/urandom")
            .expect("randomness")
            .read_exact(&mut operation)
            .expect("operation");
        let supervisor =
            UnixListener::bind_addr(&address(&operation, "supervisor")).expect("supervisor");
        let mut a = Process::start(
            Path::new(&old),
            "source",
            scenario,
            before,
            &operation,
            &supervisor,
            &socket,
        );
        let mut b = Process::start(
            &new,
            "successor",
            scenario,
            before,
            &operation,
            &supervisor,
            &socket,
        );
        let cookie = socket_cookie(&socket).expect("cookie");
        let mut grant = cookie.to_be_bytes().to_vec();
        for (id, hash) in [(a.child.id(), original), (b.child.id(), replacement)] {
            grant.extend_from_slice(&id.to_be_bytes());
            grant.extend_from_slice(&hash);
        }
        send(&mut a.report, &grant);
        send(&mut b.report, &grant);
        drop(socket);
        for request in 0u8..before {
            send(&mut client, &[request]);
            assert_eq!(receive::<1>(&mut client), [request + 1]);
        }
        assert_eq!(&receive::<1>(&mut a.report), b"0");
        let committed = matches!(scenario, "commit" | "revoke");
        if committed {
            assert_eq!(&receive::<1>(&mut a.report), b"C");
            send(&mut client, &[before]);
            assert!(!readable(&client.sock, Duration::from_millis(100)));
            assert!(!readable(&b.report, Duration::ZERO));
            send(&mut a.report, b"X");
            a.wait();
        } else if scenario == "crash" {
            a.wait();
        } else {
            assert_eq!(&receive::<1>(&mut a.report), b"R");
        }
        if scenario != "commit" {
            assert_eq!(&receive::<1>(&mut b.report), b"N");
        }
        if !matches!(scenario, "crash" | "revoke") {
            let after = if committed { CONTINUATION } else { 8 };
            for request in before..before + after {
                if request != before || !committed {
                    send(&mut client, &[request]);
                }
                assert_eq!(receive::<1>(&mut client), [request + 1]);
            }
        }
        if scenario == "commit" {
            assert_eq!(&receive::<1>(&mut b.report), b"0");
        }
        a.wait();
        b.wait();
        println!("scenario={scenario} before={before} passed");
    }
}
