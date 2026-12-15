# Native server handoff on Linux

This is a design experiment for replacing one Linux server process while
an authenticated client keeps the same TCP connection. Enable the optional
`native-handoff` feature on `rustls`. It enables `std`. Ordinary connections
retain their existing behavior. The feature does not install a crypto
provider, select trust anchors or automatically enroll connections.

## When to use it

Use `rustls::server::handoff::Server` from the start of a connection if a
single service has to retire its old binary while an authenticated peer stays
connected. Ordinary rustls connections keep their normal behavior. Existing
connections created without this feature must finish on their original owner
or reconnect. An update cannot enroll them retroactively.

The supported application profile is one TCP server, TLS 1.3, the
TLS_AES_128_GCM_SHA256 suite, a full handshake, X.509 client
authentication, one expected DNS name and one ALPN. Configure the provider with
just that cipher suite and no TLS 1.2 suites. The control channel needs
its own pair of mutually authenticated identities and the same suite.
Key logging, resumption and tickets are disabled on these paths. Early data,
half-RTT writes, secret extraction, raw public keys and FIPS configurations
are outside this profile.

## Scope of the design

The example uses `rustls-aws-lc-rs` for the TLS connections. The optional
Linux feature uses AWS-LC directly for the operation-bound inner seal and
for SHA-256. The supervisor must approve the exact provider and build pair.
A cipher suite identifier alone is insufficient to establish compatibility.

The wrapper owns the connection, the socket and all three I/O buffers for
their entire lifetime. Its small blocking adapter keeps these parts private.
The usual `rustls-util` stream remains suitable for the unchanged peer.
This experiment does not change its interface or the regular connection API.

## Responsibilities of the supervisor

* Start both workers under the same service UID in the same PID and network
  namespaces. Use an isolated service account, trusted executable and library
  mounts, and a trusted procfs. Keep the approved workers and descriptors under
  supervision until the decision is final. Prevent exec, descriptor forwarding
  and access by unrelated processes. A binary digest identifies the executable
  file only. The supervisor must also approve the loaded libraries, launch
  environment and configuration.
* Record the Linux socket cookie on accept. Keep one dormant duplicate for
  transfer. Give that same socket to the replacement, which must not register
  or drive it before activation. Never have two writers. Exclude any outstanding
  I/O, outstanding application request or external buffering before preparation.
  Kernel input may arrive during the exchange and stays on the socket.
* Independently issue a fresh `Grant` to each worker. Bind the approved
  process IDs, executable hashes, worker certificate pins, original client
  certificate pin, socket cookie, provider, service and tenant authorization
  policy to a unique operation. Use separate control credentials for each worker, a
  bounded local deadline and the expected source DNS name. Only approve
  compatible pairs. A digest received from the peer is insufficient.
* Connect a fresh Unix stream directly from the new process to a listener
  created by the old one. A socket pair made by a third process reports that
  creator as its peer. Keep the control stream exclusive. The library checks
  peer credentials, observes exit through a pidfd and authenticates a fresh
  mutual TLS connection. Linux must expose these facilities to both workers.

## Ownership changes

1. Create a `Profile` from the service configuration, expected SNI and policy
   digest. Construct a `Server` with that profile and the accepted TCP
   socket. Use its `Read` and `Write` implementations. Flush writes and drain
   the request currently in progress before transferring.
2. While the old worker calls `Server::prepare`, the new worker calls
   `Server::receive` with a fresh application profile and a callback checking
   current service authorization. The callback must be safe to call twice.
   The receiver revalidates the original certificate chain and authorization
   before readiness and after source exit.
3. Preparation consumes the old server. A `Refused` result returns the
   original owner through `resume()`. A ready `Prepared` can still
   `rollback()`. Both paths preserve the original stream. For busy input,
   finish processing within the service deadline or decline the upgrade.
4. `Prepared::commit` drops the serving owner before sending the commit.
   Exit the old process promptly. The new worker can serve only after both a
   positive commit and confirmed exit. If the result is uncertain, close the
   connection and reconcile the operation. Never resurrect the old writer,
   repeat an ambiguous request or infer commit from process death alone.
5. After exit and the final authorization check, the successor queues one
   standard TLS 1.3 KeyUpdate at the inherited write position. It does no
   application socket I/O during staging or activation. Drive pending writes
   with `flush` or `complete_io` even when the application is idle. New
   application records use the refreshed write keys. The peer can still
   send records from before it processed the update.

## Compatibility

The private format carries the negotiated context, client chain, record
positions, current traffic state, exporter continuity and protocol limits.
The implementation rebuilds fresh provider objects and enforces the selected
fragment size and key exchange group. The traffic state is wrapped with a
key bound to this single authenticated exchange. There is no reusable state
file or caller-visible credential. Logs should contain only disposition,
build identity and non-sensitive test outcomes.

Partial records, unread plaintext, queued writes, incomplete handshakes,
pending control work and closing connections refuse this clean-boundary
transfer. The caller still owns its parser, application memory and request
lifecycle. This server profile makes no claim about client-side handoff,
buffered transfer, handoff during an in-flight key update or process-wide
commit. A peer may limit key updates. Use this path for a planned worker
replacement, never as a frequent rebalancing mechanism.

## Run the loopback fixture

Build the predecessor and successor test executables independently from the
repository root. Two profiles allow this from a single checkout. To test
a particular pair of compatible revisions, build the first executable in
the predecessor checkout and keep its path for the successor run. Use only
trusted, locally built executables.

```sh
cargo test --locked -p rustls -p rustls-test --features native-handoff --lib --tests
build_worker() {
    cargo test --locked -p rustls-test --features native-handoff \
        --test native_handoff --no-run --message-format=json "$@" |
        python3 -c 'import json, sys
for event in map(json.loads, sys.stdin):
    if event.get("executable") and event["target"]["name"] == "native_handoff":
        print(event["executable"])'
}
source_worker=$(build_worker)
successor_worker=$(build_worker --release)
RUSTLS_HANDOFF_SOURCE="$source_worker" "$successor_worker" \
    --ignored --exact workers::independent_workers --nocapture
RUSTLS_HANDOFF_SOURCE="$source_worker" "$successor_worker" \
    --ignored --exact workers::handoff_boundaries --nocapture
```

The supervisor checks both executable hashes and uses a single accepted
loopback socket per scenario. One unchanged client sends four requests before
transfer and 36 afterward. It queues the fifth request before allowing the
original process to exit. The successor must wait for exit, preserve the
client chain and continue the original record streams in order.

The fixture also exercises rollback, source death without commit, current
authorization, revocation at activation and incompatible grants, identities,
sockets and profiles. The second run transfers after 1, 2, 7, 16 and
32 requests. Each replacement must serve the next 36 in order. Swap the two
executables to exercise the opposite build direction. The ordinary test suite
skips these tests because they require two separately built workers.
