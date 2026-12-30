/*! # Porting guide from 0.23 to 0.24

This guide helps humans and agents port existing rustls users to 0.24. It isn't exhaustive.

## Cross-cutting breaking changes

### Buffering happens outside the library
In 0.23 there were separate "buffered" and "unbuffered" APIs.  0.24 removes the "unbuffered"
APIs, because the main API now lets you own the buffers.

#### TLS input
You pass received TLS data to rustls through the [`TlsInputBuffer`] trait.  You can implement this
trait yourself, or use one of the two provided implementations:

- [`VecInput`] is long-lived.  It buffers input data and reads from `std::io` types, as in 0.23.
- [`SliceInput`] is short-lived, like the 0.23 "unbuffered" APIs.  Call [`SliceInput::into_used()`] to
  find how many bytes it consumed.

#### TLS output
Rustls appends outgoing TLS data to a `Vec<u8>` that you provide.  This lets some
[`CryptoProvider`]s avoid `memset` and `memcpy` calls in their encryption path.

Send the contents of the output `Vec<u8>` even if a call fails, because it can contain an alert.

#### Plaintext output
[`MessageHandler`] gives you received plaintext as slices borrowed from your [`TlsInputBuffer`].  Copy each
slice, or process it immediately.

### Explicit [`CryptoProvider`]s

The core `rustls` crate no longer includes a provider, so you must always choose one explicitly.  If you
used a 0.23 crate feature, replace it as follows:

- `aws-lc-rs` (on by default): use the [`rustls-aws-lc-rs`] crate.
- `ring`: the *ring* crate is unfortunately no longer supported, as it does not support post-quantum cryptography.
- `fips`: use the `fips` crate feature of [`rustls-aws-lc-rs`].

If you maintain a library, depend on `rustls` and let your caller choose the provider.

The core crate uses the provider's advertised FIPS validation status to choose FIPS-compatible defaults.
This separates FIPS validation and use of the aws-lc-rs provider.

### Unified identity types

The [`Identity`], [`Credentials`] and [`VerifiedIdentity`] types unify how peers are identified.

- [`Identity`] is an X.509 certificate chain or a raw public key.
- [`Credentials`] combines an [`Identity`] with its [`SigningKey`].
- [`VerifiedIdentity`] is an [`Identity`] that has been verified.

Functions that referred to certificates now refer to identities. For example,
[`peer_identity()`] replaces `peer_certificates()`.

## New APIs in 0.24

### Handshake APIs

The new [`ClientHandshake`] and [`ServerHandshake`] types represent each step of a handshake explicitly,
so you can choose a configuration or verify the peer outside the library.

- [`NeedsInput`] needs more data from the peer.
- [`ChooseConfig`] needs a [`ServerConfig`], chosen using the received `ClientHello`.
- [`VerifyPeerIdentity`] needs the peer's identity to be verified, which can happen asynchronously.
- [`ReceivedEarlyData`] contains early data from the client.
- [`CompletedHandshake`] is the result of a completed handshake. It contains a [`Connection`] and what was
  learned during the handshake.

A [`Connection`] can no longer be used to complete the handshake. The [`rustls-util`] crate has a
`complete_handshake()` function that does this for blocking and non-blocking IO.

### Split connections

You can split a completed [`Connection`] so that sending and receiving can progress independently,
such as on different threads.

- [`SplitConnection`] holds the two halves.
- [`SendTraffic`] encrypts data to send.
- [`ReceiveTraffic`] decrypts received data.

## Detailed API mapping

### Types

Paths in the first column are relative to the 0.23 `rustls` crate root.

| 0.23 | 0.24 | Notes |
| -- | -- | -- |
| `ServerConnection` | [`Connection<ServerSide, Tcp>`] | To choose the configuration after reading the `ClientHello`, use [`ServerHandshake`]. |
| `ClientConnection` | [`Connection<ClientSide, Tcp>`] | Create one with [`ClientConfig::connect()`]. To control each handshake step, use [`ClientHandshake`]. |
| `Connection` | [`Connection`] | Was an enum over both sides; is now a struct that is generic over the side and the transport. |
| `ConnectionCommon` | [`Connection`] | |
| `server::UnbufferedServerConnection` | [`Connection<ServerSide, Tcp>`] | |
| `client::UnbufferedClientConnection` | [`Connection<ClientSide, Tcp>`] | |
| `quic::ServerConnection` | [`Connection<ServerSide, Quic>`] | |
| `quic::ClientConnection` | [`Connection<ClientSide, Quic>`] | |
| `server::Acceptor` | [`ServerHandshake`] | Start with [`ServerHandshake::start()`]. |
| `Reader` | [`MessageHandler`] | Obtain one with [`Connection::read_tls()`]. |
| `Writer` | [`Connection::write()`] | No equivalent type. |
| `Stream` | `rustls_util::Stream` | Moved to the [`rustls-util`] crate. |
| `StreamOwned` | `rustls_util::StreamOwned` | Moved to the [`rustls-util`] crate. |
| `KeyLogFile` | `rustls_util::KeyLogFile` | Moved to the [`rustls-util`] crate. |
| `client::danger::ServerCertVerifier` | [`ServerVerifier`] | |
| `client::danger::ServerCertVerified` | [`VerifiedIdentity`] | |
| `server::danger::ClientCertVerifier` | [`ClientVerifier`] | |
| `server::danger::ClientCertVerified` | [`VerifiedIdentity`] | |
| `sign::CertifiedKey` | [`Credentials`] | |
| `sign::SigningKey` | [`SigningKey`] | Moved to [`crypto`]. |
| `sign::Signer` | [`Signer`] | Moved to [`crypto`]. |
| `sign::SingleCertAndKey` | [`SingleCredential`] | |
| `server::ResolvesServerCert` | [`ServerCredentialResolver`] | |
| `server::ResolvesServerCertUsingSni` | [`ServerNameResolver`] | |
| `client::ResolvesClientCert` | [`ClientCredentialResolver`] | |
| `server::ProducesTickets` | [`TicketProducer`] | Renamed, and moved to [`crypto`]. |
| `CipherSuite` | [`CipherSuite`] | Moved to [`crypto`]. |
| `SignatureScheme` | [`SignatureScheme`] | Moved to [`crypto`]. |
| `NamedGroup` | [`NamedGroup`] | Moved to [`crypto::kx`]. |
| `ProtocolVersion` | [`ProtocolVersion`] | Moved to [`enums`]. |
| `AlertDescription` | [`AlertDescription`] | Moved to [`error`](mod@crate::error). |
| `CertificateError` | [`CertificateError`] | Moved to [`error`](mod@crate::error). |
| `PeerIncompatible` | [`PeerIncompatible`] | Moved to [`error`](mod@crate::error). |
| `PeerMisbehaved` | [`PeerMisbehaved`] | Moved to [`error`](mod@crate::error). |

### Common functions

The following table lists commonly used 0.23 functions and their 0.24 equivalents. Functions without
a type name are methods on 0.23 connections or configuration builders.

| 0.23 | 0.24 | Notes |
| -- | -- | -- |
| `ServerConnection::new()` | [`ServerHandshake::start()`] | Then provide the [`ServerConfig`] with [`Handshaking::choose_config()`]. |
| `ClientConnection::new()` | [`ClientConfig::connect()`] | Then call [`ClientConnectionBuilder::start_handshake()`]. |
| `ClientConnection::new_with_alpn()` | [`ClientConnectionBuilder::with_alpn()`] | |
| `read_tls()` | [`VecInput::read()`] | Then call [`Connection::read_tls()`]. |
| `process_new_packets()` | [`Connection::read_tls()`] | Then call [`MessageHandler::handle_all()`] or [`MessageHandler::next_payload()`]. |
| `reader()` | [`MessageHandler::next_payload()`] | |
| `writer()` | [`Connection::write()`] | |
| `write_tls()` | None | Write your output `Vec<u8>` to the peer. |
| `wants_write()` | None | Check whether your output `Vec<u8>` is non-empty. |
| `wants_read()` | None | Read during the handshake, and afterward when you can accept more plaintext, until [`IoState::peer_has_closed()`]. |
| `complete_io()` | `rustls_util::complete_io()` | Moved to the [`rustls-util`] crate. |
| `set_buffer_limit()` | None | Limit the size of your own buffers. |
| `send_close_notify()` | [`Connection::send_close_notify()`] | Appends to your output `Vec<u8>`. |
| `refresh_traffic_keys()` | [`Connection::refresh_traffic_keys()`] | Appends to your output `Vec<u8>`. |
| `export_keying_material()` | [`ConnectionOutputs::exporter()`] | Then call [`KeyingMaterialExporter::derive()`]. |
| `peer_certificates()` | [`ConnectionOutputs::peer_identity()`] | |
| `ServerConnection::server_name()` | [`ServerSide::server_name()`] | See [`CompletedHandshake::side_outputs`]. |
| `ClientConnection::is_early_data_accepted()` | [`ClientSide::is_early_data_accepted()`] | See [`CompletedHandshake::side_outputs`]. |
| `ServerConfig::builder()` | [`ServerConfig::builder()`] | Takes a [`CryptoProvider`]. |
| `ClientConfig::builder()` | [`ClientConfig::builder()`] | Takes a [`CryptoProvider`]. |
| `builder_with_provider()` | [`ClientConfig::builder()`], [`ServerConfig::builder()`] | |
| `with_cert_resolver()` | [`with_server_credential_resolver()`] | |
| `with_client_cert_resolver()` | [`with_client_credential_resolver()`] | |
| `CryptoProvider::install_default()` | None | Pass a [`CryptoProvider`] to the builder. |

[`AlertDescription`]: crate::error::AlertDescription
[`CertificateError`]: crate::error::CertificateError
[`ChooseConfig`]: crate::server::ChooseConfig
[`CipherSuite`]: crate::crypto::CipherSuite
[`ClientConfig::builder()`]: crate::ClientConfig::builder
[`ClientConfig::connect()`]: crate::ClientConfig::connect
[`ClientConnectionBuilder::start_handshake()`]: crate::client::ClientConnectionBuilder::start_handshake
[`ClientConnectionBuilder::with_alpn()`]: crate::client::ClientConnectionBuilder::with_alpn
[`ClientCredentialResolver`]: crate::client::ClientCredentialResolver
[`ClientHandshake`]: crate::client::ClientHandshake
[`ClientSide::is_early_data_accepted()`]: crate::ClientSide::is_early_data_accepted
[`ClientVerifier`]: crate::server::danger::ClientVerifier
[`CompletedHandshake`]: crate::CompletedHandshake
[`CompletedHandshake::side_outputs`]: crate::CompletedHandshake::side_outputs
[`Connection`]: crate::Connection
[`Connection::read_tls()`]: crate::Connection::read_tls
[`Connection::refresh_traffic_keys()`]: crate::Connection::refresh_traffic_keys
[`Connection::send_close_notify()`]: crate::Connection::send_close_notify
[`Connection::write()`]: crate::Connection::write
[`Connection<ClientSide, Quic>`]: crate::Connection
[`Connection<ClientSide, Tcp>`]: crate::Connection
[`Connection<ServerSide, Quic>`]: crate::Connection
[`Connection<ServerSide, Tcp>`]: crate::Connection
[`ConnectionOutputs::exporter()`]: crate::ConnectionOutputs::exporter
[`ConnectionOutputs::peer_identity()`]: crate::ConnectionOutputs::peer_identity
[`Credentials`]: crate::crypto::Credentials
[`crypto`]: mod@crate::crypto
[`crypto::kx`]: mod@crate::crypto::kx
[`CryptoProvider`]: crate::crypto::CryptoProvider
[`enums`]: mod@crate::enums
[`Handshaking::choose_config()`]: crate::Handshaking::choose_config
[`Identity`]: crate::crypto::Identity
[`IoState::peer_has_closed()`]: crate::IoState::peer_has_closed
[`KeyingMaterialExporter::derive()`]: crate::KeyingMaterialExporter::derive
[`MessageHandler`]: crate::MessageHandler
[`MessageHandler::handle_all()`]: crate::MessageHandler::handle_all
[`MessageHandler::next_payload()`]: crate::MessageHandler::next_payload
[`NamedGroup`]: crate::crypto::kx::NamedGroup
[`NeedsInput`]: crate::NeedsInput
[`peer_identity()`]: crate::ConnectionOutputs::peer_identity
[`PeerIncompatible`]: crate::error::PeerIncompatible
[`PeerMisbehaved`]: crate::error::PeerMisbehaved
[`ProtocolVersion`]: crate::enums::ProtocolVersion
[`ReceivedEarlyData`]: crate::server::ReceivedEarlyData
[`ReceiveTraffic`]: crate::split::ReceiveTraffic
[`rustls-aws-lc-rs`]: https://crates.io/crates/rustls-aws-lc-rs
[`rustls-ring`]: https://crates.io/crates/rustls-ring
[`rustls-util`]: https://crates.io/crates/rustls-util
[`SendTraffic`]: crate::split::SendTraffic
[`ServerConfig`]: crate::ServerConfig
[`ServerConfig::builder()`]: crate::ServerConfig::builder
[`ServerCredentialResolver`]: crate::server::ServerCredentialResolver
[`ServerHandshake`]: crate::server::ServerHandshake
[`ServerHandshake::start()`]: crate::server::ServerHandshake::start
[`ServerNameResolver`]: crate::server::ServerNameResolver
[`ServerSide::server_name()`]: crate::ServerSide::server_name
[`ServerVerifier`]: crate::client::danger::ServerVerifier
[`SignatureScheme`]: crate::crypto::SignatureScheme
[`Signer`]: crate::crypto::Signer
[`SigningKey`]: crate::crypto::SigningKey
[`SingleCredential`]: crate::crypto::SingleCredential
[`SliceInput`]: crate::SliceInput
[`SliceInput::into_used()`]: crate::SliceInput::into_used
[`SplitConnection`]: crate::split::SplitConnection
[`TicketProducer`]: crate::crypto::TicketProducer
[`TlsInputBuffer`]: crate::TlsInputBuffer
[`VecInput`]: crate::VecInput
[`VecInput::read()`]: crate::VecInput::read
[`VerifiedIdentity`]: crate::crypto::VerifiedIdentity
[`VerifyPeerIdentity`]: crate::VerifyPeerIdentity
[`with_client_credential_resolver()`]: crate::ConfigBuilder::with_client_credential_resolver
[`with_server_credential_resolver()`]: crate::ConfigBuilder::with_server_credential_resolver

 */
