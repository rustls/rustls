# Rustls Examples

This directory contains a number of examples that use Rustls.

We recommend new users start by looking at `simple-client.rs` and `simple-server.rs`. Once those are understood, `tls-client-mio.rs` and `tls-server-mio.rs` provide more advanced examples.

## Client examples

* `simple-client.rs` - shows a simple client configuration that uses sensible defaults. It demonstrates using the `Stream` helper to treat a Rustls connection as you would a bi-directional TCP stream.
* `tls-client-mio.rs` - shows a more complete client example that handles command line flags for customizing TLS options, and uses MIO to handle asynchronous I/O.
* `limited-client.rs` - shows how to configure Rustls so that unused cryptography is discarded by the linker. This client only supports TLS 1.3 and a single cipher suite.
* `simple-0rtt-client.rs` - shows how to make a TLS 1.3 client connection that sends early 0RTT data.
* `ech-client.rs` - shows how to configure Rustls to use encrypted client hello (ECH), including fetching an ECH config list with DNS-over-HTTPS.

## Server examples

* `simple-server.rs` - shows a very minimal server example that accepts a single TLS connection. See `tls-server-mio.rs` or `server-acceptor.rs` for a more realistic example.
* `tls-server-mio.rs` - shows a more complete server example that handles command line flags for customizing TLS options, and uses MIO to handle asynchronous I/O.
* `simple-0rtt-server.rs` - shows how to make a TLS1.3 server that accepts multiple connections and prints early 0RTT data.
* `server-acceptor.rs` - shows how to use `ServerHandshake::Accepted` to choose a `ServerConfig` based on the client's hello. This example also shows how to use client authentication, CRL revocation checking, and uses `rcgen` to generate its own certificates.

## Client-Server examples

* A client-server example using Raw Public Keys (RFC 7250) can be found in [`raw_key_openssl_interop`](../openssl-tests/src/raw_key_openssl_interop.rs).

### Generating a certificate for localhost

For local testing, use [mkcert](https://github.com/FiloSottile/mkcert) to create a
self-signed certificate authority (CA) and a **separate** server certificate.
Rustls' default verifier does not accept a CA certificate as the server certificate.
You don't need to install the CA in your system trust store.

From the repository root, generate the certificates and start the HTTP server:

```sh
export CAROOT="$PWD/target/local-ca"
mkdir -p "$CAROOT"
mkcert -cert-file "$CAROOT/server.pem" -key-file "$CAROOT/server-key.pem" localhost
cargo run --bin tls-server-mio -- --certs "$CAROOT/server.pem" --key "$CAROOT/server-key.pem" --port 8443 http
```

In a second terminal, from the same directory, trust the CA for this request only:

```sh
cargo run --bin tls-client-mio -- --cafile target/local-ca/rootCA.pem --port 8443 --http localhost
```

The client should print an HTTP response. Use `localhost`, not an IP address:
the certificate only names `localhost`. Keep both private keys secret and delete
`target/local-ca` when you're done testing.
