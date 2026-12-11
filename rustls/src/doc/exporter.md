Returns an object that can derive key material from the agreed connection secrets.

See [RFC 5705][] for more details on what this is for.

In a TLS1.2 connection without Extended Main Secret support, the export is not
bound to the handshake transcript, so its uniqueness to this connection relies
largely on the quality of the key exchange algorithm.  Applications which use
exporters in TLS1.2 are recommended to set
[`ClientConfig::require_ems`][crate::ClientConfig::require_ems] or
[`ServerConfig::require_ems`][crate::ServerConfig::require_ems].

This function can be called at most once per connection.

This function will error:

- if called prior to the handshake completing; (check with
  [`CommonState::is_handshaking`][crate::CommonState::is_handshaking] first).
- if called more than once per connection.

[RFC 5705]: https://www.rfc-editor.org/info/rfc5705
