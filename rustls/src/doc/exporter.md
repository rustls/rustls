Returns an object that can derive key material from the agreed connection secrets.

See [RFC 5705][] for more details on what this is for.

This function can be called at most once per connection. This function will error
if called more than once per connection, or before the handshake is complete.

[RFC 5705]: https://www.rfc-editor.org/info/rfc5705
