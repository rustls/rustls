# Rustls Provider Tests

Conformance tests for [rustls](https://github.com/rustls/rustls) cryptography providers.

Call `rustls_provider_test::test()` from an integration test in your provider crate,
passing your `CryptoProvider` under test and a reference provider. It runs known-answer
tests against your provider, and checks it interoperates with the reference provider
in both directions.
