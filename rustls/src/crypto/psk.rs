use alloc::vec::Vec;
use core::fmt;

use zeroize::Zeroizing;

use super::HashAlgorithm;
use crate::error::ApiMisuse;

/// An external pre-shared key (PSK), provisioned to both peers outside of TLS.
///
/// External PSKs are only used in TLS1.3, after importing them as described in
/// [RFC 9258].  An imported PSK is bound to a single protocol and key derivation
/// function, so the same external PSK can be used with any TLS1.3 cipher suite.
///
/// A handshake using an external PSK authenticates each peer by its knowledge of
/// the key, instead of by certificates.  The identity is sent unencrypted in the
/// `ClientHello`.  [RFC 9257] gives guidance on using external PSKs safely: in
/// particular, a key should only be known to one client and one server.
///
/// [RFC 9257]: https://www.rfc-editor.org/info/rfc9257
/// [RFC 9258]: https://www.rfc-editor.org/info/rfc9258
pub struct ExternalPsk {
    identity: Vec<u8>,
    context: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
    hash: HashAlgorithm,
}

impl ExternalPsk {
    /// Make a new external PSK, with the given `identity` and secret `key`.
    ///
    /// The PSK is associated with SHA-256 and has an empty context.  Use
    /// [`ExternalPsk::with_hash()`] and [`ExternalPsk::with_context()`] to
    /// change these.
    ///
    /// Returns [`ApiMisuse::InvalidExternalPsk`] if `identity` or `key` is empty,
    /// or if `identity` is too long to be sent.
    pub fn new(identity: Vec<u8>, key: Vec<u8>) -> Result<Self, ApiMisuse> {
        if identity.is_empty() || key.is_empty() {
            return Err(ApiMisuse::InvalidExternalPsk);
        }

        Self {
            identity,
            context: Vec::new(),
            key: Zeroizing::new(key),
            hash: HashAlgorithm::SHA256,
        }
        .check_length()
    }

    /// Set the context with which this PSK is imported.
    ///
    /// Both peers must use the same context.  It can be used to bind the PSK to
    /// some application-specific information, and is sent unencrypted along with
    /// the identity.
    ///
    /// Returns [`ApiMisuse::InvalidExternalPsk`] if the identity and context together
    /// are too long to be sent.
    pub fn with_context(mut self, context: Vec<u8>) -> Result<Self, ApiMisuse> {
        self.context = context;
        self.check_length()
    }

    /// Set the hash algorithm associated with this PSK.
    ///
    /// This is used to import the PSK.  It must be the hash algorithm of a TLS1.3
    /// cipher suite in the [`CryptoProvider`], or the PSK cannot be used.
    ///
    /// The default is SHA-256.
    ///
    /// [`CryptoProvider`]: crate::crypto::CryptoProvider
    pub fn with_hash(mut self, hash: HashAlgorithm) -> Self {
        self.hash = hash;
        self
    }

    /// The identity of this PSK.
    pub fn identity(&self) -> &[u8] {
        &self.identity
    }

    /// The context with which this PSK is imported.
    pub fn context(&self) -> &[u8] {
        &self.context
    }

    /// The hash algorithm associated with this PSK.
    pub fn hash(&self) -> HashAlgorithm {
        self.hash
    }

    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }

    /// The identity and context are encoded with 16-bit lengths, along with four
    /// other bytes, into a PSK identity of at most `u16::MAX` bytes.
    ///
    /// See [RFC 9258 section 5.1](https://www.rfc-editor.org/info/rfc9258#section-5.1).
    fn check_length(self) -> Result<Self, ApiMisuse> {
        match self.identity.len() + self.context.len() + 8 <= usize::from(u16::MAX) {
            true => Ok(self),
            false => Err(ApiMisuse::InvalidExternalPsk),
        }
    }
}

impl fmt::Debug for ExternalPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalPsk")
            .field("identity", &crate::bs_debug::BsDebug(&self.identity))
            .field("context", &crate::bs_debug::BsDebug(&self.context))
            .field("hash", &self.hash)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;

    #[test]
    fn rejects_empty_identity_or_key() {
        assert_eq!(
            ExternalPsk::new(Vec::new(), vec![1]).unwrap_err(),
            ApiMisuse::InvalidExternalPsk
        );
        assert_eq!(
            ExternalPsk::new(vec![1], Vec::new()).unwrap_err(),
            ApiMisuse::InvalidExternalPsk
        );
    }

    #[test]
    fn rejects_overlong_identity_and_context() {
        let longest = usize::from(u16::MAX) - 8;
        ExternalPsk::new(vec![1; longest], vec![1]).unwrap();
        assert_eq!(
            ExternalPsk::new(vec![1; longest + 1], vec![1]).unwrap_err(),
            ApiMisuse::InvalidExternalPsk
        );

        let psk = ExternalPsk::new(vec![1; longest - 1], vec![1]).unwrap();
        assert_eq!(
            psk.with_context(vec![1; 2])
                .unwrap_err(),
            ApiMisuse::InvalidExternalPsk
        );
    }

    #[test]
    fn debug_omits_key() {
        let psk = ExternalPsk::new(b"id".to_vec(), b"secret".to_vec())
            .unwrap()
            .with_context(b"ctx".to_vec())
            .unwrap()
            .with_hash(HashAlgorithm::SHA384);
        assert_eq!(
            format!("{psk:?}"),
            "ExternalPsk { identity: b\"id\", context: b\"ctx\", hash: SHA384, .. }"
        );
    }
}
