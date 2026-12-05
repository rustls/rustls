use alloc::boxed::Box;

use pki_types::FipsStatus;

use super::hmac;
use super::kx::ActiveKeyExchange;
use crate::enums::ProtocolVersion;
use crate::error::Error;

/// Implements [`Prf`] using a [`hmac::Hmac`].
#[expect(clippy::exhaustive_structs)]
pub struct PrfUsingHmac<'a>(pub &'a dyn hmac::Hmac);

impl Prf for PrfUsingHmac<'_> {
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error> {
        prf(
            output,
            self.0
                .with_key(
                    kx.complete_for_tls_version(peer_pub_key, ProtocolVersion::TLSv1_2)?
                        .secret_bytes(),
                )
                .as_ref(),
            label,
            seed,
        );
        Ok(())
    }

    fn new_secret(&self, secret: &[u8; 48]) -> Box<dyn PrfSecret> {
        Box::new(PrfSecretUsingHmac(self.0.with_key(secret)))
    }
}

struct PrfSecretUsingHmac(Box<dyn hmac::Key>);

impl PrfSecret for PrfSecretUsingHmac {
    fn prf(&self, output: &mut [u8], label: &[u8], seed: &[u8]) {
        prf(output, &*self.0, label, seed)
    }
}

/// An instantiation of the TLS1.2 PRF with a specific, implicit hash function.
///
/// See the definition in [RFC 5246 section 5](https://www.rfc-editor.org/info/rfc5246#section-5).
///
/// See [`PrfUsingHmac`] as a route to implementing this trait with just
/// an implementation of [`hmac::Hmac`].
pub trait Prf: Send + Sync {
    /// Computes `PRF(secret, label, seed)` using the secret from a completed key exchange.
    ///
    /// Completes the given key exchange, and then uses the resulting shared secret
    /// to compute the PRF, writing the result into `output`.
    ///
    /// The caller guarantees that `label`, `seed` are non-empty. The caller makes no
    /// guarantees about the contents of `peer_pub_key`. It must be validated by
    /// [`ActiveKeyExchange::complete`].
    fn for_key_exchange(
        &self,
        output: &mut [u8; 48],
        kx: Box<dyn ActiveKeyExchange>,
        peer_pub_key: &[u8],
        label: &[u8],
        seed: &[u8],
    ) -> Result<(), Error>;

    /// Returns an object that can compute `PRF(secret, label, seed)` with
    /// the same `master_secret`.
    ///
    /// This object can amortize any preprocessing needed on `master_secret` over
    /// several `PRF(...)` calls.
    fn new_secret(&self, master_secret: &[u8; 48]) -> Box<dyn PrfSecret>;

    /// Return the FIPS validation status of this implementation.
    fn fips(&self) -> FipsStatus {
        FipsStatus::Unvalidated
    }
}

/// An instantiation of the TLS1.2 PRF with a fixed hash function and master secret.
pub trait PrfSecret: Send + Sync {
    /// Computes `PRF(secret, label, seed)`, writing the result into `output`.
    ///
    /// `secret` is implicit in this object; see [`Prf::new_secret`].
    ///
    /// The caller guarantees that `seed` is non-empty. `label` may be
    /// empty: the TLS 1.2 keying material exporter (RFC 5705) passes the
    /// application's label through unchanged.
    fn prf(&self, output: &mut [u8], label: &[u8], seed: &[u8]);
}

#[doc(hidden)]
pub fn prf(out: &mut [u8], hmac_key: &dyn hmac::Key, label: &[u8], seed: &[u8]) {
    let mut previous_a: Option<hmac::Tag> = None;

    let chunk_size = hmac_key.tag_len();
    for chunk in out.chunks_mut(chunk_size) {
        let a_i = match previous_a {
            // A(0) = HMAC_hash(secret, label + seed)
            None => hmac_key.sign(&[label, seed]),
            // A(i) = HMAC_hash(secret, A(i - 1))
            Some(previous_a) => hmac_key.sign(&[previous_a.as_ref()]),
        };

        // P_hash[i] = HMAC_hash(secret, A(i) + label + seed)
        let p_term = hmac_key.sign(&[a_i.as_ref(), label, seed]);
        chunk.copy_from_slice(&p_term.as_ref()[..chunk.len()]);

        previous_a = Some(a_i);
    }
}

#[cfg(test)]
mod tests {
    use alloc::boxed::Box;

    use super::*;
    use crate::crypto::kx::{NamedGroup, SharedSecret};
    use crate::crypto::test_provider::HMAC_SHA256;

    /// The SHA-256 known answer from
    /// <https://mailarchive.ietf.org/arch/msg/tls/fzVCzk-z3FShgGJ6DOXqM1ydxms/>.
    ///
    /// Its 100 bytes span three full HMAC outputs and part of a fourth.
    const SECRET: &[u8] = b"\x9b\xbe\x43\x6b\xa9\x40\xf0\x17\xb1\x76\x52\x84\x9a\x71\xdb\x35";
    const SEED: &[u8] = b"\xa0\xba\x9f\x93\x6c\xda\x31\x18\x27\xa6\xf7\x96\xff\xd5\x19\x8c";
    const LABEL: &[u8] = b"test label";
    const OUTPUT: &[u8] = b"\xe3\xf2\x29\xba\x72\x7b\xe1\x7b\x8d\x12\x26\x20\x55\x7c\xd4\x53\
        \xc2\xaa\xb2\x1d\x07\xc3\xd4\x95\x32\x9b\x52\xd4\xe6\x1e\xdb\x5a\
        \x6b\x30\x17\x91\xe9\x0d\x35\xc9\xc9\xa4\x6b\x4e\x14\xba\xf9\xaf\
        \x0f\xa0\x22\xf7\x07\x7d\xef\x17\xab\xfd\x37\x97\xc0\x56\x4b\xab\
        \x4f\xbc\x91\x66\x6e\x9d\xef\x9b\x97\xfc\xe3\x4f\x79\x67\x89\xba\
        \xa4\x80\x82\xd1\x22\xee\x42\xc5\xa7\x2e\x5a\x51\x10\xff\xf7\x01\
        \x87\x34\x7b\x66";

    #[test]
    fn prf_known_answer() {
        let mut output = [0u8; 100];
        prf(&mut output, &*HMAC_SHA256.with_key(SECRET), LABEL, SEED);
        assert_eq!(&output[..], OUTPUT);
    }

    #[test]
    fn for_key_exchange_uses_shared_secret() {
        let mut output = [0u8; 48];
        PrfUsingHmac(HMAC_SHA256)
            .for_key_exchange(
                &mut output,
                Box::new(FixedSecret(Ok(SECRET))),
                b"peer",
                LABEL,
                SEED,
            )
            .unwrap();
        assert_eq!(&output[..], &OUTPUT[..48]);
    }

    #[test]
    fn for_key_exchange_propagates_key_exchange_failure() {
        let mut output = [0u8; 48];
        assert_eq!(
            PrfUsingHmac(HMAC_SHA256).for_key_exchange(
                &mut output,
                Box::new(FixedSecret(Err(Error::DecryptError))),
                b"peer",
                LABEL,
                SEED,
            ),
            Err(Error::DecryptError)
        );
    }

    /// The answer was computed with Python's `hmac` module.
    #[test]
    fn new_secret_known_answer() {
        let mut output = [0u8; 148];
        PrfUsingHmac(HMAC_SHA256)
            .new_secret(&[0u8; 48])
            .prf(&mut output, b"label", b"seed");
        assert_eq!(
            &output[..],
            b"\x2c\x4e\x19\x49\x85\x52\xde\x4a\x60\x65\xd3\xba\x70\x59\x02\xa3\
              \x99\x86\xd7\x3f\xb7\xbd\x79\x2a\x6e\xa2\x85\x68\xe4\x6e\x51\x10\
              \xfd\x9f\xa6\xa7\x84\xa5\xad\xd5\x93\xd1\x90\xc6\xc7\x88\x86\xad\
              \xb1\x6a\x45\x73\x3a\x03\xb8\xe6\xb3\xda\xe4\xf8\xfb\x72\x5e\xe1\
              \xd7\xbb\xdd\xaa\x07\xe0\xa7\x5a\x60\xad\x61\x63\xb6\xb4\x88\x4f\
              \xf4\x12\xec\x46\x40\x30\x3d\xde\xf7\xfd\x1c\x8a\xd3\x65\x46\x5a\
              \x82\x7f\x33\x78\x5c\xa3\x16\xad\xdd\x13\xb9\x62\x81\x63\xfe\x18\
              \xcd\x2f\xf9\x53\x09\xad\xd0\x85\x74\x30\x02\x60\x45\xca\xb1\xee\
              \x5c\xf3\xb8\xb8\x83\xf7\xe6\xa0\x57\x91\xb1\x40\xc5\xda\x79\x63\
              \xa6\x50\xd6\x66"
        );
    }

    /// An empty label is allowed by [`PrfSecret::prf`], and the label and seed are only
    /// ever used concatenated.
    #[test]
    fn new_secret_accepts_empty_label() {
        let secret = PrfUsingHmac(HMAC_SHA256).new_secret(&[0x11; 48]);
        let mut split = [0u8; 80];
        secret.prf(&mut split, b"label", b"seed");
        let mut joined = [0u8; 80];
        secret.prf(&mut joined, b"", b"labelseed");
        assert_eq!(split, joined);
    }

    struct FixedSecret(Result<&'static [u8], Error>);

    impl ActiveKeyExchange for FixedSecret {
        fn complete(self: Box<Self>, _peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
            self.0.map(SharedSecret::from)
        }

        fn pub_key(&self) -> &[u8] {
            &[]
        }

        fn group(&self) -> NamedGroup {
            NamedGroup::secp256r1
        }
    }
}
