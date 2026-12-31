use alloc::boxed::Box;

use aws_lc_rs::aead;
use pki_types::FipsStatus;
use rustls::crypto::cipher::{AeadKey, Iv, Nonce};
use rustls::error::{ApiMisuse, Error};
use rustls::quic;

use super::tls13::{
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};

/// The QUIC cipher suite configuration that an application should use by default.
///
/// This will be [`ALL_QUIC_CIPHER_SUITES`] sans any supported cipher suites that
/// shouldn't be enabled by most applications.
pub static DEFAULT_QUIC_CIPHER_SUITES: &[&quic::Suite] = &[
    QUIC_AES_128_GCM_SHA256,
    QUIC_AES_256_GCM_SHA384,
    #[cfg(not(feature = "fips"))]
    QUIC_CHACHA20_POLY1305_SHA256,
];

/// A list of all the QUIC cipher suites supported by the rustls aws-lc-rs provider.
pub static ALL_QUIC_CIPHER_SUITES: &[&quic::Suite] = &[
    QUIC_AES_128_GCM_SHA256,
    QUIC_AES_256_GCM_SHA384,
    QUIC_CHACHA20_POLY1305_SHA256,
];

/// The TLS1.3 ciphersuite TLS_CHACHA20_POLY1305_SHA256, for QUIC
pub static QUIC_CHACHA20_POLY1305_SHA256: &quic::Suite = &quic::Suite {
    tls13: TLS13_CHACHA20_POLY1305_SHA256,
    quic: &KeyBuilder {
        packet_alg: &aead::CHACHA20_POLY1305,
        header_alg: &aead::quic::CHACHA20,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
        confidentiality_limit: u64::MAX,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-6.6>
        integrity_limit: 1 << 36,
    },
};

/// The TLS1.3 ciphersuite TLS_AES_256_GCM_SHA384, for QUIC
pub static QUIC_AES_256_GCM_SHA384: &quic::Suite = &quic::Suite {
    tls13: TLS13_AES_256_GCM_SHA384,
    quic: &KeyBuilder {
        packet_alg: &aead::AES_256_GCM,
        header_alg: &aead::quic::AES_256,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
        confidentiality_limit: 1 << 23,
        // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
        integrity_limit: 1 << 52,
    },
};

/// The TLS1.3 ciphersuite TLS_AES_128_GCM_SHA256, for QUIC
pub static QUIC_AES_128_GCM_SHA256: &quic::Suite = &quic::Suite {
    tls13: TLS13_AES_128_GCM_SHA256,
    quic: AES_128,
};

pub(crate) static AES_128: &dyn quic::Algorithm = &KeyBuilder {
    packet_alg: &aead::AES_128_GCM,
    header_alg: &aead::quic::AES_128,
    // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.1>
    confidentiality_limit: 1 << 23,
    // ref: <https://www.rfc-editor.org/info/rfc9001#section-b.1.2>
    integrity_limit: 1 << 52,
};

pub(crate) struct HeaderProtectionKey(aead::quic::HeaderProtectionKey);

impl HeaderProtectionKey {
    pub(crate) fn new(key: AeadKey, alg: &'static aead::quic::Algorithm) -> Self {
        Self(aead::quic::HeaderProtectionKey::new(alg, key.as_ref()).unwrap())
    }

    fn xor_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
        masked: bool,
    ) -> Result<(), Error> {
        // This implements "Header Protection Application" almost verbatim.
        // <https://www.rfc-editor.org/info/rfc9001#section-5.4.1>

        let mask = self
            .0
            .new_mask(sample)
            .map_err(|_| Error::ApiMisuse(ApiMisuse::InvalidQuicHeaderProtectionSampleLength))?;

        // The `unwrap()` will not panic because `new_mask` returns a
        // non-empty result.
        let (first_mask, pn_mask) = mask.split_first().unwrap();

        // It is OK for the `mask` to be longer than `packet_number`,
        // but a valid `packet_number` will never be longer than `mask`.
        if packet_number.len() > pn_mask.len() {
            return Err(ApiMisuse::InvalidQuicHeaderProtectionPacketNumberLength.into());
        }

        // Infallible from this point on. Before this point, `first` and
        // `packet_number` are unchanged.

        const LONG_HEADER_FORM: u8 = 0x80;
        let bits = match *first & LONG_HEADER_FORM == LONG_HEADER_FORM {
            true => 0x0f,  // Long header: 4 bits masked
            false => 0x1f, // Short header: 5 bits masked
        };

        let first_plain = match masked {
            // When unmasking, use the packet length bits after unmasking
            true => *first ^ (first_mask & bits),
            // When masking, use the packet length bits before masking
            false => *first,
        };
        let pn_len = (first_plain & 0x03) as usize + 1;

        *first ^= first_mask & bits;
        for (dst, m) in packet_number
            .iter_mut()
            .zip(pn_mask)
            .take(pn_len)
        {
            *dst ^= m;
        }

        Ok(())
    }
}

impl quic::HeaderProtectionKey for HeaderProtectionKey {
    fn encrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, false)
    }

    fn decrypt_in_place(
        &self,
        sample: &[u8],
        first: &mut u8,
        packet_number: &mut [u8],
    ) -> Result<(), Error> {
        self.xor_in_place(sample, first, packet_number, true)
    }

    #[inline]
    fn sample_len(&self) -> usize {
        self.0.algorithm().sample_len()
    }
}

pub(crate) struct PacketKey {
    /// Encrypts or decrypts a packet's payload
    key: aead::LessSafeKey,
    /// Computes unique nonces for each packet
    iv: Iv,
    /// Confidentiality limit (see [`quic::PacketKey::confidentiality_limit`])
    confidentiality_limit: u64,
    /// Integrity limit (see [`quic::PacketKey::integrity_limit`])
    integrity_limit: u64,
}

impl PacketKey {
    pub(crate) fn new(
        key: AeadKey,
        iv: Iv,
        confidentiality_limit: u64,
        integrity_limit: u64,
        aead_algorithm: &'static aead::Algorithm,
    ) -> Self {
        Self {
            key: aead::LessSafeKey::new(
                aead::UnboundKey::new(aead_algorithm, key.as_ref()).unwrap(),
            ),
            iv,
            confidentiality_limit,
            integrity_limit,
        }
    }
}

impl quic::PacketKey for PacketKey {
    fn encrypt_in_place(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
        path_id: Option<u32>,
    ) -> Result<quic::Tag, Error> {
        let aad = aead::Aad::from(header);
        let nonce_value = Nonce::quic(path_id, &self.iv, packet_number);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_value.to_array()?);
        let tag = self
            .key
            .seal_in_place_separate_tag(nonce, aad, payload)
            .map_err(|_| Error::EncryptError)?;
        Ok(quic::Tag::from(tag.as_ref()))
    }

    /// Decrypt a QUIC packet
    ///
    /// Takes a `packet_number` and optional `path_id`, used to derive the nonce; the packet
    /// `header`, which is used as the additional authenticated data, and the `payload`, which
    /// includes the authentication tag.
    ///
    /// On success, returns the slice of `payload` containing the decrypted data.
    ///
    /// When provided, the `path_id` is used for multipath encryption as described in
    /// <https://www.ietf.org/archive/id/draft-ietf-quic-multipath-15.html#section-2.4>.
    fn decrypt_in_place<'a>(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &'a mut [u8],
        path_id: Option<u32>,
    ) -> Result<&'a [u8], Error> {
        let payload_len = payload.len();
        let aad = aead::Aad::from(header);
        let nonce_value = Nonce::quic(path_id, &self.iv, packet_number);
        let nonce = aead::Nonce::assume_unique_for_key(nonce_value.to_array()?);
        self.key
            .open_in_place(nonce, aad, payload)
            .map_err(|_| Error::DecryptError)?;

        let plain_len = payload_len - self.key.algorithm().tag_len();
        Ok(&payload[..plain_len])
    }

    /// Tag length for the underlying AEAD algorithm
    #[inline]
    fn tag_len(&self) -> usize {
        self.key.algorithm().tag_len()
    }

    /// Confidentiality limit (see [`quic::PacketKey::confidentiality_limit`])
    fn confidentiality_limit(&self) -> u64 {
        self.confidentiality_limit
    }

    /// Integrity limit (see [`quic::PacketKey::integrity_limit`])
    fn integrity_limit(&self) -> u64 {
        self.integrity_limit
    }
}

pub(crate) struct KeyBuilder {
    pub(crate) packet_alg: &'static aead::Algorithm,
    pub(crate) header_alg: &'static aead::quic::Algorithm,
    pub(crate) confidentiality_limit: u64,
    pub(crate) integrity_limit: u64,
}

impl quic::Algorithm for KeyBuilder {
    fn packet_key(&self, key: AeadKey, iv: Iv) -> Box<dyn quic::PacketKey> {
        Box::new(PacketKey::new(
            key,
            iv,
            self.confidentiality_limit,
            self.integrity_limit,
            self.packet_alg,
        ))
    }

    fn header_protection_key(&self, key: AeadKey) -> Box<dyn quic::HeaderProtectionKey> {
        Box::new(HeaderProtectionKey::new(key, self.header_alg))
    }

    fn aead_key_len(&self) -> usize {
        self.packet_alg.key_len()
    }

    fn fips(&self) -> FipsStatus {
        super::fips()
    }
}
