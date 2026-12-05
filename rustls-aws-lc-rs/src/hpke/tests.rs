use super::*;

#[cfg(not(feature = "fips"))] // Ensure all supported suites are available to test.
#[test]
fn test_fips() {
    let testcases: &[(&dyn Hpke, bool)] = &[
        // FIPS compatible.
        (DH_KEM_P256_HKDF_SHA256_AES_128, true),
        (DH_KEM_P256_HKDF_SHA256_AES_256, true),
        (DH_KEM_P384_HKDF_SHA384_AES_128, true),
        (DH_KEM_P384_HKDF_SHA384_AES_256, true),
        (DH_KEM_P521_HKDF_SHA512_AES_128, true),
        (DH_KEM_P521_HKDF_SHA512_AES_256, true),
        // AEAD is not FIPS compatible.
        (DH_KEM_P256_HKDF_SHA256_CHACHA20_POLY1305, false),
        (DH_KEM_P384_HKDF_SHA384_CHACHA20_POLY1305, false),
        (DH_KEM_P521_HKDF_SHA512_CHACHA20_POLY1305, false),
        // KEM is not FIPS compatible.
        (DH_KEM_X25519_HKDF_SHA256_AES_128, false),
        (DH_KEM_X25519_HKDF_SHA256_AES_256, false),
        (DH_KEM_X25519_HKDF_SHA256_CHACHA20_POLY1305, false),
    ];
    for (suite, allowed) in testcases {
        match allowed {
            true => assert_eq!(suite.fips(), crate::fips()),
            false => assert_eq!(
                suite.fips(),
                FipsStatus::Unvalidated,
                "expected non-FIPS compatible suite"
            ),
        }
    }
}

#[test]
fn seq_num_does_not_wrap() {
    let max_seq_num = (1u128 << (NONCE_LEN * 8)) - 1;
    let mut ks = KeySchedule::<AES_128_KEY_LEN> {
        aead: &aead::AES_128_GCM,
        key: AeadKey([0u8; AES_128_KEY_LEN]),
        base_nonce: [0u8; NONCE_LEN],
        seq_num: max_seq_num,
    };
    assert!(ks.increment_seq_num().is_err());
    assert_eq!(ks.seq_num, max_seq_num);
}

#[test]
fn seal_at_the_sequence_limit_fails_without_advancing() {
    let max_seq_num = (1u128 << (NONCE_LEN * 8)) - 1;
    let mut sealer = Sealer::<AES_128_KEY_LEN, 32> {
        key_schedule: KeySchedule {
            aead: &aead::AES_128_GCM,
            key: AeadKey([0u8; AES_128_KEY_LEN]),
            base_nonce: [0u8; NONCE_LEN],
            seq_num: max_seq_num,
        },
    };
    assert!(sealer.seal(b"aad", b"message").is_err());
    assert_eq!(sealer.key_schedule.seq_num, max_seq_num);
}

// Ensure open propagates the sequence-limit error even after successful authentication.
#[test]
fn open_at_the_sequence_limit_fails_without_advancing() {
    let max_seq_num = (1u128 << (NONCE_LEN * 8)) - 1;
    let mut opener = Opener::<AES_128_KEY_LEN, 32> {
        key_schedule: KeySchedule {
            aead: &aead::AES_128_GCM,
            key: AeadKey([0u8; AES_128_KEY_LEN]),
            base_nonce: [0u8; NONCE_LEN],
            seq_num: max_seq_num,
        },
    };

    // Seal directly: the HPKE sealer refuses to produce a ciphertext at this
    // sequence. With an all-zero base nonce, the nonce equals the sequence number
    // encoded as 12 bytes. At the maximum sequence, every byte is 0xff.
    let key =
        LessSafeKey::new(UnboundKey::new(&aead::AES_128_GCM, &[0u8; AES_128_KEY_LEN]).unwrap());
    let mut ciphertext = b"message".to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key([0xff; NONCE_LEN]),
        Aad::from(b"aad"),
        &mut ciphertext,
    )
    .unwrap();

    assert!(
        opener
            .open(b"aad", &ciphertext)
            .is_err()
    );
    assert_eq!(opener.key_schedule.seq_num, max_seq_num);
}

#[test]
fn x25519_non_canonical_encodings() {
    // p - 1 is the largest canonical u-coordinate.
    let mut p_minus_one = [0xff; 32];
    p_minus_one[0] = 0xec;
    p_minus_one[31] = 0x7f;
    assert!(!x25519_is_non_canonical(&p_minus_one));

    // p, 2^255 - 1 and 2^255 are not canonical.
    let mut p = p_minus_one;
    p[0] = 0xed;
    assert!(x25519_is_non_canonical(&p));
    let mut below_high_bit = [0xff; 32];
    below_high_bit[31] = 0x7f;
    assert!(x25519_is_non_canonical(&below_high_bit));
    let mut high_bit = [0; 32];
    high_bit[31] = 0x80;
    assert!(x25519_is_non_canonical(&high_bit));

    // Encodings of the wrong length are left to the agreement to reject.
    assert!(!x25519_is_non_canonical(&[0xff; 31]));
    assert!(!x25519_is_non_canonical(&[0xff; 33]));
}
