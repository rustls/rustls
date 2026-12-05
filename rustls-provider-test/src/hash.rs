use rustls::crypto::HashAlgorithm;
use rustls::crypto::hash::Hash;

use super::Error;

pub(crate) fn test(hash: &dyn Hash) -> Result<(), Error> {
    let Some(known) = KnownAnswers::for_algorithm(hash.algorithm()) else {
        return Ok(());
    };
    let alg = hash.algorithm();
    let check = |output: &dyn AsRef<[u8]>, expected: &str, what: &str| {
        Error::assert_eq(
            hex::encode(output),
            expected.to_string(),
            &format!("{alg:?} gave wrong output for {what}"),
        )
    };

    Error::assert_eq(
        hash.output_len(),
        known.output_len,
        &format!("{alg:?} wrong output_len"),
    )?;

    check(&hash.hash(b""), known.empty, "hash(\"\")")?;
    check(&hash.hash(b"abc"), known.abc, "hash(\"abc\")")?;
    check(
        &hash.hash(TWO_BLOCKS),
        known.two_blocks,
        "hash() of a two-block message",
    )?;
    check(
        &hash.hash(&[b'a'; 1_000_000]),
        known.million_a,
        "hash() of a million 'a's",
    )?;

    check(&hash.start().finish(), known.empty, "start().finish()")?;

    let mut ctx = hash.start();
    for piece in [&b"a"[..], b"", b"bc"] {
        ctx.update(piece);
    }
    check(&ctx.finish(), known.abc, "update() in pieces")?;

    let mut ctx = hash.start();
    for _ in 0..1000 {
        ctx.update(&[b'a'; 1000]);
    }
    check(
        &ctx.finish(),
        known.million_a,
        "a million 'a's in 1000-byte updates",
    )?;

    let pattern = (0..=MAX_LENGTH)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let mut ctx = hash.start();
    let mut outputs = Vec::new();
    for len in 0..=MAX_LENGTH {
        let one_shot = hash.hash(&pattern[..len]);
        Error::assert_eq(
            ctx.fork_finish().as_ref(),
            one_shot.as_ref(),
            &format!("{alg:?} fork_finish() disagrees with hash() after {len} bytes"),
        )?;
        outputs.extend_from_slice(one_shot.as_ref());
        ctx.update(&pattern[len..len + 1]);
    }
    check(
        &hash.hash(&outputs),
        known.lengths,
        &format!("hash() of each prefix of a {MAX_LENGTH}-byte message"),
    )?;

    let mut ctx = hash.start();
    ctx.update(TWO_BLOCKS);
    Error::assert_eq(
        ctx.fork_finish().as_ref(),
        ctx.fork_finish().as_ref(),
        &format!("{alg:?} fork_finish() is not repeatable"),
    )?;
    check(
        &ctx.finish(),
        known.two_blocks,
        "finish() after fork_finish()",
    )?;

    check(
        &hash.start().fork().finish(),
        known.empty,
        "fork() of a fresh context",
    )?;

    let mut original = hash.start();
    original.update(b"ab");
    let mut forked = original.fork();
    original.update(b"X");
    forked.update(b"c");
    check(&forked.finish(), known.abc, "fork() then update()")?;
    Error::assert_eq(
        original.finish().as_ref(),
        hash.hash(b"abX").as_ref(),
        &format!("{alg:?} fork() disturbed the original context"),
    )?;

    Ok(())
}

/// Expected outputs, computed with Python's `hashlib`.
///
/// `empty`, `abc`, `two_blocks` and `million_a` are the FIPS 180-2 examples.  `lengths` is
/// the hash of the concatenated hashes of every prefix of a [`MAX_LENGTH`]-byte message,
/// which covers the padding boundaries of both block sizes.
struct KnownAnswers {
    output_len: usize,
    empty: &'static str,
    abc: &'static str,
    two_blocks: &'static str,
    million_a: &'static str,
    lengths: &'static str,
}

impl KnownAnswers {
    fn for_algorithm(alg: HashAlgorithm) -> Option<Self> {
        Some(match alg {
            HashAlgorithm::SHA256 => Self {
                output_len: 32,
                empty: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                abc: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                two_blocks: "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
                million_a: "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
                lengths: "b90e35153500e9a471591550ee25a954527c6b4448afff95f7949a2ca93300ce",
            },
            HashAlgorithm::SHA384 => Self {
                output_len: 48,
                empty: "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b",
                abc: "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
                two_blocks: "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b",
                million_a: "9d0e1809716474cb086e834e310a4a1ced149e9c00f248527972cec5704c2a5b07b8b3dc38ecc4ebae97ddd87f3d8985",
                lengths: "80e3889f16595105b3522047c1e668b4e51531d98a660101516923ebdb1cf359b8a3bd514465820fa194d12fa7cc37f6",
            },
            _ => return None,
        })
    }
}

const TWO_BLOCKS: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";

const MAX_LENGTH: usize = 300;
