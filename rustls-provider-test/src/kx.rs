use rustls::crypto::CryptoProvider;
use rustls::crypto::kx::{NamedGroup, StartedKeyExchange, SupportedKxGroup};

use super::{Error, Report, ReportItem};

pub(crate) fn test_group(
    report: &mut Report,
    group: &'static dyn SupportedKxGroup,
    all: &[&'static dyn SupportedKxGroup],
    reference: &CryptoProvider,
) -> Result<(), Error> {
    let name = group.name();
    let Some(shape) = Shape::for_group(name) else {
        report
            .untested
            .push(ReportItem::KeyExchangeGroup(group));
        return Ok(());
    };

    Error::assert(
        group.ffdhe_group().is_none(),
        &format!("{name:?} claims to be a FFDHE group"),
    )?;

    check_agreement(group, &shape)?;
    check_rejects_invalid_shares(group, &shape)?;

    if let Some(other) = reference
        .kx_groups
        .iter()
        .find(|g| g.name() == name)
    {
        check_interop(group, *other, "under_test", "reference")?;
        check_interop(*other, group, "reference", "under_test")?;
    }

    if let Shape::Hybrid(hybrid) = &shape
        && let Some(classical) = all
            .iter()
            .find(|g| g.name() == hybrid.classical)
    {
        check_hybrid_layout(group, *classical, hybrid)?;
    }

    report
        .passed
        .push(ReportItem::KeyExchangeGroup(group));
    Ok(())
}

fn check_agreement(group: &dyn SupportedKxGroup, shape: &Shape) -> Result<(), Error> {
    let name = group.name();

    let client = start(group)?;
    Error::assert_eq(
        client.group(),
        name,
        "ActiveKeyExchange::group disagrees with name",
    )?;
    shape.check_client_share(client.pub_key())?;

    Error::assert(
        start(group)?.pub_key() != client.pub_key(),
        &format!("{name:?} key shares are not fresh"),
    )?;

    let server = group
        .start_and_complete(client.pub_key())
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} start_and_complete failed")))?;
    Error::assert_eq(
        server.group,
        name,
        "CompletedKeyExchange::group disagrees with name",
    )?;
    Error::assert_eq(
        server.pub_key.len(),
        shape.server_share_len(),
        &format!("{name:?} server share has wrong length"),
    )?;
    Error::assert_eq(
        server.secret.secret_bytes().len(),
        shape.secret_len(),
        &format!("{name:?} shared secret has wrong length"),
    )?;

    if let (StartedKeyExchange::Hybrid(hybrid), Shape::Hybrid(expected)) = (&client, shape) {
        let (component, share) = hybrid.component();
        Error::assert_eq(
            component,
            expected.classical,
            "HybridKeyExchange::component gave the wrong group",
        )?;
        Error::assert_eq(
            share,
            expected
                .split(
                    client.pub_key(),
                    expected
                        .classical_shape()
                        .client_share_len(),
                )
                .1,
            "HybridKeyExchange::component gave the wrong share",
        )?;
    }

    let client_secret = client
        .into_single()
        .complete(&server.pub_key)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} complete failed")))?;
    Error::assert_eq(
        client_secret.secret_bytes(),
        server.secret.secret_bytes(),
        &format!("{name:?} client and server disagree on the shared secret"),
    )?;

    Ok(())
}

fn check_rejects_invalid_shares(group: &dyn SupportedKxGroup, shape: &Shape) -> Result<(), Error> {
    let name = group.name();
    let client_share = start(group)?.pub_key().to_vec();
    let server_share = group
        .start_and_complete(&client_share)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} start_and_complete failed")))?
        .pub_key;

    let mut bad_client_shares = vec![
        ("empty", Vec::new()),
        ("truncated", client_share[..client_share.len() - 1].to_vec()),
        ("extended", [&client_share[..], &[0]].concat()),
    ];
    let mut bad_server_shares = vec![
        ("empty", Vec::new()),
        ("truncated", server_share[..server_share.len() - 1].to_vec()),
        ("extended", [&server_share[..], &[0]].concat()),
    ];

    match shape {
        Shape::Ecdh(ecdh) => {
            bad_client_shares.push(("invalid", ecdh.invalid_share()));
            bad_server_shares.push(("invalid", ecdh.invalid_share()));
        }
        Shape::Kem(kem) => {
            bad_client_shares.push(("out of range", vec![0xff; kem.client_share_len]));
        }
        Shape::Hybrid(hybrid) => {
            let classical_invalid = hybrid.ecdh.invalid_share();
            bad_client_shares.push((
                "invalid classical",
                hybrid.with_classical(&client_share, &classical_invalid),
            ));
            bad_server_shares.push((
                "invalid classical",
                hybrid.with_classical(&server_share, &classical_invalid),
            ));
        }
    }

    for (what, share) in bad_client_shares {
        Error::assert(
            group
                .start_and_complete(&share)
                .is_err(),
            &format!("{name:?} start_and_complete accepted {what} client share"),
        )?;
    }

    for (what, share) in bad_server_shares {
        Error::assert(
            start(group)?
                .into_single()
                .complete(&share)
                .is_err(),
            &format!("{name:?} complete accepted {what} server share"),
        )?;
    }

    Ok(())
}

/// Check a hybrid group arranges its shares and secret as its specification says.
///
/// The client share is spliced together from a hybrid client's post-quantum part and a
/// separate classical client's share.  Each client can then compute its own component of
/// the server's secret, which locates each component within it.
fn check_hybrid_layout(
    group: &dyn SupportedKxGroup,
    classical_group: &dyn SupportedKxGroup,
    hybrid: &Hybrid,
) -> Result<(), Error> {
    let name = group.name();
    let classical_shape = hybrid.classical_shape();

    let hybrid_client = start(group)?;
    let classical_client = start(classical_group)?.into_single();
    let client_share = hybrid.with_classical(hybrid_client.pub_key(), classical_client.pub_key());

    let server = group
        .start_and_complete(&client_share)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} start_and_complete failed")))?;
    let (_, classical_server_share) =
        hybrid.split(&server.pub_key, classical_shape.server_share_len());
    let (pq_secret, classical_secret) =
        hybrid.split(server.secret.secret_bytes(), classical_shape.secret_len());

    let classical_client_secret = classical_client
        .complete(classical_server_share)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} classical complete failed")))?;
    Error::assert_eq(
        classical_client_secret.secret_bytes(),
        classical_secret,
        &format!("{name:?} classical secret is misplaced"),
    )?;

    let hybrid_client_secret = hybrid_client
        .into_single()
        .complete(&server.pub_key)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} complete failed")))?;
    Error::assert_eq(
        hybrid
            .split(
                hybrid_client_secret.secret_bytes(),
                classical_shape.secret_len(),
            )
            .0,
        pq_secret,
        &format!("{name:?} post-quantum secret is misplaced"),
    )?;

    let StartedKeyExchange::Hybrid(hybrid_client) = start(group)? else {
        return Ok(());
    };
    let (_, component_share) = hybrid_client.component();
    let classical_server = classical_group
        .start_and_complete(component_share)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} component share rejected")))?;
    let component_secret = hybrid_client
        .complete_component(&classical_server.pub_key)
        .map_err(|err| Error::from_rustls(err, &format!("{name:?} complete_component failed")))?;
    Error::assert_eq(
        component_secret.secret_bytes(),
        classical_server.secret.secret_bytes(),
        &format!("{name:?} complete_component gave the wrong secret"),
    )?;

    Ok(())
}

/// Check a client started by `client` agrees a secret with a server completed by `server`.
fn check_interop(
    client: &dyn SupportedKxGroup,
    server: &dyn SupportedKxGroup,
    client_name: &str,
    server_name: &str,
) -> Result<(), Error> {
    let name = client.name();
    let client_kx = start(client)?;
    let server_kx = server
        .start_and_complete(client_kx.pub_key())
        .map_err(|err| {
            Error::from_rustls(
                err,
                &format!("{name:?} {server_name} rejected the client share from {client_name}"),
            )
        })?;
    let client_secret = client_kx
        .into_single()
        .complete(&server_kx.pub_key)
        .map_err(|err| {
            Error::from_rustls(
                err,
                &format!("{name:?} {client_name} rejected the server share from {server_name}"),
            )
        })?;
    Error::assert_eq(
        client_secret.secret_bytes(),
        server_kx.secret.secret_bytes(),
        &format!("{name:?} {client_name} client and {server_name} server disagree on the secret"),
    )
}

fn start(group: &dyn SupportedKxGroup) -> Result<StartedKeyExchange, Error> {
    group
        .start()
        .map_err(|err| Error::from_rustls(err, &format!("{:?} start failed", group.name())))
}

/// What the shares and secret of a key exchange group look like.
enum Shape {
    Ecdh(Ecdh),
    Kem(Kem),
    Hybrid(Hybrid),
}

impl Shape {
    fn for_group(name: NamedGroup) -> Option<Self> {
        Some(match name {
            NamedGroup::X25519 => Self::Ecdh(Ecdh::X25519),
            NamedGroup::secp256r1 => Self::Ecdh(Ecdh::Nist(32)),
            NamedGroup::secp384r1 => Self::Ecdh(Ecdh::Nist(48)),
            NamedGroup::secp521r1 => Self::Ecdh(Ecdh::Nist(66)),
            NamedGroup::MLKEM512 => Self::Kem(Kem::MLKEM512),
            NamedGroup::MLKEM768 => Self::Kem(Kem::MLKEM768),
            NamedGroup::MLKEM1024 => Self::Kem(Kem::MLKEM1024),
            NamedGroup::X25519MLKEM768 => Self::Hybrid(Hybrid {
                classical: NamedGroup::X25519,
                ecdh: Ecdh::X25519,
                kem: Kem::MLKEM768,
                post_quantum_first: true,
            }),
            NamedGroup::secp256r1MLKEM768 => Self::Hybrid(Hybrid {
                classical: NamedGroup::secp256r1,
                ecdh: Ecdh::Nist(32),
                kem: Kem::MLKEM768,
                post_quantum_first: false,
            }),
            NamedGroup::secp384r1MLKEM1024 => Self::Hybrid(Hybrid {
                classical: NamedGroup::secp384r1,
                ecdh: Ecdh::Nist(48),
                kem: Kem::MLKEM1024,
                post_quantum_first: false,
            }),
            _ => return None,
        })
    }

    fn check_client_share(&self, share: &[u8]) -> Result<(), Error> {
        Error::assert_eq(
            share.len(),
            self.client_share_len(),
            "client share has wrong length",
        )?;
        match self {
            Self::Ecdh(ecdh) => ecdh.check_share(share),
            Self::Kem(_) => Ok(()),
            Self::Hybrid(hybrid) => hybrid.ecdh.check_share(
                hybrid
                    .split(share, hybrid.ecdh.share_len())
                    .1,
            ),
        }
    }

    fn client_share_len(&self) -> usize {
        match self {
            Self::Ecdh(ecdh) => ecdh.share_len(),
            Self::Kem(kem) => kem.client_share_len,
            Self::Hybrid(hybrid) => hybrid.ecdh.share_len() + hybrid.kem.client_share_len,
        }
    }

    fn server_share_len(&self) -> usize {
        match self {
            Self::Ecdh(ecdh) => ecdh.share_len(),
            Self::Kem(kem) => kem.server_share_len,
            Self::Hybrid(hybrid) => hybrid.ecdh.share_len() + hybrid.kem.server_share_len,
        }
    }

    fn secret_len(&self) -> usize {
        match self {
            Self::Ecdh(ecdh) => ecdh.secret_len(),
            Self::Kem(_) => Kem::SECRET_LEN,
            Self::Hybrid(hybrid) => hybrid.ecdh.secret_len() + Kem::SECRET_LEN,
        }
    }
}

#[derive(Clone, Copy)]
enum Ecdh {
    X25519,
    /// A NIST curve whose field elements are this many bytes long.
    Nist(usize),
}

impl Ecdh {
    fn share_len(&self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::Nist(field_len) => 1 + 2 * field_len,
        }
    }

    fn secret_len(&self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::Nist(field_len) => *field_len,
        }
    }

    fn check_share(&self, share: &[u8]) -> Result<(), Error> {
        match self {
            Self::X25519 => Ok(()),
            Self::Nist(_) => Error::assert_eq(
                share.first(),
                Some(&0x04),
                "NIST curve share is not an uncompressed point",
            ),
        }
    }

    /// A share of the right length that every implementation must reject.
    ///
    /// For X25519 this is a low-order point, giving an all-zero shared secret, which
    /// RFC 8446 section 7.4.2 requires be rejected.  For the NIST curves it is the
    /// uncompressed encoding of (0, 0), which is not on the curve.
    fn invalid_share(&self) -> Vec<u8> {
        let mut share = vec![0; self.share_len()];
        if let Self::Nist(_) = self {
            share[0] = 0x04;
        }
        share
    }
}

#[derive(Clone, Copy)]
struct Kem {
    client_share_len: usize,
    server_share_len: usize,
}

impl Kem {
    const MLKEM512: Self = Self {
        client_share_len: 800,
        server_share_len: 768,
    };
    const MLKEM768: Self = Self {
        client_share_len: 1184,
        server_share_len: 1088,
    };
    const MLKEM1024: Self = Self {
        client_share_len: 1568,
        server_share_len: 1568,
    };
    const SECRET_LEN: usize = 32;
}

/// A hybrid group, per draft-ietf-tls-ecdhe-mlkem.
struct Hybrid {
    classical: NamedGroup,
    ecdh: Ecdh,
    kem: Kem,
    post_quantum_first: bool,
}

impl Hybrid {
    fn classical_shape(&self) -> Shape {
        Shape::Ecdh(self.ecdh)
    }

    /// Split `bytes` into its post-quantum and classical parts, in that order.
    fn split<'a>(&self, bytes: &'a [u8], classical_len: usize) -> (&'a [u8], &'a [u8]) {
        match self.post_quantum_first {
            true => {
                let (pq, classical) = bytes.split_at(bytes.len() - classical_len);
                (pq, classical)
            }
            false => {
                let (classical, pq) = bytes.split_at(classical_len);
                (pq, classical)
            }
        }
    }

    /// Replace the classical part of a hybrid client or server `share` with `classical`.
    fn with_classical(&self, share: &[u8], classical: &[u8]) -> Vec<u8> {
        let (pq, _) = self.split(share, self.ecdh.share_len());
        match self.post_quantum_first {
            true => [pq, classical].concat(),
            false => [classical, pq].concat(),
        }
    }
}
