//! Generate a test CA and a server certificate for `localhost` using rcgen.
//!
//! Run `cargo run --bin generate-localhost-cert` from the workspace root.
//! The example creates a new `localhost-certs` directory; it does not overwrite
//! an existing one or install the CA in the system trust store.
//!
//! Use `localhost-certs/server.pem` and `localhost-certs/server-key.pem` with
//! `tls-server-mio` (`--certs` and `--key`), and pass `localhost-certs/ca.pem`
//! to `tls-client-mio` with `--cafile`. These certificates are for testing only.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};

fn main() -> Result<(), Box<dyn Error>> {
    let mut ca = CertificateParams::new(Vec::new())?;
    ca.distinguished_name
        .push(DnType::CommonName, "Local test CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key);

    let mut server = CertificateParams::new(vec!["localhost".into()])?;
    server
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_key = KeyPair::generate()?;
    let server_cert = server.signed_by(&server_key, &issuer)?;

    let dir = Path::new("localhost-certs");
    fs::create_dir(dir)?;
    fs::write(dir.join("ca.pem"), ca_cert.pem())?;
    fs::write(dir.join("server.pem"), server_cert.pem())?;

    let mut key_file = OpenOptions::new();
    key_file.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        key_file.mode(0o600);
    }
    key_file
        .open(dir.join("server-key.pem"))?
        .write_all(server_key.serialize_pem().as_bytes())?;
    Ok(())
}
