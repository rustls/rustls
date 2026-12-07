use rustls::crypto::CryptoProvider;

#[test]
fn aws_lc_rs_against_ring() {
    against(
        rustls_aws_lc_rs::DEFAULT_PROVIDER,
        rustls_ring::DEFAULT_PROVIDER,
    );
}

#[test]
fn ring_against_aws_lc_rs() {
    against(
        rustls_ring::DEFAULT_PROVIDER,
        rustls_aws_lc_rs::DEFAULT_PROVIDER,
    );
}

fn against(under_test: CryptoProvider, reference: CryptoProvider) {
    match rustls_provider_test::test_against(under_test, reference) {
        Ok(report) => std::println!("{report}"),
        Err(err) => panic!("{err}"),
    }
}
