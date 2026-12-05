use rustls::crypto::CryptoProvider;

#[test]
fn aws_lc_rs_against_itself() {
    against(
        &rustls_aws_lc_rs::DEFAULT_PROVIDER,
        &rustls_aws_lc_rs::DEFAULT_PROVIDER,
    );
}

fn against(under_test: &CryptoProvider, reference: &CryptoProvider) {
    match rustls_provider_test::test(under_test, reference) {
        Ok(report) => std::println!("{report}"),
        Err(err) => panic!("{err}"),
    }
}
