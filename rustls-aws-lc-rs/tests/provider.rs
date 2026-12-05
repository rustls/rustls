#[test]
fn provider() {
    match rustls_provider_test::test(
        &rustls_aws_lc_rs::DEFAULT_PROVIDER,
        &rustls_aws_lc_rs::DEFAULT_PROVIDER,
    ) {
        Ok(report) => {
            std::println!("{report}");
            assert!(report.everything_was_tested());
        }
        Err(err) => {
            std::println!("{err}");
            panic!("{err:?}");
        }
    }
}

#[test]
fn all_kx_groups() {
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: rustls_aws_lc_rs::ALL_KX_GROUPS.into(),
        ..rustls_aws_lc_rs::DEFAULT_PROVIDER
    };
    match rustls_provider_test::test(&provider, &provider) {
        Ok(report) => std::println!("{report}"),
        Err(err) => panic!("{err}"),
    }
}
