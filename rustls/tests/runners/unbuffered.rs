#[macro_use]
mod macros;

#[cfg(feature = "ring")]
#[expect(deprecated)]
#[path = "."]
mod tests_with_ring {
    provider_ring!();

    #[path = "../unbuffered.rs"]
    mod tests;
}

#[cfg(feature = "aws_lc_rs")]
#[path = "."]
mod tests_with_aws_lc_rs {
    provider_aws_lc_rs!();

    #[path = "../unbuffered.rs"]
    mod tests;
}
