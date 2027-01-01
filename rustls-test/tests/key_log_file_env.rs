#![allow(clippy::disallowed_types)]

use core::sync::atomic::{AtomicUsize, Ordering};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
#[cfg(unix)]
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{self, Command};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "."]
mod tests_with_aws_lc_rs {
    use super::with_key_log_file;

    rustls_test::provider_aws_lc_rs!();

    #[path = "key_log_file_env/tests.rs"]
    mod tests;
}

const CHILD_TEST: &str = "RUSTLS_TEST_KEY_LOG_CHILD";

/// Give each test its own process environment. Changing an environment
/// variable in the running test harness would be unsafe even with a mutex:
/// another thread (including native code) can still read the environment.
fn with_key_log_file(module: &str, name: &str, f: impl FnOnce()) {
    // Skip the integration test crate name: libtest uses the relative path.
    let (_, module) = module.split_once("::").unwrap();
    let test = format!("{module}::{name}");

    if env::var_os(CHILD_TEST).as_deref() == Some(OsStr::new(&test)) {
        f();
        return;
    }

    let log = TestLog::new();
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", &test])
        .env(CHILD_TEST, &test)
        .env("SSLKEYLOGFILE", &log.file)
        .status()
        .expect("start key log test subprocess");
    assert!(status.success(), "key log test subprocess failed");
    // A successful subprocess alone may mean that libtest ran zero tests.
    // Require a nonempty log, without reading or printing key material.
    assert!(
        fs::metadata(&log.file).unwrap().len() > 0,
        "key log test did not write any data"
    );
}

struct TestLog {
    dir: PathBuf,
    file: PathBuf,
}

impl TestLog {
    fn new() -> Self {
        static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
        let dir = env::temp_dir().join(format!(
            "rustls-keylog-test-{}-{}-{}",
            process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ID.fetch_add(1, Ordering::Relaxed),
        ));
        let mut builder = DirBuilder::new();
        builder.recursive(false);
        #[cfg(unix)]
        builder.mode(0o700);
        builder
            .create(&dir)
            .expect("create private key log test directory");
        let file = dir.join("keylog.txt");
        Self { dir, file }
    }
}

impl Drop for TestLog {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.file);
        let _ = fs::remove_dir(&self.dir);
    }
}
