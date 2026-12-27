//! `DaemonError` stays under clippy's 128-byte `result_large_err` limit (#1573). A `PathBuf` in a variant's payload
//! is 32 bytes on Windows and 24 elsewhere, so a path in a store error is boxed: this Mac's size is a few bytes
//! under what Windows would give, hence the headroom.

use batonly_connector::daemon::DaemonError;

#[test]
fn daemon_error_stays_small_enough_for_every_platform() {
    let size = std::mem::size_of::<DaemonError>();
    eprintln!("size_of::<DaemonError>() = {size}");
    assert!(
        size <= 120,
        "DaemonError is {size} bytes: box the large payload (clippy::result_large_err is 128 on Windows)"
    );
}
