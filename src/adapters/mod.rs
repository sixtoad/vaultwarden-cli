pub mod agent_wait;
pub mod approval_verifier;
pub mod companion;
pub mod companion_identity;
pub mod companion_issue;
pub mod companion_pair;
pub mod csr;
pub mod desktop_launch;
pub mod enrollment_client;
pub mod host_check;
pub mod host_requirements;
// Descriptor preparation is shared by contained helper supervision.
#[cfg_attr(not(test), allow(dead_code))]
#[cfg(target_os = "linux")]
pub(crate) mod execution;
pub mod human_socket;
pub mod loopback_ui;
#[cfg(target_os = "macos")]
pub mod native;
// The native macOS provider only: Linux keeps the Secret Service keyring.
#[cfg(target_os = "macos")]
pub mod provider_secret_file;
pub mod provider_setup;
pub mod provider_tls;
pub mod session;
pub mod setup_tools;
pub(crate) mod ssh_agent;
pub mod ssh_material;
#[cfg(target_os = "linux")]
pub mod supervisor;
pub mod platform_execution {
    #[cfg(target_os = "macos")]
    pub use super::native::{
        ExecutionWorker, NativeProcessSupervisor as PlatformProcessSupervisor,
    };
    #[cfg(target_os = "linux")]
    pub use super::supervisor::{
        ExecutionWorker, SystemdProcessSupervisor as PlatformProcessSupervisor,
    };
}
pub mod unix_socket;
pub mod vaultwarden;

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod paused_client;

/// Entry point for the dedicated, single-threaded systemd execution helper.
#[cfg(target_os = "linux")]
pub fn protected_execution_helper() -> i32 {
    supervisor::bridge::helper_entry()
}

#[cfg(test)]
fn buffered_fifo(path: &std::path::Path, contents: &[u8]) -> std::fs::File {
    use std::{
        io::Write,
        os::unix::{ffi::OsStrExt, fs::OpenOptionsExt},
    };
    let name = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    // Keep a reader open while filling the FIFO, then close the writer so a
    // second reader receives valid contents followed by EOF without blocking.
    let keeper = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .unwrap();
    let mut writer = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    writer.write_all(contents).unwrap();
    drop(writer);
    keeper
}

#[cfg(test)]
fn within_test_deadline<T: Send + 'static>(operation: impl FnOnce() -> T + Send + 'static) -> T {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ignored = sender.send(operation());
    });
    receiver
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("unsafe file must be rejected without waiting for a FIFO writer")
}

#[cfg(target_os = "linux")]
pub(crate) use execution::LinuxExecutablePreparer as PlatformExecutablePreparer;
#[cfg(target_os = "macos")]
pub(crate) use native::NativeExecutablePreparer as PlatformExecutablePreparer;
