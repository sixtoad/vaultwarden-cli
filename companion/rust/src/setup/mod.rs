//! The macOS setup wizard's core (#107 P5, docs/design/macos-setup-helper.md §8,
//! §3.10): the Vaultwarden login that reads the account's KDF and keys, the
//! companion's PKCS#10 request, and the client-secret hand-over to the helper's
//! pipe. No transport and no Keychain here: the platform performs the HTTPS
//! exchange this module builds, and signs the request info with its Keychain key.
pub mod csr;
pub mod form;
pub mod login;
pub mod secret_pipe;

#[cfg(test)]
mod csr_tests;
#[cfg(test)]
mod login_tests;
