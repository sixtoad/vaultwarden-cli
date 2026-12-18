//! The provider's offline setup modes for the macOS setup helper
//! (docs/design/macos-setup-helper.md §7.1). The helper runs them as the provider
//! account with a fixed argv, reads the exit code, and on success one JSON line on
//! stdout. Messages go to stderr and never repeat a request value.
use super::Args;
use std::process::ExitCode;
use vaultwarden_cli::adapters::{
    companion_issue::issue_and_enroll,
    csr::MAX_CSR_BYTES,
    provider_setup::{ProviderSetupError, SYSTEM_OPENSSL},
    provider_tls::{ProviderTlsRequest, TlsScope, provider_tls},
};

/// Default provider leaf validity: the 397 days browsers accept for public leaves.
const DEFAULT_TLS_DAYS: u32 = 397;

pub(super) fn run(args: &Args) -> ExitCode {
    let result = if args.setup_provider_tls {
        provider_tls(&ProviderTlsRequest {
            state_root: args.state_root.clone(),
            openssl: SYSTEM_OPENSSL.into(),
            scope: args
                .tls_scope
                .as_deref()
                .and_then(TlsScope::from_name)
                .unwrap_or_default(),
            server_ips: args.tls_server_ip.clone(),
            server_dns: args.tls_server_dns.clone(),
            days: args.tls_days.unwrap_or(DEFAULT_TLS_DAYS),
            replace: args.tls_replace,
        })
        .map(|summary| summary.json())
    } else {
        read_request().and_then(|csr| {
            issue_and_enroll(
                &args.state_root,
                SYSTEM_OPENSSL.as_ref(),
                &csr,
                args.companion_label.as_deref().unwrap_or_default(),
            )
            .map(|issued| issued.json())
        })
    };
    match result {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("vaultwarden-accessd: {error}");
            ExitCode::from(error.exit_code())
        }
    }
}

/// The DER request on standard input, at most 8 KiB.
fn read_request() -> Result<Vec<u8>, ProviderSetupError> {
    use std::io::Read;
    let mut csr = Vec::new();
    std::io::stdin()
        .take(u64::try_from(MAX_CSR_BYTES + 1).unwrap_or(u64::MAX))
        .read_to_end(&mut csr)
        .map_err(|_error| {
            ProviderSetupError::Invalid("cannot read the request from standard input".into())
        })?;
    if csr.is_empty() || csr.len() > MAX_CSR_BYTES {
        return Err(ProviderSetupError::Invalid(
            "standard input must carry one DER request of at most 8 KiB".into(),
        ));
    }
    Ok(csr)
}
