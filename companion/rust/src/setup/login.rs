//! The Vaultwarden login of the wizard's step 2 (§8): the API key's
//! client-credentials token request, which also states the account's KDF and
//! keys, then the profile, which holds the organization keys. The user no longer
//! reads the KDF from the web vault, and Argon2id is refused with the provider's
//! own message. The client secret stays here (zeroized on drop) until it is
//! written into the helper's pipe (`take_secret`); the access token lives only in
//! the profile request's bearer header, zeroized with that exchange.
use super::form;
use serde::Deserialize;
use zeroize::Zeroizing;

/// The provider's refusal (`src/adapters/setup_tools.rs`, `KDF_ARGON2`).
pub const ARGON2_REFUSED: &str =
    "Argon2id accounts are not supported: the provider derives the master key with PBKDF2 only";
/// The helper's `backend.install` bounds (`CredentialRules`).
pub const MIN_KDF_ITERATIONS: u32 = 100_000;
pub const MAX_KDF_ITERATIONS: u32 = 2_000_000;
pub const MAX_ORG_KEYS: usize = 32;
const MAX_SECRET: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    /// The server is not an https origin, or a field is empty, too long or not printable.
    Input,
    /// The server refused the API key (400/401).
    Credentials,
    /// The account uses Argon2id.
    Argon2,
    /// PBKDF2 with an iteration count outside 100000-2000000, or keys missing.
    Kdf,
    /// The profile's email is not the one typed.
    EmailMismatch,
    /// Any other status or an unreadable body.
    Server,
    /// A step out of order (no login, or the login already finished).
    State,
}

/// One HTTPS exchange for the platform's transport. `authorization` is empty
/// when the request carries none; `body` is empty for a GET.
/// No `Debug`: it may carry the client secret or the access token.
#[derive(Clone, PartialEq, Eq)]
pub struct Exchange {
    pub method: &'static str,
    pub url: String,
    pub authorization: Zeroizing<String>,
    pub content_type: &'static str,
    pub body: Zeroizing<Vec<u8>>,
}

/// The `backend.install` fields (§7). None is a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backend {
    pub server: String,
    pub email: String,
    pub client_id: String,
    pub encrypted_key: String,
    pub kdf_iterations: u32,
    pub encrypted_private_key: Option<String>,
    /// (organization id, encrypted organization key), sorted by id.
    pub org_keys: Vec<(String, String)>,
}

impl Backend {
    /// The exact `backend.install` request object the helper decodes.
    pub fn request_json(&self) -> String {
        let mut object = serde_json::Map::new();
        object.insert("server".into(), self.server.clone().into());
        object.insert("email".into(), self.email.clone().into());
        object.insert("client_id".into(), self.client_id.clone().into());
        object.insert("encrypted_key".into(), self.encrypted_key.clone().into());
        object.insert("kdf".into(), "pbkdf2".into());
        object.insert("kdf_iterations".into(), self.kdf_iterations.into());
        if let Some(key) = &self.encrypted_private_key {
            object.insert("encrypted_private_key".into(), key.clone().into());
        }
        if !self.org_keys.is_empty() {
            let keys = self
                .org_keys
                .iter()
                .map(|(id, key)| (id.clone(), serde_json::Value::from(key.clone())))
                .collect();
            object.insert("org_keys".into(), serde_json::Value::Object(keys));
        }
        serde_json::Value::Object(object).to_string()
    }
}

#[derive(PartialEq, Eq)]
enum Phase {
    Token,
    Profile {
        key: String,
        private_key: Option<String>,
        iterations: u32,
    },
    Ready(Backend),
}

/// One login, from the token request to the secret hand-over. No `Debug`.
pub struct LoginSession {
    server: String,
    email: String,
    client_id: String,
    secret: Option<Zeroizing<String>>,
    phase: Phase,
}

fn printable(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len()) && text.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// An https origin without userinfo, path, query or fragment; no trailing slash.
pub fn https_origin(text: &str) -> Option<String> {
    let rest = text.strip_prefix("https://")?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    let ok = printable(text, 2048)
        && !authority.is_empty()
        && !authority.contains(['/', '?', '#', '@', '\\']);
    ok.then(|| format!("https://{authority}"))
}

fn type2_key(text: &str, max: usize) -> bool {
    printable(text, max) && text.starts_with("2.") && text.split('|').count() == 3
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    #[serde(default)]
    refresh_token: Option<String>,
    token_type: String,
    #[serde(alias = "Kdf", alias = "kdf")]
    kdf: Option<u8>,
    #[serde(alias = "KdfIterations", alias = "kdfIterations")]
    kdf_iterations: Option<u32>,
    #[serde(alias = "Key", alias = "key")]
    key: Option<String>,
    #[serde(alias = "PrivateKey", alias = "privateKey", default)]
    private_key: Option<String>,
}

impl Drop for Token {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.access_token.zeroize();
        if let Some(refresh) = &mut self.refresh_token {
            refresh.zeroize();
        }
    }
}

#[derive(Deserialize)]
struct Profile {
    email: String,
    #[serde(default)]
    organizations: Vec<Organization>,
}

#[derive(Deserialize)]
struct Organization {
    id: String,
    #[serde(default)]
    key: Option<String>,
}

impl LoginSession {
    /// Starts a login; the returned exchange is the token request.
    pub fn begin(
        server: &str,
        email: &str,
        client_id: &str,
        secret: Zeroizing<String>,
    ) -> Result<(Self, Exchange), LoginError> {
        let server = https_origin(server).ok_or(LoginError::Input)?;
        if !printable(email, 254) || !email.contains('@') || !printable(client_id, 128) {
            return Err(LoginError::Input);
        }
        if secret.is_empty() || secret.len() > MAX_SECRET || secret.contains(['\n', '\r']) {
            return Err(LoginError::Input);
        }
        let body = Zeroizing::new(form::encode(&[
            ("grant_type", "client_credentials"),
            ("scope", "api"),
            ("client_id", client_id),
            ("client_secret", secret.as_str()),
            ("deviceType", "14"),
            ("deviceIdentifier", "vaultwarden-access-setup"),
            ("deviceName", "Vaultwarden Access setup"),
        ]));
        let exchange = Exchange {
            method: "POST",
            url: format!("{server}/identity/connect/token"),
            authorization: Zeroizing::new(String::new()),
            content_type: "application/x-www-form-urlencoded",
            body,
        };
        let session = Self {
            server,
            email: email.to_owned(),
            client_id: client_id.to_owned(),
            secret: Some(secret),
            phase: Phase::Token,
        };
        Ok((session, exchange))
    }

    /// The token reply; the returned exchange is the profile request.
    pub fn token_reply(&mut self, status: u16, body: &[u8]) -> Result<Exchange, LoginError> {
        if self.phase != Phase::Token {
            return Err(LoginError::State);
        }
        match status {
            200 => {}
            400 | 401 => return Err(LoginError::Credentials),
            _ => return Err(LoginError::Server),
        }
        let mut token: Token = serde_json::from_slice(body).map_err(|_error| LoginError::Server)?;
        if !token.token_type.eq_ignore_ascii_case("bearer") || token.access_token.is_empty() {
            return Err(LoginError::Server);
        }
        match token.kdf {
            Some(0) => {}
            Some(1) => return Err(LoginError::Argon2),
            _ => return Err(LoginError::Kdf),
        }
        let iterations = token
            .kdf_iterations
            .filter(|n| (MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(n))
            .ok_or(LoginError::Kdf)?;
        let key = token
            .key
            .take()
            .filter(|k| type2_key(k, 4096))
            .ok_or(LoginError::Kdf)?;
        let private_key = match token.private_key.take() {
            Some(text) if type2_key(&text, 8192) => Some(text),
            Some(_) => return Err(LoginError::Kdf),
            None => None,
        };
        let access = Zeroizing::new(std::mem::take(&mut token.access_token));
        let exchange = Exchange {
            method: "GET",
            url: format!("{}/api/accounts/profile", self.server),
            authorization: Zeroizing::new(format!("Bearer {}", access.as_str())),
            content_type: "",
            body: Zeroizing::new(Vec::new()),
        };
        drop(access);
        self.phase = Phase::Profile {
            key,
            private_key,
            iterations,
        };
        Ok(exchange)
    }

    /// The profile reply: the organization keys and the account's email.
    pub fn profile_reply(&mut self, status: u16, body: &[u8]) -> Result<Backend, LoginError> {
        let Phase::Profile {
            key,
            private_key,
            iterations,
        } = &self.phase
        else {
            return Err(LoginError::State);
        };
        if status != 200 {
            return Err(if status == 401 {
                LoginError::Credentials
            } else {
                LoginError::Server
            });
        }
        let profile: Profile = serde_json::from_slice(body).map_err(|_error| LoginError::Server)?;
        if !profile.email.eq_ignore_ascii_case(&self.email) {
            return Err(LoginError::EmailMismatch);
        }
        let mut org_keys = Vec::new();
        for organization in profile.organizations {
            let Some(org_key) = organization.key else {
                continue;
            };
            let id_ok = (1..=64).contains(&organization.id.len())
                && organization
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-');
            if !id_ok || !printable(&org_key, 4096) {
                return Err(LoginError::Server);
            }
            org_keys.push((organization.id, org_key));
        }
        org_keys.sort();
        org_keys.dedup_by(|a, b| a.0 == b.0);
        if org_keys.len() > MAX_ORG_KEYS {
            return Err(LoginError::Server);
        }
        let backend = Backend {
            server: self.server.clone(),
            email: self.email.clone(),
            client_id: self.client_id.clone(),
            encrypted_key: key.clone(),
            kdf_iterations: *iterations,
            encrypted_private_key: private_key.clone(),
            org_keys,
        };
        self.phase = Phase::Ready(backend.clone());
        Ok(backend)
    }

    /// The finished login's fields, or nil before the profile reply.
    pub fn backend(&self) -> Option<&Backend> {
        match &self.phase {
            Phase::Ready(backend) => Some(backend),
            _ => None,
        }
    }

    /// Whether the client secret is still held (not yet handed to the helper).
    pub fn holds_secret(&self) -> bool {
        self.secret.is_some()
    }

    /// The secret, once, after the login finished. Its drop zeroizes it.
    pub fn take_secret(&mut self) -> Result<Zeroizing<String>, LoginError> {
        if self.backend().is_none() {
            return Err(LoginError::State);
        }
        self.secret.take().ok_or(LoginError::State)
    }
}
