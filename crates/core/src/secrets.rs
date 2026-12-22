//! Where secrets live: the Trishool API key, the local tokens and the optional cache salt.
//!
//! - Desktop: the OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret
//!   Service), one entry holding all secrets as JSON.
//! - Servers and Docker (no keychain): `credentials.json` in the config folder, readable only by
//!   its owner (0600), like Phala's `credentials.toml`. Chosen with `TRISHOOL_SECRETS=file`, or
//!   automatically when the keychain can't be reached.
//! - `TRISHOOL_API_KEY` in the environment wins over both and is never written anywhere.
//!   `TRISHOOL_API_KEY_FILE` names a file holding the key instead (Docker/Kubernetes secrets):
//!   it must be readable by its owner only, else start-up stops. Never copied anywhere.
//! - `TRISHOOL_LOCAL_TOKEN` (24 characters or more) is the default local token on every start.
//!
//! The UI never reads the API key back: it gets only its last 4 characters.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use crate::config::{Paths, write_private};

const SERVICE: &str = "ai.trishool.proxy";
const ACCOUNT: &str = "secrets";
pub const TOKEN_PREFIX: &str = "sk-tri-";
pub const DEFAULT_AGENT: &str = "default";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Secrets {
    pub api_key: Option<String>,
    pub cache_salt: Option<String>,
    /// Local API tokens by agent id ("default", "claude-code", ...).
    pub tokens: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Backend {
    Keychain,
    File,
}

pub struct SecretStore {
    backend: Backend,
    file: PathBuf,
    cache: Mutex<Secrets>,
    env_key: Option<String>,
}

impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretStore")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}

/// A new random local token: `sk-tri-<agent>-` + 32 random bytes, base64url.
pub fn new_token(agent: &str) -> String {
    let mut raw = [0u8; 32];
    if getrandom::fill(&mut raw).is_err() {
        panic!("the operating system's random source failed");
    }
    let label = if agent == DEFAULT_AGENT {
        "local"
    } else {
        agent
    };
    format!("{TOKEN_PREFIX}{label}-{}", URL_SAFE_NO_PAD.encode(raw))
}

/// "sk-tri-local-••••3kQx": enough to recognise, not to use.
pub fn mask(token: &str) -> String {
    let tail: String = token
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    // "sk-tri-<label>-<random>": the random part may itself hold '-', so find the label from the front.
    let head = token
        .strip_prefix(TOKEN_PREFIX)
        .and_then(|rest| rest.split_once('-'))
        .map_or_else(
            || TOKEN_PREFIX.trim_end_matches('-').to_owned(),
            |(label, _)| format!("{TOKEN_PREFIX}{label}"),
        );
    format!("{head}-••••{tail}")
}

pub fn last4(key: &str) -> String {
    let tail: String = key
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("…{tail}")
}

impl SecretStore {
    pub fn open(paths: &Paths) -> anyhow::Result<Self> {
        let file = paths.config_dir.join("credentials.json");
        let env_key = match std::env::var("TRISHOOL_API_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
        {
            Some(k) => Some(k.trim().to_owned()),
            None => match std::env::var("TRISHOOL_API_KEY_FILE")
                .ok()
                .filter(|p| !p.trim().is_empty())
            {
                Some(p) => Some(read_key_file(std::path::Path::new(p.trim()))?),
                None => None,
            },
        };
        let wants_file = std::env::var("TRISHOOL_SECRETS").is_ok_and(|v| v == "file");
        let (backend, secrets) = if wants_file || !paths.keychain || !cfg!(feature = "keychain") {
            (Backend::File, read_file(&file)?)
        } else {
            match keychain::read() {
                Ok(s) => (Backend::Keychain, s),
                Err(e) => {
                    tracing::warn!(error = %e, "keychain unavailable; using the owner-only file");
                    (Backend::File, read_file(&file)?)
                }
            }
        };
        let store = Self {
            backend,
            file,
            cache: Mutex::new(secrets),
            env_key,
        };
        store.ensure_default_token()?;
        Ok(store)
    }

    pub fn backend(&self) -> Backend {
        self.backend
    }

    pub fn get(&self) -> Secrets {
        let mut s = self.cache.lock().map(|g| g.clone()).unwrap_or_default();
        if let Some(k) = &self.env_key {
            s.api_key = Some(k.clone());
        }
        s
    }

    pub fn update(&self, change: impl FnOnce(&mut Secrets)) -> anyhow::Result<Secrets> {
        let mut guard = self
            .cache
            .lock()
            .map_err(|_| anyhow::anyhow!("secret store poisoned"))?;
        let mut next = guard.clone();
        change(&mut next);
        match self.backend {
            Backend::Keychain => keychain::write(&next)?,
            Backend::File => write_private(&self.file, &serde_json::to_vec_pretty(&next)?)?,
        }
        *guard = next.clone();
        Ok(next)
    }

    fn ensure_default_token(&self) -> anyhow::Result<()> {
        // A token handed in by the environment (Docker, resellers) is used as is, on every start.
        let given = std::env::var("TRISHOOL_LOCAL_TOKEN")
            .ok()
            .filter(|t| !t.is_empty());
        if given.as_ref().is_some_and(|t| t.len() < 24) {
            tracing::warn!("TRISHOOL_LOCAL_TOKEN is shorter than 24 characters; it is not used");
        }
        let given = given.filter(|t| t.len() >= 24);
        let current = self.get().tokens.get(DEFAULT_AGENT).cloned();
        if current.is_some() && (given.is_none() || given == current) {
            return Ok(());
        }
        let token = given.unwrap_or_else(|| new_token(DEFAULT_AGENT));
        self.update(|s| {
            s.tokens.insert(DEFAULT_AGENT.into(), token);
        })?;
        Ok(())
    }

    /// Which agent a presented token belongs to (constant-time compare per token).
    pub fn agent_for_token(&self, presented: &str) -> Option<String> {
        let s = self.get();
        let mut found = None;
        for (agent, token) in &s.tokens {
            if constant_eq(token.as_bytes(), presented.as_bytes()) {
                found = Some(agent.clone());
            }
        }
        found
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The API key from a file (`TRISHOOL_API_KEY_FILE`). The file must be readable by its owner only
/// (no group or other bits on Unix), as `credentials.json` is; anything else stops start-up
/// rather than run on a key others on the machine can read.
pub fn read_key_file(path: &std::path::Path) -> anyhow::Result<String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        anyhow::anyhow!(
            "TRISHOOL_API_KEY_FILE {} can't be read: {e}",
            path.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "TRISHOOL_API_KEY_FILE {} is readable by others; make it owner-only (chmod 600)",
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let key = std::fs::read_to_string(path).map_err(|e| {
        anyhow::anyhow!(
            "TRISHOOL_API_KEY_FILE {} can't be read: {e}",
            path.display()
        )
    })?;
    let key = key.trim().to_owned();
    if key.is_empty() {
        anyhow::bail!("TRISHOOL_API_KEY_FILE {} is empty", path.display());
    }
    Ok(key)
}

fn read_file(path: &PathBuf) -> anyhow::Result<Secrets> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Secrets::default()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(feature = "keychain")]
mod keychain {
    use super::*;

    fn entry() -> anyhow::Result<keyring::Entry> {
        Ok(keyring::Entry::new(SERVICE, ACCOUNT)?)
    }

    pub fn read() -> anyhow::Result<Secrets> {
        match entry()?.get_password() {
            Ok(text) => Ok(serde_json::from_str(&text)?),
            Err(keyring::Error::NoEntry) => Ok(Secrets::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn write(s: &Secrets) -> anyhow::Result<()> {
        Ok(entry()?.set_password(&serde_json::to_string(s)?)?)
    }
}

#[cfg(not(feature = "keychain"))]
mod keychain {
    use super::*;

    pub fn read() -> anyhow::Result<Secrets> {
        anyhow::bail!("built without keychain support")
    }

    pub fn write(_: &Secrets) -> anyhow::Result<()> {
        anyhow::bail!("built without keychain support")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_is_owner_only_and_makes_a_token() {
        // SAFETY of env use: this test owns the variable for its duration.
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::single(dir.path().to_path_buf());
        paths.ensure().unwrap();
        let store = SecretStore {
            backend: Backend::File,
            file: dir.path().join("credentials.json"),
            cache: Mutex::new(Secrets::default()),
            env_key: None,
        };
        store.ensure_default_token().unwrap();
        let token = store.get().tokens[DEFAULT_AGENT].clone();
        assert!(token.starts_with("sk-tri-local-"));
        assert_eq!(
            store.agent_for_token(&token).as_deref(),
            Some(DEFAULT_AGENT)
        );
        assert_eq!(store.agent_for_token("sk-tri-local-wrong"), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("credentials.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(mask(&token).starts_with("sk-tri-local-••••"));
        assert_eq!(mask("sk-tri-codex-ab-cd-efgh"), "sk-tri-codex-••••efgh");
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_must_be_owner_only_and_not_empty() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, "  tri-key-1234\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let refused = read_key_file(&path).unwrap_err().to_string();
        assert!(refused.contains("readable by others"), "{refused}");
        assert!(
            !refused.contains("tri-key-1234"),
            "the key is never in an error"
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_key_file(&path).unwrap(), "tri-key-1234");
        std::fs::write(&path, "\n").unwrap();
        assert!(
            read_key_file(&path)
                .unwrap_err()
                .to_string()
                .contains("empty")
        );
        assert!(read_key_file(&dir.path().join("missing")).is_err());
    }
}
