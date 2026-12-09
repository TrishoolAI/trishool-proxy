//! Where the proxy keeps its files, and its settings file.
//!
//! Settings live in `settings.toml` in the OS app-config folder (no secrets in it). Secrets go to
//! the OS keychain (see `secrets`). For servers and Docker every setting can also come from an
//! environment variable, which wins over the file:
//!
//! | Variable | Setting |
//! |---|---|
//! | `TRISHOOL_PROXY_HOME` | one folder for config + data (Docker: `/data`) |
//! | `TRISHOOL_GATEWAY` | gateway URL |
//! | `TRISHOOL_PORT`, `TRISHOOL_LISTEN` | Local API port and bind address |
//! | `TRISHOOL_ALLOW_NETWORK_ACCESS=1` | allow a non-loopback bind |
//! | `TRISHOOL_CLIENT_HOSTS` | extra Host values, comma-separated |
//! | `TRISHOOL_E2E_HINT=0` | no prefix hint |
//! | `TRISHOOL_E2E_VERIFIER` | dstack-verifier URL |
//! | `TRISHOOL_OPERATOR_KEY` | the platform's operator key, pinned (operator-attested boxes need it) |
//! | `TRISHOOL_PLATFORM_URL` | where operator cards are served (default: the gateway URL) |
//! | `TRISHOOL_TEE_ONLY=1` | refuse operator-attested (non-TEE) boxes |
//! | `TRISHOOL_ADMISSION_OS_IMAGE_HASH`, `_COMPOSE_HASHES`, `_APP_ID`, `_KEY_PROVIDER_ID`, `_TCB_STATUSES`, `_TEE_VARIANTS` | approved release (same names as the platform's Python proxy) |

use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::types::Settings;

#[derive(Debug, Clone)]
pub struct Paths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    /// Keep secrets in the OS keychain when it's available. Off: the owner-only file only
    /// (tests, and anything that must never touch the user's keychain).
    pub keychain: bool,
}

impl Paths {
    /// The OS folders for this app, or `TRISHOOL_PROXY_HOME` when set.
    pub fn default_for_app() -> anyhow::Result<Self> {
        if let Ok(home) = std::env::var("TRISHOOL_PROXY_HOME") {
            return Ok(Self::single(PathBuf::from(home)));
        }
        let dirs = directories::ProjectDirs::from("ai", "Trishool", "Trishool Proxy")
            .context("couldn't find this user's home folder")?;
        Ok(Self {
            config_dir: dirs.config_dir().to_path_buf(),
            data_dir: dirs.data_dir().to_path_buf(),
            keychain: true,
        })
    }

    /// Everything in one folder (tests, Docker).
    pub fn single(dir: PathBuf) -> Self {
        Self {
            config_dir: dir.clone(),
            data_dir: dir,
            keychain: true,
        }
    }

    /// One folder and the owner-only secrets file, never the keychain.
    pub fn isolated(dir: PathBuf) -> Self {
        Self {
            keychain: false,
            ..Self::single(dir)
        }
    }

    pub fn settings_file(&self) -> PathBuf {
        self.config_dir.join("settings.toml")
    }

    pub fn ensure(&self) -> anyhow::Result<()> {
        for dir in [&self.config_dir, &self.data_dir] {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("couldn't create {}", dir.display()))?;
            restrict_dir(dir);
        }
        Ok(())
    }
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {}

/// Writes a file only its owner can read (0600 on Unix), atomically.
pub fn write_private(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).with_context(|| format!("couldn't write {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("couldn't write {}", path.display()))?;
    Ok(())
}

pub fn load_settings(paths: &Paths) -> anyhow::Result<Settings> {
    let file = paths.settings_file();
    let mut settings = match std::fs::read_to_string(&file) {
        Ok(text) => toml::from_str(&text)
            .with_context(|| format!("{} is not valid settings", file.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Settings::default(),
        Err(e) => return Err(e).with_context(|| format!("couldn't read {}", file.display())),
    };
    apply_env(&mut settings);
    Ok(settings)
}

pub fn save_settings(paths: &Paths, settings: &Settings) -> anyhow::Result<()> {
    paths.ensure()?;
    let text = toml::to_string_pretty(settings).context("couldn't write settings")?;
    write_private(&paths.settings_file(), text.as_bytes())
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

fn list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// `TRISHOOL_TEE_ONLY`: off only for a clear no (`0`, `false`, `no`, `off`); anything else, a
/// typo included, keeps TEE only on (fail closed).
fn tee_only_flag(v: &str) -> bool {
    let v = v.trim().to_ascii_lowercase();
    let off = matches!(v.as_str(), "0" | "false" | "no" | "off");
    if !off && !matches!(v.as_str(), "1" | "true" | "yes" | "on") {
        tracing::warn!("TRISHOOL_TEE_ONLY has an unknown value; TEE only stays on");
    }
    !off
}

/// Environment variables win over the settings file.
pub fn apply_env(s: &mut Settings) {
    if let Some(v) = env("TRISHOOL_GATEWAY").or_else(|| env("TRISHOOL_E2E_GATEWAY")) {
        s.gateway_url = v.trim_end_matches('/').to_owned();
    }
    if let Some(p) = env("TRISHOOL_PORT")
        .or_else(|| env("TRISHOOL_E2E_PORT"))
        .and_then(|v| v.parse().ok())
    {
        s.port = p;
    }
    if let Some(v) = env("TRISHOOL_LISTEN") {
        s.listen_address = v;
    }
    if let Some(v) = env("TRISHOOL_ALLOW_NETWORK_ACCESS") {
        s.allow_network_access = matches!(v.as_str(), "1" | "true" | "yes");
    }
    if let Some(v) = env("TRISHOOL_CLIENT_HOSTS") {
        s.client_hosts = list(&v);
    }
    if let Some(v) = env("TRISHOOL_E2E_HINT") {
        s.prefix_hint = v != "0";
    }
    if let Some(v) = env("TRISHOOL_E2E_VERIFIER") {
        s.verifier_url = v;
    }
    if let Some(v) = env("TRISHOOL_OPERATOR_KEY") {
        s.operator_key = v.trim().to_owned();
    }
    if let Some(v) = env("TRISHOOL_PLATFORM_URL") {
        s.platform_url = v.trim().trim_end_matches('/').to_owned();
    }
    if let Some(v) = env("TRISHOOL_TEE_ONLY") {
        s.tee_only = tee_only_flag(&v);
    }
    let r = &mut s.release;
    if let Some(v) = env("TRISHOOL_ADMISSION_OS_IMAGE_HASH") {
        r.os_image_hash = v;
    }
    if let Some(v) = env("TRISHOOL_ADMISSION_COMPOSE_HASHES") {
        r.compose_hashes = list(&v);
    }
    if let Some(v) = env("TRISHOOL_ADMISSION_APP_ID") {
        r.app_id = v;
    }
    if let Some(v) = env("TRISHOOL_ADMISSION_KEY_PROVIDER_ID") {
        r.key_provider_id = v;
    }
    if let Some(v) = env("TRISHOOL_ADMISSION_TCB_STATUSES") {
        r.tcb_statuses = list(&v);
    }
    if let Some(v) = env("TRISHOOL_ADMISSION_TEE_VARIANTS") {
        r.tee_variants = list(&v);
    }
}

/// The approved release has every field a box proof needs.
pub fn release_configured(s: &Settings) -> bool {
    let r = &s.release;
    !r.os_image_hash.is_empty()
        && !r.compose_hashes.is_empty()
        && !r.app_id.is_empty()
        && !r.key_provider_id.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::single(dir.path().to_path_buf());
        let mut s = Settings {
            port: 9999,
            ..Settings::default()
        };
        s.release.compose_hashes = vec!["ab".into()];
        save_settings(&paths, &s).unwrap();
        let loaded = load_settings(&paths).unwrap();
        assert_eq!(loaded.port, 9999);
        assert_eq!(loaded.release.compose_hashes, vec!["ab".to_string()]);
    }

    #[test]
    fn tee_only_env_turns_off_only_for_a_clear_no() {
        for on in ["1", "true", "TRUE", "yes", "on", " On ", "ture", "2"] {
            assert!(tee_only_flag(on), "{on}");
        }
        for off in ["0", "false", "False", "no", "off", " OFF "] {
            assert!(!tee_only_flag(off), "{off}");
        }
    }
}
