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
//! | `TRISHOOL_RESELLER=1` | reseller mode (as `serve --reseller`): no keychain, no per-request files, JSON logs |
//! | `TRISHOOL_E2E_HINT=0` | no prefix hint |
//! | `TRISHOOL_E2E_VERIFIER` | dstack-verifier URL: on this machine (`http://localhost`, `127.0.0.1`, `::1`), or another machine over `https://` with a pin; anything else stops start-up |
//! | `TRISHOOL_E2E_VERIFIER_PIN` | SHA-256 (hex) of the verifier certificate's public key (SPKI); required for a verifier on another machine |
//! | `TRISHOOL_OPERATOR_KEY` | the platform's operator key, pinned (operator-attested boxes need it) |
//! | `TRISHOOL_PLATFORM_URL` | where operator cards are served (default: the gateway URL) |
//! | `TRISHOOL_PROOF_ENFORCE` | `on` (default) or `off` (testing only: failed proofs are logged and sent anyway, answers marked); anything but the exact word `off` is on |
//! | `TRISHOOL_BOX_TRUST` | `all` (default), `tee_only` or `non_tee_only`; anything else refuses every box |
//! | `TRISHOOL_TEE_ONLY=1` | older alias for `TRISHOOL_BOX_TRUST=tee_only`; disagreeing with it refuses every box |
//! | `TRISHOOL_ADMISSION_OS_IMAGE_HASH`, `_COMPOSE_HASHES`, `_APP_ID`, `_KEY_PROVIDER_ID`, `_TEE_VARIANTS` | approved release (same names as the platform's Python proxy) |

use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::types::{BoxTrust, Settings};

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
    fold_legacy_tee_only(&mut settings);
    apply_env(&mut settings);
    check_verifier(&settings.verifier_url, &settings.verifier_pin)?;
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

/// `TRISHOOL_PROOF_ENFORCE` / `serve --proof-enforce`: off only for the exact word `off`
/// (surrounding spaces ignored); anything else, a typo or `OFF` included, keeps it on.
pub fn proof_enforced(v: &str) -> bool {
    let off = v.trim() == "off";
    if !off && v.trim() != "on" {
        tracing::warn!("TRISHOOL_PROOF_ENFORCE is not exactly on or off; enforcement stays ON");
    }
    !off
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

/// The effective box trust from the settings file's value and the two environment variables.
///
/// - `TRISHOOL_BOX_TRUST` wins over the file; a value other than the three names is unknown.
/// - `TRISHOOL_TEE_ONLY` alone is the older alias: on (anything but a clear no) = `tee_only`;
///   off = not `tee_only` (a file `tee_only` becomes `all`; other file values stay).
/// - Both set: on agrees only with `tee_only`, off with anything but `tee_only`. A disagreement
///   is unknown (fail closed), never one or the other.
fn box_trust_from(file: &str, box_env: Option<&str>, tee_env: Option<&str>) -> BoxTrust {
    let tee = tee_env.map(tee_only_flag);
    match (box_env.map(BoxTrust::parse), tee) {
        (Some(BoxTrust::Unknown), _) => BoxTrust::Unknown,
        (Some(b), None) => b,
        (Some(b), Some(on)) if on == (b == BoxTrust::TeeOnly) => b,
        (Some(_), Some(_)) => {
            tracing::warn!(
                "TRISHOOL_BOX_TRUST and TRISHOOL_TEE_ONLY disagree; every box is refused"
            );
            BoxTrust::Unknown
        }
        (None, Some(true)) => BoxTrust::TeeOnly,
        (None, Some(false)) => match BoxTrust::parse(file) {
            BoxTrust::TeeOnly => BoxTrust::All,
            other => other,
        },
        (None, None) => BoxTrust::parse(file),
    }
}

/// A settings file from before box trust may hold `tee_only = true`: it reads as `tee_only`
/// (fail closed: if the file also holds a different `box_trust`, unknown).
fn fold_legacy_tee_only(s: &mut Settings) {
    if s.tee_only.take() == Some(true) {
        s.box_trust = match BoxTrust::parse(&s.box_trust) {
            BoxTrust::All | BoxTrust::TeeOnly => BoxTrust::TeeOnly,
            _ => BoxTrust::Unknown,
        }
        .name()
        .into();
    }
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
    if let Some(v) = env("TRISHOOL_RESELLER") {
        s.reseller = matches!(v.trim(), "1" | "true" | "yes");
    }
    if let Ok(v) = std::env::var("TRISHOOL_PROOF_ENFORCE") {
        s.proof_not_enforced = !proof_enforced(&v);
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
    if let Some(v) = env("TRISHOOL_E2E_VERIFIER_PIN") {
        s.verifier_pin = v.trim().to_owned();
    }
    if let Some(v) = env("TRISHOOL_OPERATOR_KEY") {
        s.operator_key = v.trim().to_owned();
    }
    if let Some(v) = env("TRISHOOL_PLATFORM_URL") {
        s.platform_url = v.trim().trim_end_matches('/').to_owned();
    }
    let box_env = env("TRISHOOL_BOX_TRUST");
    let tee_env = env("TRISHOOL_TEE_ONLY");
    if box_env.is_some() || tee_env.is_some() {
        s.box_trust = box_trust_from(&s.box_trust, box_env.as_deref(), tee_env.as_deref())
            .name()
            .into();
    }
    if BoxTrust::parse(&s.box_trust) == BoxTrust::Unknown {
        tracing::warn!("box trust is not all, tee_only or non_tee_only; every box is refused");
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
    if let Some(v) = env("TRISHOOL_ADMISSION_TEE_VARIANTS") {
        r.tee_variants = list(&v);
    }
}

/// The dstack verifier's answer is trusted as is, so it must come from this machine, or from
/// another machine over https pinned to its key (`TRISHOOL_E2E_VERIFIER_PIN`, see
/// [`crate::verifier_pin`]). Plain http, or unpinned https, to another host could be answered by
/// anyone on the way. A pin, when set, must be well formed and is always enforced on https.
pub fn check_verifier(url: &str, pin: &str) -> anyhow::Result<()> {
    let refuse = || {
        anyhow::anyhow!(
            "TRISHOOL_E2E_VERIFIER must be on this machine (http://localhost…) or use https pinned with TRISHOOL_E2E_VERIFIER_PIN; got {url:?}"
        )
    };
    let pinned = !pin.trim().is_empty();
    if pinned {
        crate::verifier_pin::parse_pin(pin)?;
    }
    let parsed = reqwest::Url::parse(url.trim()).map_err(|_| refuse())?;
    let host = parsed.host_str().unwrap_or_default();
    let on_this_machine = host.eq_ignore_ascii_case("localhost")
        || host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "http" | "https" if on_this_machine => Ok(()),
        "https" if !host.is_empty() && pinned => Ok(()),
        "https" if !host.is_empty() => Err(anyhow::anyhow!(
            "TRISHOOL_E2E_VERIFIER is on another machine ({host}), so TRISHOOL_E2E_VERIFIER_PIN must be set to the SHA-256 of its certificate's public key (SPKI)"
        )),
        _ => Err(refuse()),
    }
}

/// A box proof needs only our KMS id, which has a built-in default.
pub fn release_configured(s: &Settings) -> bool {
    let r = &s.release;
    !r.key_provider_id.is_empty()
}

#[cfg(test)]
mod tests {
    use crate::types::{DEV_OPERATOR_KEY, PROD_OPERATOR_KEY, operator_key_for};

    #[test]
    fn the_default_gateway_is_production_with_its_operator_key() {
        let s = Settings::default();
        assert_eq!(s.gateway_url, "https://api.trishool.ai");
        assert_eq!(
            operator_key_for(&s.gateway_url, &s.operator_key),
            PROD_OPERATOR_KEY
        );
    }

    #[test]
    fn a_built_in_operator_key_follows_the_gateway() {
        // An old settings file saved dev's key; pointing it at prod must use prod's, and back.
        assert_eq!(
            operator_key_for("https://api.trishool.ai", DEV_OPERATOR_KEY),
            PROD_OPERATOR_KEY
        );
        assert_eq!(
            operator_key_for("https://api.trishool.ai/", PROD_OPERATOR_KEY),
            PROD_OPERATOR_KEY
        );
        assert_eq!(
            operator_key_for("https://api-dev.trishool.ai", PROD_OPERATOR_KEY),
            DEV_OPERATOR_KEY
        );
        assert_eq!(
            operator_key_for("https://api-dev.trishool.ai", ""),
            DEV_OPERATOR_KEY
        );
        assert_eq!(
            operator_key_for("https://api.trishool.ai", "  "),
            PROD_OPERATOR_KEY
        );
    }

    #[test]
    fn a_custom_operator_key_or_unknown_gateway_is_left_alone() {
        let own = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(operator_key_for("https://api.trishool.ai", own), own);
        assert_eq!(
            operator_key_for("http://localhost:9000", DEV_OPERATOR_KEY),
            DEV_OPERATOR_KEY
        );
        assert_eq!(operator_key_for("http://localhost:9000", ""), "");
    }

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
    fn default_settings_are_ready_with_no_release_config() {
        let s = Settings::default();

        assert!(release_configured(&s));
        assert_eq!(s.release.key_provider_id, crate::types::TRISHOOL_KMS_ID);
        assert!(s.release.os_image_hash.is_empty() && s.release.compose_hashes.is_empty());
        assert!(s.release.app_id.is_empty());
    }

    const PIN: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn the_verifier_may_be_on_this_machine_without_a_pin() {
        for url in [
            "http://localhost:8080",
            "http://LOCALHOST:8080/",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://localhost",
            "https://localhost:8443",
        ] {
            check_verifier(url, "").unwrap_or_else(|e| panic!("{url}: {e}"));
            check_verifier(url, PIN).unwrap_or_else(|e| panic!("{url} pinned: {e}"));
        }
    }

    #[test]
    fn a_verifier_on_another_machine_needs_pinned_https() {
        for url in ["https://verifier.example.com", "https://10.0.0.5:8443/"] {
            check_verifier(url, PIN).unwrap_or_else(|e| panic!("{url}: {e}"));
            let e = check_verifier(url, "").expect_err(url).to_string();
            assert!(
                e.contains("TRISHOOL_E2E_VERIFIER_PIN must be set"),
                "{url}: {e}"
            );
        }
    }

    #[test]
    fn a_malformed_pin_is_refused_even_on_this_machine() {
        let e = check_verifier("http://localhost:8080", "not-hex")
            .expect_err("bad pin")
            .to_string();
        assert!(e.contains("TRISHOOL_E2E_VERIFIER_PIN"), "{e}");
    }

    #[test]
    fn a_plain_http_verifier_on_another_host_is_refused_even_with_a_pin() {
        for url in [
            "http://verifier.example.com:8080",
            "http://10.0.0.5:8080",
            "http://192.168.1.2",
            "http://localhost.example.com:8080",
            "http://[2001:db8::1]:8080",
            "http://0.0.0.0:8080",
            "ftp://localhost/",
            "localhost:8080",
            "not a url",
            "",
        ] {
            for pin in ["", PIN] {
                let e = check_verifier(url, pin).expect_err(url).to_string();
                assert!(
                    e.contains("TRISHOOL_E2E_VERIFIER must be on this machine")
                        && e.contains("https"),
                    "{url}: {e}"
                );
            }
        }
    }

    #[test]
    fn start_up_stops_on_a_remote_verifier_that_is_not_pinned_https() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::isolated(dir.path().to_path_buf());
        for url in [
            "http://verifier.example.com:8080",
            "https://verifier.example.com",
        ] {
            let s = Settings {
                verifier_url: url.into(),
                ..Settings::default()
            };
            save_settings(&paths, &s).unwrap();

            let e = load_settings(&paths).expect_err(url).to_string();

            assert!(e.contains("TRISHOOL_E2E_VERIFIER"), "{url}: {e}");
        }
        let pinned = Settings {
            verifier_url: "https://verifier.example.com".into(),
            verifier_pin: "ab".repeat(32),
            ..Settings::default()
        };
        save_settings(&paths, &pinned).unwrap();
        assert_eq!(load_settings(&paths).unwrap().verifier_pin, "ab".repeat(32));
    }

    #[test]
    fn an_old_settings_file_with_firmware_statuses_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::isolated(dir.path().to_path_buf());
        let s = Settings::default();
        save_settings(&paths, &s).unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        let text = text.replace("[release]", "[release]\ntcb_statuses = [\"UpToDate\"]");
        std::fs::write(paths.settings_file(), text).unwrap();

        let loaded = load_settings(&paths).expect("loads");

        assert_eq!(loaded.release, s.release);
    }

    #[test]
    fn proof_enforcement_is_off_only_for_the_exact_word_off() {
        assert!(!proof_enforced("off"));
        assert!(!proof_enforced(" off "));
        for on in [
            "on", "", "OFF", "Off", "0", "false", "no", "of", "off!", "disable",
        ] {
            assert!(proof_enforced(on), "{on:?} keeps enforcement on");
        }
        assert!(!Settings::default().proof_not_enforced, "on by default");
    }

    #[test]
    fn box_trust_names_are_exact_and_anything_else_is_unknown() {
        assert_eq!(BoxTrust::parse("all"), BoxTrust::All);
        assert_eq!(BoxTrust::parse("tee_only"), BoxTrust::TeeOnly);
        assert_eq!(BoxTrust::parse("non_tee_only"), BoxTrust::NonTeeOnly);
        assert_eq!(BoxTrust::parse(" tee_only "), BoxTrust::TeeOnly);
        for bad in [
            "",
            "ALL",
            "Tee_Only",
            "tee",
            "non-tee-only",
            "nontee",
            "none",
            "1",
            "0",
            "true",
            "unknown",
            "any",
        ] {
            assert_eq!(BoxTrust::parse(bad), BoxTrust::Unknown, "{bad:?}");
        }
        for t in [BoxTrust::All, BoxTrust::TeeOnly, BoxTrust::NonTeeOnly] {
            assert_eq!(BoxTrust::parse(t.name()), t);
        }
        // Unknown never reads back as a real setting.
        assert_eq!(BoxTrust::parse(BoxTrust::Unknown.name()), BoxTrust::Unknown);
        assert_eq!(Settings::default().box_trust, "all");
    }

    #[test]
    fn box_trust_env_table() {
        use BoxTrust::*;
        // (settings file, TRISHOOL_BOX_TRUST, TRISHOOL_TEE_ONLY) -> effective
        let table: &[(&str, Option<&str>, Option<&str>, BoxTrust)] = &[
            // Nothing set: the file's value.
            ("all", None, None, All),
            ("tee_only", None, None, TeeOnly),
            ("non_tee_only", None, None, NonTeeOnly),
            ("garbage", None, None, Unknown),
            // TRISHOOL_BOX_TRUST wins over the file.
            ("tee_only", Some("all"), None, All),
            ("all", Some("tee_only"), None, TeeOnly),
            ("all", Some("non_tee_only"), None, NonTeeOnly),
            ("all", Some(" non_tee_only "), None, NonTeeOnly),
            // Unknown values fail closed, never "all".
            ("all", Some("none"), None, Unknown),
            ("all", Some("tee"), None, Unknown),
            ("all", Some("TEE_ONLY"), None, Unknown),
            ("all", Some("non-tee-only"), None, Unknown),
            ("all", Some("1"), None, Unknown),
            ("tee_only", Some("bogus"), None, Unknown),
            // TRISHOOL_TEE_ONLY alone: the alias. Off only for a clear no; a typo stays on.
            ("all", None, Some("1"), TeeOnly),
            ("all", None, Some("yes"), TeeOnly),
            ("all", None, Some("ture"), TeeOnly),
            ("non_tee_only", None, Some("1"), TeeOnly),
            ("all", None, Some("0"), All),
            ("tee_only", None, Some("off"), All),
            ("non_tee_only", None, Some("0"), NonTeeOnly),
            ("garbage", None, Some("0"), Unknown),
            // Both set and agreeing.
            ("all", Some("tee_only"), Some("1"), TeeOnly),
            ("all", Some("all"), Some("0"), All),
            ("all", Some("non_tee_only"), Some("false"), NonTeeOnly),
            // Both set and disagreeing: fail closed.
            ("all", Some("all"), Some("1"), Unknown),
            ("all", Some("non_tee_only"), Some("1"), Unknown),
            ("all", Some("non_tee_only"), Some("ture"), Unknown),
            ("tee_only", Some("tee_only"), Some("0"), Unknown),
            ("all", Some("bogus"), Some("1"), Unknown),
            ("all", Some("bogus"), Some("0"), Unknown),
        ];
        for (file, box_env, tee_env, want) in table {
            assert_eq!(
                box_trust_from(file, *box_env, *tee_env),
                *want,
                "file={file:?} TRISHOOL_BOX_TRUST={box_env:?} TRISHOOL_TEE_ONLY={tee_env:?}"
            );
        }
    }

    #[test]
    fn an_old_settings_file_with_tee_only_on_reads_as_tee_only() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::single(dir.path().to_path_buf());
        paths.ensure().unwrap();
        let mut s: Settings = toml::from_str("tee_only = true\n").unwrap();
        fold_legacy_tee_only(&mut s);
        assert_eq!(s.box_trust, "tee_only");
        let mut s: Settings = toml::from_str("tee_only = false\n").unwrap();
        fold_legacy_tee_only(&mut s);
        assert_eq!(s.box_trust, "all");
        // Old and new disagree: fail closed.
        let mut s: Settings =
            toml::from_str("tee_only = true\nbox_trust = \"non_tee_only\"\n").unwrap();
        fold_legacy_tee_only(&mut s);
        assert_eq!(BoxTrust::parse(&s.box_trust), BoxTrust::Unknown);
        // Saving writes only the new field.
        save_settings(&paths, &s).unwrap();
        let text = std::fs::read_to_string(paths.settings_file()).unwrap();
        assert!(text.contains("box_trust"), "{text}");
        assert!(!text.contains("tee_only ="), "{text}");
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
