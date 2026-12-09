//! Pointing coding agents at the Local API, and putting them back.
//!
//! Connecting writes only the few settings the agent needs (its own local token, the Local API
//! address, the model) and remembers what each one held before. Disconnecting puts back exactly
//! those values and leaves every other edit the user made in between. A connect is planned first
//! (`plan`), and applied only if the file still matches the plan's `revision` (a hash of the file
//! as read), so a file changed in between is refused, never overwritten.
//!
//! | Agent | Protocol | File written |
//! |---|---|---|
//! | Claude Code | Anthropic Messages | `~/.claude/settings.json` → `env` |
//! | Codex | chat completions | `$CODEX_HOME/config.toml` (default `~/.codex`) |
//! | OpenCode | chat completions | `~/.config/opencode/opencode.json` |

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::write_private;
use crate::types::{AgentInfo, AgentPlan};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Json,
    Toml,
}

#[derive(Debug, Clone)]
struct Kind {
    id: &'static str,
    name: &'static str,
    protocol: &'static str,
    format: Format,
    after: &'static str,
}

const KINDS: [Kind; 3] = [
    Kind {
        id: "claude-code",
        name: "Claude Code",
        protocol: "messages",
        format: Format::Json,
        after: "Restart `claude`.",
    },
    Kind {
        id: "codex",
        name: "Codex",
        protocol: "chat_completions",
        format: Format::Toml,
        after: "Restart `codex`.",
    },
    Kind {
        id: "opencode",
        name: "OpenCode",
        protocol: "chat_completions",
        format: Format::Json,
        after: "Restart OpenCode.",
    },
];

fn home() -> PathBuf {
    directories::BaseDirs::new()
        .map(|b| b.home_dir().to_path_buf())
        .unwrap_or_default()
}

fn config_path(id: &str) -> PathBuf {
    match id {
        "claude-code" => home().join(".claude").join("settings.json"),
        "codex" => std::env::var("CODEX_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home().join(".codex"))
            .join("config.toml"),
        _ => home()
            .join(".config")
            .join("opencode")
            .join("opencode.json"),
    }
}

/// What we set for one agent: key path → value we wrote, and what it held before.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Connection {
    pub model: String,
    pub path: PathBuf,
    /// Dotted key path → previous value (None = absent before).
    pub previous: BTreeMap<String, Option<Value>>,
}

#[derive(Debug)]
pub struct Agents {
    file: PathBuf,
}

fn revision(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => hex::encode(Sha256::digest(&bytes))[..16].to_owned(),
        Err(_) => "absent".into(),
    }
}

/// The settings to write for an agent, as dotted paths.
fn wanted(id: &str, base: &str, token: &str, model: &str) -> Vec<(String, Value)> {
    match id {
        "claude-code" => vec![
            ("env.ANTHROPIC_BASE_URL".into(), json!(base)),
            ("env.ANTHROPIC_AUTH_TOKEN".into(), json!(token)),
            ("env.ANTHROPIC_MODEL".into(), json!(model)),
            ("env.ANTHROPIC_SMALL_FAST_MODEL".into(), json!(model)),
        ],
        "codex" => vec![
            ("model_provider".into(), json!("trishool")),
            ("model".into(), json!(model)),
            (
                "model_providers.trishool".into(),
                json!({
                    "name": "Trishool (sealed)",
                    "base_url": format!("{base}/v1"),
                    "wire_api": "chat",
                    "experimental_bearer_token": token,
                }),
            ),
        ],
        _ => vec![
            (
                "provider.trishool".into(),
                json!({
                    "npm": "@ai-sdk/openai-compatible",
                    "name": "Trishool (sealed)",
                    "options": {"baseURL": format!("{base}/v1"), "apiKey": token},
                    "models": {model: {"name": model}},
                }),
            ),
            ("model".into(), json!(format!("trishool/{model}"))),
        ],
    }
}

fn describe(key: &str, value: &Value) -> String {
    let shown = if key.contains("TOKEN") || key.ends_with("trishool") {
        "(Trishool Proxy settings, with this agent's own local token)".to_owned()
    } else {
        value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string())
    };
    format!("Set {key} = {shown}")
}

// ---- reading and writing one dotted key in JSON or TOML ----

fn read_doc(path: &Path, format: Format) -> anyhow::Result<Value> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({})),
        Err(e) => return Err(e.into()),
    };
    Ok(match format {
        Format::Json if text.trim().is_empty() => json!({}),
        Format::Json => serde_json::from_str(&text)?,
        Format::Toml => serde_json::to_value(toml::from_str::<toml::Value>(&text)?)?,
    })
}

fn get_path<'a>(doc: &'a Value, key: &str) -> Option<&'a Value> {
    key.split('.').try_fold(doc, |v, k| v.get(k))
}

fn json_set(doc: &mut Value, key: &str, value: Option<Value>) {
    let parts: Vec<&str> = key.split('.').collect();
    let mut cur = doc;
    for k in &parts[..parts.len() - 1] {
        if !cur.get(*k).is_some_and(Value::is_object) {
            cur[*k] = json!({});
        }
        cur = &mut cur[*k];
    }
    let last = parts[parts.len() - 1];
    if let Some(obj) = cur.as_object_mut() {
        match value {
            Some(v) => {
                obj.insert(last.to_owned(), v);
            }
            None => {
                obj.remove(last);
            }
        }
    }
}

fn toml_item(v: &Value) -> toml_edit::Item {
    match v {
        Value::Object(map) => {
            let mut t = toml_edit::Table::new();
            for (k, v) in map {
                t.insert(k, toml_item(v));
            }
            toml_edit::Item::Table(t)
        }
        Value::Bool(b) => toml_edit::value(*b),
        Value::Number(n) if n.is_i64() => toml_edit::value(n.as_i64().unwrap_or_default()),
        Value::Number(n) => toml_edit::value(n.as_f64().unwrap_or_default()),
        Value::String(s) => toml_edit::value(s.clone()),
        other => toml_edit::value(other.to_string()),
    }
}

fn apply(path: &Path, format: Format, changes: &[(String, Option<Value>)]) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let out = match format {
        Format::Json => {
            let mut doc: Value = if text.trim().is_empty() {
                json!({})
            } else {
                serde_json::from_str(&text)?
            };
            for (k, v) in changes {
                json_set(&mut doc, k, v.clone());
            }
            serde_json::to_string_pretty(&doc)? + "\n"
        }
        Format::Toml => {
            // toml_edit keeps the user's comments and layout.
            let mut doc: toml_edit::DocumentMut = text.parse()?;
            for (k, v) in changes {
                let parts: Vec<&str> = k.split('.').collect();
                let mut table = doc.as_table_mut();
                for p in &parts[..parts.len() - 1] {
                    if !table.contains_table(p) {
                        let mut t = toml_edit::Table::new();
                        t.set_implicit(true);
                        table.insert(p, toml_edit::Item::Table(t));
                    }
                    table = table
                        .get_mut(p)
                        .and_then(toml_edit::Item::as_table_mut)
                        .ok_or_else(|| {
                            anyhow::anyhow!("{p} in {} is not a table", path.display())
                        })?;
                }
                let last = parts[parts.len() - 1];
                match v {
                    // Replace in place: a fresh insert would drop the key's comments above it.
                    Some(v) => match table.get_mut(last) {
                        Some(existing) => *existing = toml_item(v),
                        None => {
                            table.insert(last, toml_item(v));
                        }
                    },
                    None => {
                        table.remove(last);
                    }
                }
            }
            doc.to_string()
        }
    };
    // Agent configs hold a token: owner-only.
    write_private(path, out.as_bytes())
}

impl Agents {
    pub fn open(data_dir: &Path) -> Self {
        Self {
            file: data_dir.join("agents.json"),
        }
    }

    fn load(&self) -> BTreeMap<String, Connection> {
        std::fs::read(&self.file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save(&self, map: &BTreeMap<String, Connection>) -> anyhow::Result<()> {
        write_private(&self.file, &serde_json::to_vec_pretty(map)?)
    }

    fn kind(id: &str) -> anyhow::Result<&'static Kind> {
        KINDS.iter().find(|k| k.id == id).ok_or_else(|| {
            anyhow::anyhow!("unknown agent {id}; known: claude-code, codex, opencode")
        })
    }

    pub fn list(&self) -> Vec<AgentInfo> {
        let connected = self.load();
        KINDS
            .iter()
            .map(|k| {
                let path = connected
                    .get(k.id)
                    .map(|c| c.path.clone())
                    .unwrap_or_else(|| config_path(k.id));
                AgentInfo {
                    id: k.id.into(),
                    name: k.name.into(),
                    protocol: k.protocol.into(),
                    installed: path.parent().is_some_and(Path::exists),
                    connected: connected.contains_key(k.id),
                    model: connected.get(k.id).map(|c| c.model.clone()),
                    config_path: path.display().to_string(),
                    after_connect: k.after.into(),
                }
            })
            .collect()
    }

    pub fn plan(&self, id: &str, base: &str, model: &str) -> anyhow::Result<AgentPlan> {
        Self::kind(id)?;
        let path = config_path(id);
        let changes = wanted(id, base, "<token>", model)
            .iter()
            .map(|(k, v)| describe(k, v))
            .collect();
        Ok(AgentPlan {
            agent: id.into(),
            config_path: path.display().to_string(),
            changes,
            revision: revision(&path),
        })
    }

    /// Writes the agent's settings. `token` is the agent's own local token.
    pub fn connect(
        &self,
        id: &str,
        base: &str,
        model: &str,
        token: &str,
        expected_revision: &str,
    ) -> anyhow::Result<()> {
        let kind = Self::kind(id)?;
        let mut all = self.load();
        let path = all
            .get(id)
            .map(|c| c.path.clone())
            .unwrap_or_else(|| config_path(id));
        if revision(&path) != expected_revision {
            anyhow::bail!(
                "{} changed since the plan was made; review the changes again",
                path.display()
            );
        }
        let doc = read_doc(&path, kind.format)?;
        let want = wanted(id, base, token, model);
        // Keep the very first "previous" values if already connected (a reconnect).
        let previous = all.get(id).map(|c| c.previous.clone()).unwrap_or_else(|| {
            want.iter()
                .map(|(k, _)| (k.clone(), get_path(&doc, k).cloned()))
                .collect()
        });
        let changes: Vec<(String, Option<Value>)> =
            want.into_iter().map(|(k, v)| (k, Some(v))).collect();
        apply(&path, kind.format, &changes)?;
        all.insert(
            id.into(),
            Connection {
                model: model.into(),
                path,
                previous,
            },
        );
        self.save(&all)
    }

    /// Puts back what each key held before; other edits stay.
    pub fn disconnect(&self, id: &str) -> anyhow::Result<()> {
        let kind = Self::kind(id)?;
        let mut all = self.load();
        let Some(conn) = all.remove(id) else {
            return Ok(());
        };
        let changes: Vec<(String, Option<Value>)> = conn.previous.into_iter().collect();
        apply(&conn.path, kind.format, &changes)?;
        self.save(&all)
    }

    pub fn connected_ids(&self) -> Vec<String> {
        self.load().into_keys().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_connect_and_disconnect_restore_only_our_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            r#"{"theme":"dark","env":{"ANTHROPIC_MODEL":"old","KEEP":"1"}}"#,
        )
        .unwrap();
        let changes: Vec<_> = wanted("claude-code", "http://127.0.0.1:8787", "tok", "m")
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect();
        let doc = read_doc(&path, Format::Json).unwrap();
        let previous: Vec<_> = changes
            .iter()
            .map(|(k, _)| (k.clone(), get_path(&doc, k).cloned()))
            .collect();
        apply(&path, Format::Json, &changes).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(after["env"]["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8787");
        // The user edits something meanwhile; it must survive the disconnect.
        let mut edited = after.clone();
        edited["theme"] = json!("light");
        std::fs::write(&path, edited.to_string()).unwrap();
        apply(&path, Format::Json, &previous).unwrap();
        let back: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            back,
            json!({"theme":"light","env":{"ANTHROPIC_MODEL":"old","KEEP":"1"}})
        );
    }

    #[test]
    fn toml_keeps_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "# mine\nmodel = \"gpt\"\n").unwrap();
        let changes: Vec<_> = wanted("codex", "http://127.0.0.1:8787", "tok", "m")
            .into_iter()
            .map(|(k, v)| (k, Some(v)))
            .collect();
        apply(&path, Format::Toml, &changes).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("# mine"));
        assert!(text.contains("[model_providers.trishool]"));
        apply(
            &path,
            Format::Toml,
            &[
                ("model".into(), Some(json!("gpt"))),
                ("model_provider".into(), None),
                ("model_providers.trishool".into(), None),
            ],
        )
        .unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("trishool"), "{text}");
        assert!(text.contains("model = \"gpt\""));
    }
}
