//! The prefix hint: lets the gateway send a prompt to the box that already has its opening in
//! cache, without Trishool ever seeing the text.
//!
//! The prompt is cut at 1,024 × 2^k tokens (3 characters a token). For each cut the proxy sends
//! `HMAC-SHA256(hint_key, SHA-256(opening up to the cut))`, where the hint key is the customer's
//! own (`HMAC-SHA256(cache_salt or API key, "trishool-prefix-v1")`). The hint key rides inside
//! the sealed body so the box can recheck the hint. Trishool learns only which of one account's
//! requests share an opening.
//!
//! Port of the platform's `features/sealed/routing_key.py` (same rules as the Go gateway's
//! `routing/key.go`), pinned by `vectors/routing_key_v1.json`.

use hmac::{Hmac, Mac};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::pyjson;

const HOME_TOKENS: u64 = 1024;
const CHARS_PER_TOKEN: u64 = 3;
const MAX_CUTS: usize = 16;
pub const NO_CONTEXT_LIMIT: u64 = HOME_TOKENS << (MAX_CUTS - 1);
const HINT_VERSION: &str = "v2";
const HINT_KEY_LABEL: &[u8] = b"trishool-prefix-v1";
pub const PREFIX_KEY_FIELD: &str = "trishool_prefix_key";
pub const HINT_HEADER: &str = "X-Trishool-Prefix";

const TOOL_TAG: u8 = 0xf1;
const ROLE_TAG: u8 = 0xf2;
const TEXT_TAG: u8 = 0xf3;
const MEDIA_TAG: u8 = 0xf4;
const WHOLE_TAG: u8 = 0xf5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part {
    pub text: String,
    pub is_media: bool,
    pub is_whole: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub role: String,
    pub parts: Vec<Part>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cut {
    pub depth: u64,
    pub msg: usize,
    pub end: u64,
    pub opening: [u8; 32],
}

fn compact(v: &Value) -> String {
    pyjson::dumps(v, pyjson::COMPACT_UNICODE)
}

fn text_of(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_owned()
}

fn part(p: &Value) -> Part {
    let media = |text: String| Part {
        text,
        is_media: true,
        is_whole: false,
    };
    let Some(obj) = p.as_object() else {
        return media(compact(p));
    };
    let kind = obj.get("type").and_then(Value::as_str);
    if kind == Some("text") {
        return Part {
            text: text_of(obj.get("text")),
            is_media: false,
            is_whole: false,
        };
    }
    if kind == Some("image_url")
        && let Some(url) = obj
            .get("image_url")
            .and_then(|i| i.get("url"))
            .and_then(Value::as_str)
        && !url.is_empty()
    {
        return media(url.to_owned());
    }
    if kind == Some("file")
        && let Some(file) = obj.get("file").and_then(Value::as_object)
    {
        for name in ["file_data", "file_id"] {
            if let Some(t) = file
                .get(name)
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
            {
                return media(t.to_owned());
            }
        }
    }
    media(compact(p))
}

fn message(m: &Value) -> Message {
    let Some(obj) = m.as_object() else {
        return Message {
            role: String::new(),
            parts: vec![],
        };
    };
    let mut parts = match obj.get("content") {
        Some(Value::String(s)) => vec![Part {
            text: s.clone(),
            is_media: false,
            is_whole: false,
        }],
        Some(Value::Array(items)) => items.iter().map(part).collect(),
        _ => vec![],
    };
    if let Some(calls @ Value::Array(_)) = obj.get("tool_calls") {
        parts.push(Part {
            text: compact(calls),
            is_media: false,
            is_whole: true,
        });
    }
    Message {
        role: text_of(obj.get("role")),
        parts,
    }
}

/// The opening as routing reads it: each tool's compact JSON, then every message.
pub fn key_input(body: &serde_json::Map<String, Value>) -> (Vec<String>, Vec<Message>) {
    let tools = match body.get("tools") {
        Some(Value::Array(t)) => t.iter().map(compact).collect(),
        _ => vec![],
    };
    let messages = match body.get("messages") {
        Some(Value::Array(m)) => m.iter().map(message).collect(),
        _ => vec![],
    };
    (tools, messages)
}

struct Builder {
    hasher: Sha256,
    chars: u64,
    budgets: Vec<u64>,
    reached: usize,
    cuts: Vec<Cut>,
}

impl Builder {
    fn new(context_tokens: u64) -> Self {
        let mut budgets = Vec::new();
        let mut depth = HOME_TOKENS;
        while depth <= context_tokens && budgets.len() < MAX_CUTS {
            budgets.push(depth);
            depth *= 2;
        }
        Self {
            hasher: Sha256::new(),
            chars: 0,
            budgets,
            reached: 0,
            cuts: vec![],
        }
    }

    fn mark_reached(&mut self) {
        while self.reached < self.budgets.len()
            && self.budgets[self.reached] * CHARS_PER_TOKEN <= self.chars
        {
            self.reached += 1;
        }
    }

    fn record(&mut self, msg: usize, end: u64) {
        let opening: [u8; 32] = self.hasher.clone().finalize().into();
        self.cuts.push(Cut {
            depth: self.budgets[0],
            msg,
            end,
            opening,
        });
        let drop = self.reached.max(1).min(self.budgets.len());
        self.budgets.drain(..drop);
        self.reached = 0;
    }

    fn counted(&mut self, tag: u8, text: &str) {
        self.hasher.update([tag]);
        self.hasher.update(text.as_bytes());
        self.chars += text.chars().count() as u64;
        self.mark_reached();
    }

    fn read_parts(&mut self, msg: usize, parts: &[Part]) {
        let mut message_chars: u64 = 0;
        for part in parts {
            if part.is_media {
                self.hasher.update([MEDIA_TAG]);
                self.hasher.update(Sha256::digest(part.text.as_bytes()));
                continue;
            }
            if part.is_whole {
                self.counted(WHOLE_TAG, &part.text);
                continue;
            }
            let mut text: Vec<char> = part.text.chars().collect();
            self.hasher.update([TEXT_TAG]);
            while !self.budgets.is_empty() && self.reached == 0 {
                let room = (self.budgets[0] * CHARS_PER_TOKEN).saturating_sub(self.chars) as usize;
                let take = room.min(text.len());
                let head: String = text[..take].iter().collect();
                text.drain(..take);
                self.hasher.update(head.as_bytes());
                self.chars += take as u64;
                message_chars += take as u64;
                if take < room {
                    break;
                }
                self.record(msg, message_chars);
            }
            let rest: String = text.iter().collect();
            self.hasher.update(rest.as_bytes());
            self.chars += text.len() as u64;
            message_chars += text.len() as u64;
        }
    }
}

/// The opening cut at 1,024 × 2^k tokens up to `context_tokens` (key.go's BuildKey).
pub fn cuts(tools: &[String], messages: &[Message], context_tokens: u64) -> Vec<Cut> {
    let mut b = Builder::new(context_tokens);
    for tool in tools {
        b.counted(TOOL_TAG, tool);
    }
    for (index, m) in messages.iter().enumerate() {
        b.counted(ROLE_TAG, &m.role);
        if b.reached > 0 {
            b.record(index, 0);
        }
        b.read_parts(index, &m.parts);
    }
    b.cuts
}

pub fn body_cuts(body: &serde_json::Map<String, Value>) -> Vec<Cut> {
    let (tools, messages) = key_input(body);
    cuts(&tools, &messages, NO_CONTEXT_LIMIT)
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    // HMAC takes keys of any length.
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// The customer's hint key: HMAC-SHA256 under their own secret.
pub fn hint_key(secret: &str) -> [u8; 32] {
    hmac(secret.as_bytes(), HINT_KEY_LABEL)
}

/// The `X-Trishool-Prefix` value for these cuts, keyed; None for a prompt under 1,024 tokens.
pub fn hint(found: &[Cut], key: &[u8; 32]) -> Option<String> {
    if found.is_empty() {
        return None;
    }
    let mut out = String::from(HINT_VERSION);
    for c in found {
        let keyed = hmac(key, &c.opening);
        out.push_str(&format!(
            ",{}:{}:{}:{}",
            c.depth,
            c.msg,
            c.end,
            hex::encode(keyed)
        ));
    }
    Some(out)
}

/// The cache fingerprint the platform gives a cut under its salt (for vector tests).
pub fn fingerprint(cache_salt: &str, cut: &Cut) -> String {
    let mut h = Sha256::new();
    h.update(b"trishool-prefix-v1\x00");
    h.update(cache_salt.as_bytes());
    h.update([0u8]);
    h.update(cut.opening);
    hex::encode(h.finalize())[..32].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds the routing input from a vector case: parts are `value` (repeated) or `json`.
    fn case_input(input: &Value) -> (Vec<String>, Vec<Message>) {
        let text = |p: &Value| -> String {
            let base = match p.get("json").and_then(Value::as_str) {
                Some(j) => {
                    serde_json::from_str::<String>(&crate::pyjson::fix_lone_surrogates(j)).unwrap()
                }
                None => p
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
            };
            base.repeat(p.get("repeat").and_then(Value::as_u64).unwrap_or(1) as usize)
        };
        let tools = input["tools"]
            .as_array()
            .map(|t| {
                t.iter()
                    .map(|x| x.as_str().map_or_else(|| text(x), str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let messages = input["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| Message {
                role: m["role"].as_str().unwrap_or_default().to_owned(),
                parts: m["parts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| {
                        let kind = p["type"].as_str().unwrap_or_default();
                        Part {
                            text: text(p),
                            is_media: kind == "media",
                            is_whole: kind == "whole",
                        }
                    })
                    .collect(),
            })
            .collect();
        (tools, messages)
    }

    #[test]
    fn routing_key_vectors() {
        let v: Value =
            serde_json::from_str(include_str!("../../../vectors/routing_key_v1.json")).unwrap();
        let mut checked = 0;
        for case in v["cases"].as_array().unwrap() {
            let input = &case["input"];
            let expected = &case["expected"];
            let Some(prefix) = expected["prefix"].as_array() else {
                continue;
            };
            let (tools, messages) = case_input(input);
            let got = cuts(&tools, &messages, input["context_tokens"].as_u64().unwrap());
            let salt = input["cache_salt"].as_str().unwrap();
            let got: Vec<Value> = got
                .iter()
                .map(
                    |c| serde_json::json!({"fp": fingerprint(salt, c), "msg": c.msg, "end": c.end}),
                )
                .collect();
            assert_eq!(&got, prefix, "case {}", case["name"]);
            checked += 1;
        }
        assert!(checked >= 5, "only {checked} cases checked");
    }

    #[test]
    fn short_prompt_sends_no_hint() {
        let body = serde_json::json!({"messages":[{"role":"user","content":"hi"}]});
        let found = body_cuts(body.as_object().unwrap());
        assert!(hint(&found, &hint_key("k")).is_none());
    }

    #[test]
    fn long_prompt_hint_is_keyed_per_customer() {
        let long = "word ".repeat(1000);
        let body = serde_json::json!({"messages":[{"role":"user","content": long}]});
        let found = body_cuts(body.as_object().unwrap());
        let a = hint(&found, &hint_key("customer-a")).unwrap();
        let b = hint(&found, &hint_key("customer-b")).unwrap();
        assert!(a.starts_with("v2,1024:0:"));
        assert_ne!(
            a, b,
            "two customers' identical openings must look different"
        );
        assert!(!a.contains("word"));
    }
}
