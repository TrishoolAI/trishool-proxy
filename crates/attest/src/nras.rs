//! NVIDIA NRAS, NVIDIA's online GPU proof checker, and the keys it signs with (port of the
//! platform's `nras.py`). Used only for boxes from before 7 Dec 2026, which send GPU evidence
//! instead of dstack's boot record.
//!
//! We send the evidence the box collected with the nonce we expect, and trust only answers
//! whose ES384 tokens verify against NVIDIA's published keys (JWKS), name our nonce and say the
//! whole check passed. Anything else gives no claims (a refusal). NRAS or the keys being down
//! is `nras_unavailable`, never a pass.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value, json};

use crate::retry::retry_idempotent;
use crate::{BoxFut, GpuVerifier, Refused};

pub const NRAS_ATTEST_URL: &str = "https://nras.attestation.nvidia.com/v3/attest/gpu";
pub const NRAS_KEYS_URL: &str = "https://nras.attestation.nvidia.com/.well-known/jwks.json";
/// Each call, a second try included, ends within its deadline. With dstack-verifier's 25 s the
/// whole check fits inside the 45 s the hub waits for it.
pub const NRAS_ATTEST_DEADLINE: Duration = Duration::from_secs(12);
pub const NRAS_KEYS_DEADLINE: Duration = Duration::from_secs(5);
const KEYS_FOR_SECONDS: f64 = 3600.0;
/// NVIDIA adds signing keys every few hours. A token naming a key our copy doesn't have makes
/// us fetch the keys again, never more than once per this many seconds (so made-up key ids
/// can't make us hammer NVIDIA) and never twice in one check.
pub const NRAS_KEYS_REFETCH_GAP_SECONDS: f64 = 30.0;
const LEEWAY_SECONDS: f64 = 60.0;
const ARCHITECTURES: [&str; 2] = ["HOPPER", "BLACKWELL"];

/// Unix time in seconds; swapped in tests.
pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

fn system_clock() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

struct SigningKey {
    kid: Option<String>,
    key: DecodingKey,
}

#[derive(Default)]
struct KeyCache {
    keys: Option<Arc<Vec<SigningKey>>>,
    until: f64,
    at: Option<f64>,
}

/// A [`GpuVerifier`] that asks NVIDIA NRAS. Cheap to share: keep one per process so NVIDIA's
/// keys are fetched about once an hour.
pub struct NrasClient {
    attest_url: String,
    keys_url: String,
    client: reqwest::Client,
    now: Clock,
    attest_deadline: Duration,
    keys_deadline: Duration,
    cache: Mutex<KeyCache>,
}

fn unavailable() -> Refused {
    Refused::new("nras_unavailable")
}

impl NrasClient {
    pub fn new(attest_url: &str, keys_url: &str, client: reqwest::Client) -> Self {
        Self {
            attest_url: attest_url.to_string(),
            keys_url: keys_url.to_string(),
            client,
            now: Arc::new(system_clock),
            attest_deadline: NRAS_ATTEST_DEADLINE,
            keys_deadline: NRAS_KEYS_DEADLINE,
            cache: Mutex::new(KeyCache::default()),
        }
    }

    /// NVIDIA's production NRAS and keys.
    pub fn nvidia(client: reqwest::Client) -> Self {
        Self::new(NRAS_ATTEST_URL, NRAS_KEYS_URL, client)
    }

    pub fn with_clock(mut self, now: Clock) -> Self {
        self.now = now;
        self
    }

    pub fn with_deadlines(mut self, attest: Duration, keys: Duration) -> Self {
        self.attest_deadline = attest;
        self.keys_deadline = keys;
        self
    }

    /// Fetches NVIDIA's keys now (e.g. at start-up, so the first check is quicker).
    pub async fn refresh_keys(&self) -> Result<(), Refused> {
        self.signing_keys(true).await.map(|_| ())
    }

    async fn check(&self, evidences: &[Value], nonce_hex: &str) -> Result<Vec<Value>, Refused> {
        let Some(body) = request_body(evidences, nonce_hex) else {
            return Ok(vec![]);
        };
        let Some(answer) = self.post(&body).await? else {
            return Ok(vec![]);
        };
        let Some([overall, per_gpu]) = answer.as_array().map(Vec::as_slice) else {
            return Ok(vec![]);
        };
        let (Some([_, overall_token]), Some(per_gpu)) =
            (overall.as_array().map(Vec::as_slice), per_gpu.as_object())
        else {
            return Ok(vec![]);
        };
        let mut keys = self.signing_keys(false).await?;
        let tokens: Vec<&Value> = std::iter::once(overall_token)
            .chain(per_gpu.values())
            .collect();
        if unknown_key(&tokens, &keys) && self.since_keys_fetched() >= NRAS_KEYS_REFETCH_GAP_SECONDS
        {
            tracing::info!("attest.nras_keys_refetch reason=unknown_kid");
            keys = self.signing_keys(true).await?;
        }
        let overall_claims = self.decode(overall_token, &keys);
        let overall_passed = overall_claims.is_some_and(|claims| {
            matches!(
                claims.get("x-nvidia-overall-att-result"),
                Some(Value::Bool(true))
            ) && claims.get("eat_nonce").and_then(Value::as_str) == Some(nonce_hex)
        });
        if !overall_passed {
            return Ok(vec![]);
        }
        let claims: Option<Vec<Value>> = per_gpu
            .values()
            .map(|token| self.decode(token, &keys).map(Value::Object))
            .collect();
        Ok(claims.unwrap_or_default())
    }

    fn since_keys_fetched(&self) -> f64 {
        let at = self.cache.lock().ok().and_then(|cache| cache.at);
        at.map_or(f64::INFINITY, |at| (self.now)() - at)
    }

    /// NRAS's answer, or None when it refused the evidence (4xx).
    async fn post(&self, body: &Value) -> Result<Option<Value>, Refused> {
        // A stateless check of the evidence against our nonce: safe to send twice.
        let reply = retry_idempotent(
            |timeout| {
                self.client
                    .post(&self.attest_url)
                    .json(body)
                    .timeout(timeout)
                    .send()
            },
            self.attest_deadline,
        )
        .await
        .map_err(|_| unavailable())?;
        if (400..500).contains(&reply.status) {
            tracing::info!(status = reply.status, "attest.nras_refused");
            return Ok(None);
        }
        if reply.status != 200 {
            return Err(unavailable());
        }
        serde_json::from_slice(&reply.body)
            .map(Some)
            .map_err(|_| unavailable())
    }

    async fn signing_keys(&self, fresh: bool) -> Result<Arc<Vec<SigningKey>>, Refused> {
        if !fresh {
            let cache = self.cache.lock().map_err(|_| unavailable())?;
            if let Some(keys) = cache.keys.as_ref().filter(|_| (self.now)() < cache.until) {
                return Ok(keys.clone());
            }
        }
        let reply = retry_idempotent(
            |timeout| self.client.get(&self.keys_url).timeout(timeout).send(),
            self.keys_deadline,
        )
        .await
        .map_err(|_| unavailable())?;
        if !(200..300).contains(&reply.status) {
            return Err(unavailable());
        }
        let set: Value = serde_json::from_slice(&reply.body).map_err(|_| unavailable())?;
        let keys = Arc::new(parse_key_set(&set).ok_or_else(unavailable)?);
        let at = (self.now)();
        let mut cache = self.cache.lock().map_err(|_| unavailable())?;
        *cache = KeyCache {
            keys: Some(keys.clone()),
            until: at + KEYS_FOR_SECONDS,
            at: Some(at),
        };
        Ok(keys)
    }

    /// A token's claims when NVIDIA signed it (ES384) and its times hold; else None.
    fn decode(&self, token: &Value, keys: &[SigningKey]) -> Option<Map<String, Value>> {
        let token = token.as_str()?;
        let header = jsonwebtoken::decode_header(token).ok()?;
        let key = match &header.kid {
            None if keys.len() == 1 => keys.first(),
            None => None,
            Some(kid) => keys.iter().find(|k| k.kid.as_deref() == Some(kid.as_str())),
        }?;
        let mut validation = Validation::new(Algorithm::ES384);
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        let claims = match jsonwebtoken::decode::<Map<String, Value>>(token, &key.key, &validation)
        {
            Ok(data) => data.claims,
            Err(error) => {
                tracing::info!(reason = ?error.kind(), "attest.nras_token_refused");
                return None;
            }
        };
        if !claims_hold(&claims, ((self.now)()).trunc()) {
            tracing::info!("attest.nras_token_refused reason=claims");
            return None;
        }
        Some(claims)
    }
}

impl GpuVerifier for NrasClient {
    fn verify<'a>(
        &'a self,
        evidences: &'a [Value],
        nonce_hex: &'a str,
    ) -> BoxFut<'a, Result<Vec<Value>, Refused>> {
        Box::pin(self.check(evidences, nonce_hex))
    }
}

/// NVIDIA's key set; entries this library cannot use are skipped (they only shrink the set
/// of keys we trust). None when it is not a key set at all.
fn parse_key_set(set: &Value) -> Option<Vec<SigningKey>> {
    let entries = set.get("keys")?.as_array()?;
    Some(
        entries
            .iter()
            .filter_map(|entry| {
                let jwk: Jwk = serde_json::from_value(entry.clone()).ok()?;
                let key = DecodingKey::from_jwk(&jwk).ok()?;
                Some(SigningKey {
                    kid: jwk.common.key_id.clone(),
                    key,
                })
            })
            .collect(),
    )
}

/// joserfc's JWTClaimsRegistry with `exp` essential and a 60 s leeway: registered claims must
/// have their types, `exp` not passed, `nbf` and `iat` not in the future.
fn claims_hold(claims: &Map<String, Value>, now: f64) -> bool {
    if claims.get("exp").is_none_or(Value::is_null) {
        return false;
    }
    claims.iter().all(|(name, value)| match name.as_str() {
        "iss" | "sub" | "jti" => value.is_string(),
        "aud" => {
            value.is_string()
                || value
                    .as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string))
        }
        "exp" => numeric_date(value).is_some_and(|exp| exp > now - LEEWAY_SECONDS),
        "nbf" | "iat" => numeric_date(value).is_some_and(|at| at <= now + LEEWAY_SECONDS),
        _ => true,
    })
}

fn numeric_date(value: &Value) -> Option<f64> {
    value.as_f64().filter(|f| f.is_finite())
}

/// True when a token's header names a key id our copy of NVIDIA's keys doesn't have.
fn unknown_key(tokens: &[&Value], keys: &[SigningKey]) -> bool {
    let lenient = base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    tokens.iter().any(|token| {
        let Some(token) = token.as_str().filter(|t| t.matches('.').count() == 2) else {
            return false;
        };
        let head = token.split('.').next().unwrap_or_default();
        let Ok(bytes) = lenient.decode(head) else {
            return false;
        };
        let Ok(header) = serde_json::from_slice::<Value>(&bytes) else {
            return false;
        };
        match header.get("kid").and_then(Value::as_str) {
            Some(kid) => !keys.iter().any(|k| k.kid.as_deref() == Some(kid)),
            None => false,
        }
    })
}

/// NRAS's request, or None when the box's evidence can't make one.
fn request_body(evidences: &[Value], nonce_hex: &str) -> Option<Value> {
    if evidences.is_empty() || !evidences.iter().all(Value::is_object) {
        return None;
    }
    let first_arch = evidences.first()?.get("arch");
    if !evidences.iter().all(|item| item.get("arch") == first_arch) {
        return None;
    }
    let arch = first_arch?.as_str().filter(|a| ARCHITECTURES.contains(a))?;
    let mut pairs = Vec::with_capacity(evidences.len());
    for item in evidences {
        let certificate = item
            .get("certificate")?
            .as_str()
            .filter(|s| !s.is_empty())?;
        let evidence = item.get("evidence")?.as_str().filter(|s| !s.is_empty())?;
        pairs.push(json!({"certificate": certificate, "evidence": evidence}));
    }
    Some(json!({
        "nonce": nonce_hex,
        "arch": arch,
        "evidence_list": pairs,
        "claims_version": "3.0",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_follow_joserfc_rules() {
        let now = 1_000.0;
        let ok = |v: Value| claims_hold(v.as_object().expect("object"), now);
        assert!(ok(json!({"exp": 1_000})));
        assert!(ok(json!({"exp": 941})));
        assert!(!ok(json!({"exp": 940})));
        assert!(!ok(json!({})));
        assert!(!ok(json!({"exp": null})));
        assert!(!ok(json!({"exp": true})));
        assert!(!ok(json!({"exp": 2_000, "iss": 5})));
        assert!(ok(json!({"exp": 2_000, "aud": ["a", "b"]})));
        assert!(!ok(json!({"exp": 2_000, "aud": ["a", 1]})));
        assert!(ok(json!({"exp": 2_000, "iat": 1_060, "nbf": 1_060})));
        assert!(!ok(json!({"exp": 2_000, "iat": 1_061})));
        assert!(!ok(json!({"exp": 2_000, "nbf": 1_061})));
    }
}
