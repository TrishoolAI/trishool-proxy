//! The request engine: route → prove → seal → send, with the platform proxy's exact rules.
//!
//! Port of `services/platform/scripts/e2e_proxy.py` (`Proxy`). The gateway always picks the
//! boxes; the engine follows its list in order and never picks, sorts or skips on its own.
//!
//! | Rule | Value |
//! |---|---|
//! | Route reuse | 3 s per (model, hint, conversation) |
//! | Proof reuse | until the card's `not_after` − 60 s; one proof per box in flight, shared |
//! | Re-prove only when | the box changed: `e2e_open_failed` (new key) or `e2e_model_mismatch` (moved model); then resend on a fresh route, once per changed box, at most 3 resends (all sends stay under the 200 s cap) |
//! | Next box | on `sealed_box_unavailable`: next on the list or the 409's `X-Trishool-Route`; on a refused proof (`box_proof_refused:*`, nothing sealed): next on the list; ≤ 3 boxes |
//! | Release | a TEE box's compose must be on the published list (`/v1/public/attestations`, read ≤ once a minute), not retired, same MRTD/RTMR0..2 as published (from the verified quote); checked at proof and on each kept-proof use |
//! | Refused box | a box that failed its proof is skipped in route order for 30 s (`REFUSED_FOR`), then proved again; outages, box-trust passing over and testing mode are never remembered |
//! | Checker down | `dstack_verifier_unavailable` / `nras_unavailable`: 503, retried once, kept proofs untouched |
//! | Retry | once, on a fresh route, for 409/502/503/504, `route_token_refused` and `no_capacity` (503 or 429); 1 s first on `no_capacity` |
//! | Route token | sent as `X-Trishool-Route-Token`; renewed first if older than 6 s (it lives 10 s) |
//! | Overall cap | 200 s (the gateway gives a slow upload 180 s) |

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use futures_util::future::{BoxFuture, Shared};
use serde_json::{Map, Value};
use trishool_attest::{ApprovedRelease, CpuVerifier, GpuVerifier, Trust};

use crate::hint;
use crate::seal::{self, SealedRequest};
use crate::types::{BoxProof, BoxTrust};
use crate::usage::now_ms;

pub const CARD_MARGIN_MS: u64 = 60_000;
/// A kept proof this close to its end is proved again in the background while requests keep
/// using it, so no request waits on a proof at expiry.
pub const REFRESH_AHEAD_MS: u64 = 300_000;
/// How long a box ruled out by its kind is skipped before it is proved again (a fixed box
/// comes back by itself).
pub const RULED_OUT_FOR: Duration = Duration::from_secs(600);
/// How long the operator card fetch may take.
pub const OPERATOR_CARD_DEADLINE: Duration = Duration::from_secs(15);
pub const BOX_TRIES: usize = 3;
pub const ROUTE_TTL: Duration = Duration::from_secs(3);
/// Kept routes beyond which the expired ones are dropped on the next insert.
const ROUTES_BEFORE_PRUNE: usize = 1024;
pub const SEND_DEADLINE: Duration = Duration::from_secs(200);
/// One whole route or proof call to the gateway, headers and body. The gateway gives up on a box's
/// proof after about 20 s (its attest wait, 15 s, plus a 5 s backstop), so this is a backstop for
/// a gateway that accepts and then goes silent.
pub const CALL_DEADLINE: Duration = Duration::from_secs(30);
/// A whole probe (Verify again, `doctor`): the route plus every box it tries.
pub const PROBE_DEADLINE: Duration = Duration::from_secs(60);
/// The longest silence allowed inside an answer after its 200: the answer is then broken.
/// Silences up to ~125 s are legitimate: a big model with a long prompt can think for 60–90 s
/// before its first token, and the gateway sends its first keep-alive only after 90 s of silence
/// (then every 20 s), because Cloudflare cuts a connection after 125 s without a byte (PL-55;
/// platform `services/gateway/internal/answer/service.go`, `keepAliveAfter`). 130 s, just past
/// Cloudflare's cut, so only an answer that is truly dead is ended: a shorter limit would break
/// answers the customer is billed for.
pub const ANSWER_IDLE: Duration = Duration::from_secs(130);
const BACK_OFF: Duration = Duration::from_secs(1);
/// The gateway's route token lives 10 s; one older than this once the box is proven is renewed
/// first, so a slow proof doesn't cost a refusal and a retry.
pub const TOKEN_FRESH: Duration = Duration::from_secs(6);
pub const ROUTE_TOKEN_HEADER: &str = "X-Trishool-Route-Token";
/// The box changed under the same server id: rebuilt (a new key, it can't open the blob) or moved
/// to another model by a pool update. Its proof is dropped and the request resent ONCE on a
/// fresh route, unseen by the caller (N17, 8 Dec). Safe: the box refuses before the engine sees
/// the body, the gateway answers 400 before any answer starts and bills nothing, and a failed
/// open records no replay hash. Busy, gone or a hub failure is not a change.
pub const BOX_CHANGED: [&str; 2] = ["e2e_open_failed", "e2e_model_mismatch"];

/// The boxes the gateway offered, best first, and its signed token for exactly that list.
/// Kept inside the engine: never logged, never shown, never stored.
#[derive(Clone)]
pub struct Route {
    pub ids: Vec<String>,
    pub token: Option<String>,
    pub issued: Instant,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Route")
            .field("ids", &self.ids)
            .field("token", &self.token.as_ref().map(|_| "<hidden>"))
            .finish()
    }
}

/// How long a box that failed its proof is skipped in route order before it is proved again
/// (F4: a canary on an unpublished release would otherwise cost every request one proof).
pub const REFUSED_FOR: Duration = Duration::from_secs(30);

/// How long the platform's published release list (`/v1/public/attestations`) is reused.
pub const LIST_FRESH: Duration = Duration::from_secs(60);

/// The OS measurements a published release names, compared with the verified quote's.
pub const OS_FIELDS: [&str; 4] = ["mrtd", "rtmr0", "rtmr1", "rtmr2"];

/// A TEE box's release must be on Trishool's published list, the same rule as trishool-verify:
/// its compose hash listed and not retired, and the OS measurements in its verified quote
/// (MRTD, RTMR0..2, in `measured`) equal to a current entry's. `Err` is the refusal reason. Hex
/// is compared lowercased, without `0x`. (trishool-verify also re-hashes the published
/// app_compose text; the proxy relies on the listed compose hash.)
pub fn release_listed(
    references: &[Value],
    compose: &str,
    measured: &Value,
) -> Result<(), &'static str> {
    let hex = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .map(|s| {
                s.trim()
                    .to_ascii_lowercase()
                    .trim_start_matches("0x")
                    .to_owned()
            })
            .unwrap_or_default()
    };
    let compose = compose.trim().to_ascii_lowercase();
    let compose = compose.trim_start_matches("0x");
    if compose.is_empty() {
        return Err("release_not_published");
    }
    let entries: Vec<&Value> = references
        .iter()
        .filter(|r| hex(r.get("compose_hash")) == compose)
        .collect();
    if entries.is_empty() {
        return Err("release_not_published");
    }
    let current: Vec<&&Value> = entries
        .iter()
        .filter(|r| {
            r.get("state").and_then(Value::as_str) != Some("retired")
                && r.get("retired_at").is_none_or(Value::is_null)
        })
        .collect();
    if current.is_empty() {
        return Err("release_retired");
    }
    let full: Vec<&&&Value> = current
        .iter()
        .filter(|r| OS_FIELDS.iter().all(|f| !hex(r.get(*f)).is_empty()))
        .collect();
    if full.is_empty() {
        return Err("release_os_not_published");
    }
    let mine: Vec<String> = OS_FIELDS.iter().map(|f| hex(measured.get(*f))).collect();
    if mine.iter().any(String::is_empty) {
        return Err("release_os_mismatch");
    }
    let same = full.iter().any(|r| {
        OS_FIELDS
            .iter()
            .zip(&mine)
            .all(|(f, m)| hex(r.get(*f)) == *m)
    });
    if same {
        Ok(())
    } else {
        Err("release_os_mismatch")
    }
}

/// A checker this proxy relies on can't be reached: an outage (503), never a box refusal.
pub const CHECKER_DOWN: [&str; 2] = ["dstack_verifier_unavailable", "nras_unavailable"];

/// Internal: a retry round whose boxes had all refused already (never returned to a caller).
const NOTHING_NEW: &str = "no_untried_box";

/// A failure with the HTTP status and code the Local API returns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code} ({status})")]
pub struct ProxyError {
    pub status: u16,
    pub code: String,
    /// A 409's `X-Trishool-Route`: the boxes the gateway says to seal to instead.
    /// Boxed, like `rate_limits`: keeps every `Result<_, ProxyError>` small.
    pub route: Box<[String]>,
    /// A 409's `X-Trishool-Route-Token` for that list.
    pub token: Option<String>,
    /// The box that changed (`BOX_CHANGED`), so each changed box gets its one resend (N67).
    pub box_id: Option<String>,
    /// The gateway's rate-limit headers on the refusal ([`rate_limit_headers`]), passed on.
    /// Boxed: keeps every `Result<_, ProxyError>` small.
    pub rate_limits: Box<[(String, String)]>,
    /// The gateway's own `{"error":{...}}` on a 4xx refusal ([`gateway_body`]): `code`,
    /// `message`, and `type` / `param` when given, passed to the client as is. Never set on the
    /// proxy's own errors.
    pub gateway: Option<Box<Value>>,
}

impl ProxyError {
    pub fn new(status: u16, code: impl Into<String>) -> Self {
        Self {
            status,
            code: code.into(),
            route: Box::default(),
            token: None,
            box_id: None,
            rate_limits: Box::default(),
            gateway: None,
        }
    }

    fn with_rate_limits(mut self, rate_limits: Vec<(String, String)>) -> Self {
        self.rate_limits = rate_limits.into_boxed_slice();
        self
    }

    /// The message the client sees: the gateway's own on a passed-through refusal, else the
    /// proxy's plain words for the code.
    pub fn message(&self) -> String {
        self.gateway
            .as_ref()
            .and_then(|g| g.get("message"))
            .and_then(Value::as_str)
            .map_or_else(|| crate::server::plain(&self.code), str::to_owned)
    }
}

/// The most rate-limit headers passed on from one gateway answer.
const RATE_LIMIT_HEADERS_MAX: usize = 16;
/// The longest rate-limit header value passed on.
const RATE_LIMIT_VALUE_MAX: usize = 128;

/// The API's rate-limit headers on a gateway answer, the only gateway headers passed on to the
/// client besides the receipt id: `x-ratelimit-*` and `Retry-After` (partner E2E, 22 Dec 2026).
/// Each value must be short printable ASCII; anything else is dropped, and at most
/// `RATE_LIMIT_HEADERS_MAX` are kept. Names come back lowercase.
pub fn rate_limit_headers(headers: &reqwest::header::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .filter(|(name, _)| {
            let n = name.as_str();
            n == "retry-after" || (n.starts_with("x-ratelimit-") && n.len() <= 64)
        })
        .filter_map(|(name, value)| {
            let v = value.to_str().ok()?;
            (!v.is_empty()
                && v.len() <= RATE_LIMIT_VALUE_MAX
                && v.bytes().all(|b| (0x20..0x7f).contains(&b)))
            .then(|| (name.as_str().to_owned(), v.to_owned()))
        })
        .take(RATE_LIMIT_HEADERS_MAX)
        .collect()
}

/// A box this proxy proved itself.
#[derive(Debug, Clone)]
pub struct ProvenBox {
    pub server_id: String,
    pub model: String,
    pub e2e_key: String,
    pub not_after_ms: u64,
    pub gpu_count: usize,
    /// The card's subject: the release and weights manifest the box vouched for.
    pub subject: Value,
    pub facts: Value,
    pub proven_at_ms: u64,
    /// Hardware-proven (TEE) or operator-attested (proved by operator).
    pub trust: Trust,
    /// Testing mode only (`TRISHOOL_PROOF_ENFORCE=off`): the box FAILED its proof with this code
    /// and is used anyway. Never kept as a proof; never shown as proven. `None` = proven.
    pub not_enforced: Option<String>,
}

impl ProvenBox {
    pub fn to_view(&self) -> BoxProof {
        let fact = |k: &str| self.facts.get(k).and_then(Value::as_str).map(str::to_owned);
        let sub = |k: &str| {
            self.subject
                .get(k)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        BoxProof {
            server_id: self.server_id.clone(),
            short: short_box(&self.server_id),
            model: self.model.clone(),
            gpu_count: self.gpu_count as u64,
            os_image_hash: fact("os_image_hash"),
            compose_hash: fact("compose_hash"),
            app_id: fact("app_id"),
            release_id: sub("model_release_id")
                .or_else(|| sub("release_id"))
                .or_else(|| fact("release_id")),
            weights_hash: sub("manifest_hash")
                .or_else(|| sub("weights_manifest_hash"))
                .or_else(|| fact("weights_hash")),
            card_expires_ms: self.not_after_ms,
            proven_at_ms: self.proven_at_ms,
            tee: self.trust.is_tee(),
            trust: trust_word(self.trust).to_owned(),
            trust_label: trust_label(self.trust).to_owned(),
        }
    }
}

/// The machine word for a trust level: `tee` | `operator_attested`.
pub fn trust_word(trust: Trust) -> &'static str {
    match trust {
        Trust::Tee => "tee",
        Trust::OperatorAttested => "operator_attested",
    }
}

/// How people see a trust level.
pub fn trust_label(trust: Trust) -> &'static str {
    match trust {
        Trust::Tee => "secure hardware (TEE)",
        Trust::OperatorAttested => trishool_attest::OPERATOR_TRUST_LABEL,
    }
}

/// A refusal that is this proxy's own policy, not the box's fault (box trust rules the box's kind
/// out or is unknown, or no operator key is pinned): the box is passed over for the next one on the list, never sealed to.
pub fn passed_over(code: &str) -> bool {
    matches!(
        code,
        "box_proof_refused:tee_only"
            | "box_proof_refused:non_tee_only"
            | "box_proof_refused:box_trust_unknown"
            | "box_proof_refused:operator_key_unset"
    )
}

/// A refusal for the box's kind under box trust (not a setting problem): safe to remember per box.
pub fn ruled_out_by_kind(code: &str) -> bool {
    matches!(
        code,
        "box_proof_refused:tee_only" | "box_proof_refused:non_tee_only"
    )
}

/// "bx-" + the last 4 characters of a box id, as the website names boxes.
pub fn short_box(server_id: &str) -> String {
    let tail: String = server_id
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("bx-{tail}")
}

/// How long a call, a probe and a silence inside an answer may take (tests shorten them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deadlines {
    pub call: Duration,
    pub probe: Duration,
    pub answer_idle: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            call: CALL_DEADLINE,
            probe: PROBE_DEADLINE,
            answer_idle: ANSWER_IDLE,
        }
    }
}

/// Who to ask and what to trust. Built by the service from settings and secrets.
#[derive(Clone)]
pub struct EngineConfig {
    pub gateway: String,
    pub api_key: String,
    pub hint_secret: Option<String>,
    pub prefix_hint: bool,
    pub release: ApprovedRelease,
    pub cpu: Arc<dyn CpuVerifier>,
    pub gpu: Arc<dyn GpuVerifier>,
    /// Where `GET /v1/public/operator-cards/{server_id}` is served (the platform's public API).
    pub platform: String,
    /// The platform's operator key, pinned in settings. None: operator-attested boxes are refused
    /// (`operator_key_unset`); it is never learned from the network.
    pub operator_key: Option<String>,
    /// Box trust, checked before anything is sealed: `TeeOnly` refuses operator-attested boxes
    /// (`tee_only`), `NonTeeOnly` refuses TEE boxes (`non_tee_only`), `Unknown` refuses every box
    /// before it is even asked for a proof (`box_trust_unknown`).
    pub box_trust: BoxTrust,
    /// Proof enforcement (default on). Off is a testing mode: every check still runs; a box that
    /// fails its proof is logged (WARN, exact code), sent to anyway, and its answer is marked
    /// `x-trishool-proof: not-enforced:<code>`. Box trust, outages and a box with no sealing key
    /// are never waived.
    pub enforce: bool,
}

impl std::fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EngineConfig")
            .field("gateway", &self.gateway)
            .finish_non_exhaustive()
    }
}

type ProofFuture = Shared<BoxFuture<'static, Result<ProvenBox, ProxyError>>>;
type RouteKey = (String, String, String);

pub struct Engine {
    pub cfg: EngineConfig,
    client: reqwest::Client,
    boxes: Mutex<HashMap<String, ProvenBox>>,
    /// The proof behind the newest request (or probe) that reached a proof verdict: the box it
    /// was sealed to, or the refusal's code with when it was refused. What the privacy panel shows.
    last_proof: Mutex<Option<Noted>>,
    proving: Mutex<HashMap<String, ProofFuture>>,
    routes: Mutex<HashMap<RouteKey, (Route, Instant)>>,
    /// Boxes this proxy's box trust rules out (by the kind their proof showed), with the code and
    /// when: skipped without another proof for `ruled_out_for`, then proved again. A box trust
    /// change makes a new engine.
    ruled_out: Mutex<HashMap<String, (String, Instant)>>,
    ruled_out_for: Mutex<Duration>,
    deadlines: Mutex<Deadlines>,
    /// Requests sent to a box that failed its proof (enforcement off). Shown on /health.
    not_enforced_sends: std::sync::atomic::AtomicU64,
    /// The platform's published release list (`references[]`) and when it was read.
    published: Mutex<Option<(Instant, Arc<Vec<Value>>)>>,
    /// Boxes that failed their proof (`box_proof_refused:*`, enforcement on), with the code and
    /// when, on this engine's clock: skipped in route order for `REFUSED_FOR`. Never checker or
    /// list outages, never box-trust passing over, never in testing mode.
    refused: Mutex<HashMap<String, (String, Instant)>>,
    /// Added to `Instant::now()` for the refusal memory (tests move time without sleeping).
    clock_offset: Mutex<Duration>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("cfg", &self.cfg)
            .finish_non_exhaustive()
    }
}

/// A request's proof verdict as the privacy panel shows it.
#[derive(Clone, Debug)]
pub enum Noted {
    Proven(Box<ProvenBox>),
    Refused { code: String, at_ms: u64 },
}

/// What one sent request leaves for the caller: the proven box, the sealed request (to open the
/// answer and check the receipt) and the gateway's NDJSON answer.
pub struct Sent {
    pub proven: ProvenBox,
    pub sealed: SealedRequest,
    pub response: reqwest::Response,
    /// The longest silence allowed between the answer's pieces.
    pub idle: Duration,
}

/// The gateway refused this proxy's API key: `503 key_refused` (the proxy's own credential, not
/// the caller's local token, so never a 401 to the caller).
fn gateway_error(status: u16, body: &[u8]) -> ProxyError {
    if status == 401 {
        return ProxyError::new(503, "key_refused");
    }
    let mut e = ProxyError::new(status, code_of(status, body));
    e.gateway = gateway_body(status, body);
    e
}

/// The longest gateway error `message` passed on.
const GATEWAY_MESSAGE_MAX: usize = 1024;
/// The longest gateway error `code`, `type` or `param` passed on.
const GATEWAY_FIELD_MAX: usize = 128;

/// The gateway's own API error, passed to the client as is (the docs say API errors pass
/// through; partner E2E R5, 22 Dec 2026): only on a 4xx (never 401, which is the proxy's own
/// key), only when the body is the API's `{"error":{"code","message",...}}`, and only `code`,
/// `message`, `type` and `param`, each a short string without control characters (a `type` or
/// `param` that isn't one becomes the status's type and null). Anything else in the body is dropped; any other body keeps the
/// proxy's plain words. A 4xx is the gateway refusing before or instead of the box: box
/// answers are sealed and never come back as an error body.
fn gateway_body(status: u16, body: &[u8]) -> Option<Box<Value>> {
    if !(400..500).contains(&status) || status == 401 {
        return None;
    }
    let found: Value = serde_json::from_slice(body).ok()?;
    let error = found.get("error")?.as_object()?;
    let text = |v: &Value, max: usize| {
        v.as_str()
            .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
            .map(|s| Value::String(s.to_owned()))
    };
    let mut out = serde_json::Map::new();
    out.insert("code".into(), text(error.get("code")?, GATEWAY_FIELD_MAX)?);
    out.insert(
        "message".into(),
        text(error.get("message")?, GATEWAY_MESSAGE_MAX)?,
    );
    // OpenAI's shape always has both: a `type` that can't be passed on is the status's own, a
    // `param` that can't is null. Neither costs the client the gateway's code and message.
    let kind = error.get("type").and_then(|v| text(v, GATEWAY_FIELD_MAX));
    out.insert(
        "type".into(),
        kind.unwrap_or_else(|| Value::String(crate::server::openai_type(status).into())),
    );
    let param = error.get("param").and_then(|v| text(v, GATEWAY_FIELD_MAX));
    out.insert("param".into(), param.unwrap_or(Value::Null));
    Some(Box::new(Value::Object(out)))
}

fn code_of(status: u16, body: &[u8]) -> String {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_else(|| format!("http_{status}"))
}

/// A call that failed: its own timeout code when it ran out of time, else unreachable.
fn unreachable_or(error: &reqwest::Error, timeout_code: &str) -> ProxyError {
    if error.is_timeout() {
        ProxyError::new(504, timeout_code)
    } else {
        ProxyError::new(502, "upstream_unreachable")
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Engine {
    pub fn new(cfg: EngineConfig, client: reqwest::Client) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            client,
            boxes: Mutex::new(HashMap::new()),
            last_proof: Mutex::new(None),
            proving: Mutex::new(HashMap::new()),
            routes: Mutex::new(HashMap::new()),
            ruled_out: Mutex::new(HashMap::new()),
            ruled_out_for: Mutex::new(RULED_OUT_FOR),
            deadlines: Mutex::new(Deadlines::default()),
            not_enforced_sends: std::sync::atomic::AtomicU64::new(0),
            published: Mutex::new(None),
            refused: Mutex::new(HashMap::new()),
            clock_offset: Mutex::new(Duration::ZERO),
        })
    }

    fn now(&self) -> Instant {
        Instant::now() + *lock(&self.clock_offset)
    }

    /// Moves the refusal memory's clock forward (tests).
    pub fn advance_clock(&self, by: Duration) {
        *lock(&self.clock_offset) += by;
    }

    /// The boxes remembered as refused right now, with their codes.
    pub fn remembered_refusals(&self) -> Vec<(String, String)> {
        let now = self.now();
        lock(&self.refused)
            .iter()
            .filter(|(_, (_, at))| now.duration_since(*at) < REFUSED_FOR)
            .map(|(id, (code, _))| (id.clone(), code.clone()))
            .collect()
    }

    /// The refusal this box is remembered by, if it failed its proof under `REFUSED_FOR` ago.
    fn remembered(&self, server_id: &str) -> Option<ProxyError> {
        let now = self.now();
        let mut refused = lock(&self.refused);
        match refused.get(server_id) {
            Some((code, at)) if now.duration_since(*at) < REFUSED_FOR => {
                Some(ProxyError::new(502, code.clone()))
            }
            Some(_) => {
                refused.remove(server_id);
                None
            }
            None => None,
        }
    }

    /// Drops the kept published list, so the next check reads it again (tests).
    pub fn forget_published_list(&self) {
        *lock(&self.published) = None;
    }

    /// The platform's published release list, read at most once per `LIST_FRESH`.
    async fn published(&self) -> Result<Arc<Vec<Value>>, ProxyError> {
        if let Some((at, list)) = lock(&self.published).as_ref()
            && at.elapsed() < LIST_FRESH
        {
            return Ok(list.clone());
        }
        let down = || ProxyError::new(503, "release_list_unavailable");
        let answer = self
            .client
            .get(format!("{}/v1/public/attestations", self.cfg.platform))
            .timeout(OPERATOR_CARD_DEADLINE)
            .send()
            .await
            .map_err(|_| down())?;
        if answer.status().as_u16() != 200 {
            return Err(down());
        }
        let body: Value = answer.json().await.map_err(|_| down())?;
        let list = Arc::new(
            body.get("references")
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(down)?,
        );
        *lock(&self.published) = Some((Instant::now(), list.clone()));
        Ok(list)
    }

    /// A TEE box's measured release (its proof's facts) against the published list.
    async fn release_check(&self, facts: &Value) -> Result<(), ProxyError> {
        let list = self.published().await?;
        let fact = |k: &str| facts.get(k).and_then(Value::as_str).unwrap_or_default();
        release_listed(&list, fact("compose_hash"), facts)
            .map_err(|code| ProxyError::new(502, format!("box_proof_refused:{code}")))
    }

    /// How many requests went to a box that failed its proof (enforcement off).
    pub fn not_enforced_sends(&self) -> u64 {
        self.not_enforced_sends
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Shortens or lengthens the deadlines (tests; the defaults are `Deadlines::default()`).
    pub fn set_deadlines(&self, deadlines: Deadlines) {
        *lock(&self.deadlines) = deadlines;
    }

    fn deadlines(&self) -> Deadlines {
        *lock(&self.deadlines)
    }

    /// How long a ruled-out box is skipped (tests shorten it; the default is `RULED_OUT_FOR`).
    #[doc(hidden)]
    pub fn set_ruled_out_for(&self, how_long: Duration) {
        *lock(&self.ruled_out_for) = how_long;
    }

    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        req.bearer_auth(&self.cfg.api_key)
    }

    pub fn proven_boxes(&self) -> Vec<ProvenBox> {
        let mut v: Vec<_> = lock(&self.boxes).values().cloned().collect();
        v.sort_by_key(|b| std::cmp::Reverse(b.proven_at_ms));
        v
    }

    /// Stops using a box (a failed receipt): the next request proves it again.
    pub fn forget_box(&self, server_id: &str) {
        lock(&self.boxes).remove(server_id);
    }

    pub fn forget_all(&self) {
        lock(&self.boxes).clear();
        lock(&self.routes).clear();
        lock(&self.ruled_out).clear();
    }

    /// The clean answer when every box on offer was of a kind this proxy's box trust rules out.
    fn none_eligible(&self, last: ProxyError) -> ProxyError {
        match self.cfg.box_trust {
            BoxTrust::TeeOnly => ProxyError::new(503, "no_tee_box"),
            BoxTrust::NonTeeOnly => ProxyError::new(503, "no_non_tee_box"),
            _ => last,
        }
    }

    /// The routing hint headers, read from the plaintext before sealing; adds the hint key to
    /// the body (sealed with it) so the box can recheck.
    pub fn hint_headers(
        &self,
        body: &mut Map<String, Value>,
        conversation: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut headers = vec![];
        if let Some(c) = conversation {
            headers.push(("X-Trishool-Conversation-Id".to_owned(), c.to_owned()));
        }
        if !self.cfg.prefix_hint {
            return headers;
        }
        let secret = body
            .get("cache_salt")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or_else(|| self.cfg.hint_secret.clone())
            .unwrap_or_else(|| self.cfg.api_key.clone());
        let key = hint::hint_key(&secret);
        if let Some(h) = hint::hint(&hint::body_cuts(body), &key) {
            headers.push((hint::HINT_HEADER.to_owned(), h));
            body.insert(
                hint::PREFIX_KEY_FIELD.into(),
                Value::String(hex::encode(key)),
            );
        }
        headers
    }

    fn route_key(model: &str, hint: &[(String, String)]) -> RouteKey {
        let get = |name: &str| {
            hint.iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        (
            model.to_owned(),
            get(hint::HINT_HEADER),
            get("X-Trishool-Conversation-Id"),
        )
    }

    fn keep_route(&self, model: &str, hint: &[(String, String)], route: Route) {
        let mut routes = lock(&self.routes);
        // Server traffic (resellers) brings a new hint with nearly every prompt: drop the expired
        // routes before the map grows, so it stays as small as the last few seconds of traffic.
        if routes.len() >= ROUTES_BEFORE_PRUNE {
            let now = Instant::now();
            routes.retain(|_, (_, until)| *until > now);
        }
        routes.insert(
            Self::route_key(model, hint),
            (route, Instant::now() + ROUTE_TTL),
        );
    }

    fn forget_route(&self, model: &str, hint: &[(String, String)]) {
        lock(&self.routes).remove(&Self::route_key(model, hint));
    }

    pub async fn route(
        &self,
        model: &str,
        hint: &[(String, String)],
        fresh: bool,
    ) -> Result<Route, ProxyError> {
        let key = Self::route_key(model, hint);
        if !fresh
            && let Some((route, until)) = lock(&self.routes).get(&key)
            && *until > Instant::now()
        {
            return Ok(route.clone());
        }
        let mut req = self.auth(
            self.client
                .post(format!("{}/v1/e2e/route", self.cfg.gateway)),
        );
        for (k, v) in hint {
            req = req.header(k, v);
        }
        let answer = req
            .json(&serde_json::json!({ "model": model }))
            .timeout(self.deadlines().call)
            .send()
            .await
            .map_err(|e| unreachable_or(&e, "upstream_timeout"))?;
        let status = answer.status().as_u16();
        let rate_limits = rate_limit_headers(answer.headers());
        let body = answer
            .bytes()
            .await
            .map_err(|e| unreachable_or(&e, "upstream_timeout"))?;
        if status != 200 {
            lock(&self.routes).remove(&key);
            return Err(gateway_error(status, &body).with_rate_limits(rate_limits));
        }
        let found: Value =
            serde_json::from_slice(&body).map_err(|_| ProxyError::new(502, "bad_route_answer"))?;
        let ids: Vec<String> = found
            .get("server_ids")
            .cloned()
            .and_then(|v| serde_json::from_value(v).ok())
            .ok_or_else(|| ProxyError::new(502, "bad_route_answer"))?;
        let token = found
            .get("route_token")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let route = Route {
            ids,
            token,
            issued: Instant::now(),
        };
        self.keep_route(model, hint, route.clone());
        Ok(route)
    }

    /// The proof behind the newest request or probe (see `Noted`).
    pub fn last_proof(&self) -> Option<Noted> {
        lock(&self.last_proof).clone()
    }

    /// Keeps a box's proof verdict for the panel: passed, or the refusal's code and time.
    fn note(&self, result: &Result<ProvenBox, ProxyError>) {
        *lock(&self.last_proof) = Some(match result {
            Ok(proven) => Noted::Proven(Box::new(proven.clone())),
            Err(e) => Noted::Refused {
                code: e.code.clone(),
                at_ms: now_ms(),
            },
        });
    }

    /// Proves one box the gateway offers for `model`, as a request would (for `doctor` and Verify
    /// again): the first box this proxy may use that passes, else the last refusal. Sends nothing.
    /// The whole probe ends by `Deadlines::probe` (`probe_timeout`), whatever each call does.
    pub async fn probe(self: &Arc<Self>, model: &str) -> Result<ProvenBox, ProxyError> {
        let deadline = self.deadlines().probe;
        if let Ok(done) = tokio::time::timeout(deadline, self.probe_boxes(model)).await {
            return done;
        }
        let late = Err(ProxyError::new(504, "probe_timeout"));
        self.note(&late);
        late
    }

    async fn probe_boxes(self: &Arc<Self>, model: &str) -> Result<ProvenBox, ProxyError> {
        let route = self.route(model, &[], true).await?;
        let mut last = ProxyError::new(503, "no_sealed_box");
        for id in &route.ids {
            match self.box_for(model, id).await {
                Ok(proven) if proven.not_enforced.is_some() => {
                    last = ProxyError::new(
                        502,
                        format!(
                            "box_proof_refused:{}",
                            proven.not_enforced.unwrap_or_default()
                        ),
                    );
                }
                Ok(proven) => {
                    let found = Ok(proven);
                    self.note(&found);
                    return found;
                }
                Err(e) => last = e,
            }
        }
        let refused = Err(last);
        self.note(&refused);
        refused
    }

    /// A proven key for this box. A kept proof is used until near its end, with no proof call;
    /// in its last `REFRESH_AHEAD_MS` it is proved again in the background while still used. One
    /// proof per box at a time, shared by every request (and the refresh) that needs it.
    pub async fn box_for(
        self: &Arc<Self>,
        model: &str,
        server_id: &str,
    ) -> Result<ProvenBox, ProxyError> {
        {
            let mut ruled_out = lock(&self.ruled_out);
            if let Some((code, since)) = ruled_out.get(server_id) {
                if since.elapsed() < *lock(&self.ruled_out_for) {
                    return Err(ProxyError::new(502, code.clone()));
                }
                ruled_out.remove(server_id);
            }
        }
        let now = now_ms();
        let kept = lock(&self.boxes).get(server_id).cloned();
        if let Some(known) = &kept
            && known.trust.is_tee()
            && let Err(e) = self.release_check(&known.facts).await
            && e.code.starts_with("box_proof_refused:")
        {
            // Its release was retired (or taken off the list) since it was proven: proved again,
            // which refuses it. A list that can't be read doesn't end a kept proof.
            lock(&self.boxes).remove(server_id);
        }
        if let Some(known) = lock(&self.boxes).get(server_id).cloned()
            && known.not_after_ms.saturating_sub(CARD_MARGIN_MS) > now
        {
            if known
                .not_after_ms
                .saturating_sub(CARD_MARGIN_MS + REFRESH_AHEAD_MS)
                <= now
            {
                // Nobody awaits it: the shared proof runs on its own and replaces the kept one.
                drop(tokio::spawn(self.proof(model, server_id)));
            }
            return Ok(known);
        }
        // A request that gives up drops only its handle: the shared proof keeps running.
        tokio::spawn(self.proof(model, server_id))
            .await
            .map_err(|_| ProxyError::new(502, "proof_task_failed"))?
    }

    /// The one running proof for this box, started if none is.
    fn proof(self: &Arc<Self>, model: &str, server_id: &str) -> ProofFuture {
        let mut proving = lock(&self.proving);
        proving
            .entry(server_id.to_owned())
            .or_insert_with(|| {
                let me = Arc::clone(self);
                let (model, id) = (model.to_owned(), server_id.to_owned());
                async move {
                    let result = me.prove(&model, &id).await;
                    lock(&me.proving).remove(&id);
                    match &result {
                        // A box that failed its proof (enforcement off) is never kept: each request
                        // checks it again.
                        Ok(p) if p.not_enforced.is_some() => {}
                        Ok(p) => {
                            lock(&me.refused).remove(&id);
                            lock(&me.boxes).insert(id, p.clone());
                        }
                        Err(e) => {
                            tracing::warn!(box_id = %id, code = %e.code, "box not proven; nothing sent to it");
                            // A refused proof ends a kept one (fail closed); the network failing
                            // does not.
                            if e.code.starts_with("box_proof_refused:") {
                                lock(&me.boxes).remove(&id);
                            }
                            if ruled_out_by_kind(&e.code) {
                                lock(&me.ruled_out).insert(id, (e.code.clone(), Instant::now()));
                            } else if me.cfg.enforce
                                && e.code.starts_with("box_proof_refused:")
                                && !passed_over(&e.code)
                            {
                                // F4: skipped in route order for REFUSED_FOR. Outages (503) and
                                // box-trust passing over are never remembered.
                                let at = me.now();
                                lock(&me.refused).insert(id, (e.code.clone(), at));
                            }
                        }
                    }
                    result
                }
                .boxed()
                .shared()
            })
            .clone()
    }

    async fn prove(&self, model: &str, server_id: &str) -> Result<ProvenBox, ProxyError> {
        if self.cfg.box_trust == BoxTrust::Unknown {
            // Fail closed: an unreadable box trust setting never reads as "all".
            return Err(ProxyError::new(502, "box_proof_refused:box_trust_unknown"));
        }
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).map_err(|_| ProxyError::new(500, "no_randomness"))?;
        let nonce = hex::encode(raw);
        let answer = self
            .auth(
                self.client
                    .post(format!("{}/v1/e2e/attest", self.cfg.gateway)),
            )
            .json(&serde_json::json!({ "model": model, "nonce": nonce, "server_id": server_id }))
            .timeout(self.deadlines().call)
            .send()
            .await
            .map_err(|e| unreachable_or(&e, "attest_timeout"))?;
        let status = answer.status().as_u16();
        let body = answer
            .bytes()
            .await
            .map_err(|e| unreachable_or(&e, "attest_timeout"))?;
        if status != 200 {
            return Err(gateway_error(status, &body));
        }
        let found: Value =
            serde_json::from_slice(&body).map_err(|_| ProxyError::new(502, "bad_result"))?;
        let result = found.get("attest_result").cloned().unwrap_or(Value::Null);
        let Some(card) = result.get("card").and_then(Value::as_str) else {
            return Err(ProxyError::new(502, "box_sent_no_card"));
        };
        let id = found
            .get("server_id")
            .and_then(Value::as_str)
            .unwrap_or(server_id)
            .to_owned();
        let refused = |code: &str| {
            if CHECKER_DOWN.contains(&code) {
                // Our checker is out, not the box's fault: retryable, and a kept proof stays.
                ProxyError::new(503, code)
            } else {
                ProxyError::new(502, format!("box_proof_refused:{code}"))
            }
        };
        let checked: Result<trishool_attest::Verdict, ProxyError> = async {
            Ok(if trishool_attest::is_operator_attested(&result) {
                // No TEE: never the hardware path. TEE only stops here, before any card is fetched.
                if self.cfg.box_trust == BoxTrust::TeeOnly {
                    return Err(refused("tee_only"));
                }
                if self.cfg.operator_key.is_none() {
                    return Err(refused("operator_key_unset"));
                }
                if id != server_id {
                    return Err(refused("operator_card_wrong_box"));
                }
                let operator_card = self
                    .public_card("operator-cards", "operator_card", &id)
                    .await?;
                trishool_attest::check_operator_attested(
                    &result,
                    &nonce,
                    card.as_bytes(),
                    &operator_card,
                    self.cfg.operator_key.as_deref(),
                    &id,
                    now_ms(),
                )
                .map_err(|r| refused(&r.code))?
            } else {
                // A TEE box. Non-TEE only stops here, before its proof is checked or anything sealed.
                if self.cfg.box_trust == BoxTrust::NonTeeOnly {
                    return Err(refused("non_tee_only"));
                }
                let check = |box_card: Option<trishool_attest::BoxCard>| {
                    let (result, nonce, card) = (&result, &nonce, card.as_bytes());
                    async move {
                        trishool_attest::check(
                            result,
                            nonce,
                            Some(card),
                            &self.cfg.release,
                            box_card.as_ref(),
                            self.cfg.cpu.as_ref(),
                            self.cfg.gpu.as_ref(),
                            now_ms(),
                        )
                        .await
                    }
                };
                match check(None).await {
                    // Keys from any other KMS (Phala today, others later): only the platform's card for this box, naming
                    // what was measured, lets it pass. Fetched only then.
                    Err(r) if r.code == "box_card_needed" => {
                        if id != server_id {
                            return Err(refused("box_card_wrong_box"));
                        }
                        let found = self.public_card("box-cards", "box_card", &id).await?;
                        let box_card = trishool_attest::check_box_card(
                            &found,
                            self.cfg.operator_key.as_deref(),
                            &id,
                            now_ms(),
                        )
                        .map_err(|r| refused(&r.code))?;
                        check(Some(box_card)).await.map_err(|r| refused(&r.code))?
                    }
                    other => other.map_err(|r| refused(&r.code))?,
                }
            })
        }
        .await;
        let checked = match checked {
            Ok(v) if v.trust.is_tee() => self.release_check(&v.facts).await.map(|()| v),
            other => other,
        };
        let verdict = match checked {
            Ok(v) => v,
            Err(e)
                if !self.cfg.enforce
                    && e.code.starts_with("box_proof_refused:")
                    && !passed_over(&e.code) =>
            {
                return self.not_enforced(model, &id, card, e);
            }
            Err(e) => return Err(e),
        };
        let Some(e2e_key) = verdict.e2e_key.clone() else {
            return Err(ProxyError::new(502, "card_has_no_e2e_key"));
        };
        let proven = ProvenBox {
            server_id: id,
            model: model.to_owned(),
            e2e_key,
            not_after_ms: verdict.not_after_ms.unwrap_or_default(),
            gpu_count: verdict.gpu_count,
            subject: verdict.subject,
            facts: verdict.facts,
            proven_at_ms: now_ms(),
            trust: verdict.trust,
            not_enforced: None,
        };
        let view = proven.to_view();
        tracing::info!(box_id = %proven.server_id, model = %proven.model, gpus = proven.gpu_count,
            trust = trust_word(proven.trust),
            compose_hash = view.compose_hash.as_deref().unwrap_or(""),
            os_image_hash = view.os_image_hash.as_deref().unwrap_or(""),
            release_id = view.release_id.as_deref().unwrap_or(""),
            card_expires_ms = proven.not_after_ms, "box proven");
        Ok(proven)
    }

    /// Enforcement off: the box failed its proof (`refusal`, already checked in full). Logged,
    /// and used anyway with the sealing key its card names. No key: still refused (nothing can
    /// be sealed).
    fn not_enforced(
        &self,
        model: &str,
        id: &str,
        card: &str,
        refusal: ProxyError,
    ) -> Result<ProvenBox, ProxyError> {
        let code = refusal
            .code
            .strip_prefix("box_proof_refused:")
            .unwrap_or(&refusal.code)
            .to_owned();
        let Some(e2e_key) = serde_json::from_str::<Value>(card)
            .ok()
            .and_then(|c| c.get("e2e_key").and_then(Value::as_str).map(str::to_owned))
        else {
            return Err(refusal);
        };
        tracing::warn!(box_id = %id, model = %model, code = %code,
            "PROOF NOT ENFORCED: box failed its proof; sending anyway (TRISHOOL_PROOF_ENFORCE=off, testing only)");
        Ok(ProvenBox {
            server_id: id.to_owned(),
            model: model.to_owned(),
            e2e_key,
            not_after_ms: 0,
            gpu_count: 0,
            subject: Value::Object(Map::new()),
            facts: Value::Object(Map::new()),
            proven_at_ms: now_ms(),
            trust: Trust::Tee,
            not_enforced: Some(code),
        })
    }

    /// The platform's signed card for a box (`operator-cards` or `box-cards`; public, no API key
    /// sent). Its signature is checked by the caller against the pinned key, never trusted here.
    async fn public_card(
        &self,
        route: &str,
        code: &str,
        server_id: &str,
    ) -> Result<Value, ProxyError> {
        let refused = |what: &str| ProxyError::new(502, format!("box_proof_refused:{code}_{what}"));
        if server_id.is_empty()
            || !server_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(refused("wrong_box"));
        }
        let answer = self
            .client
            .get(format!(
                "{}/v1/public/{route}/{server_id}",
                self.cfg.platform
            ))
            .timeout(OPERATOR_CARD_DEADLINE)
            .send()
            .await
            .map_err(|_| refused("unavailable"))?;
        match answer.status().as_u16() {
            200 => {}
            404 => return Err(refused("not_found")),
            _ => return Err(refused("unavailable")),
        }
        let body = answer.bytes().await.map_err(|_| refused("unavailable"))?;
        serde_json::from_slice::<Value>(&body).map_err(|_| refused("invalid"))
    }

    /// Route, prove, seal and send one request, within the 200 s cap and one retry.
    pub async fn send(
        self: &Arc<Self>,
        body: Map<String, Value>,
        hint: Vec<(String, String)>,
    ) -> Result<Sent, ProxyError> {
        // This request's newest proof verdict (each box it tried): what the panel shows after it.
        let proof = Mutex::new(None);
        let result =
            match tokio::time::timeout(SEND_DEADLINE, self.send_retrying(&body, &hint, &proof))
                .await
            {
                Ok(result) => result,
                Err(_) => Err(ProxyError::new(504, "sealed_send_timeout")),
            };
        match (
            &result,
            proof.into_inner().unwrap_or_else(|e| e.into_inner()),
        ) {
            // Served: the box it was sealed to, never a box passed over on the way.
            (Ok(sent), _) => match &sent.proven.not_enforced {
                // Testing mode: served, but the panel says the box failed its proof.
                Some(code) => self.note(&Err(ProxyError::new(
                    502,
                    format!("box_proof_refused:{code}"),
                ))),
                None => self.note(&Ok(sent.proven.clone())),
            },
            // Not served: the last proof it reached; none (gateway, no box) leaves the panel as is.
            (Err(_), Some(last)) => self.note(&last),
            (Err(_), None) => {}
        }
        result
    }

    async fn send_retrying(
        self: &Arc<Self>,
        body: &Map<String, Value>,
        hint: &[(String, String)],
        proof: &Mutex<Option<Result<ProvenBox, ProxyError>>>,
    ) -> Result<Sent, ProxyError> {
        // Two separate allowances: one resend per box that changed (N67: after a reload every
        // box's kept proof can be stale at once, and the resend may go to another stale box; a
        // box that still refuses after its new proof is returned as is, never looped), at most
        // BOX_TRIES of them; and one retry round.
        let (mut changed, mut retried, mut fresh) = (Vec::<Option<String>>::new(), false, false);
        // Boxes that refused with 409 sealed_box_unavailable: the retry round never sends to them
        // again (G35: a lone box that timed out got a second 20 s wait and a second failure).
        let mut refused: Vec<String> = vec![];
        let mut last: Option<ProxyError> = None;
        loop {
            match self
                .send_routed(body, hint, fresh, proof, &mut refused)
                .await
            {
                // The retry round found no box it hadn't already tried: the first answer stands.
                Err(e) if retried && e.code == NOTHING_NEW => {
                    return Err(last.take().unwrap_or(e));
                }
                Err(e)
                    if BOX_CHANGED.contains(&e.code.as_str())
                        && changed.len() < BOX_TRIES
                        && e.box_id.is_some()
                        && !changed.contains(&e.box_id) =>
                {
                    changed.push(e.box_id.clone());
                }
                Err(e)
                    if !retried
                        && (matches!(e.status, 409 | 502 | 503 | 504)
                            || e.code == "route_token_refused"
                            // A busy answer as 429 (accounts set to it, for OpenRouter): retried
                            // like the 503 it replaces.
                            || e.code == "no_capacity") =>
                {
                    retried = true;
                    if e.code == "no_capacity" {
                        tokio::time::sleep(BACK_OFF).await;
                    }
                    last = Some(e);
                }
                other => return other,
            }
            fresh = true;
        }
    }

    async fn send_routed(
        self: &Arc<Self>,
        body: &Map<String, Value>,
        hint: &[(String, String)],
        fresh: bool,
        proof: &Mutex<Option<Result<ProvenBox, ProxyError>>>,
        refused: &mut Vec<String>,
    ) -> Result<Sent, ProxyError> {
        let model = body
            .get("model")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let mut route = self.route(&model, hint, fresh).await?;
        let mut tried: Vec<String> = vec![];
        let mut seen: Vec<String> = refused.clone();
        let mut passed: Option<ProxyError> = None;
        let mut remembered: Option<ProxyError> = None;
        let mut failure = ProxyError::new(503, "no_sealed_box");
        // Only boxes this proxy may use count toward BOX_TRIES (N34): a box its box trust rules
        // out is passed over without using up a try, so [TEE, TEE, plain] still reaches the plain
        // box under non_tee_only.
        while !route.ids.is_empty() && tried.len() < BOX_TRIES {
            let id = route.ids.remove(0);
            if seen.contains(&id) {
                continue;
            }
            seen.push(id.clone());
            // F4: failed its proof under REFUSED_FOR ago: skipped without a proof, not a try.
            if let Some(e) = self.remembered(&id) {
                remembered = Some(e);
                continue;
            }
            match self.send_to(&model, &id, &route, body, hint, proof).await {
                Ok(sent) => return Ok(sent),
                // This proxy won't use this kind of box (box trust, or no operator key pinned):
                // nothing was sealed to it, so try the next box on the list.
                Err(e) if passed_over(&e.code) => passed = Some(e),
                // The box failed its proof: nothing was sealed to it, so the next box on the
                // gateway's list is tried (a canary on an unpublished release must not fail the
                // request while a proven box is next). Counts toward BOX_TRIES.
                Err(e) if e.code.starts_with("box_proof_refused:") => {
                    tried.push(id.clone());
                    failure = e;
                }
                Err(e) => {
                    tried.push(id.clone());
                    if e.code == "sealed_box_unavailable" {
                        refused.push(id.clone());
                    }
                    if e.code != "sealed_box_unavailable" {
                        self.forget_route(&model, hint);
                        return Err(e);
                    }
                    if e.route.is_empty() {
                        self.forget_route(&model, hint);
                    } else {
                        // The gateway's own list of boxes with room, and its token for that list.
                        route = Route {
                            ids: e
                                .route
                                .iter()
                                .filter(|b| !seen.contains(b))
                                .cloned()
                                .collect(),
                            token: e.token.clone(),
                            issued: Instant::now(),
                        };
                        self.keep_route(&model, hint, route.clone());
                    }
                    failure = e;
                }
            }
        }
        if tried.is_empty()
            && let Some(e) = remembered
        {
            // Every box on offer is remembered as refused: its refusal, with no proof call.
            *lock(proof) = Some(Err(e.clone()));
            return Err(e);
        }
        match passed {
            // Every box on offer was passed over: the setting's own clean 503 when the kind ruled
            // them out, else the refusal itself (box trust unknown, no operator key pinned).
            Some(p) if tried.is_empty() => {
                if ruled_out_by_kind(&p.code) {
                    Err(self.none_eligible(p))
                } else {
                    Err(p)
                }
            }
            None if tried.is_empty() && !refused.is_empty() => {
                Err(ProxyError::new(503, NOTHING_NEW))
            }
            _ => Err(failure),
        }
    }

    async fn send_to(
        self: &Arc<Self>,
        model: &str,
        server_id: &str,
        route: &Route,
        body: &Map<String, Value>,
        hint: &[(String, String)],
        proof: &Mutex<Option<Result<ProvenBox, ProxyError>>>,
    ) -> Result<Sent, ProxyError> {
        let proven = self.box_for(model, server_id).await;
        *lock(proof) = Some(proven.clone());
        let proven = proven?;
        let mut token = route.token.clone();
        if token.is_some() && route.issued.elapsed() > TOKEN_FRESH {
            // A slow proof: the token may lapse in flight. A fresh one, if the box is still offered.
            let renewed = self.route(model, hint, true).await?;
            if !renewed.ids.iter().any(|b| b == server_id) {
                return Err(ProxyError {
                    status: 409,
                    code: "sealed_box_unavailable".into(),
                    route: renewed.ids.into_boxed_slice(),
                    token: renewed.token,
                    box_id: None,
                    rate_limits: Box::default(),
                    gateway: None,
                });
            }
            token = renewed.token;
        }
        let sealed = seal::seal_request(&proven.e2e_key, body)
            .map_err(|e| ProxyError::new(400, format!("invalid_request:{}", e.0)))?;
        let mut req = self
            .auth(
                self.client
                    .post(format!("{}/v1/e2e/chat/completions", self.cfg.gateway)),
            )
            .header("X-Trishool-Box", &proven.server_id);
        if let Some(t) = &token {
            req = req.header(ROUTE_TOKEN_HEADER, t);
        }
        for (k, v) in hint {
            req = req.header(k, v);
        }
        let response = req
            .json(&serde_json::json!({ "blob": sealed.blob_b64(), "headers": sealed.headers }))
            .send()
            .await
            .map_err(|_| {
                self.forget_route(model, hint);
                ProxyError::new(502, "upstream_unreachable")
            })?;
        let status = response.status().as_u16();
        if status != 200 {
            let route: Vec<String> = response
                .headers()
                .get("X-Trishool-Route")
                .and_then(|v| v.to_str().ok())
                .map(|v| {
                    v.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default();
            let token = response
                .headers()
                .get(ROUTE_TOKEN_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let rate_limits = rate_limit_headers(response.headers());
            let body = response.bytes().await.unwrap_or_default();
            if status == 401 {
                return Err(gateway_error(status, &body).with_rate_limits(rate_limits));
            }
            let code = code_of(status, &body);
            if BOX_CHANGED.contains(&code.as_str()) {
                // The box changed: prove it again. Busy or gone is not a change.
                self.forget_box(server_id);
            }
            if code == "route_token_refused" {
                self.forget_route(model, hint);
            }
            let box_id = BOX_CHANGED
                .contains(&code.as_str())
                .then(|| server_id.to_owned());
            return Err(ProxyError {
                status,
                code,
                route: route.into_boxed_slice(),
                token,
                box_id,
                rate_limits: rate_limits.into_boxed_slice(),
                gateway: gateway_body(status, &body),
            });
        }
        if proven.not_enforced.is_some() {
            self.not_enforced_sends
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        Ok(Sent {
            proven,
            sealed,
            response,
            idle: self.deadlines().answer_idle,
        })
    }
}

/// The events inside one hub `chunk` line: bare JSON objects one a line, or `data: {...}` lines.
pub fn events(data: &str) -> Vec<Value> {
    data.lines()
        .filter_map(|raw| {
            let line = raw.trim();
            let line = line.strip_prefix("data:").unwrap_or(line).trim();
            line.starts_with('{')
                .then(|| serde_json::from_str(line).ok())
                .flatten()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A gateway refusal whose `param` or `type` can't be passed on keeps its code and message,
    /// with that field null, instead of being replaced by the proxy's plain words.
    #[test]
    fn an_odd_param_or_type_becomes_null_not_plain_words() {
        use serde_json::json;
        let long = "p".repeat(200);
        for odd in [
            json!(""),
            json!(long),
            json!(3),
            json!({"a": 1}),
            json!("a\nb"),
        ] {
            let body = json!({"error": {"code": "invalid_request", "message": "bad field",
                "type": "invalid_request_error", "param": odd}});
            let kept = gateway_body(400, body.to_string().as_bytes()).expect("kept");
            assert_eq!(kept["code"], "invalid_request");
            assert_eq!(kept["message"], "bad field");
            assert_eq!(kept["param"], Value::Null);
            assert_eq!(kept["type"], "invalid_request_error");
        }
        let body =
            json!({"error": {"code": "c", "message": "m", "type": "", "param": "messages[0]"}});
        let kept = gateway_body(429, body.to_string().as_bytes()).expect("kept");
        assert_eq!(kept["type"], "rate_limit_error");
        assert_eq!(kept["param"], "messages[0]");
    }

    #[test]
    fn a_gateway_refusal_always_carries_type_and_param() {
        use serde_json::json;
        let body = json!({"error": {"code": "c", "message": "m"}});
        let kept = gateway_body(400, body.to_string().as_bytes()).expect("kept");
        assert_eq!(kept["param"], Value::Null);
        assert_eq!(kept["type"], "invalid_request_error");
    }

    #[test]
    fn the_release_rule_matches_trishool_verify() {
        use serde_json::json;
        let c = "ab".repeat(32);
        let os = |b: &str| json!({"mrtd": b.repeat(48), "rtmr0": b.repeat(48), "rtmr1": b.repeat(48), "rtmr2": b.repeat(48)});
        let entry = |state: &str, b: Option<&str>| {
            let mut e = json!({"compose_hash": format!("0x{}", c.to_uppercase()), "state": state,
                "retired_at": if state == "retired" { json!("2026-12-22T00:00:00Z") } else { Value::Null }});
            if let Some(b) = b {
                for (k, v) in os(b).as_object().unwrap() {
                    e[k] = v.clone();
                }
            }
            e
        };
        let mine = os("0e");
        let live = entry("live", Some("0e"));
        assert_eq!(
            release_listed(std::slice::from_ref(&live), &c, &mine),
            Ok(())
        );
        assert_eq!(
            release_listed(&[entry("upcoming", Some("0e"))], &c, &mine),
            Ok(())
        );
        assert_eq!(
            release_listed(std::slice::from_ref(&live), &c, &os("0f")),
            Err("release_os_mismatch")
        );
        let mut one_off = mine.clone();
        one_off["rtmr2"] = json!("11".repeat(48));
        assert_eq!(
            release_listed(std::slice::from_ref(&live), &c, &one_off),
            Err("release_os_mismatch")
        );
        assert_eq!(
            release_listed(std::slice::from_ref(&live), &c, &json!({})),
            Err("release_os_mismatch")
        );
        assert_eq!(
            release_listed(&[entry("upcoming", None)], &c, &mine),
            Err("release_os_not_published")
        );
        assert_eq!(
            release_listed(&[entry("retired", Some("0e"))], &c, &mine),
            Err("release_retired")
        );
        assert_eq!(
            release_listed(&[entry("retired", Some("0e")), live.clone()], &c, &mine),
            Ok(())
        );
        assert_eq!(
            release_listed(&[entry("live", Some("0f")), live.clone()], &c, &mine),
            Ok(()),
            "any current entry"
        );
        assert_eq!(
            release_listed(std::slice::from_ref(&live), &"cd".repeat(32), &mine),
            Err("release_not_published")
        );
        assert_eq!(
            release_listed(std::slice::from_ref(&live), "", &mine),
            Err("release_not_published")
        );
        assert_eq!(release_listed(&[], &c, &mine), Err("release_not_published"));
    }

    #[test]
    fn only_short_printable_rate_limit_headers_are_passed_on() {
        use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
        let mut h = HeaderMap::new();
        let mut put = |k: &str, v: &[u8]| {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_bytes(v).unwrap(),
            );
        };
        put("X-RateLimit-Remaining-Requests", b"59");
        put("Retry-After", b"7");
        put("x-ratelimit-reset-tokens", "1m\u{e9}".as_bytes());
        put("x-ratelimit-limit-tokens", "9".repeat(129).as_bytes());
        put("x-ratelimit-limit-requests", b"");
        put("set-cookie", b"a=b");
        put("x-receipt-id", b"rcpt-1");
        put("ratelimit-limit", b"60");
        let got = rate_limit_headers(&h);
        assert_eq!(
            got,
            vec![
                ("x-ratelimit-remaining-requests".to_owned(), "59".to_owned()),
                ("retry-after".to_owned(), "7".to_owned()),
            ]
        );

        let mut many = HeaderMap::new();
        for i in 0..40 {
            many.insert(
                HeaderName::from_bytes(format!("x-ratelimit-n{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("1"),
            );
        }
        assert_eq!(rate_limit_headers(&many).len(), RATE_LIMIT_HEADERS_MAX);
    }

    #[test]
    fn short_names_match_the_website() {
        assert_eq!(short_box("01938a4e-7c2b-9f10"), "bx-9f10");
    }

    #[test]
    fn hub_chunk_events_parse_both_shapes() {
        let got = events("{\"e2e\":\"a\"}\ndata: {\"e2e\":\"b\"}\n\n: ping\n");
        assert_eq!(got.len(), 2);
    }
}
