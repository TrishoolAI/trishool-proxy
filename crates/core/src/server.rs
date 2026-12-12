//! The Local API: an OpenAI-compatible endpoint on this machine (and an Anthropic Messages one
//! for Claude Code).
//!
//! Guards, in order, on every request:
//! 1. `Host` must be `127.0.0.1:<port>`, `localhost:<port>`, `[::1]:<port>` or an allowed client
//!    host (DNS-rebinding guard).
//! 2. A browser `Origin` header is refused (blocks a web page from calling localhost).
//! 3. `Authorization: Bearer <local token>` (or `x-api-key` for Anthropic clients) must match a
//!    local token; the token names the agent for the usage log. Else 401.
//! 4. Inference needs verified protection; else 503 `not_protected`.
//!
//! Endpoints: `POST /v1/chat/completions` (sealed), `POST /v1/messages` (Anthropic, sealed),
//! `POST /v1/messages/count_tokens` (estimate), `GET /v1/models`, `GET /health`. Anything else
//! is 404 and never forwarded. The real API key never leaves the proxy; prompts, answers and
//! keys are never logged.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{Stream, StreamExt};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::anthropic;
use crate::engine::{self, Engine, ProvenBox, ProxyError};
use crate::seal::SealedRequest;
use crate::service::Inner;
use crate::types::{Protection, UsageRecord};
use crate::usage::now_ms;

/// Clients that omit `max_tokens` get this (the box needs it to hold credit).
pub const DEFAULT_MAX_TOKENS: i64 = 4096;
const BODY_LIMIT: usize = 32 * 1024 * 1024;

pub type AppState = Arc<Inner>;

/// The agent a request's token belongs to, put in by the auth guard.
#[derive(Clone, Debug)]
pub struct Agent(pub String);

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/chat/completions", post(chat))
        .route("/v1/messages", post(messages))
        .route("/v1/messages/count_tokens", post(count_tokens))
        .route("/v1/models", get(models))
        .layer(middleware::from_fn_with_state(state.clone(), guard))
        .route("/health", get(health))
        .layer(middleware::from_fn_with_state(state.clone(), host_guard))
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .fallback(|| async { error(404, "not_found") })
        .with_state(state)
}

pub fn error(status: u16, code: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    (
        status,
        axum::Json(json!({ "error": { "code": code, "message": plain(code) } })),
    )
        .into_response()
}

/// A plain-words line for each code a client may show.
pub fn plain(code: &str) -> String {
    let base = code.split(':').next().unwrap_or(code);
    match base {
        "unauthorized" => "Missing or wrong local token. Copy it from Trishool Proxy (Local API).",
        "not_protected" => {
            "Protection is off or a check failed. Turn on protection in Trishool Proxy."
        }
        "forbidden_origin" => "Browser pages can't call the local proxy.",
        "forbidden_host" => {
            "This Host isn't allowed. Use 127.0.0.1 or add it under Local API settings."
        }
        "sealed_box_unavailable" => "The chosen box is gone or full.",
        "route_token_refused" => "The gateway refused the route pass twice. Try again in a moment.",
        "no_capacity" => "Every box for this model is busy. Try again in a moment.",
        "attest_timeout" => "The box took too long to prove itself.",
        "no_sealed_box" => "No sealed box would take the request.",
        "no_tee_box" => {
            "No TEE box is free for this model, and TEE only is on, so nothing was sent."
        }
        "no_non_tee_box" => {
            "No non-TEE (operator-attested) box is free for this model, and non-TEE only is on, so nothing was sent."
        }
        "upstream_unreachable" => "The Trishool gateway can't be reached.",
        "sealed_send_timeout" => "The request took longer than 100 seconds.",
        "box_proof_refused" => "A box failed its proof, so nothing was sent to it.",
        "receipt_failed" => "The answer's signed receipt didn't check out, so it was held back.",
        "no_sealed_answer" => "The box's answer wasn't a single sealed answer.",
        "sealed_stream_broken" => "The sealed answer stream broke or arrived out of order.",
        "invalid_request" => "The request body isn't a valid chat request.",
        _ => "The request failed.",
    }
    .to_owned()
}

fn proxy_error(e: &ProxyError) -> Response {
    error(e.status, &e.code)
}

fn host_allowed(state: &Inner, host: &str) -> bool {
    let settings = state.settings();
    let port = settings.port;
    let host = host.to_ascii_lowercase();
    let loopback = [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ];
    if loopback.contains(&host) {
        return true;
    }
    settings.client_hosts.iter().any(|allowed| {
        let allowed = allowed.to_ascii_lowercase();
        host == allowed || host == format!("{allowed}:{port}")
    })
}

async fn host_guard(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !host_allowed(&state, host) {
        return error(421, "forbidden_host");
    }
    if req.headers().contains_key(header::ORIGIN) {
        return error(403, "forbidden_origin");
    }
    next.run(req).await
}

fn presented_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        && let Some(t) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
    {
        return Some(t.trim().to_owned());
    }
    headers
        .get("x-api-key")
        .and_then(|v| v.to_str().ok())
        .map(|t| t.trim().to_owned())
}

async fn guard(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    let Some(agent) =
        presented_token(req.headers()).and_then(|t| state.secrets.agent_for_token(&t))
    else {
        return error(401, "unauthorized");
    };
    req.extensions_mut().insert(Agent(agent));
    next.run(req).await
}

async fn health(State(state): State<AppState>) -> Response {
    let protection = state.protection();
    axum::Json(json!({
        "ok": true,
        "protected": protection == Protection::Protected,
        "protection": protection,
        "version": crate::VERSION,
    }))
    .into_response()
}

async fn models(State(state): State<AppState>) -> Response {
    match state.models(false).await {
        Ok(list) => axum::Json(json!({
            "object": "list",
            "data": list.iter().map(|m| json!({"id": m.id, "object": "model", "owned_by": "trishool"})).collect::<Vec<_>>(),
        }))
        .into_response(),
        Err(p) => error(502, &p.code),
    }
}

fn parse_body(bytes: &[u8]) -> Result<Map<String, Value>, Response> {
    let text = std::str::from_utf8(bytes).map_err(|_| error(400, "invalid_request"))?;
    let fixed = crate::pyjson::fix_lone_surrogates(text);
    match serde_json::from_str::<Value>(&fixed) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(error(400, "invalid_request")),
    }
}

fn engine_or_refuse(state: &Inner) -> Result<Arc<Engine>, Response> {
    if state.protection() != Protection::Protected {
        return Err(error(503, "not_protected"));
    }
    state.engine().ok_or_else(|| error(503, "not_protected"))
}

/// One piece of a sealed answer on its way to the client.
#[derive(Debug, Clone)]
pub enum Piece {
    Text(String),
    Usage(Value),
    /// The stream ended with this code (already logged).
    Failed(String),
    /// The proxy's own receipt check, after the last answer byte (or after `Failed`, as "none"
    /// with the code as the failed step). Sent as one SSE comment line on the OpenAI route.
    Check {
        status: String,
        failed_step: Option<String>,
        steps: Value,
    },
}

/// The gateway's receipt id header, passed through to the client on every answer.
pub const RECEIPT_ID_HEADER: &str = "x-receipt-id";

/// The comment line that ends a stream: `: trishool-receipt-check {json}\n\n`.
pub const RECEIPT_CHECK_PREFIX: &str = ": trishool-receipt-check ";

/// The gateway's `x-receipt-id`, read before the answer body is consumed. Kept only when it looks
/// like an id (at most 128 of `A-Z a-z 0-9 _ -`); anything else is dropped, never stored.
fn receipt_id_of(sent: &engine::Sent) -> Option<String> {
    sent.response
        .headers()
        .get(RECEIPT_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|id| is_receipt_id(id))
        .map(str::to_owned)
}

pub fn is_receipt_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn with_receipt_id(mut r: Response, receipt_id: Option<&str>) -> Response {
    if let Some(v) = receipt_id.and_then(|id| header::HeaderValue::from_str(id).ok()) {
        r.headers_mut().insert(RECEIPT_ID_HEADER, v);
    }
    r
}

/// The receipt-check comment: what this proxy found, and the SHA-256 (hex) of every SSE byte it
/// sent before this line (through `data: [DONE]\n\n`, or through the error event).
pub fn receipt_check_line(
    receipt_id: Option<&str>,
    status: &str,
    failed_step: Option<&str>,
    steps: &Value,
    stream_sha256: &str,
) -> Bytes {
    let check = json!({
        "receipt_id": receipt_id,
        "verified": status == "verified",
        "status": status,
        "failed_step": failed_step,
        "stream_sha256": stream_sha256,
        "steps": steps,
    });
    Bytes::from(format!("{RECEIPT_CHECK_PREFIX}{check}\n\n"))
}

struct Started {
    id: String,
    agent: String,
    model: String,
    stream: bool,
    at: Instant,
    at_ms: u64,
    /// The gateway's receipt id, once the answer's headers named one.
    receipt_id: Option<String>,
}

impl Started {
    fn record(
        &self,
        state: &Inner,
        proven: Option<&ProvenBox>,
        usage: Option<&Value>,
        error: Option<&str>,
        receipt: (&str, Option<String>),
    ) {
        let n = |k: &str| {
            usage
                .and_then(|u| u.get(k))
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        state.usage.record(UsageRecord {
            id: self.id.clone(),
            at_ms: self.at_ms,
            agent: self.agent.clone(),
            model: self.model.clone(),
            box_id: proven.map(|p| p.server_id.clone()).unwrap_or_default(),
            stream: self.stream,
            prompt_tokens: n("prompt_tokens"),
            completion_tokens: n("completion_tokens"),
            latency_ms: self.at.elapsed().as_millis() as u64,
            status: if error.is_some() {
                "error".into()
            } else {
                "ok".into()
            },
            error_code: error.map(str::to_owned),
            receipt: receipt.0.to_owned(),
            receipt_failed_step: receipt.1,
            trust: proven.map(|p| crate::engine::trust_word(p.trust).to_owned()),
            receipt_id: self.receipt_id.clone(),
        });
        state.bump();
        tracing::info!(id = %self.id, agent = %self.agent, model = %self.model,
            box_id = %proven.map(|p| p.server_id.as_str()).unwrap_or(""), error = ?error,
            receipt = receipt.0, ms = self.at.elapsed().as_millis() as u64, "request");
    }
}

fn request_id() -> String {
    let mut raw = [0u8; 12];
    let _ = getrandom::fill(&mut raw);
    format!("req-{}", hex::encode(raw))
}

/// Prepares and sends a chat body: defaults, hint, route, proof, seal.
async fn send_chat(
    state: &Inner,
    engine: &Arc<Engine>,
    mut body: Map<String, Value>,
    conversation: Option<&str>,
) -> Result<engine::Sent, ProxyError> {
    if !body.get("model").is_some_and(Value::is_string) {
        return Err(ProxyError::new(400, "invalid_request:model"));
    }
    if body.get("max_tokens").is_none() && body.get("max_completion_tokens").is_none() {
        body.insert("max_tokens".into(), json!(DEFAULT_MAX_TOKENS));
    }
    if let Some(salt) = state.secrets.get().cache_salt {
        body.entry("cache_salt").or_insert(Value::String(salt));
    }
    let hint = engine.hint_headers(&mut body, conversation);
    engine.send(body, hint).await
}

/// The hub's NDJSON lines from the gateway's answer.
fn lines(response: reqwest::Response) -> impl Stream<Item = Result<Value, String>> {
    async_stream::stream! {
        let mut buf: Vec<u8> = Vec::new();
        let mut bytes = response.bytes_stream();
        while let Some(chunk) = bytes.next().await {
            let Ok(chunk) = chunk else { yield Err("upstream_failed".to_owned()); return; };
            buf.extend_from_slice(&chunk);
            while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                let line = String::from_utf8_lossy(&line);
                if line.trim().is_empty() { continue; }
                match serde_json::from_str::<Value>(line.trim()) {
                    Ok(v) => yield Ok(v),
                    Err(_) => { yield Err("bad_upstream_line".to_owned()); return; }
                }
            }
        }
        let rest = String::from_utf8_lossy(&buf);
        if !rest.trim().is_empty() {
            match serde_json::from_str::<Value>(rest.trim()) {
                Ok(v) => yield Ok(v),
                Err(_) => yield Err("bad_upstream_line".to_owned()),
            }
        }
    }
}

/// The receipt step added when the receipt's `served.trust` / `served.tee` disagree with how this
/// proxy proved the box. A non-TEE box never passes as TEE, and the other way round.
pub const TRUST_MISMATCH_STEP: &str = "receipt_trust_mismatch";
/// The CPU part of `served.tee` names another TEE than the `tee_variant` this proxy proved
/// (legacy `tdx` matches any variant ending in `tdx`).
pub const TEE_MISMATCH_STEP: &str = "receipt_tee_mismatch";
/// `served.tee` claims a GPU (`+…`), but the box this proxy proved has no GPU.
pub const GPU_UNPROVEN_STEP: &str = "receipt_gpu_unproven";
/// `served.tee` claims no GPU, but the box this proxy proved has GPUs.
pub const GPU_HIDDEN_STEP: &str = "receipt_gpu_hidden";

/// `true` for any step that says the receipt describes another box than the one proved.
pub fn is_box_mismatch_step(step: &str) -> bool {
    [
        TRUST_MISMATCH_STEP,
        TEE_MISMATCH_STEP,
        GPU_UNPROVEN_STEP,
        GPU_HIDDEN_STEP,
    ]
    .contains(&step)
}

/// Why a receipt disagrees with the box this proxy proved: the step that fails, and its words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Mismatch {
    pub step: &'static str,
    pub why: String,
}

impl Mismatch {
    fn new(step: &'static str, why: impl Into<String>) -> Self {
        Self {
            step,
            why: why.into(),
        }
    }
}

/// The proven box has GPUs: a GPU count above 0, or any GPU proof (`boot_record`, `nras`, …).
fn gpus_proven(facts: &Value) -> bool {
    let count = |k: &str| facts.get(k).and_then(Value::as_u64).unwrap_or(0);
    let proof = facts.get("gpu_proof").and_then(Value::as_str);
    count("gpu_count") > 0 || count("gpus") > 0 || proof.is_some_and(|p| p != "none")
}

/// The CPU part of `served.tee` names the proven variant: equal, or legacy `tdx` for any
/// variant ending in `tdx`.
fn cpu_matches(cpu: &str, proven: &str) -> bool {
    cpu == proven || (cpu == "tdx" && proven.ends_with("tdx"))
}

/// Why the receipt's claimed box disagrees with the proof, if it does. `facts` are the facts this
/// proxy proved for the box (`cpu_tee`, `gpus`, `gpu_count`, `gpu_proof`).
/// - An operator-proven box must sign `trust` "operator_attested" and `tee` "none" (missing or
///   unknown = mismatch); nothing else is checked for it.
/// - A TEE-proven box must not sign either. If it signs a `tee` label `<cpu>` or `<cpu>+<gpu>`:
///   `<cpu>` must match the proven `tee_variant` (a proof with no variant fails closed); `+` (a
///   GPU claim) needs proven GPUs; no `+` while GPUs were proven fails too.
/// - A receipt with no `served.tee` (v1, older boxes) is left as it was for a TEE box.
pub(crate) fn receipt_trust_mismatch(
    proven: trishool_attest::Trust,
    facts: &Value,
    receipt: &Value,
) -> Option<Mismatch> {
    let served = |k: &str| {
        receipt
            .pointer(&format!("/served/{k}"))
            .and_then(Value::as_str)
    };
    let (tee, trust) = (served("tee"), served("trust"));
    if !proven.is_tee() {
        return (trust != Some("operator_attested") || tee != Some("none")).then(|| {
            Mismatch::new(
                TRUST_MISMATCH_STEP,
                "The receipt doesn't say operator-attested with no TEE, but the app proved an operator-attested box.",
            )
        });
    }
    if trust == Some("operator_attested") || tee == Some("none") {
        return Some(Mismatch::new(
            TRUST_MISMATCH_STEP,
            "The receipt says an operator-attested box (no TEE) answered, but the app proved secure hardware.",
        ));
    }
    let tee = tee?;
    let (cpu, claims_gpu) = match tee.split_once('+') {
        Some((cpu, _)) => (cpu, true),
        None => (tee, false),
    };
    let variant = facts
        .get("cpu_tee")
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty() && *v != "none");
    match variant {
        Some(v) if cpu_matches(cpu, v) => {}
        Some(v) => {
            return Some(Mismatch::new(
                TEE_MISMATCH_STEP,
                format!("The receipt names TEE \"{cpu}\", but the app proved \"{v}\"."),
            ));
        }
        None => {
            return Some(Mismatch::new(
                TEE_MISMATCH_STEP,
                format!(
                    "The receipt names TEE \"{cpu}\", but the app's proof names no TEE variant."
                ),
            ));
        }
    }
    match (claims_gpu, gpus_proven(facts)) {
        (true, false) => Some(Mismatch::new(
            GPU_UNPROVEN_STEP,
            "The receipt claims a GPU, but the box proved none.",
        )),
        (false, true) => Some(Mismatch::new(
            GPU_HIDDEN_STEP,
            "The receipt hides the box's GPUs.",
        )),
        _ => None,
    }
}

/// Adds a failed step when the receipt's claimed box disagrees with the proof (an earlier failure
/// stays the first one).
pub(crate) fn with_trust_check(
    mut steps: Vec<trishool_receipts::StepResult>,
    proven: trishool_attest::Trust,
    facts: &Value,
    receipt: &Value,
) -> Vec<trishool_receipts::StepResult> {
    if let Some(m) = receipt_trust_mismatch(proven, facts, receipt) {
        let status = if steps.iter().any(|s| s.status == "failed") {
            "not_run"
        } else {
            "failed"
        };
        steps.push(trishool_receipts::StepResult {
            step: m.step.into(),
            title: "Same kind of box as the one proved".into(),
            status: status.into(),
            detail: if status == "failed" {
                m.why
            } else {
                "Not checked: an earlier check failed.".into()
            },
        });
    }
    steps
}

/// A receipt check: ("verified"|"failed"|"none", first failed step, steps JSON).
type Checked = (String, Option<String>, Value);

/// N46: a box that moved to another release since it was proven fails `release` against the old
/// card, though nothing is wrong. Only then: prove the box once more and check the same receipt
/// against the fresh card (every step again). The prompt is never sent twice; any other failure,
/// a proof that fails, or a fresh card that still disagrees keeps the receipt failed.
async fn with_fresh_card<C, CF, P, PF>(
    proven: ProvenBox,
    check: C,
    prove_again: P,
) -> (ProvenBox, Checked)
where
    C: Fn(ProvenBox) -> CF,
    CF: std::future::Future<Output = Checked>,
    P: FnOnce(&ProvenBox) -> PF,
    PF: std::future::Future<Output = Result<ProvenBox, ProxyError>>,
{
    let first = check(proven.clone()).await;
    if first.1.as_deref() != Some("release") {
        return (proven, first);
    }
    match prove_again(&proven).await {
        Ok(fresh) => {
            let again = check(fresh.clone()).await;
            tracing::info!(
                verdict = again.0.as_str(),
                "box proven again after a release change"
            );
            (fresh, again)
        }
        Err(_) => (proven, first),
    }
}

/// Drops the box's card and proves it again (shared with any request proving it at the same time).
async fn prove_again(
    engine: &Arc<Engine>,
    model: String,
    server_id: String,
) -> Result<ProvenBox, ProxyError> {
    engine.forget_box(&server_id);
    engine.box_for(&model, &server_id).await
}

/// Checks the receipt and returns ("verified"|"failed"|"none", first failed step, steps JSON).
async fn check_receipt(
    engine: &Engine,
    proven: &ProvenBox,
    sealed: &SealedRequest,
    receipt: Option<&Value>,
    answer: Value,
) -> (String, Option<String>, Value) {
    let Some(receipt) = receipt.filter(|r| !r.is_null()) else {
        return ("none".into(), Some("receipt_missing".into()), json!([]));
    };
    let v2 = trishool_receipts::is_v2(receipt);
    let attestation_id = if v2 {
        receipt.pointer("/box/attestation_id")
    } else {
        receipt.get("attestation_id")
    }
    .and_then(Value::as_str);
    let attested = match attestation_id {
        Some(id) => engine.attested(id).await,
        None => None,
    };
    let sent = trishool_receipts::Sent {
        request_blob_b64: Some(sealed.blob_b64()),
        plaintext: Some(sealed.plaintext.clone()),
        response_key: Some(sealed.response_public_bytes()),
        answer: Some(answer),
    };
    let steps = trishool_receipts::check_for_customer_with_compose(
        receipt,
        attested.as_ref(),
        &proven.subject,
        &proven.server_id,
        Some(&sent),
        &engine.allowed_compose(),
    );
    let steps = with_trust_check(steps, proven.trust, &proven.facts, receipt);
    let failed = steps
        .iter()
        .find(|s| s.status == "failed")
        .map(|s| s.step.clone());
    let verdict = if trishool_receipts::is_verified(&steps) {
        "verified"
    } else {
        "failed"
    };
    (
        verdict.into(),
        failed,
        serde_json::to_value(&steps).unwrap_or_default(),
    )
}

/// A whole (non-stream) answer: exactly one sealed event, opened, receipt checked.
async fn whole(
    state: &AppState,
    engine: &Arc<Engine>,
    started: &Started,
    sent: engine::Sent,
) -> Result<(Value, String), ProxyError> {
    let engine::Sent {
        proven,
        sealed,
        response,
    } = sent;
    let mut sealed_events = vec![];
    let mut receipt = None;
    let mut upstream = Box::pin(lines(response));
    while let Some(line) = upstream.next().await {
        let line = line.map_err(|c| ProxyError::new(502, c))?;
        match line.get("type").and_then(Value::as_str) {
            Some("chunk") => sealed_events.extend(
                engine::events(line.get("data").and_then(Value::as_str).unwrap_or_default())
                    .into_iter()
                    .filter(|e| e.get("e2e").is_some()),
            ),
            Some("done") => receipt = line.get("receipt").cloned(),
            Some("failed") => {
                let code = line
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or("failed")
                    .to_owned();
                started.record(state, Some(&proven), None, Some(&code), ("none", None));
                return Err(ProxyError::new(502, code));
            }
            _ => {}
        }
    }
    if sealed_events.len() != 1 {
        started.record(
            state,
            Some(&proven),
            None,
            Some("no_sealed_answer"),
            ("none", None),
        );
        return Err(ProxyError::new(502, "no_sealed_answer"));
    }
    let opened = sealed.open_answer(&sealed_events[0]).map_err(|_| {
        started.record(
            state,
            Some(&proven),
            None,
            Some("e2e_open_failed"),
            ("none", None),
        );
        ProxyError::new(502, "answer_does_not_open")
    })?;
    let (proven, (verdict, failed, steps)) = with_fresh_card(
        proven,
        |card| {
            let (sealed, receipt, opened) = (&sealed, receipt.as_ref(), opened.clone());
            async move { check_receipt(engine, &card, sealed, receipt, opened).await }
        },
        |stale| prove_again(engine, stale.model.clone(), stale.server_id.clone()),
    )
    .await;
    if let Some(r) = &receipt {
        state.usage.keep_receipt(&started.id, r, &steps);
    }
    let strict = state.settings().strict_receipts;
    let failed_receipt = verdict != "verified";
    started.record(
        state,
        Some(&proven),
        opened.get("usage"),
        failed_receipt
            .then_some("receipt_failed")
            .filter(|_| strict),
        (&verdict, failed.clone()),
    );
    if failed_receipt {
        engine.forget_box(&proven.server_id);
        state.notice_receipt_failed(&proven, failed.as_deref());
        if strict {
            return Err(ProxyError::new(
                502,
                format!("receipt_failed:{}", failed.unwrap_or_default()),
            ));
        }
    }
    let mut answer = opened;
    if let Some(obj) = answer.as_object_mut() {
        obj.insert("trishool_receipt".into(), receipt.unwrap_or(Value::Null));
        obj.insert("trishool_receipt_check".into(), steps);
        obj.insert(
            "trishool_request_id".into(),
            Value::String(started.id.clone()),
        );
    }
    Ok((answer, verdict))
}

/// A streamed answer, piece by piece; the receipt is checked at the end (after delivery).
fn stream_pieces(
    state: AppState,
    engine: Arc<Engine>,
    started: Started,
    sent: engine::Sent,
) -> impl Stream<Item = Piece> {
    async_stream::stream! {
        let engine::Sent { proven, sealed, response } = sent;
        let mut opener = sealed.stream_opener();
        let mut text = String::new();
        let mut receipt = None;
        let mut upstream = Box::pin(lines(response));
        let mut failure: Option<String> = None;
        'outer: while let Some(line) = upstream.next().await {
            let line = match line { Ok(l) => l, Err(c) => { failure = Some(c); break } };
            match line.get("type").and_then(Value::as_str) {
                Some("chunk") => {
                    for event in engine::events(line.get("data").and_then(Value::as_str).unwrap_or_default()) {
                        match opener.feed(&event) {
                            Ok(Some(piece)) => { text.push_str(&piece); yield Piece::Text(piece); }
                            Ok(None) => {}
                            Err(_) => { failure = Some("sealed_stream_broken".into()); break 'outer; }
                        }
                    }
                }
                Some("done") => receipt = line.get("receipt").cloned(),
                Some("failed") => {
                    failure = Some(line.get("code").and_then(Value::as_str).unwrap_or("failed").to_owned());
                    break;
                }
                _ => {}
            }
        }
        if failure.is_none() && !opener.done {
            // A stream that ends before its sealed [DONE] is an error, never a whole answer.
            failure = Some("sealed_stream_broken".into());
        }
        if let Some(code) = failure {
            started.record(&state, Some(&proven), None, Some(&code), ("none", None));
            yield Piece::Failed(code.clone());
            yield Piece::Check { status: "none".into(), failed_step: Some(code), steps: json!([]) };
            return;
        }
        let usage = opener.usage.clone();
        // The check runs as its own task, started before [DONE]: a client that hangs up at
        // [DONE] (OpenAI SDKs stop reading there) still gets its receipt checked and recorded.
        let answer = json!({"choices": [{"message": {"content": text}}]});
        let check = tokio::spawn(check_and_record(state, engine, started, proven, sealed, receipt, usage.clone(), answer));
        if let Some(u) = usage { yield Piece::Usage(u); }
        yield match check.await {
            Ok((status, failed_step, steps)) => Piece::Check { status, failed_step, steps },
            Err(_) => Piece::Check { status: "none".into(), failed_step: Some("receipt_check_crashed".into()), steps: json!([]) },
        };
    }
}

/// The end of a stream's receipt check: checked, kept, acted on and recorded.
#[allow(clippy::too_many_arguments)]
async fn check_and_record(
    state: AppState,
    engine: Arc<Engine>,
    started: Started,
    proven: ProvenBox,
    sealed: SealedRequest,
    receipt: Option<Value>,
    usage: Option<Value>,
    answer: Value,
) -> (String, Option<String>, Value) {
    // N46: a box that moved release is proven again and the receipt checked on the fresh card.
    let (proven, (verdict, failed, steps)) = with_fresh_card(
        proven,
        |card| {
            let (engine, sealed, receipt, answer) =
                (&engine, &sealed, receipt.as_ref(), answer.clone());
            async move { check_receipt(engine, &card, sealed, receipt, answer).await }
        },
        |stale| prove_again(&engine, stale.model.clone(), stale.server_id.clone()),
    )
    .await;
    if let Some(r) = &receipt {
        state.usage.keep_receipt(&started.id, r, &steps);
    }
    if verdict != "verified" {
        // Already delivered: alert, stop using this box, prove again next time.
        engine.forget_box(&proven.server_id);
        state.notice_receipt_failed(&proven, failed.as_deref());
    }
    started.record(
        &state,
        Some(&proven),
        usage.as_ref(),
        None,
        (&verdict, failed.clone()),
    );
    (verdict, failed, steps)
}

fn sse(value: &Value) -> Bytes {
    Bytes::from(format!("data: {value}\n\n"))
}

async fn chat(
    State(state): State<AppState>,
    axum::Extension(Agent(agent)): axum::Extension<Agent>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let engine = match engine_or_refuse(&state) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let body = match parse_body(&bytes) {
        Ok(b) => b,
        Err(r) => return r,
    };
    let stream = body.get("stream") == Some(&Value::Bool(true));
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut started = Started {
        id: request_id(),
        agent,
        model: model.clone(),
        stream,
        at: Instant::now(),
        at_ms: now_ms(),
        receipt_id: None,
    };
    let conversation = headers
        .get("x-trishool-conversation-id")
        .and_then(|v| v.to_str().ok());
    let sent = match send_chat(&state, &engine, body, conversation).await {
        Ok(s) => s,
        Err(e) => {
            started.record(&state, None, None, Some(&e.code), ("none", None));
            return proxy_error(&e);
        }
    };
    let receipt_id = receipt_id_of(&sent);
    started.receipt_id = receipt_id.clone();
    if !stream {
        let r = match whole(&state, &engine, &started, sent).await {
            Ok((answer, verdict)) => {
                let mut r = axum::Json(answer).into_response();
                r.headers_mut().insert(
                    "X-Trishool-Receipt-Verified",
                    if verdict == "verified" {
                        "true"
                    } else {
                        "false"
                    }
                    .parse()
                    .unwrap_or_else(|_| unreachable!()),
                );
                r
            }
            Err(e) => proxy_error(&e),
        };
        return with_receipt_id(r, receipt_id.as_deref());
    }
    let chunk_id = format!("chatcmpl-e2e-{}", &started.id[4..]);
    let created = now_ms() / 1000;
    let receipt_id_after = receipt_id.clone();
    let pieces = stream_pieces(state.clone(), engine, started, sent);
    let body = async_stream::stream! {
        // Every byte sent goes through the hash until the check line, which is not covered.
        let mut sent_bytes = Sha256::new();
        let mut pieces = Box::pin(pieces);
        while let Some(piece) = pieces.next().await {
            let chunk = |delta: Value, finish: Value| json!({"id": chunk_id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
            let out: Vec<Bytes> = match piece {
                Piece::Text(t) => vec![sse(&chunk(json!({"content": t}), Value::Null))],
                Piece::Usage(u) => vec![
                    sse(&chunk(json!({}), json!("stop"))),
                    sse(&json!({"id": chunk_id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [], "usage": u})),
                    Bytes::from_static(b"data: [DONE]\n\n"),
                ],
                Piece::Failed(code) => vec![sse(&json!({"error": {"code": code, "message": plain(&code)}}))],
                Piece::Check { status, failed_step, steps } => {
                    let hash = hex::encode(sent_bytes.clone().finalize());
                    yield Ok::<_, std::convert::Infallible>(receipt_check_line(
                        receipt_id.as_deref(), &status, failed_step.as_deref(), &steps, &hash,
                    ));
                    continue;
                }
            };
            for b in out {
                sent_bytes.update(&b);
                yield Ok(b);
            }
        }
    };
    let response = Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(body))
        .unwrap_or_else(|_| error(500, "internal"));
    with_receipt_id(response, receipt_id_after.as_deref())
}

async fn count_tokens(bytes: Bytes) -> Response {
    // An estimate (3 characters a token, the platform's counting rule): Claude Code asks for it.
    let chars = String::from_utf8_lossy(&bytes).chars().count() as u64;
    axum::Json(json!({ "input_tokens": chars / 3 })).into_response()
}

async fn messages(
    State(state): State<AppState>,
    axum::Extension(Agent(agent)): axum::Extension<Agent>,
    bytes: Bytes,
) -> Response {
    let engine = match engine_or_refuse(&state) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let req = match parse_body(&bytes) {
        Ok(b) => Value::Object(b),
        Err(r) => return r,
    };
    let wants_stream = req.get("stream") == Some(&Value::Bool(true));
    let (chat_body, has_tools) = match anthropic::to_chat(&req) {
        Ok(b) => b,
        Err(e) => return anthropic::error(400, "invalid_request_error", &e),
    };
    // Sealed streams carry text only, so tool use goes whole and is replayed as a stream.
    let upstream_stream = wants_stream && !has_tools;
    let mut body = chat_body;
    body.insert("stream".into(), Value::Bool(upstream_stream));
    let model = body
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let mut started = Started {
        id: request_id(),
        agent,
        model: model.clone(),
        stream: wants_stream,
        at: Instant::now(),
        at_ms: now_ms(),
        receipt_id: None,
    };
    let sent = match send_chat(&state, &engine, body, None).await {
        Ok(s) => s,
        Err(e) => {
            started.record(&state, None, None, Some(&e.code), ("none", None));
            return anthropic::error(e.status, "api_error", &plain(&e.code));
        }
    };
    // Header only on this route: the Anthropic stream gets no receipt-check comment (it has no
    // `data: [DONE]` to hash up to, and Anthropic clients have no use for it).
    let receipt_id = receipt_id_of(&sent);
    started.receipt_id = receipt_id.clone();
    if !upstream_stream {
        let msg_id = format!("msg_{}", &started.id[4..]);
        let r = match whole(&state, &engine, &started, sent).await {
            Ok((answer, _)) => {
                let message = anthropic::from_chat(&answer, &model, &msg_id);
                if wants_stream {
                    anthropic::replay_as_stream(&message)
                } else {
                    axum::Json(message).into_response()
                }
            }
            Err(e) => anthropic::error(e.status, "api_error", &plain(&e.code)),
        };
        return with_receipt_id(r, receipt_id.as_deref());
    }
    let msg_id = format!("msg_{}", &started.id[4..]);
    let pieces = stream_pieces(state.clone(), engine, started, sent);
    with_receipt_id(
        anthropic::stream_response(pieces, model, msg_id),
        receipt_id.as_deref(),
    )
}

/// Binds the Local API. Loopback only unless network access is allowed.
pub async fn bind(
    state: &AppState,
) -> Result<(tokio::net::TcpListener, SocketAddr), crate::types::Problem> {
    let settings = state.settings();
    let address = if settings.allow_network_access {
        settings.listen_address.clone()
    } else {
        "127.0.0.1".into()
    };
    let ip: std::net::IpAddr = address.parse().map_err(|_| crate::types::Problem {
        code: "bad_listen_address".into(),
        plain: format!("{address} isn't an IP address."),
        action: "Fix the listen address in Settings → Local API.".into(),
    })?;
    if !ip.is_loopback() && !settings.allow_network_access {
        return Err(crate::types::Problem {
            code: "network_access_off".into(),
            plain: "The Local API may only listen on this machine.".into(),
            action: "Turn on network access in Settings → Local API (Docker only).".into(),
        });
    }
    let addr = SocketAddr::new(ip, settings.port);
    let listener =
        tokio::net::TcpListener::bind(addr)
            .await
            .map_err(|e| crate::types::Problem {
                code: "port_in_use".into(),
                plain: format!("Port {} is in use or not allowed ({e}).", settings.port),
                action: "Pick another port in Settings → Local API, or quit the app using it."
                    .into(),
            })?;
    let local = listener.local_addr().unwrap_or(addr);
    Ok((listener, local))
}

#[cfg(test)]
mod trust_tests {
    use super::*;
    use trishool_attest::Trust;

    fn v2(tee: Value, trust: Value) -> Value {
        json!({"v": 2, "served": {"zdr": true, "sealed": true, "tee": tee, "trust": trust}})
    }

    fn hw(tee: &str) -> Value {
        v2(json!(tee), json!("hardware"))
    }

    /// The facts a TEE proof states: its `tee_variant` and how many GPUs it proved.
    fn tee_facts(variant: &str, gpus: u64) -> Value {
        let (gpus_fact, proof) = if gpus == 0 {
            (json!("none"), "none")
        } else {
            (json!(gpus), "boot_record")
        };
        json!({"cpu_tee": variant, "tee_variant": variant, "gpus": gpus_fact,
            "gpu_count": gpus, "gpu_proof": proof, "tee": true, "trust": "tee"})
    }

    fn operator_facts() -> Value {
        json!({"cpu_tee": "none", "gpus": 2, "gpu_count": 2, "gpu_proof": "self_report",
            "tee": false, "trust": "operator_attested"})
    }

    fn step_of(trust: Trust, facts: &Value, receipt: &Value) -> Option<&'static str> {
        receipt_trust_mismatch(trust, facts, receipt).map(|m| m.step)
    }

    #[test]
    fn an_operator_proven_box_must_sign_operator_attested_and_no_tee() {
        let (op, f) = (Trust::OperatorAttested, operator_facts());
        assert!(step_of(op, &f, &v2(json!("none"), json!("operator_attested"))).is_none());
        for bad in [
            hw("tdx+h100-cc"),
            v2(json!("none"), json!("hardware")),
            v2(json!("tdx+h100-cc"), json!("operator_attested")),
            v2(json!("none"), json!("something_new")),
            v2(Value::Null, Value::Null),
            json!({"v": 2}),
            json!({"v": 1, "attestation_id": "a"}),
        ] {
            assert_eq!(step_of(op, &f, &bad), Some(TRUST_MISMATCH_STEP), "{bad}");
        }
    }

    #[test]
    fn a_tee_proven_box_must_not_sign_operator_attested_or_no_tee() {
        let (tee, f) = (Trust::Tee, tee_facts("dstack-gcp-tdx", 8));
        assert!(step_of(tee, &f, &hw("tdx+h100-cc")).is_none());
        // v1 receipts and older boxes carry no served block: unchanged for TEE boxes.
        assert!(step_of(tee, &f, &json!({"v": 1})).is_none());
        for bad in [
            v2(json!("none"), json!("operator_attested")),
            v2(json!("tdx+h100-cc"), json!("operator_attested")),
            v2(json!("none"), json!("hardware")),
        ] {
            assert_eq!(step_of(tee, &f, &bad), Some(TRUST_MISMATCH_STEP), "{bad}");
        }
    }

    /// VarKrishin's receipt: a Phala CPU box (0 GPUs proven) signed the legacy `tdx+h100-cc`.
    #[test]
    fn a_legacy_gpu_label_from_a_box_that_proved_no_gpu_is_refused() {
        let m = receipt_trust_mismatch(Trust::Tee, &tee_facts("dstack-tdx", 0), &hw("tdx+h100-cc"))
            .expect("refused");
        assert_eq!(m.step, GPU_UNPROVEN_STEP);
        assert_eq!(m.why, "The receipt claims a GPU, but the box proved none.");
    }

    #[test]
    fn a_cpu_label_matching_a_cpu_only_box_passes() {
        assert!(step_of(Trust::Tee, &tee_facts("dstack-tdx", 0), &hw("dstack-tdx")).is_none());
        assert!(
            step_of(
                Trust::Tee,
                &tee_facts("dstack-gcp-tdx", 0),
                &hw("dstack-gcp-tdx")
            )
            .is_none()
        );
    }

    #[test]
    fn a_gpu_label_matching_a_box_that_proved_gpus_passes() {
        let f = tee_facts("dstack-gcp-tdx", 8);
        assert!(step_of(Trust::Tee, &f, &hw("dstack-gcp-tdx+nvidia-cc")).is_none());
    }

    #[test]
    fn a_label_that_hides_proven_gpus_is_refused() {
        let f = tee_facts("dstack-gcp-tdx", 8);
        let m = receipt_trust_mismatch(Trust::Tee, &f, &hw("dstack-gcp-tdx")).expect("refused");
        assert_eq!(m.step, GPU_HIDDEN_STEP);
        assert_eq!(m.why, "The receipt hides the box's GPUs.");
        // Legacy bare `tdx` hides them too.
        assert_eq!(step_of(Trust::Tee, &f, &hw("tdx")), Some(GPU_HIDDEN_STEP));
    }

    #[test]
    fn a_label_naming_another_tee_variant_is_refused() {
        for (proven, label) in [
            ("dstack-tdx", "dstack-gcp-tdx"),
            ("dstack-gcp-tdx", "dstack-tdx"),
            ("dstack-gcp-tdx", "dstack-gcp-tdx-x"),
            ("dstack-gcp-tdx", "sev-snp+nvidia-cc"),
            ("dstack-gcp-tdx", "+nvidia-cc"),
            ("dstack-gcp-tdx", ""),
        ] {
            let f = tee_facts(proven, 8);
            let label = if label.contains('+') || label.is_empty() {
                label.to_owned()
            } else {
                format!("{label}+nvidia-cc")
            };
            let m = receipt_trust_mismatch(Trust::Tee, &f, &hw(&label)).expect(&label);
            assert_eq!(m.step, TEE_MISMATCH_STEP, "{proven} vs {label}");
            assert!(m.why.contains(proven), "{}", m.why);
        }
        // The CPU check comes first: wrong variant and no GPUs reads as a TEE mismatch.
        assert_eq!(
            step_of(
                Trust::Tee,
                &tee_facts("dstack-tdx", 0),
                &hw("dstack-gcp-tdx+nvidia-cc")
            ),
            Some(TEE_MISMATCH_STEP)
        );
    }

    #[test]
    fn a_tee_box_whose_proof_names_no_variant_fails_closed() {
        let f = json!({"cpu_tee": "none", "gpus": "none", "gpu_count": 0, "tee": true});
        assert_eq!(
            step_of(Trust::Tee, &f, &hw("dstack-tdx")),
            Some(TEE_MISMATCH_STEP)
        );
        assert_eq!(
            step_of(Trust::Tee, &json!({}), &hw("tdx")),
            Some(TEE_MISMATCH_STEP)
        );
    }

    #[test]
    fn a_legacy_label_matches_any_tdx_variant_when_gpus_were_proven() {
        for variant in ["dstack-tdx", "dstack-gcp-tdx", "dstack-acme-tdx"] {
            let f = tee_facts(variant, 1);
            assert!(
                step_of(Trust::Tee, &f, &hw("tdx+h100-cc")).is_none(),
                "{variant}"
            );
        }
        // ...but never a variant that isn't TDX.
        let f = tee_facts("dstack-sev-snp", 1);
        assert_eq!(
            step_of(Trust::Tee, &f, &hw("tdx+h100-cc")),
            Some(TEE_MISMATCH_STEP)
        );
    }

    #[test]
    fn any_gpu_proof_counts_as_proven_gpus() {
        // gpus stated as a count, with no gpu_count field (older facts).
        let f = json!({"cpu_tee": "dstack-tdx", "gpus": 2, "tee": true});
        assert!(step_of(Trust::Tee, &f, &hw("dstack-tdx+nvidia-cc")).is_none());
        assert_eq!(
            step_of(Trust::Tee, &f, &hw("dstack-tdx")),
            Some(GPU_HIDDEN_STEP)
        );
        // a GPU proof kind on its own.
        let f = json!({"cpu_tee": "dstack-tdx", "gpu_proof": "nras", "tee": true});
        assert_eq!(
            step_of(Trust::Tee, &f, &hw("dstack-tdx")),
            Some(GPU_HIDDEN_STEP)
        );
    }

    #[test]
    fn a_mismatch_fails_the_steps_with_its_own_step() {
        let passed = || {
            vec![trishool_receipts::StepResult {
                step: "format".into(),
                title: "t".into(),
                status: "passed".into(),
                detail: "d".into(),
            }]
        };
        let steps = with_trust_check(
            passed(),
            Trust::OperatorAttested,
            &operator_facts(),
            &hw("tdx+h100-cc"),
        );
        assert!(!trishool_receipts::is_verified(&steps));
        let last = steps.last().unwrap();
        assert_eq!(last.step, TRUST_MISMATCH_STEP);
        assert_eq!(last.status, "failed");

        let steps = with_trust_check(
            passed(),
            Trust::Tee,
            &tee_facts("dstack-tdx", 0),
            &hw("tdx+h100-cc"),
        );
        assert!(!trishool_receipts::is_verified(&steps));
        let last = steps.last().unwrap();
        assert_eq!(last.step, GPU_UNPROVEN_STEP);
        assert_eq!(last.status, "failed");
        assert_eq!(
            last.detail,
            "The receipt claims a GPU, but the box proved none."
        );
    }

    #[test]
    fn every_box_mismatch_step_is_known_as_one() {
        for s in [
            TRUST_MISMATCH_STEP,
            TEE_MISMATCH_STEP,
            GPU_UNPROVEN_STEP,
            GPU_HIDDEN_STEP,
        ] {
            assert!(is_box_mismatch_step(s), "{s}");
        }
        assert!(!is_box_mismatch_step("signature"));
    }
}

#[cfg(test)]
mod fresh_card_tests {
    //! N46: a box that moved release since it was proven fails the receipt's release step against
    //! the old card. One fresh proof, then the same receipt is checked again; nothing else retries.
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn proven(release: &str) -> ProvenBox {
        ProvenBox {
            server_id: "box-1".into(),
            model: "m".into(),
            e2e_key: String::new(),
            not_after_ms: 0,
            gpu_count: 1,
            tcb_status: None,
            subject: json!({ "model_release_id": release }),
            facts: json!({}),
            proven_at_ms: 0,
            trust: trishool_attest::Trust::OperatorAttested,
        }
    }

    /// The receipt names release "r4": a card for r4 verifies it, any other fails at `release`.
    async fn check(card: ProvenBox) -> Checked {
        if card.subject["model_release_id"] == "r4" {
            ("verified".into(), None, json!([]))
        } else {
            ("failed".into(), Some("release".into()), json!([]))
        }
    }

    #[tokio::test]
    async fn a_stale_card_is_proven_again_once_and_the_same_receipt_then_verifies() {
        let proofs = AtomicUsize::new(0);

        let (card, (verdict, failed, _)) = with_fresh_card(proven("r3"), check, |_| {
            proofs.fetch_add(1, Ordering::SeqCst);
            async { Ok(proven("r4")) }
        })
        .await;

        assert_eq!((verdict.as_str(), failed), ("verified", None));
        assert_eq!(card.subject["model_release_id"], "r4");
        assert_eq!(proofs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_fresh_card_that_still_disagrees_fails_without_another_proof() {
        let proofs = AtomicUsize::new(0);

        let (_, (verdict, failed, _)) = with_fresh_card(proven("r3"), check, |_| {
            proofs.fetch_add(1, Ordering::SeqCst);
            async { Ok(proven("r5")) }
        })
        .await;

        assert_eq!(
            (verdict.as_str(), failed.as_deref()),
            ("failed", Some("release"))
        );
        assert_eq!(proofs.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn any_other_failed_step_is_never_proven_again() {
        let proofs = AtomicUsize::new(0);
        let bad_signature = |_: ProvenBox| async {
            (
                "failed".to_string(),
                Some("signature".to_string()),
                json!([]),
            )
        };

        let (_, (verdict, failed, _)) = with_fresh_card(proven("r3"), bad_signature, |_| {
            proofs.fetch_add(1, Ordering::SeqCst);
            async { Ok(proven("r4")) }
        })
        .await;

        assert_eq!(
            (verdict.as_str(), failed.as_deref()),
            ("failed", Some("signature"))
        );
        assert_eq!(proofs.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_box_that_cannot_be_proven_again_keeps_the_first_failure() {
        let (card, (verdict, failed, _)) = with_fresh_card(proven("r3"), check, |_| async {
            Err(ProxyError::new(502, "box_proof_failed"))
        })
        .await;

        assert_eq!(
            (verdict.as_str(), failed.as_deref()),
            ("failed", Some("release"))
        );
        assert_eq!(card.subject["model_release_id"], "r3");
    }

    #[tokio::test]
    async fn a_verified_receipt_is_not_proven_again() {
        let proofs = AtomicUsize::new(0);

        let (_, (verdict, _, _)) = with_fresh_card(proven("r4"), check, |_| {
            proofs.fetch_add(1, Ordering::SeqCst);
            async { Ok(proven("r4")) }
        })
        .await;

        assert_eq!(verdict, "verified");
        assert_eq!(proofs.load(Ordering::SeqCst), 0);
    }
}
