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
//! Per-end-user cache salt: a reseller serving many end users from one key sends
//! `X-Trishool-Cache-Salt: <opaque id>` per request. The proxy turns it into this end user's
//! `cache_salt` (keyed with the install's own salt, or the API key: see [`cache_salt_for`]), puts
//! it inside the sealed body and derives the prefix hint from it; the header itself never leaves
//! this machine. No header: the install's own salt, as before. A malformed header is a 400.
//!
//! Endpoints: `POST /v1/chat/completions` (sealed), `POST /v1/messages` (Anthropic, sealed),
//! `POST /v1/messages/count_tokens` (estimate), `GET /v1/models`, `GET /health`. Anything else
//! is 404 and never forwarded. The real API key never leaves the proxy; prompts, answers and
//! keys are never logged.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use futures_util::{Stream, StreamExt};
use serde_json::{Map, Value, json};

use crate::anthropic;
use crate::engine::{self, Engine, ProvenBox, ProxyError};
use crate::seal::Opened;
use crate::service::Inner;
use crate::types::{Protection, UsageRecord};
use crate::usage::now_ms;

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

/// The reseller's per-end-user cache salt header (an opaque id per end user).
pub const CACHE_SALT_HEADER: &str = "x-trishool-cache-salt";
const END_USER_SALT_LABEL: &[u8] = b"trishool-end-user-cache-salt-v1";
const MAX_END_USER_SALT: usize = 128;

/// The end user's id from `X-Trishool-Cache-Salt`: `Ok(None)` when absent, `Err` when it is
/// sent more than once, empty, longer than 128 bytes or outside `A-Z a-z 0-9 . _ : @ + / = -`.
pub fn end_user_salt(headers: &HeaderMap) -> Result<Option<String>, ProxyError> {
    let mut values = headers.get_all(CACHE_SALT_HEADER).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    let bad = || ProxyError::new(400, "invalid_cache_salt");
    if values.next().is_some() {
        return Err(bad());
    }
    let id = value.to_str().map_err(|_| bad())?;
    let ok = !id.is_empty()
        && id.len() <= MAX_END_USER_SALT
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@+/=-".contains(&b));
    if ok {
        Ok(Some(id.to_owned()))
    } else {
        Err(bad())
    }
}

/// The `cache_salt` sealed for one end user:
/// `hex(HMAC-SHA256(key = install salt or API key, "trishool-end-user-cache-salt-v1" 0x00 id))`.
/// Keyed per install, so two resellers' end users with the same id never share a box's prefix
/// cache, and the box never sees the reseller's raw end-user id.
pub fn cache_salt_for(base: &str, end_user: &str) -> String {
    use hmac::{Hmac, Mac};
    let Ok(mut mac) = Hmac::<sha2::Sha256>::new_from_slice(base.as_bytes()) else {
        unreachable!("HMAC takes a key of any length")
    };
    mac.update(END_USER_SALT_LABEL);
    mac.update(&[0]);
    mac.update(end_user.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub fn error(status: u16, code: &str) -> Response {
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    let body = json!({ "error": {
        "code": code,
        "message": plain(code),
        "type": openai_type(status.as_u16()),
        "param": Value::Null,
    } });
    (status, axum::Json(body)).into_response()
}

/// OpenAI's error `type` for a status, as the gateway names it: SDKs pick their error class by it.
pub fn openai_type(status: u16) -> &'static str {
    match status {
        401 => "authentication_error",
        403 => "permission_error",
        429 => "rate_limit_error",
        500.. => "api_error",
        _ => "invalid_request_error",
    }
}

/// The longest Idempotency-Key passed on to the gateway.
const IDEMPOTENCY_KEY_MAX: usize = 255;

/// The client's Idempotency-Key, passed on to the gateway (which refuses a second request with
/// the same key while the first runs). Printable ASCII, 1 to 255 characters; anything else is
/// refused here rather than dropped.
pub fn idempotency_key(headers: &HeaderMap) -> Result<Option<String>, ProxyError> {
    let Some(value) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    match value.to_str() {
        Ok(v)
            if !v.is_empty()
                && v.len() <= IDEMPOTENCY_KEY_MAX
                && v.bytes().all(|b| (0x20..0x7f).contains(&b)) =>
        {
            Ok(Some(v.to_owned()))
        }
        _ => Err(ProxyError::new(400, "invalid_idempotency_key")),
    }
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
        "model_unavailable" => {
            "No server is running this model right now. Try again in a minute, or pick another model from GET /v1/models."
        }
        "temporarily_unavailable" => "Trishool is briefly unavailable. Try again in a moment.",
        "billing_unavailable" => {
            "A part of Trishool is briefly unavailable. Try again in a moment."
        }
        "upstream_failed" => {
            "The model's server failed or took too long. Try again; for long answers use stream: true."
        }
        "internal_error" => "Something went wrong on Trishool's side. Try again in a moment.",
        "empty_answer" => "The model returned an empty answer. Try again.",
        "attest_timeout" => "The box took too long to prove itself.",
        "upstream_timeout" => "The Trishool gateway stopped answering.",
        "probe_timeout" => "Checking a box took longer than 60 seconds.",
        "no_sealed_box" => "No sealed box would take the request.",
        "no_tee_box" => {
            "No TEE box is free for this model, and TEE only is on, so nothing was sent."
        }
        "no_non_tee_box" => {
            "No non-TEE (operator-attested) box is free for this model, and non-TEE only is on, so nothing was sent."
        }
        "upstream_unreachable" => "The Trishool gateway can't be reached.",
        "sealed_send_timeout" => "The request took longer than 200 seconds.",
        "box_proof_refused" => "A box failed its proof, so nothing was sent to it.",
        "key_refused" => {
            "The gateway refused this proxy's Trishool API key. Nothing was sent. Put a valid key on the proxy (TRISHOOL_API_KEY or `trishool-proxy login`)."
        }
        "release_list_unavailable" => {
            "Trishool's published release list can't be read, so a new box can't be admitted. Nothing was sent."
        }
        "dstack_verifier_unavailable" => {
            "The hardware checker (dstack-verifier) can't be reached, so no box could be proven. Nothing was sent."
        }
        "nras_unavailable" => {
            "NVIDIA's GPU checker can't be reached, so no box could be proven. Nothing was sent."
        }
        "no_sealed_answer" => "The box's answer wasn't a single sealed answer.",
        "sealed_stream_broken" => "The sealed answer stream broke or arrived out of order.",
        "invalid_request" => "The request body isn't a valid chat request.",
        "invalid_idempotency_key" => {
            "Idempotency-Key must be one value of 1 to 255 printable ASCII characters."
        }
        "invalid_cache_salt" => {
            "X-Trishool-Cache-Salt must be one value of 1 to 128 characters: letters, digits and . _ : @ + / = -"
        }
        _ => "The request failed.",
    }
    .to_owned()
}

/// A refusal as the Local API answers it: the gateway's own API error as is when it sent one
/// (`ProxyError::gateway`), else the proxy's code and plain words.
fn proxy_error(e: &ProxyError) -> Response {
    let r = match &e.gateway {
        Some(g) => (
            StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY),
            axum::Json(json!({ "error": g })),
        )
            .into_response(),
        None => error(e.status, &e.code),
    };
    with_rate_limits(r, &e.rate_limits)
}

/// The gateway's rate-limit headers (`engine::rate_limit_headers`) on a Local API answer, so a
/// client can slow down as the API asks. Only these names are ever passed on.
pub fn with_rate_limits(mut r: Response, rate_limits: &[(String, String)]) -> Response {
    for (name, value) in rate_limits {
        if let (Ok(n), Ok(v)) = (
            header::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_str(value),
        ) {
            r.headers_mut().append(n, v);
        }
    }
    r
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

/// No token needed. Reseller mode adds counts (never content): requests, errors, tokens since
/// start, and how many boxes are proven right now; and answers 503 until protected.
async fn health(State(state): State<AppState>) -> Response {
    let protection = state.protection();
    let mut body = json!({
        "ok": true,
        "protected": protection == Protection::Protected,
        "protection": protection,
        "version": crate::VERSION,
        "enforce": !state.settings().proof_not_enforced,
        "not_enforced_sends": state.engine().map_or(0, |e| e.not_enforced_sends()),
    });
    if state.settings().reseller {
        let session = state.usage.session();
        body["reseller"] = json!(true);
        body["requests"] = json!(session.requests);
        body["errors"] = json!(session.errors);
        body["prompt_tokens"] = json!(session.prompt_tokens);
        body["completion_tokens"] = json!(session.completion_tokens);
        body["since_ms"] = json!(session.since_ms);
        body["boxes_proven"] = json!(state.engine().map_or(0, |e| e.proven_boxes().len()));
        // Ready only once protected: a load balancer or `docker run --health` sends nothing
        // before the proxy can prove a box.
        if protection != Protection::Protected {
            return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
        }
    }
    axum::Json(body).into_response()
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
        // A refused API key is the proxy's own credential: its own code, not a generic 503.
        if state.problem_code().as_deref() == Some("key_refused") {
            return Err(error(503, "key_refused"));
        }
        return Err(error(503, "not_protected"));
    }
    state.engine().ok_or_else(|| error(503, "not_protected"))
}

/// One piece of a sealed answer on its way to the client.
#[derive(Debug, Clone)]
pub enum Piece {
    Text(String),
    /// A v1.2 delta (reasoning, tool calls, text), as an OpenAI chunk's `delta`, never empty.
    Delta(Map<String, Value>),
    /// The usage, and the box's finish reason when its stream named one (v1.2).
    Usage(Value, Option<String>),
    /// The stream ended with this code (already logged).
    Failed(String),
}

/// The gateway's receipt id header, passed through to the client on every answer.
pub const RECEIPT_ID_HEADER: &str = "x-receipt-id";
/// SHA-256 (hex) of the exact JSON this proxy sealed: the receipt's `req_sha256`. The proxy adds
/// fields before sealing (its response key, cache salt, hint key), so the client's
/// own body never hashes to it; this lets a receipt's request hash be matched without keeping or
/// showing the sealed bytes (they hold the hint key).
pub const REQUEST_SHA_HEADER: &str = "x-trishool-request-sha256";

fn request_sha(sent: &engine::Sent) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(&sent.sealed.plaintext))
}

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

/// Says on every answer whether the box it came from passed its proof: `ok`, or (enforcement
/// off, testing only) `not-enforced:<refusal code>`.
pub const PROOF_HEADER: &str = "x-trishool-proof";

fn proof_word(sent: &engine::Sent) -> String {
    match &sent.proven.not_enforced {
        Some(code) => format!("not-enforced:{code}"),
        None => "ok".into(),
    }
}

fn with_receipt_id(
    mut r: Response,
    receipt_id: Option<&str>,
    request_sha: &str,
    proof: &str,
) -> Response {
    if let Ok(v) = header::HeaderValue::from_str(proof) {
        r.headers_mut().insert(PROOF_HEADER, v);
    }
    if let Some(v) = receipt_id.and_then(|id| header::HeaderValue::from_str(id).ok()) {
        r.headers_mut().insert(RECEIPT_ID_HEADER, v);
    }
    if let Ok(v) = header::HeaderValue::from_str(request_sha) {
        r.headers_mut().insert(REQUEST_SHA_HEADER, v);
    }
    r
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
    /// The request carried a per-end-user cache salt (the value is never kept or logged).
    end_user_salt: bool,
    /// SHA-256 of the sealed JSON, once sealed.
    request_sha: String,
}

impl Started {
    fn record(
        &self,
        state: &Inner,
        proven: Option<&ProvenBox>,
        usage: Option<&Value>,
        error: Option<&str>,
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
            trust: proven.map(|p| crate::engine::trust_word(p.trust).to_owned()),
            receipt_id: self.receipt_id.clone(),
        });
        state.bump();
        tracing::info!(id = %self.id, agent = %self.agent, model = %self.model,
            box_id = %proven.map(|p| p.server_id.as_str()).unwrap_or(""),
            trust = proven.map(|p| crate::engine::trust_word(p.trust)).unwrap_or(""),
            stream = self.stream, end_user_salt = self.end_user_salt,
            prompt_tokens = n("prompt_tokens"), completion_tokens = n("completion_tokens"),
            receipt_id = self.receipt_id.as_deref().unwrap_or(""),
            status = if error.is_some() { "error" } else { "ok" },
            error = error.unwrap_or(""),
            ms = self.at.elapsed().as_millis() as u64, "request");
    }
}

fn request_id() -> String {
    let mut raw = [0u8; 12];
    let _ = getrandom::fill(&mut raw);
    format!("req-{}", hex::encode(raw))
}

/// The most output tokens one request may ask for.
const MAX_OUTPUT_TOKENS: i64 = 131_072;

/// Drops an output limit above the cap, so the gateway sets its default, which fits beside the
/// prompt. Only the proxy can: once sealed, nobody before the box can change the limit, and the
/// box refuses it. The proxy doesn't know the model's context, so it can't pick a number that
/// surely fits. Agents that always send 262,144 then work.
fn drop_over_cap(body: &mut Map<String, Value>) {
    for field in ["max_tokens", "max_completion_tokens"] {
        let asked = body.get(field).and_then(Value::as_f64);
        if asked.is_some_and(|asked| asked > MAX_OUTPUT_TOKENS as f64) {
            body.remove(field);
        }
    }
}

/// Prepares and sends a chat body: cache salt, hint, route, proof, seal. The client's fields
/// pass through unchanged, except an output limit above the API's cap ([`drop_over_cap`]); a
/// missing max_tokens is left for the gateway's default.
async fn send_chat(
    state: &Inner,
    engine: &Arc<Engine>,
    mut body: Map<String, Value>,
    conversation: Option<&str>,
    end_user: Option<&str>,
    idempotency: Option<&str>,
) -> Result<engine::Sent, ProxyError> {
    if !body.get("model").is_some_and(Value::is_string) {
        return Err(ProxyError::new(400, "invalid_request:model"));
    }
    drop_over_cap(&mut body);
    // A stream asks the box for delta pieces (v1.2: reasoning and tool calls, not just text).
    // A box older than v1.2 drops the unknown field and sends text pieces, which still open.
    if body.get("stream") == Some(&Value::Bool(true)) {
        body.insert(crate::seal::DELTA_FIELD.into(), Value::Bool(true));
    }
    let install_salt = state.secrets.get().cache_salt;
    match end_user {
        // The end user's salt wins over anything the body carries: one end user can't pick
        // another's cache.
        Some(id) => {
            let base = install_salt.unwrap_or_else(|| engine.cfg.api_key.clone());
            body.insert(
                "cache_salt".into(),
                Value::String(cache_salt_for(&base, id)),
            );
        }
        None => {
            if let Some(salt) = install_salt {
                body.entry("cache_salt").or_insert(Value::String(salt));
            }
        }
    }
    let mut headers = engine.hint_headers(&mut body, conversation);
    if let Some(key) = idempotency {
        headers.push(("Idempotency-Key".into(), key.to_owned()));
    }
    engine.send(body, headers).await
}

/// The hub's NDJSON lines from the gateway's answer. A silence longer than `idle` breaks it
/// (`sealed_stream_broken`): a box or hub that stopped mid-answer never holds the caller forever.
fn lines(response: reqwest::Response, idle: Duration) -> impl Stream<Item = Result<Value, String>> {
    async_stream::stream! {
        let mut buf: Vec<u8> = Vec::new();
        let mut bytes = response.bytes_stream();
        loop {
            let Ok(next) = tokio::time::timeout(idle, bytes.next()).await else {
                yield Err("sealed_stream_broken".to_owned());
                return;
            };
            let Some(chunk) = next else { break };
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

/// A whole (non-stream) answer: exactly one sealed event, opened. The box's receipt comes back
/// unchanged in `trishool_receipt`: receipts are checked on the Trishool website or by the
/// customer, never here.
async fn whole(
    state: &AppState,
    started: &Started,
    sent: engine::Sent,
) -> Result<Value, ProxyError> {
    let engine::Sent {
        proven,
        sealed,
        response,
        idle,
    } = sent;
    let mut sealed_events = vec![];
    let mut receipt = None;
    let mut upstream = Box::pin(lines(response, idle));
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
                started.record(state, Some(&proven), None, Some(&code));
                return Err(ProxyError::new(502, code));
            }
            _ => {}
        }
    }
    if sealed_events.len() != 1 {
        started.record(state, Some(&proven), None, Some("no_sealed_answer"));
        return Err(ProxyError::new(502, "no_sealed_answer"));
    }
    let opened = sealed.open_answer(&sealed_events[0]).map_err(|_| {
        started.record(state, Some(&proven), None, Some("e2e_open_failed"));
        ProxyError::new(502, "answer_does_not_open")
    })?;
    if let Some(r) = &receipt {
        state.usage.keep_receipt(&started.id, r);
    }
    started.record(state, Some(&proven), opened.get("usage"), None);
    let mut answer = opened;
    if let Some(obj) = answer.as_object_mut() {
        obj.insert("trishool_receipt".into(), receipt.unwrap_or(Value::Null));
        obj.insert(
            "trishool_request_id".into(),
            Value::String(started.id.clone()),
        );
        obj.insert(
            "trishool_request_sha256".into(),
            Value::String(started.request_sha.clone()),
        );
    }
    Ok(answer)
}

/// A streamed answer, piece by piece. The box's receipt is kept as it came, never checked.
fn stream_pieces(
    state: AppState,
    started: Started,
    sent: engine::Sent,
) -> impl Stream<Item = Piece> {
    async_stream::stream! {
        let engine::Sent { proven, sealed, response, idle } = sent;
        let mut opener = sealed.stream_opener();
        let mut finish: Option<String> = None;
        let mut receipt = None;
        let mut upstream = Box::pin(lines(response, idle));
        let mut failure: Option<String> = None;
        'outer: while let Some(line) = upstream.next().await {
            let line = match line { Ok(l) => l, Err(c) => { failure = Some(c); break } };
            match line.get("type").and_then(Value::as_str) {
                Some("chunk") => {
                    for event in engine::events(line.get("data").and_then(Value::as_str).unwrap_or_default()) {
                        match opener.feed(&event) {
                            Ok(Some(Opened::Text(piece))) => yield Piece::Text(piece),
                            Ok(Some(Opened::Delta(mut piece))) => {
                                if let Some(reason) = piece.get("finish_reason").and_then(Value::as_str) {
                                    finish = Some(reason.to_owned());
                                }
                                if let Some(Value::Object(delta)) = piece.remove("delta")
                                    && !delta.is_empty()
                                {
                                    yield Piece::Delta(delta);
                                }
                            }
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
            started.record(&state, Some(&proven), None, Some(&code));
            yield Piece::Failed(code);
            return;
        }
        let usage = opener.usage.clone();
        // Recorded before [DONE] is sent: a client that hangs up there (OpenAI SDKs stop reading
        // at it) still leaves its request recorded.
        if let Some(r) = &receipt {
            state.usage.keep_receipt(&started.id, r);
        }
        started.record(&state, Some(&proven), usage.as_ref(), None);
        if let Some(u) = usage { yield Piece::Usage(u, finish); }
    }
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
    let end_user = match end_user_salt(&headers) {
        Ok(u) => u,
        Err(e) => return proxy_error(&e),
    };
    let idempotency = match idempotency_key(&headers) {
        Ok(k) => k,
        Err(e) => return proxy_error(&e),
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
        end_user_salt: end_user.is_some(),
        request_sha: String::new(),
    };
    let conversation = headers
        .get("x-trishool-conversation-id")
        .and_then(|v| v.to_str().ok());
    let sent = match send_chat(
        &state,
        &engine,
        body,
        conversation,
        end_user.as_deref(),
        idempotency.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            started.record(&state, None, None, Some(&e.code));
            return proxy_error(&e);
        }
    };
    let receipt_id = receipt_id_of(&sent);
    started.receipt_id = receipt_id.clone();
    started.request_sha = request_sha(&sent);
    let sha = started.request_sha.clone();
    let proof = proof_word(&sent);
    let limits = engine::rate_limit_headers(sent.response.headers());
    if !stream {
        let r = match whole(&state, &started, sent).await {
            Ok(answer) => axum::Json(answer).into_response(),
            Err(e) => proxy_error(&e),
        };
        return with_rate_limits(
            with_receipt_id(r, receipt_id.as_deref(), &sha, &proof),
            &limits,
        );
    }
    let chunk_id = format!("chatcmpl-e2e-{}", &started.id[4..]);
    let created = now_ms() / 1000;
    let pieces = stream_pieces(state.clone(), started, sent);
    let body = async_stream::stream! {
        let mut pieces = Box::pin(pieces);
        while let Some(piece) = pieces.next().await {
            let chunk = |delta: Value, finish: Value| json!({"id": chunk_id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]});
            let out: Vec<Bytes> = match piece {
                Piece::Text(t) => vec![sse(&chunk(json!({"content": t}), Value::Null))],
                Piece::Delta(d) => vec![sse(&chunk(Value::Object(d), Value::Null))],
                Piece::Usage(u, finish) => vec![
                    sse(&chunk(json!({}), json!(finish.as_deref().unwrap_or("stop")))),
                    sse(&json!({"id": chunk_id, "object": "chat.completion.chunk", "created": created, "model": model, "choices": [], "usage": u})),
                    Bytes::from_static(b"data: [DONE]\n\n"),
                ],
                Piece::Failed(code) => vec![sse(&json!({"error": {"code": code, "message": plain(&code)}}))],
            };
            for b in out {
                yield Ok::<_, std::convert::Infallible>(b);
            }
        }
    };
    let response = Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache")
        .body(Body::from_stream(body))
        .unwrap_or_else(|_| error(500, "internal"));
    with_rate_limits(
        with_receipt_id(response, receipt_id.as_deref(), &sha, &proof),
        &limits,
    )
}

async fn count_tokens(bytes: Bytes) -> Response {
    // An estimate (3 characters a token, the platform's counting rule): Claude Code asks for it.
    let chars = String::from_utf8_lossy(&bytes).chars().count() as u64;
    axum::Json(json!({ "input_tokens": chars / 3 })).into_response()
}

async fn messages(
    State(state): State<AppState>,
    axum::Extension(Agent(agent)): axum::Extension<Agent>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Response {
    let engine = match engine_or_refuse(&state) {
        Ok(e) => e,
        Err(r) => return r,
    };
    let end_user = match end_user_salt(&headers) {
        Ok(u) => u,
        Err(e) => {
            return anthropic::error(e.status, "invalid_request_error", &e.code, &plain(&e.code));
        }
    };
    let idempotency = match idempotency_key(&headers) {
        Ok(k) => k,
        Err(e) => {
            return anthropic::error(e.status, "invalid_request_error", &e.code, &plain(&e.code));
        }
    };
    let req = match parse_body(&bytes) {
        Ok(b) => Value::Object(b),
        Err(r) => return r,
    };
    let wants_stream = req.get("stream") == Some(&Value::Bool(true));
    let (chat_body, has_tools) = match anthropic::to_chat(&req) {
        Ok(b) => b,
        Err(e) => return anthropic::error(400, "invalid_request_error", "invalid_request", &e),
    };
    // A box older than v1.2 streams text only, so tool use goes whole and is replayed as a stream.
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
        end_user_salt: end_user.is_some(),
        request_sha: String::new(),
    };
    let sent = match send_chat(
        &state,
        &engine,
        body,
        None,
        end_user.as_deref(),
        idempotency.as_deref(),
    )
    .await
    {
        Ok(s) => s,
        Err(e) => {
            started.record(&state, None, None, Some(&e.code));
            return with_rate_limits(
                anthropic::error(e.status, "api_error", &e.code, &e.message()),
                &e.rate_limits,
            );
        }
    };
    // The receipt id travels as a header, as on the OpenAI route.
    let receipt_id = receipt_id_of(&sent);
    started.receipt_id = receipt_id.clone();
    started.request_sha = request_sha(&sent);
    let sha = started.request_sha.clone();
    let proof = proof_word(&sent);
    let limits = engine::rate_limit_headers(sent.response.headers());
    if !upstream_stream {
        let msg_id = format!("msg_{}", &started.id[4..]);
        let r = match whole(&state, &started, sent).await {
            Ok(answer) => {
                let message = anthropic::from_chat(&answer, &model, &msg_id);
                if wants_stream {
                    anthropic::replay_as_stream(&message)
                } else {
                    axum::Json(message).into_response()
                }
            }
            Err(e) => anthropic::error(e.status, "api_error", &e.code, &e.message()),
        };
        return with_rate_limits(
            with_receipt_id(r, receipt_id.as_deref(), &sha, &proof),
            &limits,
        );
    }
    let msg_id = format!("msg_{}", &started.id[4..]);
    let pieces = stream_pieces(state, started, sent);
    with_rate_limits(
        with_receipt_id(
            anthropic::stream_response(pieces, model, msg_id),
            receipt_id.as_deref(),
            &sha,
            &proof,
        ),
        &limits,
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
mod tests {
    async fn body_of(r: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(r.into_body(), 1 << 16).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// The proxy's own refusals have OpenAI's full error shape, like the gateway's: `type`
    /// follows the status and `param` is always there (OpenAI SDKs read both).
    #[tokio::test]
    async fn the_proxys_own_refusals_carry_type_and_param() {
        for (status, kind) in [
            (400, "invalid_request_error"),
            (401, "authentication_error"),
            (403, "permission_error"),
            (404, "invalid_request_error"),
            (429, "rate_limit_error"),
            (502, "api_error"),
            (503, "api_error"),
        ] {
            let body = body_of(super::error(status, "invalid_request:model")).await;
            assert_eq!(body["error"]["type"], kind, "{status}");
            assert!(
                body["error"].as_object().unwrap().contains_key("param"),
                "{status}"
            );
            assert_eq!(body["error"]["param"], serde_json::Value::Null, "{status}");
            assert_eq!(body["error"]["code"], "invalid_request:model", "{status}");
        }
    }

    /// A client's Idempotency-Key goes on to the gateway, which refuses a second request with
    /// the same key while the first runs; a value that can't be a header is refused here.
    #[test]
    fn an_idempotency_key_is_passed_on_and_a_bad_one_refused() {
        let mut h = axum::http::HeaderMap::new();
        assert_eq!(super::idempotency_key(&h).unwrap(), None);
        h.insert("idempotency-key", "retry-1".parse().unwrap());
        assert_eq!(
            super::idempotency_key(&h).unwrap().as_deref(),
            Some("retry-1")
        );
        h.insert(
            "idempotency-key",
            axum::http::HeaderValue::from_bytes("caf\u{e9}".as_bytes()).unwrap(),
        );
        assert_eq!(super::idempotency_key(&h).unwrap_err().status, 400);
        h.insert("idempotency-key", "x".repeat(256).parse().unwrap());
        assert_eq!(super::idempotency_key(&h).unwrap_err().status, 400);
        h.insert("idempotency-key", "".parse().unwrap());
        assert_eq!(super::idempotency_key(&h).unwrap_err().status, 400);
    }

    #[test]
    fn receipt_failed_is_gone_and_new_codes_have_words() {
        assert_eq!(super::plain("receipt_failed"), "The request failed.");
        assert!(super::plain("key_refused").contains("API key"));
        assert!(super::plain("dstack_verifier_unavailable").contains("dstack-verifier"));
        assert!(super::plain("release_list_unavailable").contains("release list"));
    }

    /// The gateway's 5xx refusals keep the proxy's own words, so each code needs some: with no
    /// server free, a customer read only "The request failed." (dev, 1 Jan 2027).
    #[test]
    fn the_gateways_server_side_refusals_say_what_to_do() {
        for code in [
            "model_unavailable",
            "temporarily_unavailable",
            "billing_unavailable",
            "upstream_failed",
            "internal_error",
            "empty_answer",
        ] {
            let words = super::plain(code);
            assert_ne!(words, "The request failed.", "{code}");
            assert!(words.contains("ry again"), "{code}: {words}");
        }
    }

    /// The gateway gives a slow upload 180 s; the proxy's whole send must
    /// outlast it, and the refusal must name the real limit.
    #[test]
    fn a_sealed_send_outlasts_the_gateways_180_s_upload_limit_and_says_so() {
        assert!(crate::engine::SEND_DEADLINE >= std::time::Duration::from_secs(200));
        assert_eq!(
            super::plain("sealed_send_timeout"),
            "The request took longer than 200 seconds."
        );
    }

    use super::*;

    fn with_salt(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(CACHE_SALT_HEADER, header::HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn a_good_end_user_salt_is_read_and_a_missing_one_is_none() {
        assert_eq!(end_user_salt(&HeaderMap::new()).unwrap(), None);
        for good in ["u-1", "user_42", "a.b:c@d+e/f=g", &"x".repeat(128)] {
            assert_eq!(
                end_user_salt(&with_salt(&[good])).unwrap().as_deref(),
                Some(good)
            );
        }
    }

    #[test]
    fn a_bad_end_user_salt_is_a_400() {
        let long = "x".repeat(129);
        for bad in [
            "",
            "has space",
            "semi;colon",
            "tab\t",
            "quote\"",
            long.as_str(),
        ] {
            let e = end_user_salt(&with_salt(&[bad])).unwrap_err();
            assert_eq!(
                (e.status, e.code.as_str()),
                (400, "invalid_cache_salt"),
                "{bad:?}"
            );
        }
        let e = end_user_salt(&with_salt(&["a", "b"])).unwrap_err();
        assert_eq!(e.code, "invalid_cache_salt", "sent twice");
        let mut raw = HeaderMap::new();
        raw.insert(
            CACHE_SALT_HEADER,
            header::HeaderValue::from_bytes(b"caf\xc3\xa9").unwrap(),
        );
        assert!(end_user_salt(&raw).is_err(), "not ASCII");
        assert!(plain("invalid_cache_salt").contains("128"));
    }

    #[test]
    fn the_end_user_salt_is_keyed_per_install() {
        let a = cache_salt_for("install", "u-1");
        assert_eq!(a, cache_salt_for("install", "u-1"), "stable");
        assert_eq!(a.len(), 64);
        assert!(a.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(a, cache_salt_for("install", "u-2"), "per end user");
        assert_ne!(a, cache_salt_for("another-install", "u-1"), "per install");
        assert!(!a.contains("u-1"));
    }

    #[test]
    fn two_salts_give_two_hints_and_one_salt_the_same_hint() {
        let mut body = Map::new();
        body.insert(
            "messages".into(),
            json!([{"role": "user", "content": "the plan ".repeat(500)}]),
        );
        let hint_for = |end_user: &str| {
            let key = crate::hint::hint_key(&cache_salt_for("install", end_user));
            crate::hint::hint(&crate::hint::body_cuts(&body), &key).unwrap()
        };
        assert_eq!(hint_for("u-1"), hint_for("u-1"));
        assert_ne!(hint_for("u-1"), hint_for("u-2"));
    }
}
