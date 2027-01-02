//! The whole path, end to end, with no network: an app calls the Local API, the proxy asks a
//! fake Trishool gateway for a route, proves a fake sealed box (real binding and card checks,
//! fake hardware checkers), seals the request to it, and opens the sealed answer.
//!
//! Also the guards: local token, browser Origin, Host, loopback binding, fail closed.

#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};
use trishool_attest::{
    ApprovedRelease, BoxFut, CpuVerifier, GpuVerifier, Refused, binding, statement,
};
use trishool_proxy_core::config::{self, Paths};
use trishool_proxy_core::engine::Deadlines;
use trishool_proxy_core::seal::testbox::TestBox;
use trishool_proxy_core::{Protection, Service, Settings};

const KEY: &str = "tri-test-key-0123456789abcdef";
const PROMPT: &str = "the secret plan is in the blue folder";
const ANSWER: &str = "Hello from the sealed box";
const OS_IMAGE: &str = "5aa762ee7cddc62174c13e1081d56f7ab2a9aebc513973a1d63b3775fda250ec";

fn release() -> ApprovedRelease {
    ApprovedRelease {
        os_image_hash: OS_IMAGE.into(),
        compose_hashes: vec!["c0".repeat(32)],
        app_id: "a1".repeat(20),
        key_provider_id: "ee".repeat(33),
        tee_variants: vec![],
    }
}

// ---------------------------------------------------------------- the fake gateway + boxes

#[derive(Default)]
struct Gw {
    boxes: Mutex<Vec<(String, Arc<TestBox>)>>,
    /// What `/v1/e2e/route` offers, best first.
    offer: Mutex<Vec<String>>,
    /// Boxes that answer 409 sealed_box_unavailable.
    full: Mutex<HashSet<String>>,
    /// Boxes whose proof shows the wrong software.
    bad: Mutex<HashSet<String>>,
    refuse_token_once: AtomicBool,
    /// A 409 names no other box (the gateway's box_gone / first_token_timeout answer).
    empty_409_route: AtomicBool,
    attest_delay: Mutex<Duration>,
    issued: Mutex<Vec<String>>,
    /// (box, token) for each send.
    sends: Mutex<Vec<(String, Option<String>)>>,
    /// The raw bodies the gateway carried, to prove it never saw the prompt.
    carried: Mutex<Vec<String>>,
    /// What the box opened.
    opened: Mutex<Vec<Value>>,
    routes: AtomicUsize,
    attests: AtomicUsize,
    attested: Mutex<Vec<String>>,
    /// Times each box was rebuilt: a rebuilt box has a new key under the same server id.
    rebuilds: Mutex<std::collections::HashMap<String, u32>>,
    /// Boxes that can't open anything (a box broken for good, not just rebuilt).
    never_opens: Mutex<HashSet<String>>,
    /// The next send answers 400 e2e_model_mismatch (a pool update moved the box).
    moved_once: AtomicBool,
    /// After an e2e_open_failed, the gateway offers the failing box last (it routes elsewhere).
    reroute_on_open_failed: AtomicBool,
    /// Operator-attested (non-TEE) boxes: they answer with the box key's signature, not a quote.
    operator_boxes: Mutex<HashSet<String>>,
    /// Boxes the platform has a box card for (another KMS), and how many card fetches.
    carded_boxes: Mutex<HashSet<String>>,
    box_cards: AtomicUsize,
    /// The box card names another compose than the box proved.
    card_wrong_compose: AtomicBool,
    /// Box proofs (and operator cards) live this many seconds instead of an hour.
    proof_life_s: Mutex<Option<u64>>,
    /// The gateway hands the proxy a sealing key the box's proof doesn't bind.
    unbound_key: Mutex<HashSet<String>>,
    /// Phala CPU-only boxes (dstack-tdx, no GPU): no GPU evidence, the CPU check names dstack-tdx.
    phala_cpu_boxes: Mutex<HashSet<String>>,
    /// A Phala CPU box leaves out dstack's runtime event log.
    drop_event_log: AtomicBool,
    /// Operator cards served.
    cards: AtomicUsize,
    /// Sign operator cards with this seed instead of the vectors' operator seed.
    card_seed: Mutex<Option<[u8; 32]>>,
    /// Answer the operator card route with this status instead of the card.
    card_status: Mutex<Option<u16>>,
    /// Answers carry a box-signed v2 receipt (bound to a kept proof at `/v1/attestations/{id}`).
    sign_receipts: AtomicBool,
    /// The gateway leaves out `x-receipt-id` (an older gateway).
    no_receipt_id: AtomicBool,
    /// The signed receipt names another answer than the one sent: its hashes check fails.
    receipt_for_other_answer: AtomicBool,
    /// The box speaks box protocol v1.2: asked, it streams delta pieces (reasoning, a tool call,
    /// the finish), and a whole answer carries its reasoning. Off: an older box, text only.
    delta_box: AtomicBool,
    /// The stream breaks: a `failed` line with this code after the first piece.
    stream_fails_with: Mutex<Option<String>>,
    /// `/v1/e2e/route` waits this long before it answers (a gateway that accepts and goes silent).
    route_delay: Mutex<Duration>,
    /// The answer sends its 200, headers and first line, then never another byte (a stalled box).
    stall_answer: AtomicBool,
    /// Every header the gateway saw in clear on route, proof and send calls ("name: value").
    clear_headers: Mutex<Vec<String>>,
    // ---- rollout scenarios (22 Dec)
    /// Per box: the compose hash it measures (its release); default `c0…`.
    compose_of: Mutex<std::collections::HashMap<String, String>>,
    /// Per box: the OS image it measures; default `OS_IMAGE`.
    os_of: Mutex<std::collections::HashMap<String, String>>,
    /// Per box: the KMS its keys come from; default ours (`release().key_provider_id`).
    kms_of: Mutex<std::collections::HashMap<String, String>>,
    /// Boxes whose quote dstack-verifier says is not valid (a tampered quote).
    quote_invalid: Mutex<HashSet<String>>,
    /// Boxes whose verified report_data binds another nonce (a replayed proof).
    wrong_report: Mutex<HashSet<String>>,
    /// dstack-verifier doesn't answer.
    verifier_down: AtomicBool,
    /// Box cards live this many ms instead of an hour.
    box_card_life_ms: Mutex<Option<u64>>,
    /// `/v1/e2e/route` answers this (status, code) instead of a route.
    route_fails: Mutex<Option<(u16, String)>>,
    /// A failing route or send answers this whole body instead of `{"error":{"code"}}`.
    fail_body: Mutex<Option<Value>>,
    /// `/v1/e2e/chat/completions` answers this (status, code) instead of an answer.
    chat_fails: Mutex<Option<(u16, String)>>,
    /// The gateway is down behind its edge: every call answers a bare 502 page.
    down: AtomicBool,
    /// Boxes whose keyset card names no sealing key.
    card_no_key: Mutex<HashSet<String>>,
    /// `GET /v1/public/attestations` `references[]` (release A, `c0…`, live by default).
    references: Mutex<Vec<Value>>,
    /// The published list answers this status instead.
    list_status: Mutex<Option<u16>>,
    /// Published-list fetches.
    list_fetches: AtomicUsize,
    /// Per box: the byte its quote's MRTD is filled with (another OS build); default 0.
    mrtd_of: Mutex<std::collections::HashMap<String, u8>>,
    /// Route and send answers carry the API's rate-limit headers (and `Retry-After` on a 429),
    /// plus headers the proxy must never pass on.
    rate_limits: AtomicBool,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap()
}

impl Gw {
    fn test_box(&self, id: &str) -> Arc<TestBox> {
        let mut boxes = lock(&self.boxes);
        if let Some((_, b)) = boxes.iter().find(|(i, _)| i == id) {
            return b.clone();
        }
        let rebuilt = lock(&self.rebuilds).get(id).copied().unwrap_or(0);
        let seed: [u8; 64] = Sha512::digest(format!("{id}/{rebuilt}").as_bytes()).into();
        let b = Arc::new(TestBox::from_seed(seed));
        boxes.push((id.to_owned(), b.clone()));
        b
    }

    /// The box VM is recreated (or moved to another model): same server id, a new key.
    fn rebuild(&self, id: &str) {
        *lock(&self.rebuilds).entry(id.to_owned()).or_default() += 1;
        lock(&self.boxes).retain(|(i, _)| i != id);
    }

    /// What this box measures, for the fake dstack-verifier: its release (compose, OS), its KMS,
    /// and any fault the test set.
    fn measured(&self, id: &str) -> Value {
        let mut m = json!({});
        if let Some(c) = lock(&self.compose_of).get(id) {
            m["compose"] = json!(c);
        }
        if let Some(o) = lock(&self.os_of).get(id) {
            m["os"] = json!(o);
        }
        if let Some(k) = lock(&self.kms_of).get(id) {
            m["kms"] = json!(k);
        }
        m["quote_invalid"] = json!(lock(&self.quote_invalid).contains(id));
        m["wrong_report"] = json!(lock(&self.wrong_report).contains(id));
        m["verifier_down"] = json!(self.verifier_down.load(Ordering::SeqCst));
        m["mrtd_byte"] = json!(lock(&self.mrtd_of).get(id).copied().unwrap_or(0));
        m
    }

    fn token(&self) -> String {
        let mut issued = lock(&self.issued);
        let t = format!("rt-{}", issued.len() + 1);
        issued.push(t.clone());
        t
    }
}

fn gw_error(status: u16, code: &str) -> Response {
    (
        StatusCode::from_u16(status).unwrap(),
        axum::Json(json!({"error": {"code": code}})),
    )
        .into_response()
}

/// A refusal: the test's whole body when it set one, else `{"error":{"code"}}`.
fn gw_fail(gw: &Gw, status: u16, code: &str) -> Response {
    match lock(&gw.fail_body).clone() {
        Some(body) => (StatusCode::from_u16(status).unwrap(), axum::Json(body)).into_response(),
        None => gw_error(status, code),
    }
}

/// What the edge answers while the gateway behind it is down: a bare 502 page, no JSON.
fn bad_gateway_page() -> Response {
    (StatusCode::BAD_GATEWAY, "<html>502 Bad Gateway</html>").into_response()
}

fn keep_headers(gw: &Gw, h: &HeaderMap) {
    let mut kept = lock(&gw.clear_headers);
    for (name, value) in h {
        kept.push(format!(
            "{name}: {}",
            String::from_utf8_lossy(value.as_bytes())
        ));
    }
}

fn authed(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some(&format!("Bearer {KEY}"))
}

async fn gw_models(h: HeaderMap) -> Response {
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    axum::Json(json!({"data": [{"id": "plain-model", "sealed": false}, {"id": "sealed-model"}]}))
        .into_response()
}

/// The API's rate-limit headers on a gateway answer, when the test asks for them: the proxy
/// passes these on, and only these (never a cookie or another header of the gateway's).
fn with_rate_limits(gw: &Gw, mut r: Response) -> Response {
    if gw.rate_limits.load(Ordering::SeqCst) {
        let is_429 = r.status() == StatusCode::TOO_MANY_REQUESTS;
        let h = r.headers_mut();
        for (k, v) in [
            ("x-ratelimit-limit-requests", "60"),
            (
                "x-ratelimit-remaining-requests",
                if is_429 { "0" } else { "59" },
            ),
            ("x-ratelimit-reset-requests", "7s"),
            ("x-ratelimit-limit-tokens", "100000"),
            ("set-cookie", "gw_session=abc"),
            ("x-gateway-internal", "do-not-pass"),
        ] {
            h.insert(k, v.parse().unwrap());
        }
        if is_429 {
            h.insert("retry-after", "7".parse().unwrap());
        }
    }
    r
}

async fn gw_route(State(gw): State<Arc<Gw>>, h: HeaderMap) -> Response {
    let r = gw_route_answer(&gw, h).await;
    with_rate_limits(&gw, r)
}

async fn gw_route_answer(gw: &Arc<Gw>, h: HeaderMap) -> Response {
    keep_headers(gw, &h);
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    gw.routes.fetch_add(1, Ordering::SeqCst);
    if gw.down.load(Ordering::SeqCst) {
        return bad_gateway_page();
    }
    if let Some((status, code)) = lock(&gw.route_fails).clone() {
        return gw_fail(gw, status, &code);
    }
    let delay = *lock(&gw.route_delay);
    tokio::time::sleep(delay).await;
    let ids = lock(&gw.offer).clone();
    axum::Json(json!({"server_ids": ids, "route_token": gw.token()})).into_response()
}

async fn gw_attest(State(gw): State<Arc<Gw>>, h: HeaderMap, body: Bytes) -> Response {
    keep_headers(&gw, &h);
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    gw.attests.fetch_add(1, Ordering::SeqCst);
    if gw.down.load(Ordering::SeqCst) {
        return bad_gateway_page();
    }
    let delay = *lock(&gw.attest_delay);
    tokio::time::sleep(delay).await;
    let asked: Value = serde_json::from_slice(&body).unwrap();
    let id = asked["server_id"].as_str().unwrap().to_owned();
    lock(&gw.attested).push(id.clone());
    let nonce = asked["nonce"].as_str().unwrap();
    let life = lock(&gw.proof_life_s).unwrap_or(3600);
    let not_after = trishool_proxy_core::usage::now_ms() / 1000 + life;
    let card = if lock(&gw.card_no_key).contains(&id) {
        json!({"not_after": not_after, "subject": {"model_release_id": "rel-1"}}).to_string()
    } else {
        json!({"e2e_key": gw.test_box(&id).e2e_key(), "not_after": not_after, "subject": {"model_release_id": "rel-1"}}).to_string()
    };
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(card.as_bytes())));
    // The proof binds `digest` (this card); the gateway then hands over another key.
    let card = if lock(&gw.unbound_key).contains(&id) {
        json!({"e2e_key": TestBox::from_seed([7; 64]).e2e_key(), "not_after": not_after, "subject": {"model_release_id": "rel-1"}}).to_string()
    } else {
        card
    };
    if lock(&gw.operator_boxes).contains(&id) {
        let sig = vector_seed("box_private_seed_hex").sign(&statement(&digest, nonce));
        return axum::Json(json!({
            "server_id": id,
            "attest_result": {
                "attestation": "", "info": "{}", "gpu": "", "keyset_digest": digest, "card": card,
                "operator_attested": {"format": "trishool-operator-attested-v1", "box_key": vector_box_key(),
                    "sig": URL_SAFE_NO_PAD.encode(sig.to_bytes())},
            }
        }))
        .into_response();
    }
    let phala_cpu = lock(&gw.phala_cpu_boxes).contains(&id);
    let event_log = !gw.drop_event_log.load(Ordering::SeqCst);
    let attestation = fake_attestation(
        nonce,
        &digest,
        lock(&gw.bad).contains(&id),
        phala_cpu && event_log,
        &gw.measured(&id),
    );
    if phala_cpu {
        return axum::Json(json!({
            "server_id": id,
            "attest_result": {
                "attestation": json!({"attestation": attestation}).to_string(),
                "info": json!({"app_id": release().app_id}).to_string(),
                "gpu": "",
                "keyset_digest": digest,
                "card": card,
            }
        }))
        .into_response();
    }
    let evidence = json!([{"arch": "HOPPER", "certificate": "c", "evidence": "e"}]);
    let bundle = json!({"vendor": "nvidia", "format": "nvidia-nvattest-collect-evidence-json-v1",
        "evidence": hex::encode(serde_json::to_vec(&evidence).unwrap())});
    axum::Json(json!({
        "server_id": id,
        "attest_result": {
            "attestation": json!({"attestation": attestation}).to_string(),
            "info": json!({"app_id": release().app_id}).to_string(),
            "gpu": json!({"bundles": [bundle]}).to_string(),
            "keyset_digest": digest,
            "card": card,
        }
    }))
    .into_response()
}

async fn gw_chat(State(gw): State<Arc<Gw>>, h: HeaderMap, body: Bytes) -> Response {
    let r = gw_chat_answer(&gw, h, body).await;
    with_rate_limits(&gw, r)
}

async fn gw_chat_answer(gw: &Arc<Gw>, h: HeaderMap, body: Bytes) -> Response {
    keep_headers(gw, &h);
    if !authed(&h) {
        return gw_error(401, "unauthorized");
    }
    let text = String::from_utf8_lossy(&body).into_owned();
    lock(&gw.carried).push(text);
    let id = h
        .get("x-trishool-box")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let token = h
        .get("x-trishool-route-token")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    lock(&gw.sends).push((id.clone(), token.clone()));
    if gw.down.load(Ordering::SeqCst) {
        return bad_gateway_page();
    }
    if let Some((status, code)) = lock(&gw.chat_fails).clone() {
        return gw_fail(gw, status, &code);
    }
    if gw.refuse_token_once.swap(false, Ordering::SeqCst)
        || !token.as_ref().is_some_and(|t| lock(&gw.issued).contains(t))
    {
        return gw_error(403, "route_token_refused");
    }
    if lock(&gw.full).contains(&id) {
        let others: Vec<String> = lock(&gw.offer)
            .iter()
            .filter(|b| !lock(&gw.full).contains(*b))
            .filter(|_| !gw.empty_409_route.load(Ordering::SeqCst))
            .cloned()
            .collect();
        let mut r = gw_error(409, "sealed_box_unavailable");
        r.headers_mut()
            .insert("X-Trishool-Route", others.join(",").parse().unwrap());
        r.headers_mut()
            .insert("X-Trishool-Route-Token", gw.token().parse().unwrap());
        return r;
    }
    if gw.moved_once.swap(false, Ordering::SeqCst) {
        return gw_error(400, "e2e_model_mismatch");
    }
    let sent: Value = serde_json::from_slice(&body).unwrap();
    let blob = STANDARD.decode(sent["blob"].as_str().unwrap()).unwrap();
    // The box can't open a blob sealed to its old key: the gateway's 400, before any answer.
    let Some(plaintext) = gw
        .test_box(&id)
        .open_request(&blob)
        .ok()
        .filter(|_| !lock(&gw.never_opens).contains(&id))
    else {
        if gw.reroute_on_open_failed.load(Ordering::SeqCst) {
            let mut offer = lock(&gw.offer);
            offer.retain(|b| b != &id);
            offer.push(id.clone());
        }
        return gw_error(400, "e2e_open_failed");
    };
    let opened: Value = serde_json::from_slice(&plaintext).unwrap();
    let stream = opened["stream"] == json!(true);
    let delta_box = gw.delta_box.load(Ordering::SeqCst);
    let deltas = delta_box && opened["e2e_delta"] == json!(true);
    lock(&gw.opened).push(opened);
    let usage = json!({"prompt_tokens": 9, "completion_tokens": 5, "total_tokens": 14});
    let events = if stream {
        let pieces: Vec<Vec<u8>> = if deltas {
            vec![
                TestBox::delta_piece(&json!({"delta": {"reasoning_content": "Thinking."}})),
                b"Hello from ".to_vec(),
                TestBox::delta_piece(&json!({"delta": {"content": "the sealed box"}})),
                TestBox::delta_piece(&json!({"delta": {"tool_calls": [tool_call()]}})),
                TestBox::delta_piece(&json!({"delta": {}, "finish_reason": "tool_calls"})),
            ]
        } else {
            vec![b"Hello from ".to_vec(), b"the sealed box".to_vec()]
        };
        let mut events = TestBox::seal_stream_raw(&plaintext, &pieces).unwrap();
        let done = events.pop().unwrap();
        events.push(json!({"usage": usage}));
        events.push(done);
        events
    } else {
        let mut answer = json!({"id": "x", "object": "chat.completion", "choices": [{"index": 0,
            "message": {"role": "assistant", "content": ANSWER}, "finish_reason": "stop"}], "usage": usage});
        if delta_box {
            answer["choices"][0]["message"]["reasoning_content"] = json!("Thinking.");
        }
        vec![TestBox::seal_answer(&plaintext, &answer).unwrap()]
    };
    let mut out = String::new();
    let fails_with = lock(&gw.stream_fails_with).clone().filter(|_| stream);
    for (i, e) in events.into_iter().enumerate() {
        out.push_str(&json!({"type": "chunk", "data": e.to_string()}).to_string());
        out.push('\n');
        if let Some(code) = &fails_with
            && i == 1
        {
            out.push_str(&json!({"type": "failed", "code": code}).to_string());
            out.push('\n');
            break;
        }
    }
    if fails_with.is_none() {
        let receipt = if gw.sign_receipts.load(Ordering::SeqCst) {
            let text = if gw.receipt_for_other_answer.load(Ordering::SeqCst) {
                "Hello from another box"
            } else {
                ANSWER
            };
            let served =
                json!({"zdr": true, "tee": "tdx+h100-cc", "trust": "hardware", "sealed": true});
            signed_receipt(&id, &plaintext, &blob, text, served)
        } else {
            Value::Null
        };
        out.push_str(&json!({"type": "done", "receipt": receipt}).to_string());
        out.push('\n');
    }
    if gw.stall_answer.load(Ordering::SeqCst) {
        let first = out
            .split_inclusive('\n')
            .next()
            .unwrap_or_default()
            .to_owned();
        let body = async_stream::stream! {
            yield Ok::<_, std::io::Error>(Bytes::from(first));
            futures_util::future::pending::<()>().await;
        };
        return (
            [("content-type", "application/x-ndjson")],
            axum::body::Body::from_stream(body),
        )
            .into_response();
    }
    let mut answer = ([("content-type", "application/x-ndjson")], out).into_response();
    if !gw.no_receipt_id.load(Ordering::SeqCst) {
        answer
            .headers_mut()
            .insert("x-receipt-id", RECEIPT_ID.parse().unwrap());
    }
    answer
}

const RECEIPT_ID: &str = "rcpt-01JF0000000000000000000042";
const PROOF_NONCE: &str = "b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8b8";

/// The fake box's session key: it signs receipts; its kept proof names it.
fn session_key() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn session_text() -> String {
    URL_SAFE_NO_PAD.encode(session_key().verifying_key().to_bytes())
}

fn proof_id() -> String {
    hex::encode(trishool_receipts::report_data(PROOF_NONCE, &session_text(), None).unwrap())
}

/// `GET /v1/attestations/{id}`: the kept proof the receipt names (public).
async fn gw_attestation(Path(id): Path<String>) -> Response {
    if id != proof_id() {
        return gw_error(404, "not_found");
    }
    axum::Json(json!({"session_key": session_text(), "nonce": PROOF_NONCE,
        "model_release_id": null, "verdict": "pass", "checked_at": "2026-01-01T00:00:00+00:00",
        "revoked_at": null, "attestation_id": id}))
    .into_response()
}

/// A box-signed v2 receipt for this sealed request and an answer with `text`.
fn signed_receipt(
    server_id: &str,
    plaintext: &[u8],
    blob: &[u8],
    text: &str,
    served: Value,
) -> Value {
    let sha = |b: &[u8]| hex::encode(Sha256::digest(b));
    let opened: Value = serde_json::from_slice(plaintext).unwrap();
    let response_pk = STANDARD
        .decode(opened["e2e_response_pk"].as_str().unwrap())
        .unwrap();
    let now = trishool_proxy_core::usage::now_ms();
    let mut r = json!({
        "v": 2, "kind": "trishool-receipt", "receipt_id": RECEIPT_ID,
        "request_id": format!("chatcmpl-{}", "0".repeat(32)),
        "endpoint": "/v1/chat/completions", "method": "POST", "status": 200,
        "outcome": "completed", "finish_reason": "stop", "served_at": now,
        "times": {"received_at": now, "first_token_at": now, "finished_at": now},
        "model": "sealed-model", "model_release_id": "rel-1",
        "weights_manifest_hash": format!("sha256:{}", "cd".repeat(32)),
        "usage": {"prompt_tokens": 9, "cached_tokens": 0, "completion_tokens": 5},
        "req_sha256": sha(plaintext),
        "resp_sha256": trishool_receipts::answer_sha256(text, None).unwrap(),
        "caller": null,
        "served": served,
        "box": {"server_id": server_id, "box_release_id": "r1", "attestation_id": proof_id()},
        "session_id": format!("sha256:{}", proof_id()),
        "workload_keyset_digest": null,
        "e2ee": {"scheme": "mlkem768-hkdf-sha256-chacha20poly1305-gzip",
            "e2ee_key_id": format!("mlkem768:{}", "ab".repeat(16)),
            "kem_ct_sha256": sha(&blob[..1088]), "request_blob_sha256": sha(blob),
            "response_key_sha256": sha(&response_pk), "response_sealed": true},
        "toploc_commitment": null,
    });
    let key = session_key();
    r["key_id"] = json!(trishool_receipts::key_id(&key.verifying_key().to_bytes()));
    let signed = trishool_receipts::v2::signed_bytes(r.as_object().unwrap());
    r["signature"] = json!(URL_SAFE_NO_PAD.encode(key.sign(&signed).to_bytes()));
    r
}

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../../vectors/operator_attested_v1.json")).unwrap()
}

fn vector_seed(name: &str) -> SigningKey {
    let raw: [u8; 32] = hex::decode(vectors()[name].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    SigningKey::from_bytes(&raw)
}

fn vector_box_key() -> String {
    vectors()["customer_attest"]["box_key"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn operator_key() -> String {
    vectors()["operator_public_key"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// `GET /v1/public/operator-cards/{id}`: public, signed by the operator key, valid 1 h.
async fn gw_operator_card(State(gw): State<Arc<Gw>>, Path(id): Path<String>) -> Response {
    gw.cards.fetch_add(1, Ordering::SeqCst);
    if let Some(status) = *lock(&gw.card_status) {
        return gw_error(status, "card_route_failed");
    }
    if !lock(&gw.operator_boxes).contains(&id) {
        return gw_error(404, "card_not_found");
    }
    let now = trishool_proxy_core::usage::now_ms();
    let mut card = vectors()["operator_card"].as_object().unwrap().clone();
    card.remove("sig");
    card.insert("server_id".into(), json!(id));
    card.insert("issued_at_ms".into(), json!(now));
    let life_ms = lock(&gw.proof_life_s).unwrap_or(3600) * 1000;
    card.insert("not_after_ms".into(), json!(now + life_ms));
    let signer = match *lock(&gw.card_seed) {
        Some(seed) => SigningKey::from_bytes(&seed),
        None => vector_seed("operator_private_seed_hex"),
    };
    let sig = signer.sign(&trishool_attest::canonical(&Value::Object(card.clone())).unwrap());
    card.insert("sig".into(), json!(URL_SAFE_NO_PAD.encode(sig.to_bytes())));
    axum::Json(Value::Object(card)).into_response()
}

/// `GET /v1/public/box-cards/{id}`: what the platform admitted for a TEE box (the fake verifier's
/// measurements and the box's own sealing key), signed by the operator key, valid 1 h.
async fn gw_box_card(State(gw): State<Arc<Gw>>, Path(id): Path<String>) -> Response {
    gw.box_cards.fetch_add(1, Ordering::SeqCst);
    if !lock(&gw.carded_boxes).contains(&id) {
        return gw_error(404, "card_not_found");
    }
    let now = trishool_proxy_core::usage::now_ms();
    let e2e_raw = URL_SAFE_NO_PAD.decode(gw.test_box(&id).e2e_key()).unwrap();
    let card = json!({
        "purpose": "trishool.box_card.v1", "server_id": id, "tee": "tdx", "trust": "tee",
        "profile": "phala",
        "os_image_hash": lock(&gw.os_of).get(&id).cloned().unwrap_or_else(|| OS_IMAGE.to_owned()),
        "compose_hash": if gw.card_wrong_compose.load(Ordering::SeqCst) { "c1".repeat(32) }
            else { lock(&gw.compose_of).get(&id).cloned().unwrap_or_else(|| "c0".repeat(32)) },
        "key_provider_id": lock(&gw.kms_of).get(&id).cloned().unwrap_or_else(|| release().key_provider_id),
        "e2e_key_sha256": hex::encode(sha2::Sha256::digest(e2e_raw)),
        "checked_at_ms": now, "issued_at_ms": now,
        "not_after_ms": now + lock(&gw.box_card_life_ms).unwrap_or(3_600_000),
    });
    let sig =
        vector_seed("operator_private_seed_hex").sign(&trishool_attest::canonical(&card).unwrap());
    let mut card = card;
    card["sig"] = json!(URL_SAFE_NO_PAD.encode(sig.to_bytes()));
    axum::Json(card).into_response()
}

/// `GET /v1/public/attestations`: the platform's published releases (public, no key).
async fn gw_published(State(gw): State<Arc<Gw>>) -> Response {
    gw.list_fetches.fetch_add(1, Ordering::SeqCst);
    if let Some(status) = *lock(&gw.list_status) {
        return gw_error(status, "list_failed");
    }
    let references = lock(&gw.references).clone();
    axum::Json(json!({"boxes": [], "references": references, "models": [], "engines": []}))
        .into_response()
}

/// A published release: its compose, and the OS measurements (MRTD, RTMR0..2) the fake quote
/// carries (48 zero bytes each, unless a test changes a box's MRTD).
fn reference(compose: &str, state: &str) -> Value {
    let zeros = "00".repeat(48);
    json!({"compose_hash": compose, "os_image_hash": OS_IMAGE, "state": state, "name": format!("rel-{}", &compose[..4]),
        "mrtd": zeros, "rtmr0": zeros, "rtmr1": zeros, "rtmr2": zeros,
        "retired_at": if state == "retired" { json!("2026-12-22T00:00:00Z") } else { Value::Null }})
}

async fn gateway() -> (Arc<Gw>, String) {
    let gw = Arc::new(Gw::default());
    *lock(&gw.offer) = vec!["box-a1".into(), "box-b2".into()];
    *lock(&gw.references) = vec![reference(&"c0".repeat(32), "live")];
    let app = Router::new()
        .route("/v1/models", get(gw_models))
        .route("/v1/e2e/route", post(gw_route))
        .route("/v1/e2e/attest", post(gw_attest))
        .route("/v1/e2e/chat/completions", post(gw_chat))
        .route("/v1/public/operator-cards/{id}", get(gw_operator_card))
        .route("/v1/public/box-cards/{id}", get(gw_box_card))
        .route("/v1/public/attestations", get(gw_published))
        .route("/v1/attestations/{id}", get(gw_attestation))
        .with_state(gw.clone());
    let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", tcp.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(tcp, app).await.unwrap() });
    (gw, url)
}

// ---------------------------------------------------------------- fake hardware checkers

/// A dstack attestation (MessagePack, hex) with an honest version 4 TDX quote for this nonce, plus
/// a `fake` entry carrying what the fake checker needs to answer like dstack-verifier would.
fn fake_attestation(
    nonce: &str,
    keyset_digest: &str,
    bad: bool,
    phala_cpu: bool,
    measured: &Value,
) -> String {
    use rmpv::Value as M;
    let mut quote = vec![0u8; 632];
    quote[0..2].copy_from_slice(&4u16.to_le_bytes());
    quote[4..8].copy_from_slice(&0x81u32.to_le_bytes());
    quote[568..600].copy_from_slice(&binding(&statement(keyset_digest, nonce)));
    // MRTD: the TD report body's bytes 136..184 (after the 48-byte v4 header).
    let mrtd = measured["mrtd_byte"].as_u64().unwrap_or(0) as u8;
    quote[48 + 136..48 + 184].fill(mrtd);
    let variant = if phala_cpu {
        "dstack-tdx"
    } else {
        "dstack-gcp-tdx"
    };
    let mut fake = json!({"nonce": nonce, "kd": keyset_digest, "bad": bad, "variant": variant});
    for (k, v) in measured.as_object().unwrap() {
        fake[k] = v.clone();
    }
    let fake = fake.to_string();
    let doc = M::Map(vec![
        (
            M::from("platform"),
            M::Map(vec![(
                M::from("data"),
                M::Map(vec![(M::from("quote"), M::Binary(quote))]),
            )]),
        ),
        (M::from("fake"), M::from(fake.as_str())),
    ]);
    let doc = match (phala_cpu, doc) {
        // dstack's runtime event log, with no gpu-attestation event: no GPU was measured at boot.
        (true, M::Map(mut entries)) => {
            entries.push((
                M::from("stack"),
                M::Map(vec![(
                    M::from("data"),
                    M::Map(vec![(M::from("runtime_events"), M::Array(vec![]))]),
                )]),
            ));
            M::Map(entries)
        }
        (_, doc) => doc,
    };
    let mut out = vec![];
    rmpv::encode::write_value(&mut out, &doc).unwrap();
    hex::encode(out)
}

struct FakeCpu;

impl CpuVerifier for FakeCpu {
    fn verify<'a>(&'a self, attestation_hex: &'a str) -> BoxFut<'a, Result<Value, Refused>> {
        let doc = rmpv::decode::read_value(&mut hex::decode(attestation_hex).unwrap().as_slice())
            .unwrap();
        let fake = doc
            .as_map()
            .unwrap()
            .iter()
            .find(|(k, _)| k.as_str() == Some("fake"))
            .unwrap();
        let quote: Value = serde_json::from_str(fake.1.as_str().unwrap()).unwrap();
        if quote["verifier_down"] == json!(true) {
            return Box::pin(async { Err(Refused::new("dstack_verifier_unavailable")) });
        }
        let nonce = if quote["wrong_report"] == json!(true) {
            "9f".repeat(32)
        } else {
            quote["nonce"].as_str().unwrap().to_owned()
        };
        let report = binding(&statement(quote["kd"].as_str().unwrap(), &nonce));
        let text =
            |k: &str, default: String| quote[k].as_str().map(str::to_owned).unwrap_or(default);
        let compose = if quote["bad"] == json!(true) {
            "dd".repeat(32)
        } else {
            text("compose", "c0".repeat(32))
        };
        let quote_ok = quote["quote_invalid"] != json!(true);
        let answer = json!({"is_valid": quote_ok, "details": {
            "quote_verified": quote_ok, "event_log_verified": true, "os_image_hash_verified": true,
            "tee_variant": quote["variant"],
            "report_data": format!("{}{}", hex::encode(report), "00".repeat(32)),
            "tcb_status": "UpToDate",
            "key_provider": {"name": "kms", "id": text("kms", release().key_provider_id)},
            "app_info": {"app_id": release().app_id, "compose_hash": compose,
                "os_image_hash": text("os", OS_IMAGE.to_owned())},
        }});
        Box::pin(async move { Ok(answer) })
    }
}

struct FakeGpu;

impl GpuVerifier for FakeGpu {
    fn verify<'a>(&'a self, _: &'a [Value], _: &'a str) -> BoxFut<'a, Result<Vec<Value>, Refused>> {
        let claims = vec![
            json!({"measres": "success", "x-nvidia-gpu-attestation-report-nonce-match": true, "hwmodel": "GH100 A01 GSP BROM"}),
        ];
        Box::pin(async move { Ok(claims) })
    }
}

// ---------------------------------------------------------------- the proxy under test

struct Proxy {
    svc: Service,
    dir: tempfile::TempDir,
    url: String,
    token: String,
    http: reqwest::Client,
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn proxy(gateway_url: &str, tweak: impl FnOnce(&mut Settings)) -> Proxy {
    proxy_in(gateway_url, tweak, false).await
}

async fn proxy_in(gateway_url: &str, tweak: impl FnOnce(&mut Settings), reseller: bool) -> Proxy {
    proxy_open(gateway_url, tweak, |s| s.reseller = reseller).await
}

/// As `proxy_in`, with `open` applied to settings that are never saved (reseller, enforcement).
async fn proxy_open(
    gateway_url: &str,
    tweak: impl FnOnce(&mut Settings),
    open: impl FnOnce(&mut Settings),
) -> Proxy {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::isolated(dir.path().to_path_buf());
    paths.ensure().unwrap();
    let mut s = Settings {
        gateway_url: gateway_url.into(),
        port: free_port(),
        release: release(),
        ..Settings::default()
    };
    tweak(&mut s);
    config::save_settings(&paths, &s).unwrap();
    let svc = Service::open_with(paths, open).unwrap();
    svc.use_checkers(Arc::new(FakeCpu), Arc::new(FakeGpu));
    svc.inner()
        .secrets
        .update(|x| x.api_key = Some(KEY.into()))
        .unwrap();
    let addr = svc.serve().await.unwrap();
    let token = svc.reveal_token(None).unwrap();
    Proxy {
        svc,
        dir,
        url: format!("http://{addr}"),
        token,
        http: reqwest::Client::new(),
    }
}

impl Proxy {
    fn chat_body(stream: bool) -> Value {
        json!({"model": "sealed-model", "stream": stream, "messages": [{"role": "user", "content": PROMPT}]})
    }

    async fn chat(&self, stream: bool) -> reqwest::Response {
        self.chat_in(stream, "c-1").await
    }

    /// A chat in one conversation: a new conversation gets its own route.
    async fn chat_in(&self, stream: bool, conversation: &str) -> reqwest::Response {
        self.http
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.token)
            .header("x-trishool-conversation-id", conversation)
            .json(&Self::chat_body(stream))
            .send()
            .await
            .unwrap()
    }

    /// Every file the proxy wrote, except the owner-only secrets file.
    fn written(&self) -> String {
        let mut all = String::new();
        for entry in walk(self.dir.path()) {
            if entry.file_name().is_some_and(|n| n == "credentials.json") {
                continue;
            }
            all.push_str(&String::from_utf8_lossy(
                &std::fs::read(&entry).unwrap_or_default(),
            ));
        }
        all
    }
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = vec![];
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p))
        } else {
            out.push(p)
        }
    }
    out
}

async fn protected(gw_url: &str, tweak: impl FnOnce(&mut Settings)) -> Proxy {
    let p = proxy(gw_url, tweak).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Protected, "{:?}", snap.problem);
    p
}

/// A refused request: its exact status and error code, and nothing else was sent. Returns the body.
async fn refused_with(r: reqwest::Response, status: u16, code: &str) -> String {
    let got = r.status().as_u16();
    let body = r.text().await.unwrap();
    let found = serde_json::from_str::<Value>(&body)
        .ok()
        .and_then(|v| {
            v.pointer("/error/code")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .unwrap_or_default();
    assert_eq!((got, found.as_str()), (status, code), "{body}");
    body
}

// ---------------------------------------------------------------- the sealed path

// A CPU-only dstack-tdx box (no GPU) is proven, the request is sealed to its key, and the answer
// opens here. The gateway carries sealed bytes only.
#[tokio::test]
async fn a_phala_cpu_box_is_proven_sealed_to_and_its_answer_opens_here() {
    let (gw, url) = gateway().await;
    lock(&gw.phala_cpu_boxes).extend(["box-a1".to_owned(), "box-b2".to_owned()]);
    let p = protected(&url, |_| {}).await;

    let r = p.chat(false).await;

    let status = r.status();
    let answer: Value = r.json().await.unwrap();
    assert_eq!(status, 200, "{answer}");
    assert_eq!(answer["choices"][0]["message"]["content"], ANSWER);
    assert_eq!(lock(&gw.opened)[0]["messages"][0]["content"], PROMPT);
    assert!(lock(&gw.carried).iter().all(|b| !b.contains(PROMPT)));
    let v = p.svc.verification().expect("a proof");
    assert!(v.ok, "{v:?}");
    assert!(v.summary.starts_with("TEE"), "{}", v.summary);
    assert_eq!(lock(&gw.sends)[0].0, "box-a1");
}

// A box that sends no GPU proof must send dstack's event log, so "no GPU" is proven from its
// measured boot, never just claimed. Without it the box is refused and nothing is sent. (A boot
// log that did measure a GPU is refused in crates/attest's customer_proof tests.)
#[tokio::test]
async fn a_cpu_box_must_send_a_readable_event_log() {
    let (gw, url) = gateway().await;
    lock(&gw.phala_cpu_boxes).insert("box-a1".to_owned());
    *lock(&gw.offer) = vec!["box-a1".into()];
    gw.drop_event_log.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let r = p.chat(false).await;

    assert_eq!(r.status(), 502);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn a_request_is_sealed_to_the_proven_box_and_the_answer_opens_here() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;

    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let v = p.svc.verification().unwrap();
    assert!(v.ok);
    assert!(v.checks.iter().all(|c| c.ok == Some(true)));
    // The window never names boxes.
    assert!(!serde_json::to_string(&v).unwrap().contains("box-a1"));
    let answer: Value = r.json().await.unwrap();
    assert_eq!(answer["choices"][0]["message"]["content"], ANSWER);

    // The box read the prompt; the gateway only ever carried sealed bytes.
    assert_eq!(lock(&gw.opened)[0]["messages"][0]["content"], PROMPT);
    // The client set no max_tokens, so none is added: the gateway picks the default.
    assert!(lock(&gw.opened)[0].get("max_tokens").is_none());
    assert!(
        lock(&gw.carried)
            .iter()
            .all(|b| !b.contains(PROMPT) && !b.contains("blue folder"))
    );
    // Sent to the gateway's first choice with the token it issued for that list.
    let (sent_to, token) = lock(&gw.sends)[0].clone();
    assert_eq!(sent_to, "box-a1");
    assert!(lock(&gw.issued).contains(&token.unwrap()));

    // Usage keeps counts, never content or keys.
    let recent = p.svc.snapshot().recent;
    assert_eq!(recent.len(), 1);
    assert_eq!(
        (recent[0].prompt_tokens, recent[0].completion_tokens),
        (9, 5)
    );
    assert_eq!(recent[0].agent, "default");
    let written = p.written();
    for secret in [PROMPT, ANSWER, KEY, p.token.as_str()] {
        assert!(!written.contains(secret), "a file holds {secret:?}");
    }
}

#[tokio::test]
async fn turning_on_is_not_tied_to_any_model_or_box() {
    // 10 Dec demo: the key's first listed model had no box, and the app refused to turn on.
    let (gw, url) = gateway().await;
    lock(&gw.offer).clear();

    let p = protected(&url, |_| {}).await;

    // No route asked, no box proven at start: each request proves its own box.
    assert_eq!(gw.routes.load(Ordering::SeqCst), 0);
    assert_eq!(gw.attests.load(Ordering::SeqCst), 0);
    assert!(p.svc.verification().is_none());
    // A request with no box free is refused and nothing is sent.
    refused_with(p.chat(false).await, 503, "no_sealed_box").await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn a_streamed_answer_opens_piece_by_piece() {
    // An older box drops the delta ask it can't read and streams text: it still opens.
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let r = p.chat(true).await;
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("\"content\":\"Hello from \""), "{text}");
    assert!(text.contains("\"content\":\"the sealed box\""));
    assert!(text.contains("\"total_tokens\":14"));
    assert!(text.contains("\"finish_reason\":\"stop\""), "{text}");
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");
    assert_eq!(
        lock(&gw.opened)[0]["e2e_delta"],
        json!(true),
        "a stream asks for deltas"
    );
}

fn tool_call() -> Value {
    json!({"index": 0, "id": "call_1", "type": "function",
        "function": {"name": "get_time", "arguments": "{}"}})
}

/// The `data:` objects of an OpenAI SSE answer, `[DONE]` left out.
fn sse_objects(text: &str) -> Vec<Value> {
    text.split("\n\n")
        .filter_map(|e| e.strip_prefix("data: "))
        .filter(|d| *d != "[DONE]")
        .map(|d| serde_json::from_str(d).unwrap())
        .collect()
}

#[tokio::test]
async fn a_v1_2_stream_carries_reasoning_tool_calls_and_the_finish() {
    let (gw, url) = gateway().await;
    gw.delta_box.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let r = p.chat(true).await;

    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.ends_with("data: [DONE]\n\n"), "{text}");
    let deltas: Vec<Value> = sse_objects(&text)
        .iter()
        .filter_map(|o| o.pointer("/choices/0").cloned())
        .collect();
    let only = |c: &Value| c["delta"].clone();
    assert_eq!(
        deltas.iter().map(only).collect::<Vec<_>>(),
        [
            json!({"reasoning_content": "Thinking."}),
            json!({"content": "Hello from "}),
            json!({"content": "the sealed box"}),
            json!({"tool_calls": [tool_call()]}),
            json!({}),
        ]
    );
    let finishes: Vec<_> = deltas.iter().map(|c| c["finish_reason"].clone()).collect();
    assert_eq!(
        finishes[..4],
        [Value::Null, Value::Null, Value::Null, Value::Null]
    );
    assert_eq!(
        finishes[4], "tool_calls",
        "the box's own finish, not a made-up stop"
    );
    assert!(text.contains("\"total_tokens\":14"), "{text}");
}

#[tokio::test]
async fn a_whole_answer_passes_its_reasoning_through_and_asks_for_no_deltas() {
    let (gw, url) = gateway().await;
    gw.delta_box.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let body: Value = p.chat(false).await.json().await.unwrap();

    assert_eq!(body["choices"][0]["message"]["content"], ANSWER);
    assert_eq!(
        body["choices"][0]["message"]["reasoning_content"],
        "Thinking."
    );
    assert!(
        lock(&gw.opened)[0].get("e2e_delta").is_none(),
        "whole answers unchanged"
    );
}

#[tokio::test]
async fn the_messages_route_streams_the_text_of_a_v1_2_stream_only() {
    let (gw, url) = gateway().await;
    gw.delta_box.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let text = anthropic_call(&p, true).await.text().await.unwrap();

    assert!(text.contains("\"text\":\"Hello from \""), "{text}");
    assert!(text.contains("\"text\":\"the sealed box\""), "{text}");
    assert!(
        !text.contains("Thinking."),
        "no unsigned thinking blocks: {text}"
    );
    assert!(text.contains("event: message_stop"), "{text}");
    let whole: Value = anthropic_call(&p, false).await.json().await.unwrap();
    assert_eq!(whole["content"], json!([{"type": "text", "text": ANSWER}]));
}

// ---------------------------------------------------------------- receipts pass through

// The proxy does none of the receipt checking. Receipts are verified on
// the Trishool website, or by the customer reading the returned JSON. The proxy passes the
// receipt and its id through unchanged, holds nothing back and judges nothing.

#[tokio::test]
async fn a_whole_answer_carries_the_receipt_unchanged_and_no_verdict() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    // A receipt that names another answer: a check would fail it. The proxy doesn't check.
    gw.receipt_for_other_answer.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    assert!(r.headers().get("x-trishool-receipt-verified").is_none());
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], ANSWER);
    assert_eq!(body["trishool_receipt"]["receipt_id"], RECEIPT_ID);
    assert!(body.get("trishool_receipt_check").is_none(), "{body}");
}

#[tokio::test]
async fn a_stream_ends_at_done_with_no_check_line() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    gw.receipt_for_other_answer.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;

    let r = p.chat(true).await;

    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let body = r.text().await.unwrap();
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert!(!body.contains("trishool-receipt-check"), "{body}");
}

#[tokio::test]
async fn an_answer_without_a_receipt_is_delivered() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], ANSWER);
}

#[tokio::test]
async fn a_receipt_the_box_signed_for_another_answer_does_not_drop_the_box() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    gw.receipt_for_other_answer.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let attests = gw.attests.load(Ordering::SeqCst);

    assert_eq!(p.chat(false).await.status(), 200);

    assert_eq!(gw.attests.load(Ordering::SeqCst), attests, "no new proof");
}

#[tokio::test]
async fn a_failed_stream_ends_with_its_error_event() {
    let (gw, url) = gateway().await;
    *lock(&gw.stream_fails_with) = Some("box_crashed".into());
    let p = protected(&url, |_| {}).await;

    let r = p.chat(true).await;

    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let body = r.text().await.unwrap();
    assert!(
        body.ends_with(
            "\"finish_reason\":\"length\"}]}\n\n\
             data: {\"error\":{\"message\":\"The request failed.\",\"type\":\"api_error\",\"code\":\"box_crashed\",\"param\":null}}\n\n\
             data: [DONE]\n\n"
        ),
        "{body}"
    );
}

#[tokio::test]
async fn a_whole_answer_passes_the_receipt_id_through() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
}

#[tokio::test]
async fn anthropic_messages_pass_the_receipt_id_through() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    for stream in [false, true] {
        let r = p
            .http
            .post(format!("{}/v1/messages", p.url))
            .header("x-api-key", &p.token)
            .json(
                &json!({"model": "sealed-model", "max_tokens": 64, "stream": stream,
                "messages": [{"role": "user", "content": PROMPT}]}),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID, "stream={stream}");
        let body = r.text().await.unwrap();
        assert!(!body.contains("trishool-receipt-check"), "{body}");
        // The usage row keeps the receipt id, so it can be checked on the website.
        let row = p.svc.usage(1, None).remove(0);
        assert_eq!(
            row.receipt_id.as_deref(),
            Some(RECEIPT_ID),
            "stream={stream}"
        );
    }
}

// ---------------------------------------------------------------- rate limits pass through

// A partner E2E test (22 Dec 2026): the API's `x-ratelimit-*` headers (and `Retry-After` on a
// 429) never reached the client. They pass through on the OpenAI and Anthropic routes, whole and
// streamed, refused or answered; no other gateway header does.

const RATE_LIMITS: [(&str, &str); 3] = [
    ("x-ratelimit-limit-requests", "60"),
    ("x-ratelimit-reset-requests", "7s"),
    ("x-ratelimit-limit-tokens", "100000"),
];

fn assert_rate_limits(h: &reqwest::header::HeaderMap, remaining: &str, what: &str) {
    for (k, v) in RATE_LIMITS {
        assert_eq!(
            h.get(k).map(|v| v.to_str().unwrap()),
            Some(v),
            "{k} on {what}"
        );
    }
    assert_eq!(
        h.get("x-ratelimit-remaining-requests")
            .map(|v| v.to_str().unwrap()),
        Some(remaining),
        "{what}"
    );
    assert!(h.get("set-cookie").is_none(), "a gateway cookie on {what}");
    assert!(h.get("x-gateway-internal").is_none(), "{what}");
}

async fn anthropic_call(p: &Proxy, stream: bool) -> reqwest::Response {
    p.http
        .post(format!("{}/v1/messages", p.url))
        .header("x-api-key", &p.token)
        .json(
            &json!({"model": "sealed-model", "max_tokens": 64, "stream": stream,
            "messages": [{"role": "user", "content": PROMPT}]}),
        )
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn openai_answers_pass_the_rate_limit_headers_through() {
    let (gw, url) = gateway().await;
    gw.rate_limits.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    for stream in [false, true] {
        let r = p.chat(stream).await;
        assert_eq!(r.status(), 200);
        assert_rate_limits(r.headers(), "59", &format!("openai stream={stream}"));
        assert!(r.headers().get("retry-after").is_none());
        assert_eq!(r.headers()["x-trishool-proof"], "ok");
        let body = r.text().await.unwrap();
        assert!(body.contains("sealed box"), "{body}");
    }
}

#[tokio::test]
async fn anthropic_answers_pass_the_rate_limit_headers_through() {
    let (gw, url) = gateway().await;
    gw.rate_limits.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    for stream in [false, true] {
        let r = anthropic_call(&p, stream).await;
        assert_eq!(r.status(), 200);
        assert_rate_limits(r.headers(), "59", &format!("anthropic stream={stream}"));
        assert_eq!(r.headers()["x-trishool-proof"], "ok");
    }
}

#[tokio::test]
async fn a_429_passes_retry_after_and_the_rate_limit_headers_through() {
    for on_route in [false, true] {
        let (gw, url) = gateway().await;
        gw.rate_limits.store(true, Ordering::SeqCst);
        let fail = Some((429, "rate_limited".to_owned()));
        if on_route {
            *lock(&gw.route_fails) = fail;
        } else {
            *lock(&gw.chat_fails) = fail;
        }
        let p = protected(&url, |_| {}).await;
        for stream in [false, true] {
            let what = format!("openai stream={stream} on_route={on_route}");
            let r = p.chat(stream).await;
            let h = r.headers().clone();
            refused_with(r, 429, "rate_limited").await;
            assert_rate_limits(&h, "0", &what);
            assert_eq!(h["retry-after"], "7", "{what}");

            let what = format!("anthropic stream={stream} on_route={on_route}");
            let r = anthropic_call(&p, stream).await;
            assert_eq!(r.status(), 429, "{what}");
            assert_rate_limits(r.headers(), "0", &what);
            assert_eq!(r.headers()["retry-after"], "7", "{what}");
            let body: Value = r.json().await.unwrap();
            assert_eq!(body["error"]["code"], "rate_limited", "{what}");
        }
    }
}

// OpenRouter (2 Jan 2027): an account set to get busy answers as 429 gets `no_capacity` as a 429
// with Retry-After, not a 503. The proxy retries it once after 1 s, as it does the 503, and then
// passes the API's own error and Retry-After through; a 429 of any other code is never retried.
#[tokio::test]
async fn a_busy_429_is_retried_once_like_the_503_then_passed_through() {
    // (status, code, sends to the gateway, Retry-After passed on: the fake sends one on a 429)
    for (status, code, sends, retry_after) in [
        (429, "no_capacity", 2, Some("7")),
        (503, "no_capacity", 2, None),
        (429, "rate_limited", 1, Some("7")),
    ] {
        let (gw, url) = gateway().await;
        gw.rate_limits.store(true, Ordering::SeqCst);
        *lock(&gw.fail_body) = Some(api_error(
            code,
            "every server for this model is busy; try again shortly",
        ));
        *lock(&gw.chat_fails) = Some((status, code.to_owned()));
        let p = protected(&url, |_| {}).await;

        let r = p.chat(false).await;

        let what = format!("{status} {code}");
        assert_eq!(r.status(), status, "{what}");
        let passed = r
            .headers()
            .get("retry-after")
            .map(|v| v.to_str().unwrap().to_owned());
        assert_eq!(passed.as_deref(), retry_after, "{what}");
        assert_eq!(lock(&gw.sends).len(), sends, "{what}");
        let body: Value = r.json().await.unwrap();
        assert_eq!(body["error"]["code"], code, "{what}");
    }
}

// ---------------------------------------------------------------- API errors pass through

// Partner E2E R5 (22 Dec 2026): a 402 from the API reached the client as
// `{"error":{"code":"credit_limit_reached","message":"The request failed."}}`: the API's message,
// `type` and `param` were gone. The docs say API errors pass through as is. A gateway 4xx in the
// API's error shape now does (only code, message, type, param); the proxy's own errors keep
// their plain words.

fn api_error(code: &str, message: &str) -> Value {
    json!({"error": {"code": code, "message": message, "type": "billing_error", "param": null,
        "internal_trace": "gw-1234"}, "debug": {"box": "b-1"}})
}

#[tokio::test]
async fn a_402_passes_the_apis_own_error_through() {
    for (code, message) in [
        (
            "insufficient_credits",
            "Your balance is too low for this request. Add credit in the console.",
        ),
        (
            "credit_limit_reached",
            "This request would go over your credit limit of $1.00.",
        ),
    ] {
        for on_route in [false, true] {
            let (gw, url) = gateway().await;
            gw.rate_limits.store(true, Ordering::SeqCst);
            *lock(&gw.fail_body) = Some(api_error(code, message));
            let fail = Some((402, code.to_owned()));
            if on_route {
                *lock(&gw.route_fails) = fail;
            } else {
                *lock(&gw.chat_fails) = fail;
            }
            let p = protected(&url, |_| {}).await;
            let want = json!({"error": {"code": code, "message": message,
                "type": "billing_error", "param": null}});
            for stream in [false, true] {
                let what = format!("{code} openai stream={stream} on_route={on_route}");
                let r = p.chat(stream).await;
                assert_eq!(r.status(), 402, "{what}");
                assert_rate_limits(r.headers(), "59", &what);
                let body: Value = r.json().await.unwrap();
                assert_eq!(body, want, "{what}");

                let what = format!("{code} anthropic stream={stream} on_route={on_route}");
                let r = anthropic_call(&p, stream).await;
                assert_eq!(r.status(), 402, "{what}");
                let body: Value = r.json().await.unwrap();
                assert_eq!(body["error"]["code"], code, "{what}");
                assert_eq!(body["error"]["message"], message, "{what}");
            }
        }
    }
}

#[tokio::test]
async fn the_proxys_own_errors_keep_their_plain_words() {
    // The gateway refusing the proxy's key (401) is the proxy's own key_refused.
    let (gw, url) = gateway().await;
    *lock(&gw.fail_body) = Some(api_error("unauthorized", "Invalid API key sk-…abcd."));
    *lock(&gw.route_fails) = Some((401, "unauthorized".into()));
    let p = protected(&url, |_| {}).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 503);
    let body: Value = r.json().await.unwrap();
    assert_eq!(
        body,
        json!({"error": {"code": "key_refused",
            "message": trishool_proxy_core::server::plain("key_refused"),
            "type": "api_error", "param": null}})
    );

    // A 5xx, a body not in the API's shape, or a message with control characters: plain words.
    for (status, body) in [
        (
            503,
            api_error("no_capacity", "Box b-1 at 10.0.0.7 is full."),
        ),
        (
            400,
            json!({"error": {"code": "bad_request", "message": 42}}),
        ),
        (
            400,
            json!({"error": {"code": "bad_request", "message": "line\nbreak"}}),
        ),
        (400, json!({"detail": "not the API's shape"})),
    ] {
        let (gw, url) = gateway().await;
        let code = body
            .pointer("/error/code")
            .and_then(Value::as_str)
            .map_or_else(|| format!("http_{status}"), str::to_owned);
        *lock(&gw.fail_body) = Some(body.clone());
        *lock(&gw.chat_fails) = Some((status, code.clone()));
        let p = protected(&url, |_| {}).await;
        let r = p.chat(false).await;
        let kind = if status >= 500 {
            "api_error"
        } else {
            "invalid_request_error"
        };
        let got: Value = r.json().await.unwrap();
        assert_eq!(
            got,
            json!({"error": {"code": code,
                "message": trishool_proxy_core::server::plain(&code),
                "type": kind, "param": null}}),
            "{body}"
        );
    }
}

#[tokio::test]
async fn without_rate_limit_headers_from_the_gateway_none_are_made_up() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    assert!(
        r.headers()
            .keys()
            .all(|k| !k.as_str().starts_with("x-ratelimit-") && k != "retry-after"),
        "{:?}",
        r.headers()
    );
}

#[tokio::test]
async fn a_full_box_moves_to_the_gateways_next_choice_with_its_new_token() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    lock(&gw.full).insert("box-a1".into());
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let sends = lock(&gw.sends).clone();
    assert_eq!(sends.len(), 2);
    assert_eq!(sends[1].0, "box-b2");
    // The 409's own token, not the one issued for the first list.
    assert_ne!(sends[1].1, sends[0].1);
    assert_eq!(
        sends[1].1.as_deref(),
        lock(&gw.issued).last().map(String::as_str)
    );
}

#[tokio::test]
async fn a_refused_route_token_is_retried_once_on_a_fresh_route() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let routes = gw.routes.load(Ordering::SeqCst);
    gw.refuse_token_once.store(true, Ordering::SeqCst);
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    assert!(
        gw.routes.load(Ordering::SeqCst) > routes,
        "asked for a fresh route"
    );
    let sends = lock(&gw.sends).clone();
    assert_eq!(sends.len(), 2);
    assert_ne!(sends[0].1, sends[1].1);
}

// N17 (8 Dec): a box rebuilt, or moved to another model by a pool update, keeps its server id
// but not its key; the proxy's kept proof is stale. The box refuses before the engine sees the
// body (not billed), so the proxy proves it again and resends once, unseen by the caller.
#[tokio::test]
async fn a_rebuilt_box_is_proven_again_and_the_first_request_still_served() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let attests = gw.attests.load(Ordering::SeqCst);
    let sends = lock(&gw.sends).len();
    gw.rebuild("box-a1");

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        attests + 1,
        "the kept proof was stale: one new one"
    );
    let sends = lock(&gw.sends)[sends..].to_vec();
    assert_eq!(
        sends.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(),
        ["box-a1", "box-a1"]
    );
}

// N67 (10 Dec): both TEE boxes reloaded (new keys) while the proxy held their old proofs. The
// first box refused, the resend went to the second box, also stale, and the customer saw
// e2e_open_failed. Each changed box is proven again and resent to once; a box that still
// refuses after its new proof is returned as is (no loop).
#[tokio::test]
async fn n67_two_rebuilt_boxes_are_each_proven_again_and_the_request_still_served() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    for id in ["box-b2", "box-a1"] {
        *lock(&gw.offer) = vec![id.into()];
        assert_eq!(p.chat_in(false, id).await.status(), 200, "{id} proven");
    }
    gw.rebuild("box-a1");
    gw.rebuild("box-b2");
    *lock(&gw.offer) = vec!["box-a1".into(), "box-b2".into()];
    gw.reroute_on_open_failed.store(true, Ordering::SeqCst);
    let sends = lock(&gw.sends).len();

    let r = p.chat_in(false, "c-n67").await;

    assert_eq!(r.status(), 200);
    let sends = lock(&gw.sends)[sends..].to_vec();
    assert_eq!(
        sends.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(),
        ["box-a1", "box-b2", "box-a1"],
        "each stale box refused once, then the re-proven one served"
    );
}

// N67 bound: one resend per changed box, BOX_TRIES of them at most. Four boxes that all keep
// refusing: four sends (the first and three resends), then the refusal reaches the caller.
#[tokio::test]
async fn n67_resends_after_changed_boxes_stop_at_box_tries() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let ids = ["box-a1", "box-b2", "box-c3", "box-d4"];
    *lock(&gw.offer) = ids.iter().map(|b| b.to_string()).collect();
    lock(&gw.never_opens).extend(ids.iter().map(|b| b.to_string()));
    gw.reroute_on_open_failed.store(true, Ordering::SeqCst);
    let sends = lock(&gw.sends).len();

    let r = p.chat_in(false, "c-n67-cap").await;

    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "e2e_open_failed"
    );
    let sends = lock(&gw.sends)[sends..].to_vec();
    assert_eq!(
        sends.iter().map(|s| s.0.as_str()).collect::<Vec<_>>(),
        ids,
        "one send per box, never a fifth"
    );
}

#[tokio::test]
async fn a_box_moved_to_another_model_is_proven_again_and_the_request_still_served() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let attests = gw.attests.load(Ordering::SeqCst);
    let sends = lock(&gw.sends).len();
    gw.moved_once.store(true, Ordering::SeqCst);

    let r = p.chat(false).await;

    assert_eq!(r.status(), 200);
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        attests + 1,
        "its moved proof dropped, proven again once"
    );
    assert_eq!(lock(&gw.sends).len() - sends, 2);
}

#[tokio::test]
async fn a_box_still_refusing_after_its_new_proof_is_returned_as_is_without_a_loop() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    assert_eq!(p.chat(false).await.status(), 200);
    let sends = lock(&gw.sends).len();
    lock(&gw.never_opens).insert("box-a1".into());

    let r = p.chat(false).await;

    assert_eq!(r.status(), 400);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"]["code"],
        "e2e_open_failed"
    );
    assert_eq!(
        lock(&gw.sends).len() - sends,
        2,
        "one resend, never a second"
    );
}

#[tokio::test]
async fn a_token_older_than_six_seconds_is_renewed_before_sending() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    // A box not yet proven, whose proof takes longer than the token's safe age.
    *lock(&gw.offer) = vec!["box-c3".into()];
    *lock(&gw.attest_delay) = Duration::from_millis(6_300);
    let issued_before = lock(&gw.issued).len();
    let started = std::time::Instant::now();
    let r = p.chat_in(false, "c-slow").await;
    assert_eq!(r.status(), 200);
    assert!(
        started.elapsed() >= Duration::from_secs(6),
        "the slow proof ran"
    );
    let sends = lock(&gw.sends).clone();
    assert_eq!(sends.len(), 1, "no refusal and no retry");
    assert_eq!(sends[0].0, "box-c3");
    assert_eq!(
        lock(&gw.issued).len(),
        issued_before + 2,
        "one route, then one renewal"
    );
    assert_eq!(
        sends[0].1.as_deref(),
        lock(&gw.issued).last().map(String::as_str),
        "sent with the renewed token"
    );
}

// ---------------------------------------------------------------- fail closed

#[tokio::test]
async fn a_box_with_the_wrong_software_is_never_sent_anything() {
    let (gw, url) = gateway().await;
    lock(&gw.bad).insert("box-a1".into());
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, |_| {}).await;
    refused_with(p.chat(false).await, 502, "box_proof_refused:wrong_compose").await;
    let v = p.svc.verification().unwrap();
    assert!(!v.ok);
    assert_eq!(
        v.checks[2].ok,
        Some(false),
        "the software check is the one that failed"
    );
    // Asked again, still refused: the bad box is never sent anything.
    refused_with(p.chat(false).await, 502, "box_proof_refused:wrong_compose").await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn an_unreachable_gateway_is_offline_and_nothing_is_sent() {
    let dead = format!("http://127.0.0.1:{}", free_port());
    let p = proxy(&dead, |_| {}).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Offline);
    assert_eq!(p.chat(false).await.status(), 503);
}

#[tokio::test]
async fn without_a_kms_id_protection_does_not_start() {
    let (gw, url) = gateway().await;
    let p = proxy(&url, |s| s.release.key_provider_id.clear()).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Failed);
    assert_eq!(snap.problem.unwrap().code, "release_not_configured");
    assert_eq!(gw.routes.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------- the Local API's guards

#[tokio::test]
async fn the_local_api_needs_a_local_token() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let body = Proxy::chat_body(false);
    let none = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(none.status(), 401);
    let wrong = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth("sk-tri-local-nope")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), 401);
    // The real API key is not a local token.
    let real = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth(KEY)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(real.status(), 401);
    let models = p
        .http
        .get(format!("{}/v1/models", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 401);
    // Anthropic clients send x-api-key.
    let anthropic = p
        .http
        .get(format!("{}/v1/models", p.url))
        .header("x-api-key", &p.token)
        .send()
        .await
        .unwrap();
    assert_eq!(anthropic.status(), 200);
    let listed: Value = anthropic.json().await.unwrap();
    assert_eq!(listed["data"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn browser_pages_and_strange_hosts_are_refused() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let page = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth(&p.token)
        .header("Origin", "https://evil.example")
        .json(&Proxy::chat_body(false))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 403);
    // DNS rebinding: a name that resolves here but isn't ours.
    let rebound = p
        .http
        .get(format!("{}/health", p.url))
        .header("Host", "evil.example:8787")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), 421);
    let health = p
        .http
        .get(format!("{}/health", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    let h: Value = health.json().await.unwrap();
    assert_eq!(h["protected"], true);
    // Only the listed endpoints exist; nothing else is forwarded.
    let other = p
        .http
        .get(format!("{}/v1/e2e/route", p.url))
        .bearer_auth(&p.token)
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), 404);
}

#[tokio::test]
async fn an_allowed_client_host_is_accepted() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |s| {
        s.client_hosts = vec!["proxy.internal".into()];
    })
    .await;
    let port = p.svc.snapshot().local_api.port;
    let r = p
        .http
        .get(format!("{}/health", p.url))
        .header("Host", format!("proxy.internal:{port}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
}

#[tokio::test]
async fn the_local_api_listens_on_this_machine_only_by_default() {
    let (_gw, url) = gateway().await;
    let p = proxy(&url, |s| s.listen_address = "0.0.0.0".into()).await;
    assert!(p.url.starts_with("http://127.0.0.1:"), "{}", p.url);
    // Network access with a public bind needs named client hosts.
    let mut next = p.svc.settings();
    next.allow_network_access = true;
    next.listen_address = "0.0.0.0".into();
    let refused = p.svc.save_settings(next).await.unwrap_err();
    assert_eq!(refused.code, "client_hosts_needed");
}

/// An output limit above the API's cap is dropped before sealing, so the gateway sets its
/// default: the box refuses it, and agents that always send 262,144 give up. One within the cap goes through as sent.
#[tokio::test]
async fn an_output_limit_over_the_cap_is_dropped_before_sealing() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    for (field, asked, sealed) in [
        ("max_tokens", 262_144, None),
        ("max_completion_tokens", 262_144, None),
        ("max_tokens", 131_072, Some(131_072)),
        ("max_tokens", 64, Some(64)),
    ] {
        let mut body = Proxy::chat_body(false);
        body[field] = json!(asked);
        let r = p
            .http
            .post(format!("{}/v1/chat/completions", p.url))
            .bearer_auth(&p.token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{field} {asked}");
        let opened = lock(&gw.opened).last().unwrap().clone();
        assert_eq!(
            opened.get(field).and_then(Value::as_i64),
            sealed,
            "{field} {asked}"
        );
    }
}

#[tokio::test]
async fn before_protection_every_inference_is_refused() {
    let (gw, url) = gateway().await;
    let p = proxy(&url, |_| {}).await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 503);
    let anthropic = p.http.post(format!("{}/v1/messages", p.url)).header("x-api-key", &p.token)
        .json(&json!({"model": "sealed-model", "max_tokens": 10, "messages": [{"role": "user", "content": PROMPT}]}))
        .send().await.unwrap();
    assert_eq!(anthropic.status(), 503);
    assert!(lock(&gw.carried).is_empty());
}

#[tokio::test]
async fn a_refused_api_key_is_not_kept() {
    let (_gw, url) = gateway().await;
    let p = proxy(&url, |_| {}).await;
    let refused = p
        .svc
        .sign_in("tri-wrong-key-0123456789abcdef")
        .await
        .unwrap_err();
    assert_eq!(refused.code, "key_refused");
    assert_eq!(p.svc.inner().secrets.get().api_key.as_deref(), Some(KEY));
    let snap = p.svc.snapshot();
    assert_eq!(snap.key_hint.as_deref(), Some("…cdef"));
    assert!(!serde_json::to_string(&snap).unwrap().contains(KEY));
}

// ---------------------------------------------------------------- operator-attested (non-TEE) boxes

fn operator_box(gw: &Gw) {
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = vec!["opr-c3".into()];
}

fn pinned(s: &mut Settings) {
    s.operator_key = operator_key();
}

#[tokio::test]
async fn a_operator_attested_box_is_proven_by_its_operator_card_and_shown_as_not_tee() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, pinned).await;

    assert_eq!(p.chat(false).await.status(), 200);

    let v = p.svc.verification().unwrap();
    assert!(v.ok);
    assert!(!v.tee);
    assert_eq!(v.trust, "operator-attested (proved by operator)");
    assert_eq!(v.summary, "Operator-attested (proved by operator)");
    // The hardware check is not applicable, never passed; the proxy states no firmware.
    assert_eq!(v.checks.len(), 4);
    assert_eq!(v.checks[0].ok, None);
    assert!(v.checks[0].detail.starts_with("Not applicable"));
    assert_eq!(gw.cards.load(Ordering::SeqCst), 1);

    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], json!(ANSWER));
    assert!(!lock(&gw.carried).iter().any(|c| c.contains(PROMPT)));
    let record = p.svc.usage(1, None).remove(0);
    assert_eq!(record.trust.as_deref(), Some("operator_attested"));
    let view = p.svc.receipt(&record.id).unwrap();
    assert_eq!(view.tee, Some(false));
    assert_eq!(
        view.trust.as_deref(),
        Some("operator-attested (proved by operator)")
    );
}

#[tokio::test]
async fn tee_only_refuses_a_operator_attested_box_before_anything_is_sealed() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    refused_with(p.chat(false).await, 503, "no_tee_box").await;
    let v = p.svc.verification().unwrap();
    assert_eq!(v.checks[0].ok, Some(false));
    assert!(
        v.checks[0].detail.contains("TEE only"),
        "{}",
        v.checks[0].detail
    );
    // Refused before the operator card was even fetched, and nothing was sealed or sent.
    assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn tee_only_still_accepts_a_tee_box() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    let v = p.svc.verification().unwrap();
    assert!(v.tee);
    assert_eq!(v.trust, "secure hardware (TEE)");
    assert!(v.checks.iter().all(|c| c.ok == Some(true)));
}

#[tokio::test]
async fn without_a_pinned_operator_key_a_operator_attested_box_is_refused() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, |s| s.operator_key.clear()).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:operator_key_unset",
    )
    .await;
    let v = p.svc.verification().unwrap();
    assert!(
        v.checks[0]
            .detail
            .contains("no valid Trishool operator key"),
        "{}",
        v.checks[0].detail
    );
    // Nothing is learned from the network: the card is not even fetched.
    assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
    assert!(lock(&gw.sends).is_empty());
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:operator_key_unset",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn an_operator_card_signed_by_another_key_is_refused() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    *lock(&gw.card_seed) = Some([0x55; 32]);
    let p = protected(&url, pinned).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:operator_card_invalid",
    )
    .await;
    let v = p.svc.verification().unwrap();
    assert!(
        v.checks[0].detail.contains("operator card"),
        "{}",
        v.checks[0].detail
    );
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn a_tee_box_has_no_operator_card_and_never_asks_for_one() {
    let (gw, url) = gateway().await;
    let _p = protected(&url, pinned).await;
    assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tee_only_passes_over_an_operator_box_on_the_route_list_to_a_tee_box() {
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = vec!["opr-c3".into(), "box-a1".into()];
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    let v = p.svc.verification().unwrap();
    assert!(v.tee);
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    // Nothing was ever sealed to, or a card fetched for, the operator-attested box.
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "box-a1"));
    assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
    assert!(p.svc.snapshot().boxes.iter().all(|b| b.tee));
}

#[tokio::test]
async fn tee_only_passes_over_an_operator_box_on_the_gateways_409_list() {
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = vec!["box-a1".into(), "opr-c3".into(), "box-b2".into()];
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    lock(&gw.full).insert("box-a1".into());
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let sends: Vec<String> = lock(&gw.sends).iter().map(|(b, _)| b.clone()).collect();
    assert_eq!(sends, vec!["box-a1".to_string(), "box-b2".to_string()]);
    assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn tee_only_with_only_operator_boxes_offered_refuses_with_tee_only() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    refused_with(p.chat(false).await, 503, "no_tee_box").await;
    let v = p.svc.verification().unwrap();
    assert!(
        v.checks[0].detail.contains("TEE only"),
        "{}",
        v.checks[0].detail
    );
    assert!(lock(&gw.sends).is_empty());
}

// ---------------------------------------------------------------- box trust

/// A route list with one TEE box and one operator-attested box, in that order.
fn mixed_offer(gw: &Gw, first: &str) {
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = if first == "tee" {
        vec!["box-a1".into(), "opr-c3".into()]
    } else {
        vec!["opr-c3".into(), "box-a1".into()]
    };
}

#[tokio::test]
async fn all_accepts_a_tee_box() {
    let (_gw, url) = gateway().await;
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "all".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(p.svc.verification().unwrap().tee);
    assert_eq!(p.chat(false).await.status(), 200);
}

#[tokio::test]
async fn all_accepts_an_operator_attested_box() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "all".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(!p.svc.verification().unwrap().tee);
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
}

#[tokio::test]
async fn non_tee_only_refuses_a_tee_box_before_anything_is_sealed() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    let answer = refused_with(p.chat(false).await, 503, "no_non_tee_box").await;
    assert!(answer.contains("non-TEE only"), "{answer}");
    let v = p.svc.verification().unwrap();
    assert_eq!(v.checks[0].ok, Some(false));
    assert!(
        v.checks[0].detail.contains("non-TEE only"),
        "{}",
        v.checks[0].detail
    );
    assert!(lock(&gw.sends).is_empty());
    assert!(p.svc.snapshot().boxes.is_empty());
    let r = p.chat(false).await;
    assert_eq!(r.status(), 503);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn non_tee_only_accepts_an_operator_attested_box() {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    let v = p.svc.verification().unwrap();
    assert!(!v.tee);
    assert_eq!(v.trust, "operator-attested (proved by operator)");
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
}

#[tokio::test]
async fn non_tee_only_passes_over_a_tee_box_on_the_route_list_to_an_operator_box() {
    let (gw, url) = gateway().await;
    mixed_offer(&gw, "tee");
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(!p.svc.verification().unwrap().tee);
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    // Nothing was ever sealed to the TEE box.
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
    assert!(p.svc.snapshot().boxes.iter().all(|b| !b.tee));
}

#[tokio::test]
async fn non_tee_only_passes_over_a_tee_box_on_the_gateways_409_list() {
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("opr-c3".into());
    lock(&gw.operator_boxes).insert("opr-d4".into());
    *lock(&gw.offer) = vec!["opr-c3".into(), "box-a1".into(), "opr-d4".into()];
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    lock(&gw.full).insert("opr-c3".into());
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    let sends: Vec<String> = lock(&gw.sends).iter().map(|(b, _)| b.clone()).collect();
    assert_eq!(sends, vec!["opr-c3".to_string(), "opr-d4".to_string()]);
}

#[tokio::test]
async fn tee_only_and_non_tee_only_pick_opposite_boxes_from_the_same_list() {
    for (mode, want_tee) in [("tee_only", true), ("non_tee_only", false)] {
        for first in ["tee", "operator"] {
            let (gw, url) = gateway().await;
            mixed_offer(&gw, first);
            let p = protected(&url, |s| {
                pinned(s);
                s.box_trust = mode.into();
            })
            .await;
            assert_eq!(p.chat(false).await.status(), 200);
            assert_eq!(
                p.svc.verification().unwrap().tee,
                want_tee,
                "{mode} {first}"
            );
            assert_eq!(p.chat(false).await.status(), 200, "{mode} {first}");
            let want = if want_tee { "box-a1" } else { "opr-c3" };
            assert!(
                lock(&gw.sends).iter().all(|(b, _)| b == want),
                "{mode} {first}"
            );
        }
    }
}

#[tokio::test]
async fn an_unknown_box_trust_refuses_every_box_and_says_so() {
    for kind in ["tee", "operator"] {
        for value in ["bogus", "TEE_ONLY", "unknown"] {
            let (gw, url) = gateway().await;
            if kind == "operator" {
                operator_box(&gw);
            }
            let p = proxy(&url, |s| {
                pinned(s);
                s.box_trust = value.into();
            })
            .await;
            let snap = p.svc.start().await;
            assert_eq!(snap.protection, Protection::Failed, "{kind} {value}");
            let problem = snap.problem.unwrap();
            assert_eq!(problem.code, "box_trust_unknown", "{kind} {value}");
            assert!(
                problem.plain.contains("TRISHOOL_BOX_TRUST"),
                "{}",
                problem.plain
            );
            assert!(
                problem.action.contains("non_tee_only"),
                "{}",
                problem.action
            );
            let v = p.svc.verification().unwrap();
            assert_eq!(v.checks[0].ok, Some(false));
            // Refused before the box was even asked for a proof: nothing sealed, nothing sent.
            assert_eq!(gw.attests.load(Ordering::SeqCst), 0, "{kind} {value}");
            assert_eq!(gw.cards.load(Ordering::SeqCst), 0);
            assert!(lock(&gw.sends).is_empty());
            let r = p.chat(false).await;
            assert_eq!(r.status(), 503);
            assert!(lock(&gw.sends).is_empty());
            assert!(!lock(&gw.carried).iter().any(|c| c.contains(PROMPT)));
        }
    }
}

#[tokio::test]
async fn changing_box_trust_reproves_with_the_new_rule() {
    let (gw, url) = gateway().await;
    let p = protected(&url, pinned).await;
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(p.svc.verification().unwrap().tee);
    let mut next = p.svc.inner().settings();
    next.box_trust = "non_tee_only".into();
    p.svc.save_settings(next).await.unwrap();
    // The proven TEE box is forgotten: under the new rule it is refused, nothing more is sent.
    refused_with(p.chat(false).await, 503, "no_non_tee_box").await;
    assert_eq!(lock(&gw.sends).len(), 1);
}

async fn card_failure_detail(tweak: impl FnOnce(&Gw, &mut Settings)) -> String {
    let (gw, url) = gateway().await;
    operator_box(&gw);
    let mut extra = Settings::default();
    tweak(&gw, &mut extra);
    let p = protected(&url, |s| {
        pinned(s);
        if !extra.platform_url.is_empty() {
            s.platform_url = extra.platform_url.clone();
        }
    })
    .await;
    // Each caller checks which card check failed; every card failure is a 502 proof refusal.
    let refused = p.chat(false).await;
    assert_eq!(refused.status(), 502);
    assert!(
        refused
            .text()
            .await
            .unwrap()
            .contains("box_proof_refused:operator_card")
    );
    assert!(lock(&gw.sends).is_empty());
    p.svc.verification().unwrap().checks[0].detail.clone()
}

#[tokio::test]
async fn an_operator_card_that_cant_be_fetched_is_refused_with_its_own_reason() {
    let down = card_failure_detail(|gw, _| *lock(&gw.card_status) = Some(503)).await;
    assert!(down.contains("can't be reached"), "{down}");
    let gone = card_failure_detail(|gw, _| *lock(&gw.card_status) = Some(404)).await;
    assert!(gone.contains("no operator card"), "{gone}");
    let unreachable = card_failure_detail(|_, s| {
        s.platform_url = format!("http://127.0.0.1:{}", free_port());
    })
    .await;
    assert!(unreachable.contains("can't be reached"), "{unreachable}");
}

// N34 (night13 run): boxes this proxy's box trust rules out are passed over without using up
// the box tries, so a list of [TEE, TEE, plain] still reaches the plain box; a list with no
// eligible box ends in a clean 503 naming the setting; a box passed over once is not proved again.

fn offer(gw: &Gw, ids: &[&str], operator: &[&str]) {
    for id in operator {
        lock(&gw.operator_boxes).insert((*id).into());
    }
    *lock(&gw.offer) = ids.iter().map(|s| (*s).to_string()).collect();
}

#[tokio::test]
async fn n34_non_tee_only_reaches_a_plain_box_after_two_tee_boxes() {
    let (gw, url) = gateway().await;
    offer(&gw, &["box-a1", "box-b2", "opr-c3"], &["opr-c3"]);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
}

#[tokio::test]
async fn n34_non_tee_only_reaches_a_plain_box_after_more_tee_boxes_than_box_tries() {
    let (gw, url) = gateway().await;
    offer(
        &gw,
        &["box-a1", "box-b2", "box-e5", "box-f6", "opr-c3"],
        &["opr-c3"],
    );
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
}

#[tokio::test]
async fn n34_tee_only_reaches_a_tee_box_after_more_plain_boxes_than_box_tries() {
    let (gw, url) = gateway().await;
    offer(
        &gw,
        &["opr-c3", "opr-d4", "opr-e5", "opr-f6", "box-a1"],
        &["opr-c3", "opr-d4", "opr-e5", "opr-f6"],
    );
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "box-a1"));
}

#[tokio::test]
async fn n34_non_tee_only_with_no_plain_box_left_is_a_clean_503_no_non_tee_box() {
    let (gw, url) = gateway().await;
    offer(&gw, &["opr-c3"], &["opr-c3"]);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    // The plain box fills up and leaves the offer: only TEE boxes are left.
    lock(&gw.full).insert("opr-c3".into());
    *lock(&gw.offer) = vec![
        "box-a1".into(),
        "box-b2".into(),
        "box-e5".into(),
        "box-f6".into(),
    ];
    let r = p.chat(false).await;
    assert_eq!(r.status(), 503);
    let body = r.text().await.unwrap();
    assert!(body.contains("no_non_tee_box"), "{body}");
    assert!(body.contains("non-TEE only is on"), "{body}");
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "opr-c3"));
}

#[tokio::test]
async fn n34_tee_only_with_no_tee_box_left_is_a_clean_503_no_tee_box() {
    let (gw, url) = gateway().await;
    offer(&gw, &["box-a1"], &["opr-c3", "opr-d4"]);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    lock(&gw.full).insert("box-a1".into());
    *lock(&gw.offer) = vec!["opr-c3".into(), "opr-d4".into()];
    let r = p.chat(false).await;
    assert_eq!(r.status(), 503);
    let body = r.text().await.unwrap();
    assert!(body.contains("no_tee_box"), "{body}");
    assert!(body.contains("TEE only is on"), "{body}");
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "box-a1"));
}

#[tokio::test]
async fn n34_a_box_passed_over_once_is_not_proved_again() {
    let (gw, url) = gateway().await;
    offer(&gw, &["box-a1", "box-b2", "opr-c3"], &["opr-c3"]);
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "non_tee_only".into();
    })
    .await;
    for _ in 0..3 {
        assert_eq!(p.chat(false).await.status(), 200);
    }
    let tee_proofs = lock(&gw.attested)
        .iter()
        .filter(|id| id.starts_with("box-"))
        .count();
    assert_eq!(tee_proofs, 2, "each TEE box proved once, then skipped");
}

#[tokio::test]
async fn a_client_that_hangs_up_at_done_still_gets_its_request_recorded() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    let mut r = p.chat(true).await;
    let mut read = String::new();
    while !read.contains("data: [DONE]\n\n") {
        let chunk = r
            .chunk()
            .await
            .unwrap()
            .expect("the stream ended before [DONE]");
        read.push_str(&String::from_utf8_lossy(&chunk));
    }
    drop(r);

    // The request is recorded even though the client stopped reading at [DONE].
    let mut recent = p.svc.snapshot().recent;
    for _ in 0..100 {
        if !recent.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        recent = p.svc.snapshot().recent;
    }
    assert_eq!(recent.len(), 1);
    assert_eq!(recent[0].receipt_id.as_deref(), Some(RECEIPT_ID));
}

// ---------------------------------------------------------------- what the privacy panel shows

#[tokio::test]
async fn the_panel_shows_each_requests_own_proof_not_a_passed_over_boxs_refusal() {
    // Review of #12: no operator key pinned, route [operator box, TEE box]. Every request passes
    // over the operator box and is served by the TEE box; the panel must say Verified each time.
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("opr-c3".into());
    *lock(&gw.offer) = vec!["opr-c3".into(), "box-a1".into()];
    let p = protected(&url, |s| s.operator_key.clear()).await;
    for _ in 0..3 {
        assert_eq!(p.chat(false).await.status(), 200);
        let v = p.svc.verification().unwrap();
        assert!(v.ok, "a served request shows its own passed proof");
        assert!(v.tee);
    }
    assert!(lock(&gw.sends).iter().all(|(b, _)| b == "box-a1"));
}

#[tokio::test]
async fn a_refused_requests_panel_keeps_the_time_it_was_refused() {
    let (gw, url) = gateway().await;
    lock(&gw.bad).insert("box-a1".into());
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, |_| {}).await;
    refused_with(p.chat(false).await, 502, "box_proof_refused:wrong_compose").await;
    let first = p.svc.verification().unwrap();
    assert!(!first.ok);
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        p.svc.verification().unwrap().checked_at_ms,
        first.checked_at_ms,
        "reading the panel again does not move its time"
    );
}

#[tokio::test]
async fn a_request_with_no_box_offered_proves_nothing_and_leaves_the_panel_alone() {
    let (gw, url) = gateway().await;
    lock(&gw.offer).clear();
    let p = protected(&url, |_| {}).await;
    refused_with(p.chat(false).await, 503, "no_sealed_box").await;
    assert!(
        p.svc.verification().is_none(),
        "no box was offered, so no proof was refused"
    );
}

#[tokio::test]
async fn verify_again_proves_one_box_and_sends_nothing() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    assert!(p.svc.verification().is_none());
    let snap = p.svc.verify_again().await;
    assert_eq!(snap.protection, Protection::Protected);
    assert!(p.svc.verification().unwrap().ok);
    assert_eq!(gw.attests.load(Ordering::SeqCst), 1);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn verify_again_shows_a_refused_box_as_failed() {
    let (gw, url) = gateway().await;
    lock(&gw.bad).extend(["box-a1".into(), "box-b2".into()]);
    let p = protected(&url, |_| {}).await;
    p.svc.verify_again().await;
    assert!(!p.svc.verification().unwrap().ok);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn probe_passes_only_when_a_box_is_proven() {
    // It proves the first box this proxy may use that passes (both offered boxes bad = a fail).
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    assert!(p.svc.probe().await.is_ok());

    let (gw2, url2) = gateway().await;
    lock(&gw2.offer).clear();
    let empty = protected(&url2, |_| {}).await;
    assert!(
        empty.svc.probe().await.is_err(),
        "no box offered is not a pass"
    );

    let (gw3, url3) = gateway().await;
    lock(&gw3.bad).extend(["box-a1".into(), "box-b2".into()]);
    let bad = protected(&url3, |_| {}).await;
    assert!(
        bad.svc.probe().await.is_err(),
        "wrong software is not a pass"
    );
    assert!(lock(&gw3.sends).is_empty());

    let off = proxy(&url, |_| {}).await;
    assert_eq!(off.svc.probe().await.unwrap_err().code, "not_protected");
    assert!(lock(&gw.sends).is_empty());
}

// Encrypted or refuse: once protection is turned off, a request is
// refused and nothing reaches the gateway, sealed or plain.
#[tokio::test]
async fn after_stop_a_request_is_refused_and_nothing_is_sent() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    p.svc.stop();
    let sent_before = lock(&gw.sends).len();

    let r = p.chat(false).await;

    assert_eq!(r.status(), 503);
    assert!(r.text().await.unwrap().contains("not_protected"));
    assert_eq!(lock(&gw.sends).len(), sent_before);
}

// A restart that fails leaves the last proven engine in memory: the state alone must stop it
// being used. Failed (no KMS id) and Offline (gateway unreachable) both refuse, and the
// gateway the old engine knows sees nothing more.
#[tokio::test]
async fn a_failed_or_offline_restart_never_uses_the_last_proven_box() {
    let dead = format!("http://127.0.0.1:{}", free_port());
    type Change = Box<dyn Fn(&mut Settings)>;
    let changes: [(&str, Change); 2] = [
        ("failed", Box::new(|s| s.release.key_provider_id.clear())),
        ("offline", Box::new(move |s| s.gateway_url = dead.clone())),
    ];
    for (name, change) in changes {
        let (gw, url) = gateway().await;
        let p = protected(&url, |_| {}).await;
        assert_eq!(p.chat(false).await.status(), 200, "{name}: first request");
        let mut next = p.svc.settings();
        change(&mut next);
        let snap = p.svc.save_settings(next).await.unwrap();
        assert_ne!(snap.protection, Protection::Protected, "{name}");
        let sent_before = lock(&gw.sends).len();

        let r = p.chat(false).await;

        assert_eq!(r.status(), 503, "{name}");
        assert_eq!(lock(&gw.sends).len(), sent_before, "{name}");
    }
}

#[test]
fn a_receipt_id_is_kept_only_when_it_looks_like_one() {
    use trishool_proxy_core::server::is_receipt_id;
    assert!(is_receipt_id("rcpt_01HZX-abc"));
    assert!(!is_receipt_id(""));
    assert!(!is_receipt_id(&"a".repeat(129)));
    assert!(!is_receipt_id("id with space"));
    assert!(!is_receipt_id("id\"><script>"));
}

#[tokio::test]
async fn openai_chat_keeps_the_receipt_id_on_the_usage_row_whole_and_streamed() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    for stream in [false, true] {
        let r = p.chat(stream).await;
        assert_eq!(r.status(), 200);
        assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID, "stream={stream}");
        let _ = r.text().await.unwrap();
        let row = p.svc.usage(1, None).remove(0);
        assert_eq!(
            row.receipt_id.as_deref(),
            Some(RECEIPT_ID),
            "stream={stream}"
        );
    }
}

#[tokio::test]
async fn an_answer_without_a_receipt_id_leaves_it_empty() {
    let (gw, url) = gateway().await;
    gw.no_receipt_id.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    for stream in [false, true] {
        let r = p.chat(stream).await;
        assert_eq!(r.status(), 200);
        assert!(r.headers().get("x-receipt-id").is_none(), "stream={stream}");
        let _ = r.text().await.unwrap();
        assert_eq!(
            p.svc.usage(1, None).remove(0).receipt_id,
            None,
            "stream={stream}"
        );
    }
}

// ---------------------------------------------------------------- boxes on another KMS (box cards)

/// Our KMS id differs from the box's: the box's keys come from another KMS (as with Phala's).
fn another_kms(s: &mut Settings) {
    pinned(s);
    s.release.key_provider_id = "ff".repeat(33);
}

#[tokio::test]
async fn a_box_on_another_kms_is_served_with_the_platforms_card_for_it() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a1".into()];
    lock(&gw.carded_boxes).insert("box-a1".into());
    let p = protected(&url, another_kms).await;

    let answer = p.chat(false).await;

    assert_eq!(answer.status(), 200);
    assert_eq!(gw.box_cards.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_box_on_another_kms_without_a_card_is_refused_and_nothing_is_sent() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, another_kms).await;

    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;

    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn a_box_on_our_kms_never_fetches_a_card() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, pinned).await;

    assert_eq!(p.chat(false).await.status(), 200);

    assert_eq!(gw.box_cards.load(Ordering::SeqCst), 0);
}

// ---------------------------------------------------------------- proof once per box: simulations
// Each scenario runs for every box kind: a GPU TEE box, a CPU TEE box
// (Phala-style dstack-tdx, no GPU) and an operator-attested box (no TEE, operator card).

#[derive(Clone, Copy, Debug)]
enum Kind {
    GpuTee,
    CpuTee,
    Operator,
}

const KINDS: [Kind; 3] = [Kind::GpuTee, Kind::CpuTee, Kind::Operator];

/// Makes `ids` boxes of this kind, offers the first, and returns a proxy that may use them.
async fn kind_proxy(kind: Kind, ids: &[&str]) -> (Arc<Gw>, Proxy) {
    let (gw, url) = gateway().await;
    for id in ids {
        match kind {
            Kind::GpuTee => {}
            Kind::CpuTee => {
                lock(&gw.phala_cpu_boxes).insert((*id).into());
            }
            Kind::Operator => {
                lock(&gw.operator_boxes).insert((*id).into());
            }
        }
    }
    offer_only(&gw, ids[0]);
    let p = protected(&url, pinned).await;
    (gw, p)
}

fn offer_only(gw: &Gw, id: &str) {
    *lock(&gw.offer) = vec![id.into()];
}

fn offer_also(gw: &Gw, kind: Kind, id: &str) {
    match kind {
        Kind::GpuTee => {}
        Kind::CpuTee => {
            lock(&gw.phala_cpu_boxes).insert(id.into());
        }
        Kind::Operator => {
            lock(&gw.operator_boxes).insert(id.into());
        }
    }
    lock(&gw.offer).push(id.into());
}

fn proofs(gw: &Gw) -> usize {
    gw.attests.load(Ordering::SeqCst)
}

fn served_boxes(gw: &Gw) -> Vec<String> {
    lock(&gw.sends).iter().map(|(b, _)| b.clone()).collect()
}

#[tokio::test]
async fn sim_first_request_proves_once_and_cached_requests_prove_nothing() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;

        assert_eq!(p.chat(false).await.status(), 200, "{kind:?}");
        assert_eq!(proofs(&gw), 1, "{kind:?} first request: one proof");
        for _ in 0..5 {
            assert_eq!(p.chat(false).await.status(), 200, "{kind:?}");
        }

        assert_eq!(proofs(&gw), 1, "{kind:?} cached requests: zero proof calls");
    }
}

#[tokio::test]
async fn sim_switching_boxes_and_back_proves_each_box_once() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1", "box-2"]).await;

        assert_eq!(p.chat(false).await.status(), 200);
        offer_only(&gw, "box-2");
        assert_eq!(p.chat_in(false, "c-2").await.status(), 200);
        offer_only(&gw, "box-1");
        assert_eq!(p.chat_in(false, "c-3").await.status(), 200);

        assert_eq!(served_boxes(&gw), ["box-1", "box-2", "box-1"], "{kind:?}");
        assert_eq!(proofs(&gw), 2, "{kind:?} back on box 1: no new proof");
    }
}

#[tokio::test]
async fn sim_a_new_sealing_key_on_the_same_box_is_proved_again_once_and_served() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        assert_eq!(p.chat(false).await.status(), 200);
        gw.rebuild("box-1");

        assert_eq!(p.chat(false).await.status(), 200, "{kind:?}");

        assert_eq!(proofs(&gw), 2, "{kind:?} one re-proof");
        assert_eq!(
            served_boxes(&gw).len(),
            3,
            "{kind:?} refused once, resent once"
        );
    }
}

#[tokio::test]
async fn sim_a_proof_near_its_end_is_refreshed_in_the_background_and_no_request_waits() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        // Valid 4 min: inside the refresh window (last 5 min before the 1 min margin).
        *lock(&gw.proof_life_s) = Some(240);
        assert_eq!(p.chat(false).await.status(), 200);
        *lock(&gw.attest_delay) = Duration::from_secs(2);

        let started = std::time::Instant::now();
        assert_eq!(p.chat(false).await.status(), 200);
        assert_eq!(p.chat(false).await.status(), 200);
        let waited = started.elapsed();

        assert!(
            waited < Duration::from_secs(1),
            "{kind:?} waited {waited:?}"
        );
        assert_eq!(proofs(&gw), 2, "{kind:?} one background refresh, shared");
    }
}

#[tokio::test]
async fn sim_fifty_parallel_first_requests_to_a_new_box_make_exactly_one_proof() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        *lock(&gw.attest_delay) = Duration::from_millis(300);

        let answers = futures_util::future::join_all(
            (0..50).map(|n| p.chat_in(false, Box::leak(format!("c-{n}").into_boxed_str()))),
        )
        .await;

        assert!(answers.iter().all(|a| a.status() == 200), "{kind:?}");
        assert_eq!(proofs(&gw), 1, "{kind:?} exactly one proof");
    }
}

#[tokio::test]
async fn sim_a_sealing_key_the_proof_does_not_bind_is_refused_and_nothing_is_sent() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        lock(&gw.unbound_key).insert("box-1".into());

        let answer = p.chat(false).await;

        assert_eq!(answer.status(), 502, "{kind:?}");
        assert!(lock(&gw.sends).is_empty(), "{kind:?}");
    }
}

#[tokio::test]
async fn sim_a_tee_box_on_another_kms_needs_a_card_that_matches_what_it_proved() {
    for kind in [Kind::GpuTee, Kind::CpuTee] {
        for (has_card, card_matches, served) in [
            (true, true, true),
            (false, true, false),
            (true, false, false),
        ] {
            let (gw, url) = gateway().await;
            if matches!(kind, Kind::CpuTee) {
                lock(&gw.phala_cpu_boxes).insert("box-1".into());
            }
            offer_only(&gw, "box-1");
            if has_card {
                lock(&gw.carded_boxes).insert("box-1".into());
            }
            gw.card_wrong_compose.store(!card_matches, Ordering::SeqCst);
            let p = protected(&url, another_kms).await;

            let status = p.chat(false).await.status();

            assert_eq!(
                status == 200,
                served,
                "{kind:?} card {has_card} matches {card_matches}"
            );
            assert_eq!(lock(&gw.sends).is_empty(), !served, "{kind:?}");
        }
    }
}

#[tokio::test]
async fn sim_a_ruled_out_box_is_tried_again_after_its_time_is_up() {
    // tee_only rules out an operator box; the box is then rebuilt as a TEE box (fixed).
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("box-1".into());
    offer_only(&gw, "box-1");
    let p = protected(&url, |s| {
        pinned(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    assert_eq!(p.chat(false).await.status(), 503);
    assert_eq!(p.chat(false).await.status(), 503);
    assert_eq!(proofs(&gw), 1, "ruled out: skipped with no new proof");
    lock(&gw.operator_boxes).remove("box-1");
    p.svc
        .inner()
        .engine()
        .expect("engine")
        .set_ruled_out_for(Duration::ZERO);

    assert_eq!(p.chat(false).await.status(), 200);

    assert_eq!(proofs(&gw), 2, "proved again once its time was up");
}

#[tokio::test]
async fn sim_the_cached_path_adds_microseconds() {
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        assert_eq!(p.chat(false).await.status(), 200);
        let engine = p.svc.inner().engine().expect("engine");

        let started = std::time::Instant::now();
        for _ in 0..10_000 {
            engine
                .box_for("sealed-model", "box-1")
                .await
                .expect("cached");
        }
        let each = started.elapsed() / 10_000;

        eprintln!("cached proof lookup, {kind:?}: {each:?} per request");
        assert!(each < Duration::from_micros(200), "{kind:?} {each:?}");
        assert_eq!(proofs(&gw), 1);
    }
}

#[tokio::test]
async fn sim_a_lone_box_that_refuses_is_sent_to_once_not_again_in_a_retry_round() {
    // The only box timed out and the gateway answered 409 with no other
    // box; the retry round sent the same request to it again, a second 20 s wait and a second
    // failure counted against the box.
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        assert_eq!(p.chat(false).await.status(), 200, "{kind:?}");
        lock(&gw.sends).clear();
        lock(&gw.full).insert("box-1".into());

        let r = p.chat(false).await;

        assert_eq!(r.status(), 409, "{kind:?}");
        assert_eq!(
            served_boxes(&gw),
            vec!["box-1".to_string()],
            "{kind:?}: one send"
        );
    }
}

#[tokio::test]
async fn sim_a_retry_round_still_reaches_a_box_the_first_round_did_not_try() {
    // Kept: the cached list named one box, the gateway's fresh list has another.
    for kind in KINDS {
        let (gw, p) = kind_proxy(kind, &["box-1"]).await;
        assert_eq!(p.chat(false).await.status(), 200, "{kind:?}");
        lock(&gw.sends).clear();
        gw.empty_409_route.store(true, Ordering::SeqCst);
        lock(&gw.full).insert("box-1".into());
        offer_also(&gw, kind, "box-2");

        let r = p.chat(false).await;

        assert_eq!(r.status(), 200, "{kind:?}");
        assert_eq!(
            served_boxes(&gw),
            vec!["box-1".to_string(), "box-2".to_string()],
            "{kind:?}"
        );
    }
}

// ---------------------------------------------------------------- a silent gateway or box (#145)

/// Short deadlines, so a stall shows in a test instead of after a minute.
fn short_deadlines(p: &Proxy, call: Duration, probe: Duration, answer_idle: Duration) {
    p.svc
        .inner()
        .engine()
        .expect("engine")
        .set_deadlines(Deadlines {
            call,
            probe,
            answer_idle,
        });
}

const LONG: Duration = Duration::from_secs(3600);
const SHORT: Duration = Duration::from_millis(300);

#[tokio::test]
async fn verify_again_ends_when_the_gateway_goes_silent_on_the_route() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    short_deadlines(&p, SHORT, LONG, LONG);
    *lock(&gw.route_delay) = LONG;

    let got = tokio::time::timeout(Duration::from_secs(10), p.svc.probe())
        .await
        .expect("probe ended by itself");

    assert_eq!(got.unwrap_err().code, "upstream_timeout");
}

#[tokio::test]
async fn verify_again_ends_when_the_box_never_answers_its_proof() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    short_deadlines(&p, SHORT, LONG, LONG);
    // A box this proxy has never proven, whose proof never comes.
    *lock(&gw.offer) = vec!["box-c3".into()];
    *lock(&gw.attest_delay) = LONG;

    let got = tokio::time::timeout(Duration::from_secs(10), p.svc.probe())
        .await
        .expect("probe ended by itself");

    assert_eq!(got.unwrap_err().code, "attest_timeout");
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn the_probe_as_a_whole_has_a_deadline() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    // Each call stays under its own deadline but the probe as a whole does not.
    short_deadlines(&p, LONG, SHORT, LONG);
    *lock(&gw.route_delay) = LONG;

    let got = tokio::time::timeout(Duration::from_secs(10), p.svc.probe())
        .await
        .expect("probe ended by itself");

    assert_eq!(got.unwrap_err().code, "probe_timeout");
}

#[tokio::test]
async fn a_stream_that_stalls_after_its_first_line_ends_as_broken() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    short_deadlines(&p, LONG, LONG, SHORT);
    gw.stall_answer.store(true, Ordering::SeqCst);

    let body = tokio::time::timeout(Duration::from_secs(10), async {
        p.chat(true).await.text().await.unwrap()
    })
    .await
    .expect("the stream ended by itself");

    assert!(body.contains("\"code\":\"sealed_stream_broken\""), "{body}");
    // E-16/E-17: an OpenAI finish_reason before the error event, then [DONE].
    let finish = body
        .find("\"finish_reason\":\"length\"")
        .expect("a length finish chunk");
    assert!(finish < body.find("\"error\"").unwrap(), "{body}");
    assert!(body.ends_with("data: [DONE]\n\n"), "{body}");
    assert!(body.contains("\"type\":\"api_error\""), "{body}");
}

#[tokio::test]
async fn a_whole_answer_that_stalls_after_its_200_ends_as_broken() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    short_deadlines(&p, LONG, LONG, SHORT);
    gw.stall_answer.store(true, Ordering::SeqCst);

    let r = tokio::time::timeout(Duration::from_secs(10), p.chat(false))
        .await
        .expect("the request ended by itself");

    refused_with(r, 502, "sealed_stream_broken").await;
}

// ---------------------------------------------------------------- reseller mode (#260, #265)
//
// A reseller runs `serve --reseller` beside its servers and names each end user with
// `X-Trishool-Cache-Salt`. The proxy still only proxies: the gateway picks the box, the proxy
// proves it, seals, opens the answer and passes the receipt on.

const SALT_A: &str = "end-user-a";
const SALT_B: &str = "end-user-b";

async fn reseller(gw_url: &str) -> Proxy {
    let p = proxy_in(gw_url, |_| {}, true).await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Protected, "{:?}", snap.problem);
    assert!(p.svc.settings().reseller);
    p
}

/// Long enough for a prefix hint (over 1,024 tokens of 3 characters).
fn long_prompt() -> String {
    format!("{PROMPT}. ").repeat(110)
}

impl Proxy {
    async fn chat_as(&self, stream: bool, salt: Option<&str>, prompt: &str) -> reqwest::Response {
        let mut req = self
            .http
            .post(format!("{}/v1/chat/completions", self.url))
            .bearer_auth(&self.token)
            .json(&json!({"model": "sealed-model", "stream": stream,
                "messages": [{"role": "user", "content": prompt}]}));
        if let Some(s) = salt {
            req = req.header("X-Trishool-Cache-Salt", s);
        }
        req.send().await.unwrap()
    }
}

/// Everything the gateway saw in clear: headers on every call and the bodies it carried.
fn seen_in_clear(gw: &Gw) -> String {
    let mut all = lock(&gw.clear_headers).join("\n");
    all.push('\n');
    all.push_str(&lock(&gw.carried).join("\n"));
    all
}

/// The box-signed v2 receipt checks out for this answer: the box's key signed it, it names the
/// box that was proven and the answer that came back.
fn receipt_checks(receipt: &Value, server_id: &str, answer: &str) {
    use ed25519_dalek::{Signature, Verifier};
    let mut unsigned = receipt.as_object().unwrap().clone();
    let signature = unsigned.remove("signature").unwrap();
    let signature = URL_SAFE_NO_PAD.decode(signature.as_str().unwrap()).unwrap();
    let signed = trishool_receipts::v2::signed_bytes(&unsigned);
    session_key()
        .verifying_key()
        .verify(&signed, &Signature::from_slice(&signature).unwrap())
        .expect("the box's signature checks");
    assert_eq!(receipt["box"]["server_id"], server_id);
    assert_eq!(
        receipt["resp_sha256"],
        trishool_receipts::answer_sha256(answer, None).unwrap()
    );
}

#[tokio::test]
async fn a_reseller_request_is_sealed_its_answer_opens_and_its_receipt_checks() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = reseller(&url).await;

    let r = p.chat_as(false, Some(SALT_A), PROMPT).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["choices"][0]["message"]["content"], ANSWER);
    receipt_checks(&body["trishool_receipt"], "box-a1", ANSWER);

    let r = p.chat_as(true, Some(SALT_B), PROMPT).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["x-receipt-id"], RECEIPT_ID);
    let streamed = r.text().await.unwrap();
    assert!(streamed.contains("Hello from "), "{streamed}");
    assert!(streamed.ends_with("data: [DONE]\n\n"), "{streamed}");

    // Proven before sealing, once; the gateway carried sealed bytes only.
    assert_eq!(lock(&gw.attested).len(), 1);
    assert_eq!(lock(&gw.sends).len(), 2);
    let clear = seen_in_clear(&gw);
    assert!(!clear.contains(PROMPT), "the gateway never sees the prompt");
    assert!(!clear.contains(ANSWER));
    // Nothing per request on disk in reseller mode: no usage lines, no receipt files.
    let files: Vec<_> = walk(p.dir.path())
        .into_iter()
        .filter_map(|f| f.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    assert!(
        files
            .iter()
            .all(|f| f == "settings.toml" || f == "credentials.json"),
        "{files:?}"
    );
    assert!(!p.written().contains(PROMPT));
    // ...and the counts are kept in memory.
    assert_eq!(p.svc.snapshot().session.requests, 2);
}

#[tokio::test]
async fn a_reseller_proxy_sends_nothing_when_the_proof_fails() {
    let (gw, url) = gateway().await;
    lock(&gw.bad).insert("box-a1".into());
    lock(&gw.bad).insert("box-b2".into());
    let p = reseller(&url).await;
    refused_with(
        p.chat_as(false, Some(SALT_A), PROMPT).await,
        502,
        "box_proof_refused:wrong_compose",
    )
    .await;
    let r = p.chat_as(true, Some(SALT_A), PROMPT).await;
    assert_eq!(r.status(), 502);
    assert!(
        lock(&gw.sends).is_empty(),
        "nothing is sent to an unproven box"
    );
    assert!(lock(&gw.carried).is_empty());
}

#[tokio::test]
async fn the_end_users_salt_is_sealed_inside_and_never_sent_in_clear() {
    let (gw, url) = gateway().await;
    let p = reseller(&url).await;
    assert_eq!(
        p.chat_as(false, Some(SALT_A), &long_prompt())
            .await
            .status(),
        200
    );
    let opened = lock(&gw.opened)[0].clone();
    let salt = trishool_proxy_core::server::cache_salt_for(KEY, SALT_A);
    assert_eq!(
        opened["cache_salt"],
        salt.as_str(),
        "inside the sealed body"
    );
    assert!(opened.get("trishool_prefix_key").is_some(), "{opened}");
    let clear = seen_in_clear(&gw);
    assert!(
        clear.contains("x-trishool-prefix: v2,"),
        "the hint did go out"
    );
    assert!(!clear.to_ascii_lowercase().contains("x-trishool-cache-salt"));
    assert!(
        !clear.contains(SALT_A),
        "the end user's id never travels in clear"
    );
    assert!(!clear.contains(&salt), "nor the salt made from it");
}

#[tokio::test]
async fn two_end_users_get_different_hints_and_one_end_user_keeps_the_same_hint() {
    let (gw, url) = gateway().await;
    let p = reseller(&url).await;
    let prompt = long_prompt();
    for salt in [SALT_A, SALT_A, SALT_B] {
        assert_eq!(p.chat_as(false, Some(salt), &prompt).await.status(), 200);
    }
    let keys: Vec<Value> = lock(&gw.opened)
        .iter()
        .map(|o| o["trishool_prefix_key"].clone())
        .collect();
    assert_eq!(keys[0], keys[1], "one end user's repeats share a cache key");
    assert_ne!(keys[0], keys[2], "two end users never do");
    let salts: Vec<Value> = lock(&gw.opened)
        .iter()
        .map(|o| o["cache_salt"].clone())
        .collect();
    assert_eq!(salts[0], salts[1]);
    assert_ne!(salts[0], salts[2]);
    let hints: HashSet<String> = lock(&gw.clear_headers)
        .iter()
        .filter_map(|h| h.strip_prefix("x-trishool-prefix: "))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        hints.len(),
        2,
        "same prompt, two end users, two hints: {hints:?}"
    );
}

#[tokio::test]
async fn without_the_header_the_install_salt_is_used_as_before() {
    let (gw, url) = gateway().await;
    let p = reseller(&url).await;
    // No install salt and no header: no cache_salt at all, as today.
    assert_eq!(p.chat_as(false, None, PROMPT).await.status(), 200);
    assert!(lock(&gw.opened)[0].get("cache_salt").is_none());
    p.svc
        .inner()
        .secrets
        .update(|s| s.cache_salt = Some("install-salt".into()))
        .unwrap();
    assert_eq!(p.chat_as(false, None, PROMPT).await.status(), 200);
    assert_eq!(lock(&gw.opened)[1]["cache_salt"], "install-salt");
    // With the header, the end user's salt is keyed by the install's own.
    assert_eq!(p.chat_as(false, Some(SALT_A), PROMPT).await.status(), 200);
    assert_eq!(
        lock(&gw.opened)[2]["cache_salt"],
        trishool_proxy_core::server::cache_salt_for("install-salt", SALT_A).as_str()
    );
}

#[tokio::test]
async fn the_header_wins_over_a_cache_salt_in_the_body() {
    let (gw, url) = gateway().await;
    let p = reseller(&url).await;
    let r = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth(&p.token)
        .header("X-Trishool-Cache-Salt", SALT_A)
        .json(
            &json!({"model": "sealed-model", "cache_salt": "someone-elses",
            "messages": [{"role": "user", "content": PROMPT}]}),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(
        lock(&gw.opened)[0]["cache_salt"],
        trishool_proxy_core::server::cache_salt_for(KEY, SALT_A).as_str()
    );
}

#[tokio::test]
async fn a_bad_cache_salt_header_is_refused_with_400_and_nothing_is_sent() {
    let (gw, url) = gateway().await;
    let p = reseller(&url).await;
    let long = "x".repeat(129);
    for bad in ["", "has space", "semi;colon", "quote\"", long.as_str()] {
        refused_with(
            p.chat_as(false, Some(bad), PROMPT).await,
            400,
            "invalid_cache_salt",
        )
        .await;
    }
    let twice = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth(&p.token)
        .header("X-Trishool-Cache-Salt", SALT_A)
        .header("X-Trishool-Cache-Salt", SALT_B)
        .json(&Proxy::chat_body(false))
        .send()
        .await
        .unwrap();
    refused_with(twice, 400, "invalid_cache_salt").await;
    let anthropic = p
        .http
        .post(format!("{}/v1/messages", p.url))
        .header("x-api-key", &p.token)
        .header("X-Trishool-Cache-Salt", "has space")
        .json(&json!({"model": "sealed-model", "max_tokens": 16,
            "messages": [{"role": "user", "content": PROMPT}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(anthropic.status(), 400);
    assert_eq!(
        gw.routes.load(Ordering::SeqCst),
        0,
        "no route was even asked for"
    );
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn reseller_health_shows_counts_only_and_every_guard_stays_on() {
    let (_gw, url) = gateway().await;
    let p = reseller(&url).await;
    assert_eq!(p.chat_as(false, Some(SALT_A), PROMPT).await.status(), 200);
    let health = p
        .http
        .get(format!("{}/health", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), 200);
    let text = health.text().await.unwrap();
    let h: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(h["reseller"], true);
    assert_eq!(h["protected"], true);
    assert_eq!(h["requests"], 1);
    assert_eq!(h["errors"], 0);
    assert_eq!(h["prompt_tokens"], 9);
    assert_eq!(h["boxes_proven"], 1);
    assert!(!text.contains(PROMPT) && !text.contains(SALT_A));
    // The Local API guards are the same as anywhere else.
    let no_token = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .json(&Proxy::chat_body(false))
        .send()
        .await
        .unwrap();
    assert_eq!(no_token.status(), 401);
    let rebound = p
        .http
        .get(format!("{}/health", p.url))
        .header("Host", "evil.example:8787")
        .send()
        .await
        .unwrap();
    assert_eq!(rebound.status(), 421);
    let page = p
        .http
        .post(format!("{}/v1/chat/completions", p.url))
        .bearer_auth(&p.token)
        .header("Origin", "https://evil.example")
        .json(&Proxy::chat_body(false))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 403);
}

// Partner findings (22 Dec): request hash, receipt by rcpt id, ready only when protected,
// no "protected" without a verifier.

#[tokio::test]
async fn every_answer_names_the_hash_of_what_was_sealed_as_its_receipt_does() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = reseller(&url).await;
    let r = p.chat_as(false, Some(SALT_A), PROMPT).await;
    let sha = r.headers()["x-trishool-request-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["trishool_receipt"]["req_sha256"], sha.as_str());
    assert_eq!(body["trishool_request_sha256"], sha.as_str());
    let r = p.chat_as(true, Some(SALT_A), PROMPT).await;
    let streamed_sha = r.headers()["x-trishool-request-sha256"]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(streamed_sha.len(), 64);
    assert_ne!(streamed_sha, sha, "a stream seals a different body");
    // The sealed bytes themselves are never handed out or kept.
    assert!(!body.to_string().contains("trishool_prefix_key"));
}

#[tokio::test]
async fn a_receipt_is_found_by_its_rcpt_id_as_well_as_the_request_id() {
    let (gw, url) = gateway().await;
    gw.sign_receipts.store(true, Ordering::SeqCst);
    let p = protected(&url, |_| {}).await;
    let body: Value = p.chat(false).await.json().await.unwrap();
    let req_id = body["trishool_request_id"].as_str().unwrap().to_owned();
    let by_rcpt = p.svc.receipt(RECEIPT_ID).expect("found by rcpt id");
    assert_eq!(by_rcpt.record.id, req_id);
    assert_eq!(by_rcpt.receipt.unwrap()["receipt_id"], RECEIPT_ID);
    assert!(p.svc.receipt(&req_id).is_some());
    assert!(p.svc.receipt("rcpt-unknown").is_none());
}

#[tokio::test]
async fn reseller_health_is_503_until_protected() {
    let (_gw, url) = gateway().await;
    let p = proxy_in(&url, |_| {}, true).await;
    let before = p
        .http
        .get(format!("{}/health", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(before.status(), 503);
    let h: Value = before.json().await.unwrap();
    assert_eq!(h["protected"], false);
    assert_eq!(p.svc.start().await.protection, Protection::Protected);
    let after = p
        .http
        .get(format!("{}/health", p.url))
        .send()
        .await
        .unwrap();
    assert_eq!(after.status(), 200);
    // Outside reseller mode /health stays 200 either way (the desktop app reads it).
    let (_gw2, url2) = gateway().await;
    let desk = proxy(&url2, |_| {}).await;
    let h = desk
        .http
        .get(format!("{}/health", desk.url))
        .send()
        .await
        .unwrap();
    assert_eq!(h.status(), 200);
}

#[tokio::test]
async fn reseller_mode_is_not_protected_while_the_verifier_does_not_answer() {
    let (_gw, url) = gateway().await;
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::isolated(dir.path().to_path_buf());
    paths.ensure().unwrap();
    let s = Settings {
        gateway_url: url.clone(),
        port: free_port(),
        release: release(),
        verifier_url: format!("http://127.0.0.1:{}", free_port()),
        ..Settings::default()
    };
    config::save_settings(&paths, &s).unwrap();
    // No stand-in checkers: the real dstack-verifier client, pointed at a closed port.
    let svc = Service::open_with(paths, |s| s.reseller = true).unwrap();
    svc.inner()
        .secrets
        .update(|x| x.api_key = Some(KEY.into()))
        .unwrap();
    let snap = svc.start().await;
    assert_eq!(snap.protection, Protection::Failed);
    assert_eq!(snap.problem.unwrap().code, "dstack_verifier_unavailable");
}

// ---------------------------------------------------------------- rollout scenarios (22 Dec)
// A new release goes to a canary box first, then in waves: for a while one model is served by
// boxes on release A and boxes on release B. The client names only the model; the gateway picks
// the box; the proxy proves whichever box it is sent to before sealing anything to it.

const RELEASE_B: &str = "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2";
const PHALA_KMS: &str = "f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1";

/// A partner's settings (X67): no compose, OS or app id pins; only the operator key (for box
/// cards) and our KMS id.
fn partner(s: &mut Settings) {
    pinned(s);
    s.release.compose_hashes.clear();
    s.release.os_image_hash.clear();
    s.release.app_id.clear();
}

/// box-a on release A (our KMS), the canary box-b on release B, offered in this order.
fn rollout(gw: &Gw, offer: &[&str]) {
    lock(&gw.compose_of).insert("box-b".into(), RELEASE_B.into());
    lock(&gw.references).push(reference(RELEASE_B, "upcoming"));
    *lock(&gw.offer) = offer.iter().map(|b| b.to_string()).collect();
}

async fn served_by(p: &Proxy, gw: &Gw, stream: bool, conversation: &str) -> String {
    let before = lock(&gw.sends).len();
    let r = p.chat_in(stream, conversation).await;
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let text = r.text().await.unwrap();
    assert!(
        text.contains("Hello from") && text.contains("sealed box"),
        "{text}"
    );
    let sends = lock(&gw.sends)[before..].to_vec();
    sends.last().unwrap().0.clone()
}

#[tokio::test]
async fn scen_a_happy_path_whole_and_streamed_names_only_the_model() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        0,
        "turning on proves nothing"
    );
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
    assert_eq!(served_by(&p, &gw, true, "c-1").await, "box-a1");
    // The proxy asked the gateway which box serves the model, then proved that box itself.
    assert_eq!(*lock(&gw.attested), vec!["box-a1".to_string()]);
    assert!(
        lock(&gw.opened)
            .iter()
            .all(|o| o["model"] == "sealed-model")
    );
}

#[tokio::test]
async fn scen_b_rollout_both_published_releases_are_served_whichever_box_is_routed() {
    for (offer, first) in [(["box-a", "box-b"], "box-a"), (["box-b", "box-a"], "box-b")] {
        let (gw, url) = gateway().await;
        rollout(&gw, &offer);
        let p = protected(&url, partner).await;
        assert_eq!(served_by(&p, &gw, false, "c-1").await, first);
        assert_eq!(served_by(&p, &gw, true, "c-1").await, first);
        // The gateway moves the conversation to the other box: proven, then served.
        let other = if first == "box-a" { "box-b" } else { "box-a" };
        *lock(&gw.offer) = vec![other.into()];
        assert_eq!(served_by(&p, &gw, false, "c-2").await, other);
    }
}

#[tokio::test]
async fn scen_b_rollout_canary_on_phala_kms_with_its_published_card_is_served() {
    let (gw, url) = gateway().await;
    rollout(&gw, &["box-b", "box-a"]);
    lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
    lock(&gw.carded_boxes).insert("box-b".into());
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-b");
    assert_eq!(gw.box_cards.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn scen_b_rollout_a_customer_pinning_both_releases_is_served_by_both() {
    let (gw, url) = gateway().await;
    rollout(&gw, &["box-b", "box-a"]);
    let p = protected(&url, |s| {
        partner(s);
        s.release.compose_hashes = vec!["c0".repeat(32), RELEASE_B.into()];
    })
    .await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-b");
    *lock(&gw.offer) = vec!["box-a".into()];
    assert_eq!(served_by(&p, &gw, false, "c-2").await, "box-a");
}

/// (c) The canary's release B is not published yet: on Phala's KMS it has no box card. The
/// canary is refused and never sent anything; the request is served by box-a on release A.
#[tokio::test]
async fn scen_c_canary_without_a_box_card_is_refused_and_the_request_falls_back_to_box_a() {
    for stream in [false, true] {
        let (gw, url) = gateway().await;
        rollout(&gw, &["box-b", "box-a"]);
        lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
        let p = protected(&url, partner).await;

        assert_eq!(served_by(&p, &gw, stream, "c-1").await, "box-a");

        assert!(
            served_boxes(&gw).iter().all(|b| b == "box-a"),
            "nothing ever sent to the canary"
        );
        assert!(
            lock(&gw.attested).contains(&"box-b".to_string()),
            "canary was checked"
        );
    }
}

/// (c) A customer who pins only release A: the canary on release B is refused, box-a serves.
#[tokio::test]
async fn scen_c_canary_on_an_unpinned_release_is_refused_and_the_request_falls_back_to_box_a() {
    let (gw, url) = gateway().await;
    rollout(&gw, &["box-b", "box-a"]);
    let p = protected(&url, |s| {
        partner(s);
        s.release.compose_hashes = vec!["c0".repeat(32)];
    })
    .await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a");
    assert!(served_boxes(&gw).iter().all(|b| b == "box-a"));
}

/// (c) Only the unpublished canary is offered: a clear refusal code, nothing sent.
#[tokio::test]
async fn scen_c_only_the_unpublished_canary_offered_is_a_502_naming_the_missing_card() {
    let (gw, url) = gateway().await;
    rollout(&gw, &["box-b"]);
    lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

/// (d) box-a's proof is kept; the gateway now routes the model to a new box-c. box-c is proven
/// before anything is sealed to it, and box-a's kept proof is never used for box-c.
#[tokio::test]
async fn scen_d_a_box_replaced_mid_session_is_proven_before_anything_is_sent_to_it() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a".into()];
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a");
    *lock(&gw.offer) = vec!["box-c".into()];
    // Past the 3 s route reuse, same conversation.
    tokio::time::sleep(Duration::from_millis(3_100)).await;

    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-c");

    assert_eq!(
        *lock(&gw.attested),
        vec!["box-a".to_string(), "box-c".to_string()]
    );
    // The box opened it: it was sealed to box-c's own key, not box-a's.
    assert_eq!(lock(&gw.opened).len(), 2);
}

/// (d) The replacement box fails its proof: nothing is sent to it, and nothing to the old box
/// the gateway no longer offers.
#[tokio::test]
async fn scen_d_a_replacement_box_that_fails_its_proof_is_never_sent_anything() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a".into()];
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a");
    lock(&gw.quote_invalid).insert("box-c".into());
    *lock(&gw.offer) = vec!["box-c".into()];
    tokio::time::sleep(Duration::from_millis(3_100)).await;
    let sends = lock(&gw.sends).len();

    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:cpu_proof_invalid",
    )
    .await;

    assert_eq!(lock(&gw.sends).len(), sends, "nothing sent");
}

/// (e) A retired release on Phala's KMS: the platform no longer issues its box card.
#[tokio::test]
async fn scen_e_a_retired_release_on_phala_kms_is_refused_and_nothing_is_sent() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.kms_of).insert("box-r".into(), PHALA_KMS.into());
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

/// (e) Retired while its proof is kept: still used until the kept proof nears its end (at most
/// the box card's hour), then the background re-proof fails and the box is dropped.
#[tokio::test]
async fn scen_e_a_release_retired_under_a_kept_proof_is_dropped_at_its_next_proof() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.kms_of).insert("box-r".into(), PHALA_KMS.into());
    lock(&gw.carded_boxes).insert("box-r".into());
    // A card near its end: the next use re-proves it in the background.
    *lock(&gw.box_card_life_ms) = Some(120_000);
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-r");
    lock(&gw.carded_boxes).clear(); // retired: no card any more

    // Still served from the kept proof (fail-closed happens at the re-proof, not mid-answer).
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-r");
    let engine = p.svc.inner().engine().unwrap();
    for _ in 0..50 {
        if engine.proven_boxes().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        engine.proven_boxes().is_empty(),
        "the failed re-proof dropped it"
    );
    let sends = lock(&gw.sends).len();
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;
    assert_eq!(lock(&gw.sends).len(), sends);
}

/// (e) F3 fixed: a release retired on the published list, still running on a box that got its
/// keys from OUR KMS, is refused (the same rule as trishool-verify), pinned or not.
#[tokio::test]
async fn scen_e_a_retired_release_on_our_kms_is_refused_by_the_published_list() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.compose_of).insert("box-r".into(), "0d".repeat(32));
    lock(&gw.references).push(reference(&"0d".repeat(32), "retired"));
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:release_retired",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn scen_e_a_release_not_on_the_published_list_is_refused() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.compose_of).insert("box-r".into(), "0d".repeat(32));
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:release_not_published",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

/// The OS is compared as trishool-verify compares it: MRTD and RTMR0..2 from the verified quote
/// against the published values (not dstack's OS image hash).
#[tokio::test]
async fn scen_e_an_os_other_than_the_published_one_is_refused() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.mrtd_of).insert("box-r".into(), 0x5a);
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:release_os_mismatch",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn scen_e_a_release_published_without_its_os_measurements_is_refused() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    for r in lock(&gw.references).iter_mut() {
        r["mrtd"] = Value::Null;
    }
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:release_os_not_published",
    )
    .await;
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn scen_e_dstacks_os_image_hash_alone_is_not_the_release_os_rule() {
    // Same MRTD/RTMR0..2 as published, another os_image_hash: the release rule passes (as in
    // trishool-verify); only a customer's own OS pin would refuse it.
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.os_of).insert("box-r".into(), "0e".repeat(32));
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-r");
}

/// Retired while its proof is kept: the next request re-reads the list (cached ≤ 60 s) and
/// stops using the box.
#[tokio::test]
async fn scen_e_a_release_retired_under_a_kept_proof_on_our_kms_stops_being_used() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
    *lock(&gw.references) = vec![reference(&"c0".repeat(32), "retired")];
    p.svc.inner().engine().unwrap().forget_published_list();
    let sends = lock(&gw.sends).len();
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:release_retired",
    )
    .await;
    assert_eq!(lock(&gw.sends).len(), sends);
}

#[tokio::test]
async fn scen_e_the_published_list_is_read_once_a_minute_not_per_request() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    for n in 0..5 {
        assert_eq!(served_by(&p, &gw, false, &format!("c-{n}")).await, "box-a1");
    }
    assert_eq!(gw.list_fetches.load(Ordering::SeqCst), 1);
}

/// The published list can't be read: a box not yet proven can't be admitted (503, an outage,
/// never waived); a box already proven keeps serving.
#[tokio::test]
async fn scen_g_published_list_down_is_a_503_for_new_boxes_and_recovers() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = protected(&url, partner).await;
    *lock(&gw.list_status) = Some(503);
    refused_with(p.chat(false).await, 503, "release_list_unavailable").await;
    assert!(lock(&gw.sends).is_empty());
    *lock(&gw.list_status) = None;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
    *lock(&gw.list_status) = Some(503);
    p.svc.inner().engine().unwrap().forget_published_list();
    assert_eq!(
        served_by(&p, &gw, false, "c-1").await,
        "box-a1",
        "proven box keeps serving"
    );
}

#[tokio::test]
async fn off_a_retired_release_is_sent_and_marked_not_enforced() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-r".into()];
    lock(&gw.compose_of).insert("box-r".into(), "0d".repeat(32));
    lock(&gw.references).push(reference(&"0d".repeat(32), "retired"));
    let p = enforcement(&url, partner, "off").await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 200);
    assert_eq!(proof_header(&r), "not-enforced:release_retired");
}

// ---------------------------------------------------------------- error-code audit (22 Dec)

#[tokio::test]
async fn anthropic_errors_keep_the_code() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-x".into()];
    lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
    let p = protected(&url, pinned_a).await;
    let ask = |salt: Option<&str>| {
        let mut req = p
            .http
            .post(format!("{}/v1/messages", p.url))
            .bearer_auth(&p.token)
            .json(&json!({"model": "sealed-model", "max_tokens": 16,
                "messages": [{"role": "user", "content": PROMPT}]}));
        if let Some(s) = salt {
            req = req.header("X-Trishool-Cache-Salt", s);
        }
        req.send()
    };
    let r = ask(None).await.unwrap();
    assert_eq!(r.status(), 502);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["type"], "error");
    assert_eq!(body["error"]["type"], "api_error");
    assert_eq!(body["error"]["code"], "box_proof_refused:wrong_compose");
    let r = ask(Some("bad salt!")).await.unwrap();
    assert_eq!(r.status(), 400);
    let body: Value = r.json().await.unwrap();
    assert_eq!(body["error"]["code"], "invalid_cache_salt");
}

#[tokio::test]
async fn a_refused_api_key_is_503_key_refused_not_not_protected() {
    let (_gw, url) = gateway().await;
    let p = proxy(&url, |_| {}).await;
    p.svc
        .inner()
        .secrets
        .update(|x| x.api_key = Some("tri-wrong-key-0123456789abcdef".into()))
        .unwrap();
    let snap = p.svc.start().await;
    assert_eq!(snap.problem.unwrap().code, "key_refused");
    refused_with(p.chat(false).await, 503, "key_refused").await;
}

#[tokio::test]
async fn a_key_revoked_mid_session_is_503_key_refused() {
    for code in ["invalid_api_key", "unauthorized"] {
        let (gw, url) = gateway().await;
        let p = protected(&url, partner).await;
        *lock(&gw.route_fails) = Some((401, code.into()));
        refused_with(p.chat(false).await, 503, "key_refused").await;
    }
}

/// (f) Each bad proof is refused with its own code and nothing is sent.
#[tokio::test]
async fn scen_f_bad_proofs_are_refused_with_their_own_code_and_nothing_is_sent() {
    type Fault = fn(&Gw);
    type Tweak = fn(&mut Settings);
    type Case = (&'static str, Fault, Tweak, &'static str);
    let cases: [Case; 6] = [
        (
            "wrong compose (pinned)",
            |gw| {
                lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
            },
            |s| {
                partner(s);
                s.release.compose_hashes = vec!["c0".repeat(32)];
            },
            "wrong_compose",
        ),
        (
            "wrong OS (pinned)",
            |gw| {
                lock(&gw.os_of).insert("box-x".into(), "0e".repeat(32));
            },
            |s| {
                partner(s);
                s.release.os_image_hash = OS_IMAGE.into();
            },
            "wrong_os_image",
        ),
        (
            "tampered quote",
            |gw| {
                lock(&gw.quote_invalid).insert("box-x".into());
            },
            partner,
            "cpu_proof_invalid",
        ),
        (
            "wrong report_data",
            |gw| {
                lock(&gw.wrong_report).insert("box-x".into());
            },
            partner,
            "report_data_mismatch",
        ),
        (
            "expired keyset card",
            |gw| {
                *lock(&gw.proof_life_s) = Some(0);
            },
            partner,
            "card_expired",
        ),
        (
            "card names another compose",
            |gw| {
                lock(&gw.kms_of).insert("box-x".into(), PHALA_KMS.into());
                lock(&gw.carded_boxes).insert("box-x".into());
                gw.card_wrong_compose.store(true, Ordering::SeqCst);
            },
            partner,
            "box_card_mismatch",
        ),
    ];
    for (name, fault, settings, code) in cases {
        let (gw, url) = gateway().await;
        *lock(&gw.offer) = vec!["box-x".into()];
        fault(&gw);
        let p = protected(&url, settings).await;
        for stream in [false, true] {
            let r = p.chat(stream).await;
            assert_eq!(r.status(), 502, "{name}");
            let body: Value = r.json().await.unwrap();
            assert_eq!(
                body["error"]["code"],
                format!("box_proof_refused:{code}"),
                "{name}"
            );
        }
        assert!(lock(&gw.sends).is_empty(), "{name}: nothing sent");
        assert!(lock(&gw.carried).is_empty(), "{name}: nothing carried");
    }
}

/// (g) dstack-verifier down: a 503 that says so (our outage, not the box's fault); the request
/// is served once it is back.
#[tokio::test]
async fn scen_g_verifier_down_is_a_503_and_recovers_when_it_is_back() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    gw.verifier_down.store(true, Ordering::SeqCst);
    refused_with(p.chat(false).await, 503, "dstack_verifier_unavailable").await;
    assert!(lock(&gw.sends).is_empty());
    gw.verifier_down.store(false, Ordering::SeqCst);
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
}

/// (g) A verifier outage never ends a kept proof: requests to a proven box keep flowing.
#[tokio::test]
async fn scen_g_verifier_down_does_not_stop_a_box_already_proven() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
    gw.verifier_down.store(true, Ordering::SeqCst);
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
}

/// (g) Gateway down behind its edge (bare 502 page) mid-session, then back.
#[tokio::test]
async fn scen_g_gateway_down_is_a_502_with_nothing_sent_and_recovers() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    gw.down.store(true, Ordering::SeqCst);
    refused_with(p.chat(false).await, 502, "http_502").await;
    assert!(lock(&gw.carried).is_empty());
    gw.down.store(false, Ordering::SeqCst);
    assert_eq!(served_by(&p, &gw, false, "c-2").await, "box-a1");
}

/// (g) Gateway silent: the route call times out (504) instead of hanging.
#[tokio::test]
async fn scen_g_a_silent_gateway_times_out_with_504() {
    let (gw, url) = gateway().await;
    let p = protected(&url, partner).await;
    short_deadlines(&p, SHORT, LONG, LONG);
    *lock(&gw.route_delay) = Duration::from_secs(5);
    let r = tokio::time::timeout(Duration::from_secs(10), p.chat(false))
        .await
        .expect("ended by itself");
    refused_with(r, 504, "upstream_timeout").await;
}

/// (g) The gateway's 429 reaches the client as a 429, not retried into another error.
#[tokio::test]
async fn scen_g_a_429_from_the_gateway_is_passed_through() {
    for on_route in [true, false] {
        let (gw, url) = gateway().await;
        let p = protected(&url, partner).await;
        let fail = Some((429, "rate_limited".to_string()));
        if on_route {
            *lock(&gw.route_fails) = fail;
        } else {
            *lock(&gw.chat_fails) = fail;
        }
        refused_with(p.chat(false).await, 429, "rate_limited").await;
    }
}

// ---------------------------------------------------------------- testing mode: enforcement off
// TRISHOOL_PROOF_ENFORCE=off: every check still runs ("waiver = log, not
// skip"); a box that fails its proof is logged and sent to anyway, the answer says so.

async fn enforcement(gw_url: &str, tweak: impl FnOnce(&mut Settings), value: &str) -> Proxy {
    let value = value.to_owned();
    let p = proxy_open(gw_url, tweak, move |s| {
        s.proof_not_enforced = !config::proof_enforced(&value);
    })
    .await;
    let snap = p.svc.start().await;
    assert_eq!(snap.protection, Protection::Protected, "{:?}", snap.problem);
    p
}

fn pinned_a(s: &mut Settings) {
    partner(s);
    s.release.compose_hashes = vec!["c0".repeat(32)];
}

async fn health_of(p: &Proxy) -> Value {
    p.http
        .get(format!("{}/health", p.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

fn proof_header(r: &reqwest::Response) -> String {
    r.headers()
        .get("x-trishool-proof")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned()
}

#[tokio::test]
async fn off_a_wrong_compose_box_is_still_sent_and_the_answer_says_not_enforced() {
    for stream in [false, true] {
        let (gw, url) = gateway().await;
        *lock(&gw.offer) = vec!["box-x".into()];
        lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
        let p = enforcement(&url, pinned_a, "off").await;

        let r = p.chat(stream).await;

        assert_eq!(r.status(), 200);
        assert_eq!(proof_header(&r), "not-enforced:wrong_compose");
        assert!(r.text().await.unwrap().contains("sealed box"));
        assert_eq!(served_boxes(&gw), vec!["box-x".to_string()]);
        let h = health_of(&p).await;
        assert_eq!(h["enforce"], false);
        assert_eq!(h["not_enforced_sends"], 1);
        // The panel never shows a failed box as proven.
        assert!(!p.svc.verification().unwrap().ok);
    }
}

#[tokio::test]
async fn on_the_same_wrong_compose_box_is_refused_with_502_as_today() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-x".into()];
    lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
    let p = enforcement(&url, pinned_a, "on").await;
    refused_with(p.chat(false).await, 502, "box_proof_refused:wrong_compose").await;
    assert!(lock(&gw.sends).is_empty());
    let h = health_of(&p).await;
    assert_eq!(h["enforce"], true);
    assert_eq!(h["not_enforced_sends"], 0);
}

#[tokio::test]
async fn an_unknown_enforcement_value_keeps_enforcement_on() {
    for value in ["OFF", "Off", "0", "false", "no", "disable", "of", ""] {
        let (gw, url) = gateway().await;
        *lock(&gw.offer) = vec!["box-x".into()];
        lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
        let p = enforcement(&url, pinned_a, value).await;
        refused_with(p.chat(false).await, 502, "box_proof_refused:wrong_compose").await;
        assert!(lock(&gw.sends).is_empty(), "{value:?}");
        assert_eq!(health_of(&p).await["enforce"], true, "{value:?}");
    }
}

#[tokio::test]
async fn off_never_skips_the_check_each_request_proves_again_and_the_counter_moves() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-x".into()];
    lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
    let p = enforcement(&url, pinned_a, "off").await;
    for n in 1..=3 {
        let r = p.chat_in(false, &format!("c-{n}")).await;
        assert_eq!(proof_header(&r), "not-enforced:wrong_compose");
        assert_eq!(
            gw.attests.load(Ordering::SeqCst),
            n,
            "checked again, never kept"
        );
        assert_eq!(health_of(&p).await["not_enforced_sends"], n);
    }
}

#[tokio::test]
async fn a_box_that_passes_is_marked_ok_in_both_modes_and_off_counts_nothing() {
    for value in ["on", "off"] {
        let (gw, url) = gateway().await;
        let p = enforcement(&url, partner, value).await;
        for stream in [false, true] {
            let r = p.chat(stream).await;
            assert_eq!(r.status(), 200);
            assert_eq!(proof_header(&r), "ok", "{value}");
        }
        assert_eq!(health_of(&p).await["not_enforced_sends"], 0);
        assert_eq!(
            gw.attests.load(Ordering::SeqCst),
            1,
            "a passing proof is kept"
        );
    }
}

#[tokio::test]
async fn off_with_no_sealing_key_still_cannot_send() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-x".into()];
    lock(&gw.card_no_key).insert("box-x".into());
    lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
    let p = enforcement(&url, pinned_a, "off").await;
    let r = p.chat(false).await;
    assert_eq!(r.status(), 502);
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn off_never_relaxes_box_trust_outages_or_the_local_guards() {
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("box-a1".into());
    *lock(&gw.offer) = vec!["box-a1".into()];
    let p = enforcement(
        &url,
        |s| {
            partner(s);
            s.box_trust = "tee_only".into();
        },
        "off",
    )
    .await;
    refused_with(p.chat(false).await, 503, "no_tee_box").await;

    let (gw, url) = gateway().await;
    let p = enforcement(&url, partner, "off").await;
    gw.verifier_down.store(true, Ordering::SeqCst);
    refused_with(p.chat(false).await, 503, "dstack_verifier_unavailable").await;
    gw.verifier_down.store(false, Ordering::SeqCst);

    let body = Proxy::chat_body(false);
    let url = format!("{}/v1/chat/completions", p.url);
    let no_token = p.http.post(&url).json(&body).send().await.unwrap();
    assert_eq!(no_token.status(), 401);
    let page = p
        .http
        .post(&url)
        .bearer_auth(&p.token)
        .header("Origin", "https://evil.example")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), 403);
    let host = p
        .http
        .post(&url)
        .bearer_auth(&p.token)
        .header("Host", "evil.example:8787")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(host.status(), 421);
    let salt = p
        .http
        .post(&url)
        .bearer_auth(&p.token)
        .header("X-Trishool-Cache-Salt", "bad salt!")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(salt.status(), 400);
    assert!(
        lock(&gw.sends).is_empty(),
        "none of these reached the gateway"
    );
    // Every send is still sealed: the gateway carried no prompt.
    assert_eq!(p.chat(false).await.status(), 200);
    assert!(lock(&gw.carried).iter().all(|c| !c.contains(PROMPT)));
}

/// The rollout in both modes: an unpublished canary first on the list.
#[tokio::test]
async fn rollout_unpublished_canary_on_falls_back_to_box_a_off_sends_to_the_canary_marked() {
    for (value, want_box, want_proof) in [
        ("on", "box-a", "ok"),
        ("off", "box-b", "not-enforced:box_card_not_found"),
    ] {
        let (gw, url) = gateway().await;
        rollout(&gw, &["box-b", "box-a"]);
        lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
        let p = enforcement(&url, partner, value).await;
        let r = p.chat(false).await;
        assert_eq!(r.status(), 200, "{value}");
        assert_eq!(proof_header(&r), want_proof, "{value}");
        assert_eq!(served_boxes(&gw), vec![want_box.to_string()], "{value}");
    }
}

#[tokio::test]
async fn rollout_both_published_is_served_and_marked_ok_in_both_modes() {
    for value in ["on", "off"] {
        let (gw, url) = gateway().await;
        rollout(&gw, &["box-b", "box-a"]);
        let p = enforcement(&url, partner, value).await;
        let r = p.chat(false).await;
        assert_eq!(proof_header(&r), "ok", "{value}");
        assert_eq!(served_boxes(&gw), vec!["box-b".to_string()]);
    }
}

#[tokio::test]
async fn off_verify_again_still_reports_a_failed_box_as_failed() {
    let (gw, url) = gateway().await;
    *lock(&gw.offer) = vec!["box-x".into()];
    lock(&gw.compose_of).insert("box-x".into(), "0d".repeat(32));
    let p = enforcement(&url, pinned_a, "off").await;
    let got = p.svc.probe().await;
    assert!(
        got.is_err() || !got.unwrap().ok,
        "doctor never calls a failed box proven"
    );
    assert!(lock(&gw.sends).is_empty(), "a probe sends nothing");
}

// ---------------------------------------------------------------- F4: a refused box is remembered 30 s

fn engine_of(p: &Proxy) -> Arc<trishool_proxy_core::engine::Engine> {
    p.svc.inner().engine().unwrap()
}

fn unpublished_canary_first(gw: &Gw) {
    rollout(gw, &["box-b", "box-a"]);
    lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
}

#[tokio::test]
async fn f4_a_refused_canary_is_not_proved_again_for_30_s() {
    let (gw, url) = gateway().await;
    unpublished_canary_first(&gw);
    let p = protected(&url, partner).await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a");
    assert_eq!(
        *lock(&gw.attested),
        vec!["box-b".to_string(), "box-a".to_string()]
    );

    // Second request (new conversation, fresh route): no proof round trip for the canary.
    assert_eq!(served_by(&p, &gw, false, "c-2").await, "box-a");
    assert_eq!(gw.attests.load(Ordering::SeqCst), 2, "no extra proof");
    assert_eq!(
        gw.box_cards.load(Ordering::SeqCst),
        1,
        "no extra card fetch"
    );

    // 29 s later: still remembered.
    engine_of(&p).advance_clock(Duration::from_secs(29));
    assert_eq!(served_by(&p, &gw, false, "c-3").await, "box-a");
    assert_eq!(gw.attests.load(Ordering::SeqCst), 2);

    // Past 30 s: tried again. Its card is published meanwhile, so now it serves.
    lock(&gw.carded_boxes).insert("box-b".into());
    engine_of(&p).advance_clock(Duration::from_secs(2));
    assert_eq!(served_by(&p, &gw, false, "c-4").await, "box-b");
    assert_eq!(gw.attests.load(Ordering::SeqCst), 3, "proved again once");
}

#[tokio::test]
async fn f4_a_remembered_box_still_refused_after_30_s_is_remembered_again() {
    let (gw, url) = gateway().await;
    unpublished_canary_first(&gw);
    let p = protected(&url, partner).await;
    served_by(&p, &gw, false, "c-1").await;
    engine_of(&p).advance_clock(Duration::from_secs(31));
    served_by(&p, &gw, false, "c-2").await;
    served_by(&p, &gw, false, "c-3").await;
    assert_eq!(
        lock(&gw.attested).iter().filter(|b| *b == "box-b").count(),
        2,
        "once at first, once after 30 s"
    );
}

#[tokio::test]
async fn f4_only_a_remembered_box_offered_answers_its_refusal_without_a_proof() {
    let (gw, url) = gateway().await;
    rollout(&gw, &["box-b"]);
    lock(&gw.kms_of).insert("box-b".into(), PHALA_KMS.into());
    let p = protected(&url, partner).await;
    refused_with(
        p.chat(false).await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;
    let attests = gw.attests.load(Ordering::SeqCst);
    refused_with(
        p.chat_in(false, "c-2").await,
        502,
        "box_proof_refused:box_card_not_found",
    )
    .await;
    assert_eq!(
        gw.attests.load(Ordering::SeqCst),
        attests,
        "answered from memory"
    );
    assert!(lock(&gw.sends).is_empty());
}

#[tokio::test]
async fn f4_checker_and_list_outages_are_never_remembered() {
    for outage in ["verifier", "list"] {
        let (gw, url) = gateway().await;
        *lock(&gw.offer) = vec!["box-a1".into()];
        let p = protected(&url, partner).await;
        let set = |down: bool| match outage {
            "verifier" => gw.verifier_down.store(down, Ordering::SeqCst),
            _ => *lock(&gw.list_status) = down.then_some(503),
        };
        set(true);
        assert_eq!(p.chat(false).await.status(), 503, "{outage}");
        set(false);
        assert_eq!(
            served_by(&p, &gw, false, "c-2").await,
            "box-a1",
            "{outage}: tried at once"
        );
    }
}

#[tokio::test]
async fn f4_testing_mode_does_not_remember() {
    let (gw, url) = gateway().await;
    unpublished_canary_first(&gw);
    let p = enforcement(&url, partner, "off").await;
    for n in 1..=3 {
        let r = p.chat_in(false, &format!("c-{n}")).await;
        assert_eq!(proof_header(&r), "not-enforced:box_card_not_found");
    }
    assert_eq!(gw.attests.load(Ordering::SeqCst), 3, "checked every time");
}

#[tokio::test]
async fn f4_a_remembered_refusal_never_blocks_box_trust_passing_over() {
    // A box passed over by box trust is its own rule (ruled out 10 min); the 30 s memory is
    // only for proof refusals, and a passed-over box never fills it.
    let (gw, url) = gateway().await;
    lock(&gw.operator_boxes).insert("box-o".into());
    *lock(&gw.offer) = vec!["box-o".into(), "box-a1".into()];
    let p = protected(&url, |s| {
        partner(s);
        s.box_trust = "tee_only".into();
    })
    .await;
    assert_eq!(served_by(&p, &gw, false, "c-1").await, "box-a1");
    assert!(engine_of(&p).remembered_refusals().is_empty());
}

/// The client's Idempotency-Key reaches the gateway (which refuses a second request with the same
/// key while the first runs), whatever its length: a normal request's key has no limit either.
#[tokio::test]
async fn an_idempotency_key_reaches_the_gateway_as_a_normal_request_s_does() {
    let (gw, url) = gateway().await;
    let p = protected(&url, |_| {}).await;
    let long = "k".repeat(300);

    for key in ["retry-abc-1", long.as_str()] {
        let r = p
            .http
            .post(format!("{}/v1/chat/completions", p.url))
            .bearer_auth(&p.token)
            .header("Idempotency-Key", key)
            .json(&Proxy::chat_body(false))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200, "{key}");
    }

    let seen = seen_in_clear(&gw);
    assert!(seen.contains("idempotency-key: retry-abc-1"));
    assert!(seen.contains(&format!("idempotency-key: {long}")));
}
